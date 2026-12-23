// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tokenauth admits MASQUE requests by a workload's own identity
// token. Its Authorizer checks the token with the workloadidentity package,
// against the configuration of the network the request selects. It takes a
// /112 for the session from that network's pool, and keeps the session's grant
// current while the token's issuer and rules stay in the configuration.
//
// Nothing is registered per workload: the grant names a session, and its
// deadline is the token's expiry.
package tokenauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/concealed"
	"go.datum.net/galactic/internal/edge/timing"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

// AuthorizationPrefix starts the Authorization of every grant this package
// issues, so that a router can tell its grants from the grant authority's.
const AuthorizationPrefix = "workload-identity-"

// DefaultQuarantine is how long a /112 waits after its session ends before it
// is handed out again, when Options sets none.
const DefaultQuarantine = time.Minute

// DefaultIdleAfter is three of the adapter's refresh intervals: a session
// missing that many refreshes has ended.
const DefaultIdleAfter = 3 * timing.RenewInterval

// DefaultPrepare is how long the adapter may take, by default, between
// authorizing a request and first refreshing its grant: its 30 s to prepare
// the attachment and route, and 5 s for its path probe and a replacement.
const DefaultPrepare = 35 * time.Second

// DefaultMaxSessions is how many workloads one provider process admits at once
// when Options sets none: half as many as the sessions it serves (connectip's
// DefaultMaxSessions), which workloads share with connectors.
const DefaultMaxSessions = connectip.DefaultMaxSessions / 2

// DefaultMaxSessionsPerTenant is how many of them one tenant may have when
// Options sets none, so no tenant can take every place.
const DefaultMaxSessionsPerTenant = DefaultMaxSessions / 2

// maxSessionsPerConnector is how many sessions one connector may have at once:
// the one it holds, its replacement, and one still ending. The adapter keeps one
// open for each connector.
const maxSessionsPerConnector = 3

// maxPrincipalBytes bounds a grant's principal, which is logged.
const maxPrincipalBytes = 256

// Network is one network that admits workloads by their identity: its VPC,
// and the pool its sessions' /112s come from.
type Network struct {
	// VPC is the network's selector, "namespace/name", as requests name it.
	VPC string
	// VPCUID and VPCID identify the VPC, as grants report them.
	VPCUID, VPCID string
	// Service is the EdgeService that grants the pool.
	Service masque.ServiceRef
	// Pool is the IPv6 prefix that the sessions' /112s are taken from.
	Pool netip.Prefix
	// ValidUntil, when set, is the EdgeService's validUntil: no session is
	// admitted once the pool has lapsed, and no grant lasts past it.
	ValidUntil time.Time
}

// Options tune an Authorizer. The zero value is usable.
type Options struct {
	// Now returns the current time. It defaults to time.Now.
	Now func() time.Time
	// Quarantine defaults to DefaultQuarantine.
	Quarantine time.Duration
	// MaxSkew is the clock skew margin: a pool has lapsed once fewer than
	// MaxSkew remain before its ValidUntil, as core judges a grant with the
	// cell's maximum skew. It defaults to Galactic's default,
	// timing.Params.MaxSkew; a cell that sets another maximum sets it too.
	MaxSkew time.Duration
	// IdleAfter is how long a session may go without a Refresh before it is
	// treated as ended: its /112 goes into quarantine, and a bearer token's ID
	// is released, so the token can join again. The adapter refreshes each
	// request every timing.RenewInterval, and retires a bearer token's grant as
	// its request ends and a device's its retire grace later, so this ends a
	// session whose retirement never comes, as when its provider stops within
	// that grace. It defaults to DefaultIdleAfter.
	IdleAfter time.Duration
	// Prepare is how long the adapter may take between authorizing a request
	// and first refreshing its grant: a session not yet refreshed is treated
	// as ended only after Prepare plus IdleAfter, so one still being prepared
	// keeps its /112 and token ID. It defaults to DefaultPrepare.
	Prepare time.Duration
	// MaxSpentTokenIDs bounds the record of spent token IDs. It defaults to
	// workloadidentity.DefaultMaxSpentTokenIDs.
	MaxSpentTokenIDs int
	// MaxSessions bounds the workloads admitted at once, over all networks. It
	// defaults to DefaultMaxSessions.
	MaxSessions int
	// MaxSessionsPerTenant bounds those of one tenant (Config.Tenant), over all
	// its networks. It defaults to DefaultMaxSessionsPerTenant.
	MaxSessionsPerTenant int
	// Unsynced makes a request for a network not yet added retryable, rather
	// than forbidden, until MarkSynced is called: a Source calls it once it
	// has listed the cluster, so a restart never answers "forbidden".
	Unsynced bool
	// Log receives one line for each token authorized, naming the rules that
	// admitted it and the configuration's revision, never token content. The
	// adapter's own line, for the same connector, confirms the session once
	// it is prepared. It defaults to slog.Default().
	Log *slog.Logger
}

// Authorizer is a masque.Authorizer for workload identity tokens. It is safe
// for concurrent use.
type Authorizer struct {
	now        func() time.Time
	quarantine time.Duration
	maxSkew    time.Duration
	idleAfter  time.Duration
	prepare    time.Duration
	// maxSessions and maxPerTenant bound the sessions held at once.
	maxSessions, maxPerTenant int
	spent                     *workloadidentity.SpentTokenIDs
	log                       *slog.Logger
	// beforeGrant, set only by tests, runs after a token is verified and
	// before its grant is recorded: where a configuration can be replaced.
	beforeGrant func()

	mu       sync.Mutex
	networks map[string]*network
	sessions map[string]*session
	// removed keeps a removed network's pool while any of its /112s is still in
	// quarantine, for SetNetwork to adopt if the network is added again.
	removed   map[string]*pool
	lastSweep time.Time
	synced    bool
	// pending holds the VPCs whose pool core admitted but that couldn't be
	// added yet, such as while their VPC can't be read: a request for one is
	// retryable, never forbidden.
	pending map[string]bool
}

type network struct {
	Network
	cfg  *workloadidentity.Config
	pool *pool
}

// lapsed reports whether n's pool has stopped granting by now: core stops
// an EdgeService once fewer than maxSkew remain before its validUntil.
func (n *network) lapsed(now time.Time, maxSkew time.Duration) bool {
	return !n.ValidUntil.IsZero() && !now.Before(n.ValidUntil.Add(-maxSkew))
}

// notAfter caps a session's deadline at n's pool's validUntil.
func (n *network) notAfter(deadline time.Time) time.Time {
	if !n.ValidUntil.IsZero() && n.ValidUntil.Before(deadline) {
		return n.ValidUntil
	}
	return deadline
}

// session is what an issued grant needs to be refreshed and retired. It keeps
// no token.
type session struct {
	vpc string
	// connector is the grant's connector: a device that reconnects has the
	// same one, and its earlier session is replaced. tenant is whose network
	// the session is in.
	connector, tenant string
	issuer, subject   string
	routes            []netip.Prefix
	prefix            netip.Prefix
	deadline          time.Time
	// tokenID is a bearer token's ID, spent while the session holds it, and
	// empty for a device credential.
	tokenID string
	// signingKey is the thumbprint of the issuer's key that verified the
	// credential: the session ends once its issuer no longer lists that key.
	signingKey string
	// claims is the digest of the required claims its issuer had in the
	// configuration that admitted it, and rules the names of the rules that
	// admitted it, sorted: the session ends once either changes.
	claims string
	rules  []string
	// seen is when the session was admitted or last refreshed.
	seen time.Time
	// refreshed is whether the adapter has refreshed the session: until then,
	// it may still be preparing the request.
	refreshed bool
	// silent reports whether the session's client has gone silent
	// (connectip.WithSilence).
	silent func() bool
}

// New returns an Authorizer for networks, which may be empty: SetNetwork adds
// networks later. Each network admits nothing until SetConfig gives it a
// configuration.
func New(networks []Network, opts Options) (*Authorizer, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Quarantine <= 0 {
		opts.Quarantine = DefaultQuarantine
	}
	if opts.MaxSkew <= 0 {
		opts.MaxSkew = timing.Params.MaxSkew
	}
	if opts.IdleAfter <= 0 {
		opts.IdleAfter = DefaultIdleAfter
	}
	if opts.Prepare <= 0 {
		opts.Prepare = DefaultPrepare
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = DefaultMaxSessions
	}
	if opts.MaxSessionsPerTenant <= 0 {
		opts.MaxSessionsPerTenant = DefaultMaxSessionsPerTenant
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	a := &Authorizer{
		now:        opts.Now,
		quarantine: opts.Quarantine,
		maxSkew:    opts.MaxSkew,
		idleAfter:  opts.IdleAfter,
		prepare:    opts.Prepare,

		maxSessions:  opts.MaxSessions,
		maxPerTenant: opts.MaxSessionsPerTenant,

		spent:    workloadidentity.NewSpentTokenIDs(opts.MaxSpentTokenIDs),
		log:      opts.Log,
		networks: make(map[string]*network, len(networks)),
		sessions: make(map[string]*session),
		removed:  make(map[string]*pool),
		synced:   !opts.Unsynced,
		pending:  make(map[string]bool),
	}
	if a.synced {
		syncedGauge.Set(1)
	} else {
		syncedGauge.Set(0)
	}
	for _, n := range networks {
		if _, ok := a.networks[n.VPC]; ok {
			return nil, fmt.Errorf("add network %q: it is listed twice", n.VPC)
		}
		if err := a.SetNetwork(n); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// SetNetwork adds a network, or updates one already added. A network whose
// pool prefix changes gets a new pool: its sessions keep their /112s until
// they end, and those /112s are not handed out again. A VPC re-created under
// the same name, with another UID, is another network: the earlier one is
// removed, with its configuration and sessions, and the new one admits
// nothing until SetConfig gives it its own configuration.
func (a *Authorizer) SetNetwork(n Network) error {
	if err := n.validate(); err != nil {
		return fmt.Errorf("set network %q: %w", n.VPC, err)
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.pending, n.VPC)
	existing, ok := a.networks[n.VPC]
	if ok && existing.VPCUID != n.VPCUID {
		a.removeNetwork(n.VPC, existing, now)
		existing, ok = nil, false
	}
	if ok && existing.Pool == n.Pool {
		existing.Network = n
		return nil
	}
	p, err := newPool(n.Pool, a.quarantine)
	if err != nil {
		return fmt.Errorf("set network %q: %w", n.VPC, err)
	}
	updated := &network{Network: n, pool: p}
	if ok {
		updated.cfg = existing.cfg
		p.adopt(existing.pool)
	} else if earlier, removed := a.removed[n.VPC]; removed {
		p.adopt(earlier)
	}
	delete(a.removed, n.VPC)
	a.networks[n.VPC] = updated
	a.countConfigured()
	return nil
}

// RemoveNetwork stops admitting to the network vpc names, and retires its
// sessions, so they end at their next Refresh. A network added again later
// starts with none of them.
func (a *Authorizer) RemoveNetwork(vpc string) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, ok := a.networks[vpc]; ok {
		a.removeNetwork(vpc, n, now)
	}
}

// removeNetwork removes network n, which vpc names, and retires its
// sessions. The caller holds a.mu.
func (a *Authorizer) removeNetwork(vpc string, n *network, now time.Time) {
	delete(a.networks, vpc)
	// The network's /112s wait out a quarantine in case it is added again, so
	// a session still ending never shares its /112 with a new one.
	for authorization, s := range a.sessions {
		if s.vpc == vpc {
			delete(a.sessions, authorization)
			a.release(s, now)
			n.pool.give(s.prefix, now)
		}
	}
	for prefix := range n.pool.inUse {
		n.pool.give(prefix, now)
	}
	a.removed[vpc] = n.pool
	a.countConfigured()
}

func (n Network) validate() error {
	namespace, name, ok := strings.Cut(n.VPC, "/")
	switch {
	case !ok || namespace == "" || name == "":
		return errors.New(`the VPC must be "namespace/name"`)
	case n.VPCUID == "" || n.VPCID == "":
		return errors.New("the VPC UID and identifier are required")
	case n.Service.Namespace == "" || n.Service.Name == "" || n.Service.UID == "":
		return errors.New("the pool's EdgeService must be named in full")
	}
	return nil
}

// SetConfig replaces the configuration of the network it names. Pass only a
// configuration LoadConfig accepted, so that a refused render leaves the
// last good one in place. Sessions already admitted are rechecked against it
// at their next Refresh.
func (a *Authorizer) SetConfig(cfg *workloadidentity.Config) error {
	if cfg == nil {
		return errors.New("set configuration: it is nil")
	}
	if cfg.Network.UID == "" {
		return errors.New("set configuration: it names no network UID")
	}
	vpc := cfg.Network.Namespace + "/" + cfg.Network.Name
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.networks[vpc]
	if !ok {
		return fmt.Errorf("set configuration: network %q admits no workloads by identity", vpc)
	}
	if cfg.Network.UID != n.VPCUID {
		return fmt.Errorf("set configuration: network %q has UID %s, not %s", vpc, n.VPCUID, cfg.Network.UID)
	}
	n.cfg = cfg
	a.countConfigured()
	return nil
}

// ClearConfig removes the configuration of the network vpc names: it admits
// nothing until SetConfig gives it another, and its sessions end at their
// next Refresh.
func (a *Authorizer) ClearConfig(vpc string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, ok := a.networks[vpc]; ok {
		n.cfg = nil
	}
	a.countConfigured()
}

// MarkSynced reports that every network has been added, so a request for one
// that isn't, and isn't pending, is forbidden from now on.
func (a *Authorizer) MarkSynced() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.synced = true
	syncedGauge.Set(1)
}

// countConfigured reports how many networks have a configuration in force.
// The caller holds a.mu.
func (a *Authorizer) countConfigured() {
	configured := 0
	for _, n := range a.networks {
		if n.cfg != nil {
			configured++
		}
	}
	configuredNetworks.Set(float64(configured))
}

// SetPending replaces the VPCs whose pool core admitted but that couldn't be
// added yet: until SetNetwork adds one, a request for it is retryable.
func (a *Authorizer) SetPending(vpcs []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.pending)
	for _, vpc := range vpcs {
		a.pending[vpc] = true
	}
}

// MarkPending adds a VPC to those SetPending names.
func (a *Authorizer) MarkPending(vpc string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending[vpc] = true
}

// Owns reports whether g is one of this package's grants.
func Owns(g masque.Grant) bool {
	return strings.HasPrefix(g.Authorization, AuthorizationPrefix)
}

// Authorize checks credential, a workload identity token, against the
// configuration of the network vpc names, and issues a grant for a /112 from
// its pool. The grant names the managed endpoint the request came through,
// if any, as the adapter requires. The token's ID is spent last, once the
// grant is certain.
func (a *Authorizer) Authorize(ctx context.Context, credential, vpc string) (masque.Grant, error) {
	if err := ctx.Err(); err != nil {
		return masque.Grant{}, err
	}
	now := a.now()
	a.mu.Lock()
	n, ok := a.networks[vpc]
	synced, pending := a.synced, a.pending[vpc]
	var cfg *workloadidentity.Config
	var vpcUID string
	if ok {
		cfg, vpcUID = n.cfg, n.VPCUID
	}
	a.mu.Unlock()
	switch {
	case !ok && (!synced || pending):
		return masque.Grant{}, retryable(fmt.Errorf("VPC %q is not known yet", vpc))
	case !ok:
		return masque.Grant{}, fmt.Errorf("%w: VPC %q admits no workloads by identity", connectip.ErrForbidden, vpc)
	}
	// SetNetwork and SetConfig keep a network's configuration its own; never
	// admit by one that names another incarnation of the VPC.
	if cfg != nil && cfg.Network.UID != vpcUID {
		cfg = nil
	}
	// The CONNECT-IP server gives every request the host it was sent to, and
	// the verifier refuses one without: AnyAudience is never set here.
	req := workloadidentity.Request{Credential: credential, Host: connectip.RequestHostFromContext(ctx), Now: now}
	if p, ok := concealed.FromContext(ctx); ok {
		req.ProveKey = proves(p)
	}
	decision, err := workloadidentity.Verify(cfg, req)
	if err != nil {
		return masque.Grant{}, classify(err)
	}
	// Verify allows clock skew past a token's expiry, but a grant must not
	// start already past its deadline.
	if !now.Before(decision.Deadline) {
		return masque.Grant{}, fmt.Errorf("%w: the token has expired", connectip.ErrUnauthenticated)
	}
	authorization, err := newAuthorization()
	if err != nil {
		return masque.Grant{}, err
	}
	// From the configuration that admitted the token, for its rechecks.
	claims, _ := cfg.IssuerClaimsDigest(decision.Issuer)
	rules := slices.Sorted(slices.Values(decision.Rules))

	if a.beforeGrant != nil {
		a.beforeGrant()
	}
	// Logged once a.mu is released: this deferred call runs after the unlock
	// deferred below.
	var admitted masque.Grant
	defer func() {
		if admitted.Authorization != "" {
			a.log.Info("workload identity token authorized", "connector", admitted.Connector, "vpc", vpc,
				"prefix", admitted.Prefix, "rules", rules, "revision", admitted.Revision)
		}
	}()
	a.mu.Lock()
	defer a.mu.Unlock()
	// The token was checked against this incarnation of the VPC; a VPC
	// re-created meanwhile is another network. A pool that changed meanwhile
	// is fine: the network as it is now grants the session.
	current, ok := a.networks[vpc]
	if !ok || current.VPCUID != vpcUID {
		return masque.Grant{}, retryable(fmt.Errorf("VPC %q changed during admission", vpc))
	}
	// A configuration replaced meanwhile may no longer admit the token, so the
	// request retries rather than being admitted under settings no longer in
	// force.
	if current.cfg != cfg {
		return masque.Grant{}, retryable(fmt.Errorf("the configuration of VPC %q changed during admission", vpc))
	}
	n = current
	if n.lapsed(now, a.maxSkew) {
		// Its pool may yet be renewed.
		return masque.Grant{}, retryable(fmt.Errorf("the pool of VPC %q has lapsed", vpc))
	}
	a.sweep(now)
	connector := sessionName(decision, vpc, endpointName(ctx))
	if err := a.room(connector, cfg.Tenant()); err != nil {
		sessionsRefused.WithLabelValues(err.reason).Inc()
		after := retryAfterUnavailable
		if a.outlived(decision, cfg.Tenant()) {
			after = retryAfter
		}
		// Its client learns which limit it is: its own project's, or the gateway's.
		return masque.Grant{}, retryableAfter(connectip.WithCause(err, err.detail, 0), after)
	}
	prefix, err := n.pool.take(now)
	if err != nil {
		return masque.Grant{}, retryable(fmt.Errorf("take a /112 for VPC %q: %w", vpc, err))
	}
	// A device credential's token ID is never spent: its proof binds each
	// use to the connection.
	if decision.TokenID != "" {
		if err := a.spent.Spend(decision.Issuer, decision.TokenID, decision.Deadline, now); err != nil {
			n.pool.release(prefix)
			// The ID is spent while a session holds it, and released when that
			// session ends, so the token may join again later: not a bad
			// credential.
			if errors.Is(err, workloadidentity.ErrReused) {
				err = fmt.Errorf("%w: %w", connectip.ErrTokenInUse, err)
			}
			return masque.Grant{}, retryable(err)
		}
	}
	a.sessions[authorization] = &session{
		vpc:        vpc,
		connector:  connector,
		tenant:     cfg.Tenant(),
		issuer:     decision.Issuer,
		subject:    decision.Subject,
		routes:     decision.Routes,
		prefix:     prefix,
		deadline:   decision.Deadline,
		tokenID:    decision.TokenID,
		signingKey: decision.SigningKey,
		claims:     claims,
		rules:      rules,
		seen:       now,
		silent:     connectip.SilenceFromContext(ctx),
	}
	admitted = masque.Grant{
		EndpointRef:   connectip.EndpointFromContext(ctx),
		Connector:     connector,
		Principal:     principal(decision),
		VPC:           vpc,
		VPCUID:        n.VPCUID,
		VPCID:         n.VPCID,
		Service:       n.Service,
		Prefix:        prefix,
		Routes:        decision.Routes,
		NotAfter:      n.notAfter(decision.Deadline),
		Authorization: authorization,
		Revision:      cfg.Revision,
		// A device's next request takes its session's place. A bearer token's
		// can't: its ID is spent until this session ends, and another token
		// names another session.
		SingleRequest: decision.TokenID != "",
	}
	return admitted, nil
}

// limitError is a refusal for want of a place: reason is one of the labels of
// sessionsRefused.
type limitError struct{ reason, detail string }

func (e *limitError) Error() string { return e.detail }

func (e *limitError) Unwrap() error { return connectip.ErrLimited }

// room reports why connector, a workload of tenant's, can't have a session
// now, or nil. A connector that has one already takes no other place, since the
// adapter replaces its session, up to maxSessionsPerConnector. The caller holds
// a.mu.
func (a *Authorizer) room(connector, tenant string) *limitError {
	all, own := map[string]int{}, map[string]bool{}
	for _, s := range a.sessions {
		all[s.connector]++
		if s.tenant == tenant {
			own[s.connector] = true
		}
	}
	switch {
	case all[connector] >= maxSessionsPerConnector:
		return &limitError{refusedConnectorBusy, "the workload's earlier sessions are still ending"}
	case all[connector] > 0:
		return nil
	case len(own) >= a.maxPerTenant:
		return &limitError{refusedTenantFull,
			fmt.Sprintf("the project has %d workload sessions here, the most it may", len(own))}
	case len(all) >= a.maxSessions:
		return &limitError{refusedFull, "the gateway has no place for another workload session"}
	}
	return nil
}

// outlived reports whether tenant has a session of d's issuer and subject whose
// client has gone silent. It is probably d's own workload's earlier one, and
// ends within seconds. Workloads can share a subject, as the pods of one
// Kubernetes service account do, so a session whose client still answers says
// nothing about d's. The caller holds a.mu, and has verified d's token: the
// answer tells its client that such a session exists.
func (a *Authorizer) outlived(d workloadidentity.Decision, tenant string) bool {
	if d.Subject == "" {
		return false
	}
	for _, s := range a.sessions {
		if s.tenant == tenant && s.issuer == d.Issuer && s.subject == d.Subject && s.silent() {
			return true
		}
	}
	return false
}

// Refresh rechecks g against its network's current configuration, without
// the token, which it never kept. A session whose issuer has left the
// configuration, or whose credential's signing key has left its issuer's key
// set, is refused as unauthenticated. One whose issuer's required claims
// changed, whose admitting rules are no longer all listed, whose routes
// changed, or whose pool has lapsed, is refused as forbidden. Either ends the
// request, and so retires the session; its client joins again under the
// current configuration. A configuration that has gone stale ends nothing,
// since sessions run to their deadlines. The deadline never moves past the
// token's expiry, and follows the pool's validUntil as it is renewed.
func (a *Authorizer) Refresh(ctx context.Context, g masque.Grant) (masque.Grant, error) {
	if err := ctx.Err(); err != nil {
		return masque.Grant{}, err
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[g.Authorization]
	if !ok {
		return masque.Grant{}, fmt.Errorf("%w: the grant was retired", connectip.ErrUnauthenticated)
	}
	n, err := a.recheck(s, g, now)
	if err != nil {
		// The adapter ends the request, but retires a device's grant only after
		// its retire grace.
		a.retire(g.Authorization, s, now)
		return masque.Grant{}, err
	}
	s.seen, s.refreshed = now, true
	g.NotAfter = n.notAfter(s.deadline)
	return g, nil
}

// recheck returns the network session s still forwards in, or why it may
// not. The caller holds a.mu.
func (a *Authorizer) recheck(s *session, g masque.Grant, now time.Time) (*network, error) {
	if !now.Before(s.deadline) {
		return nil, fmt.Errorf("%w: the token has expired", connectip.ErrUnauthenticated)
	}
	n, ok := a.networks[s.vpc]
	if !ok {
		return nil, fmt.Errorf("%w: VPC %q no longer admits workloads by identity", connectip.ErrForbidden, s.vpc)
	}
	if g.Service.UID != n.Service.UID || g.VPCUID != n.VPCUID {
		return nil, fmt.Errorf("%w: VPC %q was re-created", connectip.ErrForbidden, s.vpc)
	}
	if n.lapsed(now, a.maxSkew) {
		return nil, fmt.Errorf("%w: the pool of VPC %q has lapsed", connectip.ErrForbidden, s.vpc)
	}
	routes, listed := n.cfg.IssuerRoutes(s.issuer)
	if !listed {
		return nil, fmt.Errorf("%w: the token's issuer is no longer listed", connectip.ErrUnauthenticated)
	}
	if !n.cfg.IssuerKeyListed(s.issuer, s.signingKey) {
		return nil, fmt.Errorf("%w: the key that signed the credential has left its issuer's key set",
			connectip.ErrUnauthenticated)
	}
	// The session was admitted under the claims its issuer then required, and
	// the token is gone, so other claims end it rather than being assumed met.
	if claims, _ := n.cfg.IssuerClaimsDigest(s.issuer); claims != s.claims {
		return nil, fmt.Errorf("%w: the claims the token's issuer requires changed", connectip.ErrForbidden)
	}
	// A rule removed, or replaced under another name, ends the sessions it
	// admitted. A rule added never widens a session: its routes must be the
	// same, below.
	current, _ := n.cfg.IssuerRules(s.issuer)
	for _, name := range s.rules {
		if !slices.Contains(current, name) {
			return nil, fmt.Errorf("%w: a rule that admitted the session is no longer listed", connectip.ErrForbidden)
		}
	}
	// Both come from Config's grant, which sorts and deduplicates them, so a
	// reordering of rules never ends a session.
	if !slices.Equal(routes, s.routes) {
		return nil, fmt.Errorf("%w: the issuer's routes changed", connectip.ErrForbidden)
	}
	return n, nil
}

// sweep retires the sessions whose deadline has passed, or that haven't been
// refreshed for idleAfter, and puts their /112s into quarantine. The MASQUE
// adapter stops forwarding at a grant's deadline, and retires a grant once its
// request ends, a device's after its retire grace, unless its provider stops
// first or the retirement keeps failing, so this returns the /112s and token
// IDs of the grants it never retires.
// It also forgets each removed network's pool once nothing in it is still in
// quarantine. It runs at most once a second. The caller holds a.mu.
func (a *Authorizer) sweep(now time.Time) {
	if now.Sub(a.lastSweep) < time.Second {
		return
	}
	a.lastSweep = now
	for authorization, s := range a.sessions {
		idle := a.idleAfter
		if !s.refreshed {
			idle += a.prepare
		}
		if !now.Before(s.deadline) || now.Sub(s.seen) >= idle {
			a.retire(authorization, s, now)
		}
	}
	for _, n := range a.networks {
		n.pool.prune(now)
	}
	for vpc, p := range a.removed {
		if p.idle(now) {
			delete(a.removed, vpc)
		}
	}
}

// Retire ends g's session and returns its /112 to the pool's quarantine. It
// is idempotent.
func (a *Authorizer) Retire(_ context.Context, g masque.Grant) error {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[g.Authorization]; ok {
		a.retire(g.Authorization, s, now)
	}
	return nil
}

// Release ends g, a grant the adapter never admitted, as Retire does: its
// token may join again at once, rather than once the session would have gone
// idle. It is idempotent.
func (a *Authorizer) Release(ctx context.Context, g masque.Grant) error {
	return a.Retire(ctx, g)
}

// retire ends session s, which authorization names, and puts its /112 into
// its network's quarantine. The caller holds a.mu.
func (a *Authorizer) retire(authorization string, s *session, now time.Time) {
	delete(a.sessions, authorization)
	a.release(s, now)
	if n, ok := a.networks[s.vpc]; ok {
		n.pool.give(s.prefix, now)
	}
}

// release lets an ended session's bearer token join again. An expired one
// stays spent until it can no longer be verified, past Leeway. The caller
// holds a.mu.
func (a *Authorizer) release(s *session, now time.Time) {
	if s.tokenID != "" && now.Before(s.deadline) {
		a.spent.Release(s.issuer, s.tokenID)
	}
}

// classify maps a refusal to the errors the adapter expects: 401 wraps
// connectip.ErrUnauthenticated and 403 connectip.ErrForbidden, keeping the
// refusal's fixed reason in the chain. Anything else is retryable.
func classify(err error) error {
	var refusal workloadidentity.RefusalError
	if errors.As(err, &refusal) {
		switch refusal.Status {
		case http.StatusUnauthorized:
			return fmt.Errorf("%w: %w", connectip.ErrUnauthenticated, err)
		case http.StatusForbidden:
			return fmt.Errorf("%w: %w", connectip.ErrForbidden, err)
		}
	}
	return retryableAfter(fmt.Errorf("workload identity admission unavailable: %w", err), retryAfterUnavailable)
}

// retryAfter is how long a client is asked to wait after a transient
// refusal: networks not yet known, a network changed during admission, a
// pool lapsed or used up, a token held by a live session, or no place while an
// earlier session of the same workload has gone silent.
const retryAfter = 5 * time.Second

// retryAfterUnavailable is how long a client is asked to wait when there is no
// place for it, or when admission is unavailable, usually because the
// configuration has gone stale. Only a new render clears that, so a longer
// wait spares the provider a TLS handshake from every client every few seconds.
const retryAfterUnavailable = 30 * time.Second

// retryable marks err as a transient refusal the client may retry, answered
// with Retry-After.
func retryable(err error) error {
	return retryableAfter(err, retryAfter)
}

// retryableAfter marks err as a refusal the client may retry after after.
func retryableAfter(err error, after time.Duration) error {
	return &connectip.RetryAfterError{Err: err, After: after}
}

// sessionName names a session's connector in network vpc, through managed
// endpoint endpoint ("namespace/name", or empty for none), short enough for
// logs: distinct for each bearer token, and the same for each of a device's
// sessions in one network through one endpoint, so a device that reconnects
// replaces its earlier session there. The adapter replaces and revokes by
// connector name across networks and endpoints, so the name includes both,
// as a grant authority's key gets one session on each endpoint.
func sessionName(d workloadidentity.Decision, vpc, endpoint string) string {
	id := "jti:" + d.TokenID
	if d.KeyThumbprint != "" {
		id = "key:" + d.KeyThumbprint
	}
	name := d.Issuer + "\x00" + d.Subject + "\x00" + vpc + "\x00" + id
	if endpoint != "" {
		name += "\x00" + endpoint
	}
	sum := sha256.Sum256([]byte(name))
	return "wi-" + hex.EncodeToString(sum[:12])
}

// endpointName is a managed endpoint's "namespace/name", or empty for none.
func endpointName(ctx context.Context) string {
	ref := connectip.EndpointFromContext(ctx)
	if ref == nil {
		return ""
	}
	return ref.Namespace + "/" + ref.Name
}

// principal names the session's workload in logs: its issuer and subject,
// and a device's key thumbprint, shortened, never token content.
func principal(d workloadidentity.Decision) string {
	p := d.Issuer
	if d.Subject != "" {
		p += " " + d.Subject
	}
	if d.KeyThumbprint != "" {
		p += " key:" + d.KeyThumbprint[:min(len(d.KeyThumbprint), 12)]
	}
	if len(p) > maxPrincipalBytes {
		p = p[:maxPrincipalBytes]
		for !utf8.ValidString(p) {
			p = p[:len(p)-1]
		}
	}
	return p
}

func newAuthorization() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate an authorization ID: %w", err)
	}
	return AuthorizationPrefix + hex.EncodeToString(b[:]), nil
}

// proves returns the check that the RFC 9729 proof a request carried, p, is
// for a device credential's key, and verifies on the request's connection:
// its key ID must be the key's RFC 7638 thumbprint, and its public key the
// key.
//
// A device whose proof fails is answered as if it had sent none, as RFC 9729
// requires (section 6.3): 401 with WWW-Authenticate: Bearer, as for every
// refused credential. No Concealed challenge is sent, since a device sends
// its proof unprompted (section 1).
func proves(p *concealed.Presented) func(workloadidentity.ConfirmedKey) error {
	return func(k workloadidentity.ConfirmedKey) error {
		public, ok := k.Public.(*ecdsa.PublicKey)
		if !ok || public.Curve != elliptic.P256() {
			return errors.New("the proof can be only for a P-256 key")
		}
		point, err := public.Bytes()
		if err != nil {
			return fmt.Errorf("encode the key: %w", err)
		}
		if !bytes.Equal(p.KeyID, k.Thumbprint) || !bytes.Equal(p.PublicKey, point) {
			return errors.New("the proof is for another key")
		}
		return p.Verify()
	}
}
