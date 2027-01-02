// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

// Ready condition reasons of a MASQUEAuthorizedKey.
const (
	ReasonAuthorized          = "Authorized"
	ReasonDisabled            = "Disabled"
	ReasonInvalidSpec         = "InvalidSpec"
	ReasonEndpointNotFound    = "EndpointNotFound"
	ReasonEndpointUnavailable = "EndpointUnavailable"
	ReasonVPCNotFound         = "VPCNotFound"
	ReasonKeyConflict         = "KeyConflict"
	ReasonAllocationFailed    = "AllocationFailed"
	ReasonPrefixConflict      = "PrefixConflict"
	// ReasonVPCUnreadable reports that the authority may not read the VPC,
	// as when it has no tenant binding in the VPC's namespace.
	ReasonVPCUnreadable = "VPCUnreadable"
	// ReasonTrafficPolicyFailed reports that the authority may not write the
	// key's TrafficPolicies, or that the API server refuses them.
	ReasonTrafficPolicyFailed = "TrafficPolicyFailed"
)

// Fixed messages of the failures a key's status reports. They name no
// identity or namespace, and stay the same from one sync to the next.
const (
	msgVPCForbidden    = "the authority is not allowed to read the VPC; bind its tenant role in the VPC's namespace"
	msgPolicyForbidden = "the authority is not allowed to write the key's traffic policies"
	msgPolicyTaken     = "a traffic policy with the key's name exists and was not written by the authority"
	msgPolicyInvalid   = "the API server refuses the key's traffic policies as invalid"
	msgEndpointDenied  = "the authority is not allowed to read the endpoint's registration"
	msgEndpointFence   = "the endpoint or its grant fence does not exist"
	msgLedgerMissing   = "the VPC has no allocation ledger in this cell; create it with ledger init"
	msgLedgerDenied    = "the authority is not allowed to read or write the VPC's allocation ledger"
	msgLedgerRefused   = "the VPC's allocation ledger cannot allocate for the key"
)

// DefaultFailureGrace is how long a lasting failure must persist before a
// key that is Ready reports it. A failing sync is retried within seconds, so
// this is several retries: long enough for an API server's RBAC cache to
// catch up, or for a tenant binding that a rollout deletes and recreates to
// return, and short enough that a real misconfiguration shows within a
// minute.
const DefaultFailureGrace = 30 * time.Second

// errPolicyTaken is a TrafficPolicy of a key's name that the authority did
// not write.
var errPolicyTaken = errors.New("the traffic policy is not the authority's")

// denied reports whether err is an API refusal that stays until an operator
// changes RBAC. Any other API error, such as a timeout, throttling, an
// unavailable server, a conflict, a rejected credential, a lost connection
// or a cache that is not ready, is one the next sync may not meet.
func denied(err error) bool {
	return apierrors.IsForbidden(err)
}

// endpointFailure classifies a failure to resolve a key's endpoint. It
// returns the message of one that stays until someone acts, and whether that
// one is an outright refusal rather than a denied read; it returns "" for any
// other error, which the next sync may not meet.
func endpointFailure(err error) (string, bool) {
	var r endpoints.RefusalError
	switch {
	case errors.As(err, &r):
		return string(r), true
	case apierrors.IsNotFound(err):
		return msgEndpointFence, true
	case denied(err):
		return msgEndpointDenied, false
	}
	return "", false
}

// ledgerFailure returns the message of an allocation failure that stays
// until someone acts on the ledger or RBAC, or "" for any other error, which
// the next sync may not meet. ErrLedgerMissing is not one: it refuses the
// key outright.
func ledgerFailure(err error) string {
	switch {
	case denied(err):
		return msgLedgerDenied
	case allocationRefused(err):
		return msgLedgerRefused
	}
	return ""
}

// policyFailure returns the message of a TrafficPolicy failure that stays
// until someone changes RBAC or the namespace, or "" for one the next sync
// may not meet.
func policyFailure(err error) string {
	switch {
	case denied(err):
		return msgPolicyForbidden
	case errors.Is(err, errPolicyTaken):
		return msgPolicyTaken
	case apierrors.IsInvalid(err):
		return msgPolicyInvalid
	}
	return ""
}

// keyGrantSpace is the UUID namespace of KeyGrantID.
var keyGrantSpace = uuid.MustParse("6c0e4f35-3f5b-4d0a-9a43-2f1f6b0f8a51")

// KeyGrantID is the identity of the key-bound record that authorizes
// publicKey on the MASQUEEndpoint named endpoint for the VPC with UID
// vpcUID in cell. The same key, endpoint and VPC always have the same
// record, ledger entry and /96, and at most one forwarding session; another
// endpoint, VPC incarnation or cell has another, so one key may be
// authorized on every endpoint of a VPC at once.
func KeyGrantID(publicKey, vpcUID, cell, endpoint string) string {
	return uuid.NewSHA1(keyGrantSpace, []byte(publicKey+"\x00"+vpcUID+"\x00"+cell+"\x00"+endpoint)).String()
}

// AuthorizedKeyController keeps one key-bound grant record for each enabled
// MASQUEAuthorizedKey of Namespace whose endpoint is served by Provider, and
// reports each key's /96 and readiness in its status. A record whose
// resource is disabled, deleted, or no longer resolvable is deleted, which
// ends its session at the provider's next refresh; its ledger entry stays,
// so the same key, endpoint and VPC get the same /96 back. A record is kept
// only for its owner while the owner is present, enabled and valid; another
// resource for the same key, endpoint and VPC then takes it over under a new
// revision. It
// checks that the named VPC exists, that each of the key's routes lies
// inside the VPC's networks, is the /128 of one of ResolverAddresses or is the
// VPC's own prefix from NetworkPool, and that its assigned ranges lie inside
// the VPC's networks; nothing ties the VPC to the resource's writer. Client
// must read without a cache.
type AuthorizedKeyController struct {
	Client    client.Client
	Namespace string
	Provider  string
	Cell      string
	// FailureGrace is how long a lasting failure of a Ready key must persist
	// before its status reports it; zero means DefaultFailureGrace. A key
	// that is not Ready reports at once.
	FailureGrace time.Duration
	// ResolverAddresses are the platform's private DNS resolver addresses,
	// which every VPC presents outside its own networks. A key's route may
	// be one of them as a /128, and nothing wider. The operator sets them;
	// a key's writer cannot.
	ResolverAddresses []netip.Addr
	// NetworkPool is the pool the platform allocates each network's /48 from.
	// A key's route may then be the whole /48 around its VPC's networks; see
	// networkRoute. The zero Prefix admits no such route.
	NetworkPool netip.Prefix
	Now         func() time.Time
	Log         *slog.Logger
	// waitOnDeletingPolicies makes policy refuse to reuse or update a
	// TrafficPolicy it must hold rules in that is being deleted, with
	// errPolicyDeleting, so nothing names a policy about to go. Only the
	// workload identity controller sets it; a key's policies keep their
	// behavior.
	waitOnDeletingPolicies bool
	// Retry is the wait before a failed sync is retried. Zero means
	// wake.DefaultBackoff.
	Retry wake.Backoff

	// failing holds, for each key whose last sync failed, when its failure
	// began. It lives in memory: a restart starts every grace again.
	failing map[types.UID]time.Time
	// waiting is set by a sync that left a key waiting on an object no watch
	// reports, which Run retries after a backoff.
	waiting bool
	// overlapped is set by a sync that refused a key ranges a workload
	// identity pool holds. No watch reports the pools, so Run syncs again
	// every poolResync until it is cleared.
	overlapped bool
	// poolResync is that wait; zero means DefaultWorkloadIdentityResync. An
	// overlap can last until an operator acts, so it is far longer than Retry.
	poolResync time.Duration

	// Run's state. static watches what lives in the authority's namespace;
	// tenants watches the VPCs and TrafficPolicies of each namespace a key
	// names a VPC in, started when the first key does and stopped when the
	// last stops. Only Run's goroutine touches them.
	runCtx    context.Context
	wakeup    *wake.Trigger
	static    *wake.Set
	tenantsMu sync.Mutex
	tenants   map[string]*tenantWatch
	// seen holds the tenant namespaces whose VPC the sync just read, and
	// complete whether that sync read every key and ran to its end. Only a
	// complete sync stops a tenant watch.
	seen     map[string]bool
	complete bool
	// incomplete is set by a key's transient failure, which leaves its
	// tenant namespace unread: the sync is then not complete, whatever else
	// it did.
	incomplete bool
	// down is set while a watch is not established, so that the loss is
	// logged once.
	down bool
}

// tenantWatch is the watches of one tenant namespace.
type tenantWatch struct {
	set    *wake.Set
	cancel context.CancelFunc
}

// keyOutcome is what one resource's reconcile decided.
type keyOutcome struct {
	// keep names the records the resource still needs.
	keep []string
	// report is false when the resource is not this controller's to report.
	report         bool
	ready          bool
	reason, detail string
	prefix         netip.Prefix
	err            error
	// pool is set when a workload identity pool holds the key's ranges.
	pool bool
	// failed is set for a failure the sync retries but reports: only the
	// Ready condition changes, and the rest of the status still describes
	// the generation last authorized or refused.
	failed bool
}

func (c *AuthorizedKeyController) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

func (c *AuthorizedKeyController) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// inGrace reports whether out, a failure of key, waits out the grace instead of
// reaching key's status, and notes in failing when the failure began. A
// transient outcome between failures leaves the grace running, so a lasting
// failure interleaved with passing errors still reports once it is due.
func (c *AuthorizedKeyController) inGrace(key *galacticv1alpha1.MASQUEAuthorizedKey, out keyOutcome,
	failing map[types.UID]time.Time) bool {
	since, ok := c.failing[key.UID]
	if !out.failed {
		if ok && !out.report && out.err != nil {
			failing[key.UID] = since
		}
		return false
	}
	if !ok {
		since = c.now()
	}
	failing[key.UID] = since
	grace := c.FailureGrace
	if grace == 0 {
		grace = DefaultFailureGrace
	}
	return meta.IsStatusConditionTrue(key.Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition) &&
		c.now().Sub(since) < grace
}

// firstRevision is the revision of a new record: the current time in
// milliseconds, so a record deleted and written again for the same key,
// endpoint and VPC never renews what was issued under the earlier one.
func (c *AuthorizedKeyController) firstRevision() int64 {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	return max(now().UnixMilli(), 1)
}

func (c *AuthorizedKeyController) ledgers() Ledgers {
	now := c.Now
	if now == nil {
		now = time.Now
	}
	return Ledgers{Client: c.Client, Namespace: c.Namespace, Now: now}
}

// errDependencyPending is the error of a sync that left a key waiting on an
// object nothing watches, such as the allocation ledger of its VPC: the
// retry after a backoff finds it when it appears.
var errDependencyPending = errors.New("an authorized key waits on an object that does not exist yet")

// errWatchDown is the error of a sync that ran while a watch was down.
var errWatchDown = errors.New("a watch of the authorized key controller is not established")

// Run syncs when a watch of the keys, their grant records, their endpoints,
// the endpoints' fences, or the VPCs and TrafficPolicies of the namespaces the
// keys name reports a change. It syncs again after a sync that failed has
// waited out its backoff, and, while any watch is down, after every backoff,
// since a down watch reports nothing: each sync reads everything, so a change
// made while the watch was down is found by the next one. While a workload
// identity pool holds the ranges of a key, it syncs every
// DefaultWorkloadIdentityResync. It does not poll otherwise. Client must be
// able to watch.
func (c *AuthorizedKeyController) Run(ctx context.Context) {
	watcher, ok := c.Client.(client.WithWatch)
	if !ok {
		panic("authority: AuthorizedKeyController.Client cannot watch")
	}
	poolResync := c.poolResync
	if poolResync <= 0 {
		poolResync = DefaultWorkloadIdentityResync
	}
	c.tenantsMu.Lock()
	c.runCtx, c.wakeup, c.tenants = ctx, wake.NewTrigger(), map[string]*tenantWatch{}
	c.tenantsMu.Unlock()
	in := client.InNamespace(c.Namespace)
	c.static = wake.NewSet(watcher, c.wakeup.Fire,
		&wake.Watch{List: &galacticv1alpha1.MASQUEAuthorizedKeyList{}, Options: []client.ListOption{in},
			IgnoreStatus: true},
		&wake.Watch{List: &corev1.SecretList{}, Options: []client.ListOption{in, client.MatchingLabels{LabelGrant: yes}},
			Match: func(obj client.Object) bool { return obj.GetLabels()[LabelGrant] == yes }},
		&wake.Watch{List: &galacticv1alpha1.MASQUEEndpointList{}, Options: []client.ListOption{in}, IgnoreStatus: true},
		&wake.Watch{List: &corev1.ConfigMapList{}, Options: []client.ListOption{in, client.HasLabels{endpoints.FenceLabel}}},
	)
	c.static.Changed = c.wakeup.Fire
	c.static.Start(ctx)
	var last time.Time
	deadline := func() time.Time {
		if !c.overlapped {
			return time.Time{}
		}
		return last.Add(poolResync)
	}
	(&wake.Loop{Trigger: c.wakeup, Backoff: c.Retry, Deadline: deadline, Pass: func(ctx context.Context) error {
		last = time.Now()
		ctx, cancel := context.WithTimeout(ctx, syncTimeout)
		defer cancel()
		// A kind whose CRD was missing at start is watched once it exists.
		c.static.Reopen()
		c.tenantsMu.Lock()
		for _, t := range c.tenants {
			t.set.Reopen()
		}
		c.tenantsMu.Unlock()
		err := c.Sync(ctx)
		// A cell without the MASQUEAuthorizedKey API has nothing to sync.
		if err != nil && ctx.Err() == nil && !meta.IsNoMatchError(err) {
			c.log().Warn("authorized key sync failed", "error", err)
		}
		c.watchTenants(watcher)
		if err == nil && c.waiting {
			err = errDependencyPending
		}
		if live := c.live(); !live {
			if !c.down {
				c.log().Warn("a watch of the authorized key controller is down; syncing by backoff until it is back")
			}
			c.down = true
			if err == nil {
				err = errWatchDown
			}
		} else {
			c.down = false
		}
		return err
	}}).Run(ctx)
}

// live reports whether every watch is established.
func (c *AuthorizedKeyController) live() bool {
	if c.static == nil {
		return true
	}
	if !c.static.Live() {
		return false
	}
	c.tenantsMu.Lock()
	defer c.tenantsMu.Unlock()
	for _, t := range c.tenants {
		if !t.set.Live() {
			return false
		}
	}
	return true
}

// tenantWatching reports whether the watches of the tenant namespace ns run.
func (c *AuthorizedKeyController) tenantWatching(ns string) bool { //nolint:unparam // tests ask about one namespace
	c.tenantsMu.Lock()
	defer c.tenantsMu.Unlock()
	_, ok := c.tenants[ns]
	return ok
}

// watchTenants starts the watches of the tenant namespaces the last sync read
// a VPC in, and, when that sync was complete, stops those no key names any
// more. A sync that failed early or ran out of time has not seen every key, so
// it stops nothing. A namespace whose VPC the
// sync was not allowed to read is not watched, since the watch would be
// refused as well.
func (c *AuthorizedKeyController) watchTenants(watcher client.WithWatch) {
	if c.runCtx == nil {
		return
	}
	c.tenantsMu.Lock()
	defer c.tenantsMu.Unlock()
	if c.complete {
		for ns, t := range c.tenants {
			if !c.seen[ns] {
				t.cancel()
				delete(c.tenants, ns)
			}
		}
	}
	for ns := range c.seen {
		if _, ok := c.tenants[ns]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(c.runCtx)
		in := client.InNamespace(ns)
		set := wake.NewSet(watcher, c.wakeup.Fire,
			&wake.Watch{List: &cloudv1alpha1.VPCList{}, Options: []client.ListOption{in}},
			&wake.Watch{List: &galacticv1alpha1.TrafficPolicyList{}, Options: []client.ListOption{in}, IgnoreStatus: true},
		)
		set.Changed = c.wakeup.Fire
		set.Start(ctx)
		c.tenants[ns] = &tenantWatch{set: set, cancel: cancel}
	}
}

// splitRecords decodes the grant record Secrets and returns this cell's
// records and their Secrets, both by Secret name, and the records of other
// cells. Another cell's authority sharing the namespace owns those, but their
// assigned ranges are still taken. Secrets that do not decode, or name no
// public key, are skipped.
func (c *AuthorizedKeyController) splitRecords(secrets []corev1.Secret) (
	records map[string]*Record, stored map[string]*corev1.Secret, foreign []*Record,
) {
	records, stored = map[string]*Record{}, map[string]*corev1.Secret{}
	for i := range secrets {
		r, err := decodeRecord(&secrets[i])
		if err != nil || r.PublicKey == "" {
			continue
		}
		if r.Cell != c.Cell {
			foreign = append(foreign, r)
			continue
		}
		records[secrets[i].Name], stored[secrets[i].Name] = r, &secrets[i]
	}
	return records, stored, foreign
}

// syncTimeout bounds one sync.
const syncTimeout = 5 * time.Second

// Sync reconciles every MASQUEAuthorizedKey of the namespace and deletes
// the key-bound records of this cell that none needs.
func (c *AuthorizedKeyController) Sync(ctx context.Context) error {
	if c.Cell == "" || c.Provider == "" {
		return errors.New("cell and provider are required")
	}
	c.seen, c.complete, c.incomplete = map[string]bool{}, false, false
	var keys galacticv1alpha1.MASQUEAuthorizedKeyList
	if err := c.Client.List(ctx, &keys, client.InNamespace(c.Namespace)); err != nil {
		return fmt.Errorf("list authorized keys: %w", err)
	}
	var secrets corev1.SecretList
	if err := c.Client.List(ctx, &secrets, client.InNamespace(c.Namespace),
		client.MatchingLabels{LabelGrant: yes}); err != nil {
		return fmt.Errorf("list grant records: %w", err)
	}
	held := &heldRanges{live: map[string]bool{}}
	records, stored, foreign := c.splitRecords(secrets.Items)
	held.foreign = foreign
	for i := range keys.Items {
		if keys.Items[i].Spec.Enabled && keys.Items[i].DeletionTimestamp.IsZero() {
			held.live[string(keys.Items[i].UID)] = true
		}
	}
	// A failed read stops assigned keys from being authorized anew, not the
	// rest of the sync: records nothing needs are still deleted.
	held.ledgers, held.unread, held.err = c.vpcLedgers(ctx)
	if held.err == nil {
		ledgerFillRatio.WithLabelValues(c.Cell).Set(fullest(held.ledgers, c.Cell))
		held.pools, held.err = workloadPools(ctx, c.Client)
	}
	// A record's owner is reconciled before any other resource naming the
	// same key, endpoint and VPC, so the others see whether the owner kept it: a
	// record is kept for a rival only while its owner is present, enabled
	// and otherwise still authorizes it.
	owners := map[string]bool{}
	for _, r := range records {
		owners[r.Owner] = true
	}
	slices.SortStableFunc(keys.Items, func(a, b galacticv1alpha1.MASQUEAuthorizedKey) int {
		switch first, second := owners[string(a.UID)], owners[string(b.UID)]; {
		case first && !second:
			return -1
		case second && !first:
			return 1
		}
		return 0
	})
	keep := map[string]bool{}
	failing := map[types.UID]time.Time{}
	defer func() { c.failing = failing }()
	var errs []error
	pending, overlapped := false, false
	for i := range keys.Items {
		key := &keys.Items[i]
		out := c.reconcile(ctx, key, records, stored, keep, held)
		// A key refused for its ledger waits on an object no watch reports,
		// so the sync is retried after a backoff. Its VPC is watched.
		pending = pending || out.reason == ReasonAllocationFailed && !out.ready
		overlapped = overlapped || out.pool
		for _, name := range out.keep {
			keep[name] = true
		}
		if out.err != nil {
			errs = append(errs, fmt.Errorf("authorized key %s: %w", key.Name, out.err))
		}
		if !c.inGrace(key, out, failing) && out.report {
			if err := c.report(ctx, key, out); err != nil {
				errs = append(errs, fmt.Errorf("status of authorized key %s: %w", key.Name, err))
			}
		}
	}
	for name, s := range stored {
		if keep[name] {
			continue
		}
		c.dropPolicies(ctx, records[name])
		err := c.Client.Delete(ctx, s, client.Preconditions{UID: &s.UID, ResourceVersion: &s.ResourceVersion})
		if err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("delete grant record %s: %w", name, err))
			continue
		}
		c.log().Info("authorized key grant removed", "record", name, "publicKey", records[name].PublicKey,
			"vpc", records[name].VPC.Selector())
	}
	c.waiting, c.overlapped = pending, overlapped
	c.complete = ctx.Err() == nil && !c.incomplete
	return errors.Join(errs...)
}

// owned names the records of key, which a transient failure keeps.
func owned(key *galacticv1alpha1.MASQUEAuthorizedKey, records map[string]*Record) []string {
	var names []string
	for name, r := range records {
		if r.Owner == string(key.UID) {
			names = append(names, name)
		}
	}
	return names
}

func refused(reason, detail string) keyOutcome {
	return keyOutcome{report: true, reason: reason, detail: detail}
}

// reconcile writes or updates key's record and returns what it decided.
// kept names the records already kept this sync, by their owners.
func (c *AuthorizedKeyController) reconcile(ctx context.Context, key *galacticv1alpha1.MASQUEAuthorizedKey,
	records map[string]*Record, stored map[string]*corev1.Secret, kept map[string]bool, held *heldRanges) keyOutcome {
	transient := func(err error) keyOutcome {
		c.incomplete = true
		return keyOutcome{keep: owned(key, records), err: err}
	}
	// failed is a failure that stays until an operator acts, which the
	// key's status reports so its writer sees why the key is not authorized.
	// The key's records stay and the next sync retries. A failure the next
	// sync may not meet is transient and leaves the status alone.
	failed := func(reason, detail string, err error) keyOutcome {
		// A failure that stays does not leave the sync incomplete: the
		// namespace is not watchable either.
		out := keyOutcome{keep: owned(key, records), err: err}
		out.report, out.failed, out.reason, out.detail = true, true, reason, detail
		return out
	}
	var endpoint galacticv1alpha1.MASQUEEndpoint
	switch err := c.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: key.Spec.EndpointRef.Name},
		&endpoint); {
	case apierrors.IsNotFound(err):
		return refused(ReasonEndpointNotFound, "MASQUEEndpoint "+key.Spec.EndpointRef.Name+" does not exist")
	case err != nil:
		return transient(err)
	case endpoint.Spec.Provider != c.Provider:
		// The authority of the endpoint's provider reports the key; writing
		// status here too would contend with it.
		return keyOutcome{}
	}
	if !key.Spec.Enabled || !key.DeletionTimestamp.IsZero() {
		return refused(ReasonDisabled, "the key is disabled")
	}
	routes, err := parseRoutes(key.Spec.Routes)
	if err != nil || !validPublicKey(key.Spec.PublicKey) {
		return refused(ReasonInvalidSpec, fmt.Sprintf("invalid public key or routes: %v", err))
	}
	var vpc cloudv1alpha1.VPC
	switch err := c.Client.Get(ctx, client.ObjectKey{Namespace: key.Spec.VPCRef.Namespace,
		Name: key.Spec.VPCRef.Name}, &vpc); {
	case apierrors.IsNotFound(err):
		c.seen[key.Spec.VPCRef.Namespace] = true
		return refused(ReasonVPCNotFound, "VPC "+key.Spec.VPCRef.Namespace+"/"+key.Spec.VPCRef.Name+" does not exist")
	case denied(err):
		return failed(ReasonVPCUnreadable, msgVPCForbidden, err)
	case err != nil:
		return transient(err)
	case !vpc.DeletionTimestamp.IsZero():
		c.seen[key.Spec.VPCRef.Namespace] = true
		return refused(ReasonVPCNotFound, "the VPC is being deleted")
	}
	c.seen[key.Spec.VPCRef.Namespace] = true
	assigned, err := c.inVPC(key, routes, vpc.Spec.Networks)
	if err != nil {
		return refused(ReasonInvalidSpec, err.Error())
	}
	id := KeyGrantID(key.Spec.PublicKey, string(vpc.UID), c.Cell, endpoint.Name)
	name := RecordName(id)
	existing := records[name]
	takeover := existing != nil && existing.Owner != string(key.UID)
	if takeover && kept[name] {
		// The owner keeps the record. The rival keeps nothing, so the
		// record goes once the owner stops authorizing it.
		return refused(ReasonKeyConflict,
			"another MASQUEAuthorizedKey already authorizes this key on this endpoint for this VPC")
	}
	ref := &galacticv1alpha1.MASQUEEndpointReference{Namespace: c.Namespace, Name: endpoint.Name}
	resolved, current, revoked, err := c.grantEndpoint(ctx, ref)
	if err != nil {
		switch detail, refusal := endpointFailure(err); {
		case detail == "":
			return transient(err)
		case refusal:
			// The authority refuses the key while its endpoint is
			// unavailable; the record and its revision stay for when the
			// endpoint returns.
			return endpointUnavailable(key, existing, name, detail)
		default:
			return failed(ReasonEndpointUnavailable, detail, err)
		}
	}
	r := &Record{
		EndpointHostname: resolved.Spec.Hostname, EndpointRevision: current, EndpointRef: ref,
		Connector: id, Cell: c.Cell, Revision: c.firstRevision(), Enabled: true, PublicKey: key.Spec.PublicKey,
		Owner: string(key.UID), Routes: routes, Assigned: assigned,
		VPC: VPCRef{Namespace: vpc.Namespace, Name: vpc.Name, UID: string(vpc.UID)},
	}
	if existing != nil {
		r.Revision, r.EndpointRevision = existing.Revision, existing.EndpointRevision
		if takeover || existing.EndpointRevision <= revoked || existing.EndpointHostname != r.EndpointHostname {
			// The record changes owner, or the endpoint was revoked or
			// replaced since it was written: authorize the key on the
			// endpoint's current revision, under a new record revision so
			// nothing issued before, such as the previous owner's session,
			// carries over.
			r.Revision, r.EndpointRevision = existing.Revision+1, current
		}
	}
	out, refusal := c.ranges(ctx, key, r, existing, name, records, held)
	if refusal != nil {
		return *refusal
	}
	if r.TrafficPolicy, err = c.policies(ctx, key, r, existing); err != nil {
		if detail := policyFailure(err); detail != "" {
			return failed(ReasonTrafficPolicyFailed, detail, err)
		}
		return transient(err)
	}
	if existing != nil && r.Revision == existing.Revision &&
		!equality.Semantic.DeepEqual(existing.TrafficPolicy, r.TrafficPolicy) {
		// An issued EdgeService names the policies it was issued with, so
		// a direction gained or lost ends the key's session.
		r.Revision = existing.Revision + 1
	}
	if err := c.write(ctx, r, existing, stored[name]); err != nil {
		return transient(err)
	}
	records[name] = r
	out.keep = []string{name}
	return out
}

// grantEndpoint resolves the endpoint ref names and returns it with its
// current and revoked grant revisions.
func (c *AuthorizedKeyController) grantEndpoint(ctx context.Context,
	ref *galacticv1alpha1.MASQUEEndpointReference) (*galacticv1alpha1.MASQUEEndpoint, int64, int64, error) {
	resolved, err := endpoints.Resolve(ctx, c.Client, c.Namespace, c.Provider, ref)
	if err != nil {
		return nil, 0, 0, err
	}
	current, revoked, err := endpoints.GrantRevision(ctx, c.Client, c.Namespace, resolved.Spec.Hostname)
	return resolved, current, revoked, err
}

// endpointUnavailable refuses key while its endpoint is unavailable, for
// the reason detail gives. The record named name stays when key owns it,
// with its revision, for when the endpoint returns.
func endpointUnavailable(key *galacticv1alpha1.MASQUEAuthorizedKey, existing *Record, name string,
	detail string) keyOutcome {
	out := refused(ReasonEndpointUnavailable, detail)
	if existing != nil && existing.Owner == string(key.UID) {
		out.keep = []string{name}
	}
	return out
}

// ranges settles the /96 of r: its assigned one, checked against what else
// holds ranges in the VPC, or else its ledger entry's. It moves r to a new
// revision when the ranges differ from existing's, so nothing issued for
// the earlier ones carries over. A non-nil refusal refuses the key. Otherwise
// out is what to report once r is written: that the key is authorized, or, when
// existing is its own record with these assigned ranges, what overlaps them.
func (c *AuthorizedKeyController) ranges(ctx context.Context, key *galacticv1alpha1.MASQUEAuthorizedKey,
	r, existing *Record, name string, records map[string]*Record, held *heldRanges) (out keyOutcome,
	refusal *keyOutcome) {
	authorized := func(prefix netip.Prefix) keyOutcome {
		return keyOutcome{report: true, ready: true, reason: ReasonAuthorized,
			detail: "the key may authenticate to " + r.EndpointHostname, prefix: prefix}
	}
	transient := func(err error) *keyOutcome { return &keyOutcome{keep: owned(key, records), err: err} }
	moved := existing != nil && !sameAssignment(existing.Assigned, r.Assigned) && r.Revision == existing.Revision
	if r.Assigned == nil {
		e, err := c.ledgers().Allocate(ctx, r.VPC.UID, r.Cell, r.Connector)
		switch {
		case errors.Is(err, ErrLedgerMissing):
			out := refused(ReasonAllocationFailed, msgLedgerMissing)
			return keyOutcome{}, &out
		case err != nil && ledgerFailure(err) == "":
			return keyOutcome{}, transient(err)
		case err != nil:
			out := transient(err)
			out.report, out.failed, out.reason, out.detail = true, true, ReasonAllocationFailed, ledgerFailure(err)
			return keyOutcome{}, out
		}
		if moved {
			r.Revision = existing.Revision + 1
		}
		return authorized(e.Prefix), nil
	}
	// A record already written with these ranges held them first. It stays, so
	// it still takes the key's changes, which may take access away. A grant that
	// a revoked or replaced endpoint ended isn't renewed until the conflict is
	// over.
	written := existing != nil && existing.Owner == string(key.UID) && sameAssignment(existing.Assigned, r.Assigned)
	conflict := func(out keyOutcome) (keyOutcome, *keyOutcome) {
		if written {
			r.EndpointHostname, r.EndpointRevision = existing.EndpointHostname, existing.EndpointRevision
			r.Revision = existing.Revision
			return out, nil
		}
		return keyOutcome{}, &out
	}
	if held.err != nil {
		return conflict(*transient(held.err))
	}
	holder, pool := held.holder(r, name, records), false
	if holder == "" {
		holder = held.pool(r)
		pool = holder != ""
	}
	if holder != "" {
		out := refused(ReasonPrefixConflict, "the assigned ranges overlap those of "+holder)
		out.pool = pool
		return conflict(out)
	}
	if moved {
		r.Revision = existing.Revision + 1
	}
	return authorized(r.Assigned.Prefix), nil
}

// Directions of a key's traffic policy, as PolicyName takes them.
const (
	policyIngress = "ingress"
	policyEgress  = "egress"
)

// PolicyName is the name of the TrafficPolicy holding one direction of the
// rules of the key-bound record connector, in its VPC's namespace.
func PolicyName(connector, direction string) string { return "masque-" + connector + "-" + direction }

// AnnotationPolicyOwner holds the UID of the MASQUEAuthorizedKey a
// TrafficPolicy the authority wrote belongs to.
const AnnotationPolicyOwner = annotationPrefix + "policy-owner"

// policies writes key's traffic rules as TrafficPolicies in r's VPC's
// namespace and returns the references r's EdgeServices carry, or nil when
// the key has no rules. It deletes the policy of a direction existing named
// and the key no longer has. Rules that change are updated in place, which
// galactic-router applies to the key's live session. A key that has no
// rules, and had none, reads nothing.
func (c *AuthorizedKeyController) policies(ctx context.Context, key *galacticv1alpha1.MASQUEAuthorizedKey,
	r, existing *Record) (*galacticv1alpha1.TrafficPolicyBindingSpec, error) {
	var ingress, egress *galacticv1alpha1.TrafficPolicySpec
	if key.Spec.TrafficPolicy != nil {
		ingress, egress = key.Spec.TrafficPolicy.Ingress, key.Spec.TrafficPolicy.Egress
	}
	var had galacticv1alpha1.TrafficPolicyBindingSpec
	owners := []string{r.Owner}
	if existing != nil {
		owners = append(owners, existing.Owner)
		if existing.TrafficPolicy != nil {
			had = *existing.TrafficPolicy
		}
	}
	var refs galacticv1alpha1.TrafficPolicyBindingSpec
	var err error
	refs.IngressPolicyRef, err = c.policy(ctx, r, policyIngress, ingress, had.IngressPolicyRef != nil, owners)
	if err != nil {
		return nil, err
	}
	refs.EgressPolicyRef, err = c.policy(ctx, r, policyEgress, egress, had.EgressPolicyRef != nil, owners)
	if err != nil {
		return nil, err
	}
	if refs.IngressPolicyRef == nil && refs.EgressPolicyRef == nil {
		return nil, nil
	}
	return &refs, nil
}

// written reports whether the authority wrote p for connector on behalf of
// one of owners. Labels alone do not show it: whoever can write
// TrafficPolicies in the namespace can set them, so the policy must also
// name the UID of the key, which that writer does not see.
func written(p *galacticv1alpha1.TrafficPolicy, connector string, owners []string) bool {
	return p.Labels[LabelConnector] == connector && p.Labels[LabelManagedBy] == ManagedBy &&
		p.Annotations[AnnotationPolicyOwner] != "" && slices.Contains(owners, p.Annotations[AnnotationPolicyOwner])
}

// policy makes the TrafficPolicy of one direction of r hold spec. With a
// nil spec it deletes the policy when had says r's record named it, and
// otherwise reads nothing. It never adopts, changes or deletes a policy of
// that name the authority did not write: holding rules is then an error, and
// dropping them leaves the policy alone.
func (c *AuthorizedKeyController) policy(ctx context.Context, r *Record, direction string,
	spec *galacticv1alpha1.TrafficPolicySpec, had bool, owners []string) (*galacticv1alpha1.LocalPolicyReference,
	error) {
	if spec == nil && !had {
		return nil, nil
	}
	name := PolicyName(r.Connector, direction)
	var p galacticv1alpha1.TrafficPolicy
	err := c.Client.Get(ctx, client.ObjectKey{Namespace: r.VPC.Namespace, Name: name}, &p)
	missing := apierrors.IsNotFound(err)
	switch {
	case err != nil && !missing:
		return nil, fmt.Errorf("read traffic policy %s/%s: %w", r.VPC.Namespace, name, err)
	case spec == nil && (missing || !written(&p, r.Connector, owners)):
		return nil, nil
	case spec == nil:
		if err := c.Client.Delete(ctx, &p, client.Preconditions{UID: &p.UID}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("delete traffic policy %s/%s: %w", r.VPC.Namespace, name, err)
		}
		return nil, nil
	case missing:
		p = galacticv1alpha1.TrafficPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: r.VPC.Namespace, Name: name,
				Labels:      map[string]string{LabelConnector: r.Connector, LabelManagedBy: ManagedBy},
				Annotations: map[string]string{AnnotationPolicyOwner: r.Owner}},
			Spec: *spec.DeepCopy(),
		}
		if err := c.Client.Create(ctx, &p); err != nil {
			return nil, fmt.Errorf("create traffic policy %s/%s: %w", r.VPC.Namespace, name, err)
		}
	case c.waitOnDeletingPolicies && !p.DeletionTimestamp.IsZero():
		return nil, fmt.Errorf("traffic policy %s/%s: %w", r.VPC.Namespace, name, errPolicyDeleting)
	case !written(&p, r.Connector, owners):
		return nil, fmt.Errorf("traffic policy %s/%s: %w", r.VPC.Namespace, name, errPolicyTaken)
	case !equality.Semantic.DeepEqual(p.Spec, *spec) || p.Annotations[AnnotationPolicyOwner] != r.Owner:
		p.Spec = *spec.DeepCopy()
		p.Annotations[AnnotationPolicyOwner] = r.Owner
		if err := c.Client.Update(ctx, &p); err != nil {
			return nil, fmt.Errorf("update traffic policy %s/%s: %w", r.VPC.Namespace, name, err)
		}
	}
	return &galacticv1alpha1.LocalPolicyReference{Name: name}, nil
}

// dropPolicies deletes the TrafficPolicies key-bound record r names. It
// never fails: a policy that cannot be read or deleted, or that the
// authority did not write, is left behind and logged, so nothing in a
// tenant namespace can keep a revoked key's record.
func (c *AuthorizedKeyController) dropPolicies(ctx context.Context, r *Record) {
	if r.TrafficPolicy == nil {
		return
	}
	for direction, had := range map[string]bool{
		policyIngress: r.TrafficPolicy.IngressPolicyRef != nil, policyEgress: r.TrafficPolicy.EgressPolicyRef != nil,
	} {
		if _, err := c.policy(ctx, r, direction, nil, had, []string{r.Owner}); err != nil {
			c.log().Warn("a revoked key's traffic policy was left behind", "connector", r.Connector,
				"policy", r.VPC.Namespace+"/"+PolicyName(r.Connector, direction), "error", err)
		}
	}
}

// inVPC checks that routes lie inside networks, are resolver addresses or are
// the network's own prefix, and returns the ranges key's writer assigned, which
// must lie inside networks.
func (c *AuthorizedKeyController) inVPC(key *galacticv1alpha1.MASQUEAuthorizedKey, routes []netip.Prefix,
	networks []cloudv1alpha1.Network) (*Assignment, error) {
	if err := routesInNetworks(routes, networks, c.ResolverAddresses, c.NetworkPool); err != nil {
		return nil, err
	}
	assigned, err := parseAssignment(key, networks)
	if err != nil {
		return nil, fmt.Errorf("invalid assigned ranges: %w", err)
	}
	return assigned, nil
}

// parseAssignment returns the ranges key's writer assigned, or nil when it
// assigned none. The ranges must lie inside one of networks.
func parseAssignment(key *galacticv1alpha1.MASQUEAuthorizedKey, networks []cloudv1alpha1.Network) (*Assignment, error) {
	if key.Spec.Prefix == "" && key.Spec.ClientPool == "" {
		return nil, nil
	}
	prefix, err := netip.ParsePrefix(key.Spec.Prefix)
	if err != nil {
		return nil, fmt.Errorf("prefix %q: %w", key.Spec.Prefix, err)
	}
	pool, err := netip.ParsePrefix(key.Spec.ClientPool)
	if err != nil {
		return nil, fmt.Errorf("clientPool %q: %w", key.Spec.ClientPool, err)
	}
	a := &Assignment{Prefix: prefix, Pool: pool}
	if err := a.validate(); err != nil {
		return nil, err
	}
	for _, p := range []netip.Prefix{prefix, pool} {
		if !inNetworks(networks, p) {
			return nil, fmt.Errorf("range %s is outside the VPC's networks", p)
		}
	}
	return a, nil
}

// routesInNetworks returns an error naming every one of routes that isn't
// inside one of networks, the /128 of one of resolvers or the network's own
// prefix from pool. A route outside the VPC would let the key's writer
// advertise and admit destinations of another VPC.
func routesInNetworks(routes []netip.Prefix, networks []cloudv1alpha1.Network, resolvers []netip.Addr,
	pool netip.Prefix) error {
	var outside []string
	for _, p := range routes {
		if !inNetworks(networks, p) && (p.Bits() != 128 || !slices.Contains(resolvers, p.Addr())) &&
			!networkRoute(p, networks, pool) {
			outside = append(outside, p.String())
		}
	}
	if len(outside) == 0 {
		return nil
	}
	return fmt.Errorf("routes %s are outside the VPC's networks and the resolver addresses",
		strings.Join(outside, ", "))
}

// What the platform allocates from the network pool: one prefix of networkBits
// for each network, and inside it one of locationBits for each location the
// network reaches.
const (
	networkBits  = 48
	locationBits = 64
)

// networkRoute reports whether p is the prefix pool holds for the whole network
// of a VPC with networks. A network spans locations while its VPC in a cell
// holds only that location's prefix, so a key that reaches the other locations
// carries the network's. p must be exactly the networkBits prefix around the
// VPC's networks, and each IPv6 network of the VPC a location's prefix inside it.
//
// This doesn't prove who holds p. It relies on the platform giving no two
// networks addresses in one networkBits prefix, which an operator states by
// setting the pool, and on the VPC holding the prefix its network was given.
func networkRoute(p netip.Prefix, networks []cloudv1alpha1.Network, pool netip.Prefix) bool {
	if p.Bits() != networkBits || !pool.Contains(p.Addr()) {
		return false
	}
	found := false
	for _, n := range networks {
		np, err := netip.ParsePrefix(string(n))
		if err == nil && np.Addr().Is4() {
			continue
		}
		if err != nil || np != np.Masked() || np.Bits() != locationBits || !p.Contains(np.Addr()) {
			return false
		}
		found = true
	}
	return found
}

// ParseNetworkPool parses the pool the platform allocates networks from: a
// masked global unicast IPv6 prefix no longer than a network's. An empty in is
// the zero Prefix.
func ParseNetworkPool(in string) (netip.Prefix, error) {
	if in == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(in)
	if err != nil || !p.Addr().Is6() || !p.Addr().IsGlobalUnicast() || p != p.Masked() || p.Bits() > networkBits {
		return netip.Prefix{}, fmt.Errorf("network pool %q is not a masked global unicast IPv6 prefix of /%d or shorter",
			in, networkBits)
	}
	return p, nil
}

// ParseResolverAddresses parses the platform's private DNS resolver
// addresses: global unicast IPv6 addresses, bare or as a /128. A wider
// range is refused, since a key's route anywhere inside it would be
// admitted for every VPC.
func ParseResolverAddresses(in []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil && a.Zone() != "" {
				err = errors.New("zoned address")
			}
			p = netip.PrefixFrom(a, 128)
		}
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p.Bits() != 128 {
			return nil, fmt.Errorf("resolver address %q is not an IPv6 address or /128", s)
		}
		if !slices.Contains(out, p.Addr()) {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

func sameAssignment(a, b *Assignment) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// heldRanges is what one Sync knows to hold ranges besides the records it
// reconciles: the ledgers of the namespace, the key-bound records of other
// cells, the workload identity pools, which only AuthorizedKeyController sets,
// and the UIDs of the keys that are present and enabled. unread names the
// ledger ConfigMaps that do not decode, whose ranges are unknown, and err is
// set when the ledgers or the pools could not be listed at all.
type heldRanges struct {
	ledgers []Ledger
	unread  []string
	foreign []*Record
	pools   []galacticv1alpha1.EdgeService
	live    map[string]bool
	err     error
}

// vpcLedgers reads every ledger of the namespace, and names the ConfigMaps
// that do not decode. Such a ledger stops the assigned keys of the VPC its
// name carries, and no key of another VPC.
func (c *AuthorizedKeyController) vpcLedgers(ctx context.Context) ([]Ledger, []string, error) {
	var list corev1.ConfigMapList
	if err := c.Client.List(ctx, &list, client.InNamespace(c.Namespace),
		client.MatchingLabels{LabelLedger: yes}); err != nil {
		return nil, nil, fmt.Errorf("list ledgers: %w", err)
	}
	out := make([]Ledger, 0, len(list.Items))
	var unread []string
	for i := range list.Items {
		var l Ledger
		err := json.Unmarshal([]byte(list.Items[i].Data[ledgerKey]), &l)
		if err == nil && (!l.Connectors.IsValid() || !l.Pools.IsValid()) {
			err = errors.New("the ledger has no ranges")
		}
		if err != nil {
			c.log().Warn("malformed ledger", "configMap", list.Items[i].Name, "error", err)
			unread = append(unread, list.Items[i].Name)
			continue
		}
		out = append(out, l)
	}
	return out, unread, nil
}

// fullest returns the entries of the fullest of ledgers in cell, retired
// ones included, as a share of MaxEntries, or 0 when cell has none.
func fullest(ledgers []Ledger, cell string) float64 {
	n := 0
	for i := range ledgers {
		if ledgers[i].Cell == cell {
			n = max(n, len(ledgers[i].Entries))
		}
	}
	return float64(n) / MaxEntries
}

// holder names what already holds a range overlapping r's assigned ranges
// in r's VPC, or returns "" when they are free. A key-bound record of this
// cell holds its ranges while its owner is present and enabled, so the
// ranges of a key deleted in this Sync are free at once. Another cell's
// record and a ledger of the VPC in any cell, whose ranges an authority
// allocates from on its own, always hold theirs. Only what this namespace
// stores is seen: across clusters the writer keeps assigned ranges unique.
// A ledger of the VPC that does not decode holds every range, since what it
// allocates from cannot be known. Ranges a key freed may still be carried by
// its last session; Authority.exclusive keeps a new session off them until
// that one is gone.
func (h *heldRanges) holder(r *Record, name string, records map[string]*Record) string {
	overlaps := func(o *Assignment) bool {
		return o != nil && (o.Prefix.Overlaps(r.Assigned.Prefix) || o.Prefix.Overlaps(r.Assigned.Pool) ||
			o.Pool.Overlaps(r.Assigned.Prefix) || o.Pool.Overlaps(r.Assigned.Pool))
	}
	// In order, so that of several holders every sync names the same one.
	for _, other := range slices.Sorted(maps.Keys(records)) {
		o := records[other]
		if other != name && o.VPC.UID == r.VPC.UID && h.live[o.Owner] && overlaps(o.Assigned) {
			return "the key " + o.PublicKey + " holds on " + o.EndpointHostname
		}
	}
	for _, o := range h.foreign {
		if o.VPC.UID == r.VPC.UID && overlaps(o.Assigned) {
			return "the key " + o.PublicKey + " holds in cell " + o.Cell
		}
	}
	for _, cm := range h.unread {
		if strings.HasPrefix(cm, LedgerName(r.VPC.UID, "")) {
			return "the VPC's allocation ledger " + cm + ", which cannot be read"
		}
	}
	for _, l := range h.ledgers {
		if l.VPC.UID == r.VPC.UID && overlaps(&Assignment{Prefix: l.Connectors, Pool: l.Pools}) {
			return "the VPC's allocation ledger in cell " + l.Cell
		}
	}
	return ""
}

// pool names the workload identity pool of r's VPC that carries a range
// overlapping r's assigned ranges, or returns "" when none does. It counts the
// pools an operator applied as well as those the authority wrote.
func (h *heldRanges) pool(r *Record) string {
	for i := range h.pools {
		if h.pools[i].Namespace == r.VPC.Namespace && h.pools[i].Spec.VPCRef.UID == r.VPC.UID &&
			carries(&h.pools[i], r.Assigned.Prefix, r.Assigned.Pool) {
			return "the workload identity pool of VPC " + r.VPC.Selector()
		}
	}
	return ""
}

// write creates r, or updates s, which holds existing, when r differs.
func (c *AuthorizedKeyController) write(ctx context.Context, r, existing *Record, s *corev1.Secret) error {
	if existing != nil && sameRecord(existing, r) {
		return nil
	}
	if s == nil {
		s = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: c.Namespace}}
	}
	if err := encodeRecord(s, r); err != nil {
		return err
	}
	var err error
	if existing == nil {
		err = c.Client.Create(ctx, s)
	} else {
		err = c.Client.Update(ctx, s)
	}
	if err != nil {
		return fmt.Errorf("write grant record %s: %w", s.Name, err)
	}
	c.log().Info("authorized key grant written", "record", s.Name, "publicKey", r.PublicKey,
		"vpc", r.VPC.Selector(), "endpoint", r.EndpointHostname, "revision", r.Revision)
	return nil
}

// report writes out into key's status when it changed. A failed outcome
// changes only the Ready condition, at the key's generation, and leaves the
// prefix and status.observedGeneration as they were. The merge patch
// holds only the fields it changed and no resourceVersion, so a session the
// authority wrote since key was listed neither conflicts with it nor is
// overwritten.
func (c *AuthorizedKeyController) report(ctx context.Context, key *galacticv1alpha1.MASQUEAuthorizedKey,
	out keyOutcome) error {
	status := *key.Status.DeepCopy()
	if out.ready {
		status.Prefix = out.prefix.String()
	}
	if !out.failed {
		status.ObservedGeneration = key.Generation
	}
	condition := metav1.Condition{Type: galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition,
		Status: metav1.ConditionFalse, Reason: out.reason, Message: out.detail, ObservedGeneration: key.Generation}
	if out.ready {
		condition.Status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&status.Conditions, condition)
	if equality.Semantic.DeepEqual(status, key.Status) {
		return nil
	}
	base := key.DeepCopy()
	key.Status = status
	return c.Client.Status().Patch(ctx, key, client.MergeFrom(base))
}

// parseRoutes parses masked IPv6 prefixes, as a record holds them.
func parseRoutes(in []string) ([]netip.Prefix, error) {
	if len(in) > MaxRoutes {
		return nil, fmt.Errorf("%d routes exceed the limit of %d", len(in), MaxRoutes)
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() {
			return nil, fmt.Errorf("route %q is not a masked IPv6 prefix", s)
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// sameRecord reports whether a and b store the same record.
func sameRecord(a, b *Record) bool {
	first, err := json.Marshal(a)
	if err != nil {
		return false
	}
	second, err := json.Marshal(b)
	return err == nil && bytes.Equal(first, second)
}
