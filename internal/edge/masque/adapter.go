// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/timing"
)

// ContractVersion is the provider contract version the adapter requests.
const ContractVersion = "v1alpha1"

// Capability names the adapter uses.
const (
	PacketAccess       = "PacketAccess"
	PrefixReachability = "PrefixReachability"
)

// Capabilities are what the MASQUE EdgeProvider lists and each of its
// EdgeServices grants, all at version v1: PacketAccess for the attachment's
// packet device and PrefixReachability for the connector routes. An
// attachment requests only PacketAccess; core accepts a route only when its
// service grants PrefixReachability.
var Capabilities = []string{PacketAccess, PrefixReachability}

// Pod identifies the pod an Adapter runs in.
type Pod struct {
	Namespace, Name, UID, Node, BootID string
	// RunAsUser and RunAsGroup own the packet devices the adapter opens.
	RunAsUser, RunAsGroup int64
}

// Config configures an Adapter.
type Config struct {
	// Client must read from the API server, not a cache, and must
	// authenticate as the pod's ServiceAccount with its pod-bound token.
	Client client.Client
	// Provider is the EdgeProvider the pod runs as.
	Provider string
	Pod      Pod
	// Authorizer issues the grant of each request.
	Authorizer Authorizer
	// Claims holds the instance's lease. Its Store must be a
	// provider.InstanceStore in Pod.Namespace and its Clock is the clock
	// every lease deadline is read on.
	Claims *claim.Instance
	// OpenDevice opens an existing TUN device in the pod as a nonblocking
	// descriptor without packet-information headers.
	OpenDevice func(name string) (*os.File, error)
	// Now is the wall clock grants are checked against. Nil means
	// time.Now.
	Now func() time.Time
	// Log is optional and defaults to slog.Default().
	Log *slog.Logger
	// Renew is how often the lease is renewed. Zero means
	// timing.RenewInterval.
	Renew time.Duration
	// Poll is how often the adapter rechecks its attachments and routes,
	// and how often a request waits between reads while they are prepared.
	// Zero means one second.
	Poll time.Duration
	// AuthorizeTimeout bounds each Authorizer.Authorize call, the part of
	// admission an unauthenticated client can start. Zero means 3 seconds.
	AuthorizeTimeout time.Duration
	// Prepare bounds how long a request waits for its attachment to be
	// programmed and its route accepted. Zero means 30 seconds.
	Prepare time.Duration
	// Idle is how long an attachment with no request is kept before it is
	// deleted. Zero means 30 seconds.
	Idle time.Duration
	// Refresh is how often each open request's grant is refreshed. Zero
	// means timing.RenewInterval.
	Refresh time.Duration
	// RetireGrace is how long a grant is kept after its connector's last
	// request on this pod ends, so a client that reconnects within it
	// renews the grant in place. When it passes, the grant is retired. Zero
	// means DefaultRetireGrace; negative retires at once.
	RetireGrace time.Duration
}

// DefaultRetireGrace is the default Config.RetireGrace.
const DefaultRetireGrace = 10 * time.Second

// Adapter is one provider pod's connectip.Admission and
// connectip.PacketBackend. Start it, run Run until shutdown, then call
// Shutdown after the transports have ended every request.
type Adapter struct {
	cfg  Config
	log  *slog.Logger
	inst *galacticv1alpha1.EdgeInstance

	// lease is the held instance lease, or nil. deadline is its deadline
	// on cfg.Claims.Clock, or zero; every packet reads it.
	lease    atomic.Pointer[claim.Lease]
	deadline atomic.Int64
	nextID   atomic.Uint64

	// stop is cancelled when Shutdown starts, ending every preparation in
	// flight; admitting counts the requests between their reservation and
	// their registration or refusal.
	stop       context.Context
	cancelStop context.CancelFunc
	admitting  sync.WaitGroup

	// retiring is set once shutdown begins. Every request that ends retires
	// its grant, as it does in service, but a failed retirement is then
	// reported by Shutdown.
	retiring atomic.Bool
	// ending counts the closed requests whose grant is still being retired
	// or scheduled, which follows their closed channel. Tests wait on it.
	ending sync.WaitGroup

	mu      sync.Mutex
	closing bool
	// retireErrs holds the retirements that failed during shutdown.
	retireErrs []error
	// pending holds the connectors whose request is being prepared.
	pending map[string]bool
	// deferred holds, by connector, the grant of a request that ended during
	// shutdown while a newer request of its connector was being admitted.
	// That admission retires it when it ends, unless the request it
	// registered holds the grant's authorization.
	deferred map[string]Grant
	// retiredAt holds when each authorization was last retired, by connector
	// and authorization. An admission whose Authorize call returned one of
	// them is refused: the authority may have renewed it before the
	// retirement landed, and the retirement would end the new request too.
	retiredAt map[string]time.Time
	// graced holds, by connector, the grant of the connector's last request
	// to end, kept until its timer retires it. A new admission of the
	// connector, or an open request holding the grant, stops the timer.
	graced map[string]*graceTimer
	// after starts a timer; tests replace it with a fake clock's.
	after func(d time.Duration, f func()) (stop func() bool)
	// revokeSeq counts Revoke calls and revokedAt holds each connector's
	// latest, so an admission that began before it is refused.
	revokeSeq   uint64
	revokedAt   map[string]uint64
	attachments map[string]*attachment
	routes      map[string]*route
	sessions    map[uint64]*session
	// listener is the public listener, or nil. Its attachment is its own.
	listener *Listener
}

// New validates cfg and returns an Adapter.
func New(cfg Config) (*Adapter, error) {
	switch {
	case cfg.Client == nil || cfg.Authorizer == nil || cfg.Claims == nil || cfg.OpenDevice == nil:
		return nil, errors.New("client, authorizer, claims and device opener are required")
	case cfg.Provider == "":
		return nil, errors.New("provider is required")
	case cfg.Pod.Namespace == "" || cfg.Pod.Name == "" || cfg.Pod.UID == "" || cfg.Pod.Node == "":
		return nil, errors.New("pod namespace, name, UID and node are required")
	case cfg.Claims.Clock == nil:
		return nil, errors.New("claims clock is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Renew == 0 {
		cfg.Renew = timing.RenewInterval
	}
	if cfg.Poll == 0 {
		cfg.Poll = time.Second
	}
	if cfg.AuthorizeTimeout == 0 {
		cfg.AuthorizeTimeout = 3 * time.Second
	}
	if cfg.Prepare == 0 {
		cfg.Prepare = 30 * time.Second
	}
	if cfg.Idle == 0 {
		cfg.Idle = 30 * time.Second
	}
	if cfg.RetireGrace == 0 {
		cfg.RetireGrace = DefaultRetireGrace
	}
	if cfg.Refresh == 0 {
		cfg.Refresh = timing.RenewInterval
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	a := &Adapter{
		cfg: cfg, log: log, attachments: map[string]*attachment{}, routes: map[string]*route{},
		sessions: map[uint64]*session{}, pending: map[string]bool{}, deferred: map[string]Grant{},
		revokedAt: map[string]uint64{}, retiredAt: map[string]time.Time{}, graced: map[string]*graceTimer{},
		after: func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop },
	}
	a.stop, a.cancelStop = context.WithCancel(context.Background())
	return a, nil
}

// Start registers the pod's EdgeInstance and adopts the attachments an
// earlier process of the same pod left behind. An adopted attachment is
// idle: it is served again when a request names its service, and deleted
// otherwise. Start restores no forwarding permission: every route is
// claimed again under the lease this process acquires.
func (a *Adapter) Start(ctx context.Context) error {
	p := a.cfg.Pod
	a.mu.Lock()
	started := a.inst != nil
	a.mu.Unlock()
	if started {
		return errors.New("the adapter has already started")
	}
	inst, err := provider.CreateInstance(ctx, a.cfg.Client,
		provider.NewInstance(p.Namespace, a.cfg.Provider, p.Name, p.UID, p.Node, p.BootID))
	if err != nil {
		return fmt.Errorf("register EdgeInstance: %w", err)
	}
	a.mu.Lock()
	a.inst = inst
	a.mu.Unlock()
	var list galacticv1alpha1.EdgeAttachmentList
	if err := a.cfg.Client.List(ctx, &list, client.InNamespace(p.Namespace)); err != nil {
		return fmt.Errorf("list EdgeAttachments: %w", err)
	}
	now := a.cfg.Claims.Clock()
	for i := range list.Items {
		att := &list.Items[i]
		ref := att.Spec.ServiceRef
		if att.Spec.PodUID != p.UID || att.Name != provider.AttachmentName(ref.UID, p.UID) ||
			a.listener.isListenerService(ref.Namespace, ref.Name) {
			continue
		}
		a.mu.Lock()
		a.attachments[ref.UID] = &attachment{name: att.Name, uid: att.UID, idleSince: now, prep: newPrepLock(),
			svc: ServiceRef{Namespace: ref.Namespace, Name: ref.Name, UID: ref.UID}}
		a.mu.Unlock()
		// No device is open on it in this process until a request needs it.
		// One being deleted waits for its release instead.
		if att.DeletionTimestamp == nil {
			_ = a.setReady(ctx, att, false, "NotServing", "adopted by a restarted provider process")
		}
		a.log.Info("adopted attachment", "attachment", att.Name)
	}
	a.log.Info("instance registered", "instanceName", inst.Name)
	track(a)
	return nil
}

// Run renews the instance's lease and rechecks the adapter's attachments and
// routes until ctx ends. Renewal runs on its own worker, so a slow check
// never delays it. Run returns early only when the instance's lease can
// never be held, as when its name is taken.
func (a *Adapter) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	renewErr := make(chan error, 1)
	go func() {
		err := a.renewLoop(ctx)
		cancel()
		renewErr <- err
	}()
	t := time.NewTicker(a.cfg.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return <-renewErr
		case <-t.C:
			a.check(ctx)
		}
	}
}

func (a *Adapter) renewLoop(ctx context.Context) error {
	t := time.NewTicker(min(a.cfg.Renew/5, time.Second))
	defer t.Stop()
	for {
		if err := a.renew(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// renew acquires the lease when none is held and renews it when due. It
// does nothing once Shutdown has started, so a released lease is never
// taken again.
func (a *Adapter) renew(ctx context.Context) error {
	a.mu.Lock()
	closing := a.closing
	a.mu.Unlock()
	if closing {
		return nil
	}
	in := a.cfg.Claims
	l := a.lease.Load()
	now := in.Clock()
	if l != nil && !l.Valid(now) {
		a.loseLease(errors.New("lease expired"))
		l = nil
	}
	if l == nil {
		got, err := in.Acquire(ctx, a.inst.Name)
		switch {
		case errors.Is(err, provider.ErrNameTaken):
			return err
		case err != nil:
			a.log.Debug("lease not yet acquired", "reason", err)
			return nil
		}
		a.setLease(&got)
		a.log.Info("lease acquired", "epoch", got.Epoch)
		return nil
	}
	if now < l.Deadline-in.Params.Duration+a.cfg.Renew {
		return nil
	}
	got, err := in.Renew(ctx, *l)
	switch {
	case errors.Is(err, claim.ErrLost):
		a.loseLease(err)
	case err != nil:
		a.log.Warn("lease renewal failed; the lease holds until its deadline", "error", err)
	default:
		a.setLease(&got)
	}
	return nil
}

func (a *Adapter) setLease(l *claim.Lease) {
	previous := a.lease.Load()
	if l == nil {
		a.deadline.Store(0)
	} else {
		a.deadline.Store(int64(l.Deadline))
	}
	a.lease.Store(l)
	changed := previous == nil || l == nil || previous.Key != l.Key || previous.Holder != l.Holder ||
		previous.Epoch != l.Epoch || previous.Incarnation != l.Incarnation
	if changed && a.listener != nil && a.listener.cfg.Invalidate != nil {
		a.listener.cfg.Invalidate()
	}
}

// heldLease returns the lease while it is valid.
func (a *Adapter) heldLease() (claim.Lease, bool) {
	l := a.lease.Load()
	if l == nil || !l.Valid(a.cfg.Claims.Clock()) {
		return claim.Lease{}, false
	}
	return *l, true
}

// loseLease ends every request: each route was claimed under the lost
// epoch.
func (a *Adapter) loseLease(cause error) {
	a.setLease(nil)
	leaseLosses.Inc()
	a.log.Warn("lease lost", "reason", cause)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.routes {
		a.deactivate(r, reasonLeaseLost)
	}
	for _, s := range a.sessions {
		s.end(reasonLeaseLost)
	}
}

// quiesceTimeout bounds how long a replacement waits for the request it
// replaces to stop its packet I/O and close.
const quiesceTimeout = time.Second

// Admit implements connectip.Admission. It returns the Authorizer's
// connectip.ErrUnauthenticated or connectip.ErrForbidden, and ErrUnavailable
// when the grant is valid but the connector cannot forward now. Every error
// names its cause for the client in a connectip.CauseError, and a temporary
// cause also says when to retry in a connectip.RetryAfterError.
//
// A request of a connector that already has one open replaces it once
// authorized, prepared and past connectip.ProbePath, whose error it
// returns, so a request whose path fails the probe ends nothing. The open
// request ends, and the new one is registered only after the old one
// closed, so the connector never has two forwarding requests. The
// attachment and route stay held across the handoff when the grant names
// the same service. A request arriving while another of the same connector
// is being admitted is refused as unavailable.
func (a *Adapter) Admit(ctx context.Context, credential, vpc string) (connectip.Lease, error) {
	l, outcome, err := a.admit(ctx, credential, vpc)
	admissionsTotal.WithLabelValues(outcome).Inc()
	if err != nil {
		err = a.withCause(outcome, err)
		// The error names the connector but never the credential.
		// A client's bad credential, and a reconnect waiting on its previous
		// authorization's release, are routine, so they are logged below Info.
		remote := connectip.RemoteFromContext(ctx)
		if outcome == admitUnauthenticated || outcome == admitForbidden || outcome == admitReleasePending {
			a.log.Debug("admission refused", "outcome", outcome, "remote", remote, "vpc", vpc, "error", err)
		} else {
			a.log.Info("admission refused", "outcome", outcome, "remote", remote, "vpc", vpc, "error", err)
		}
	}
	return l, err
}

// admit is Admit, returning the outcome it is counted under.
func (a *Adapter) admit(ctx context.Context, credential, vpc string) (connectip.Lease, string, error) {
	a.mu.Lock()
	began := a.revokeSeq
	a.mu.Unlock()
	actx, stopAuthorize := context.WithTimeout(ctx, a.cfg.AuthorizeTimeout)
	g, err := a.cfg.Authorizer.Authorize(actx, credential, vpc)
	stopAuthorize()
	if err == nil && !SameEndpoint(connectip.EndpointFromContext(ctx), g.EndpointRef) {
		return nil, admitForbidden, connectip.ErrForbidden
	}
	switch {
	case errors.Is(err, connectip.ErrUnauthenticated):
		return nil, admitUnauthenticated, err
	case errors.Is(err, connectip.ErrForbidden):
		return nil, admitForbidden, err
	case errors.Is(err, connectip.ErrReleasePending):
		return nil, admitReleasePending, err
	case err != nil:
		return nil, admitAuthorizerFailed, err
	}
	if err := g.validate(vpc, a.cfg.Now()); err != nil {
		return nil, admitInvalidGrant, fmt.Errorf("%w: connector %s: %w", ErrUnavailable, g.Connector, err)
	}
	if _, ok := a.heldLease(); !ok {
		return nil, admitNoLease, fmt.Errorf("%w: the instance holds no lease", ErrUnavailable)
	}
	a.mu.Lock()
	closing, busy := a.closing, a.pending[g.Connector]
	gone := a.retiredRecentlyLocked(g)
	var stale *Grant
	if !closing && !busy && !gone {
		a.pending[g.Connector] = true
		a.admitting.Add(1)
		stale = a.endGraceLocked(g)
	}
	a.mu.Unlock()
	if stale != nil {
		// The connector's last request ended on an authorization this
		// admission replaces: nothing else will retire it.
		sctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		a.retireEnded(sctx, *stale)
		cancel()
	}
	switch {
	case gone:
		return nil, admitReleasePending, fmt.Errorf("%w: connector %s: its authorization %s was just retired",
			connectip.ErrReleasePending, g.Connector, g.Authorization)
	case closing:
		return nil, admitShuttingDown, fmt.Errorf("%w: the provider is shutting down", ErrUnavailable)
	case busy:
		return nil, admitBusy, fmt.Errorf("%w: connector %s already has a request being admitted",
			ErrUnavailable, g.Connector)
	}
	// The connector's reservation ends once its request is registered or
	// refused.
	defer func() {
		a.admissionDone(g.Connector)
		a.admitting.Done()
	}()

	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Prepare)
	defer cancel()
	defer context.AfterFunc(a.stop, cancel)()
	prepStart := time.Now()
	att, err := a.acquireAttachment(ctx, &g)
	if err != nil {
		err = preparationFailed(caller, ctx, err)
		observePreparation(prepStart, err)
		a.abandon(&g, nil)
		if errors.Is(caller.Err(), context.Canceled) {
			return nil, admitCancelled, fmt.Errorf("%w: connector %s: %w", ErrUnavailable, g.Connector, err)
		}
		return nil, admitAttachmentFailed, fmt.Errorf("%w: connector %s: %w", ErrUnavailable, g.Connector, err)
	}
	rt, err := a.acquireRoute(ctx, &g, att)
	if err != nil {
		err = preparationFailed(caller, ctx, err)
	}
	observePreparation(prepStart, err)
	if err != nil {
		a.abandon(&g, att)
		outcome := admitRouteFailed
		switch {
		case errors.Is(caller.Err(), context.Canceled):
			outcome = admitCancelled
		case errors.Is(err, errRouteRefused):
			outcome = admitRouteRefused
		}
		return nil, outcome, fmt.Errorf("%w: connector %s: %w", ErrUnavailable, g.Connector, err)
	}
	// The path probe runs before the connector's open request is replaced,
	// so a request whose path cannot carry MinInnerMTU leaves it forwarding.
	pctx, stopProbe := context.WithCancel(caller)
	stopProbeOnStop := context.AfterFunc(a.stop, stopProbe)
	err = connectip.ProbePath(pctx)
	stopProbeOnStop()
	stopProbe()
	if err != nil {
		rctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		defer cancel()
		a.releaseRoute(rctx, rt)
		a.abandon(&g, att)
		outcome := admitPathMTU
		switch {
		case errors.Is(err, connectip.ErrProbeLimited):
			outcome = admitProbeLimited
		case errors.Is(err, connectip.ErrPathMTU):
		case caller.Err() != nil:
			outcome = admitCancelled
		case a.stop.Err() != nil:
			outcome = admitShuttingDown
		}
		return nil, outcome, fmt.Errorf("%w: connector %s: %w", ErrUnavailable, g.Connector, err)
	}
	if err := a.replace(&g, connectip.ClientIDFromContext(ctx)); err != nil {
		rctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		defer cancel()
		a.releaseRoute(rctx, rt)
		a.abandon(&g, att)
		return nil, admitReplaceFailed, fmt.Errorf("%w: connector %s: %w", ErrUnavailable, g.Connector, err)
	}
	l, err := a.newSession(&g, att, rt, began, connectip.ClientIDFromContext(ctx))
	if err != nil {
		a.abandon(&g, nil)
		return nil, admitChanged, err
	}
	return l, admitAdmitted, nil
}

// abandon ends an admission that failed after Authorize issued g: it drops
// the request's reference to att, if any, retires g, and deletes g's
// attachment when this admission created it and nothing else uses it. Without it the authorization would
// live until its validUntil and the attachment until Config.Idle, and the
// authority answers every new Authorize of the connector as pending release
// until they are gone, so a client that retries is refused for that long.
// An authorization an open request of the connector still holds is kept:
// retireEnded leaves it, and its attachment still has a reference.
func (a *Adapter) abandon(g *Grant, att *attachment) {
	if att != nil {
		a.releaseAttachment(att)
	}
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	// The connector's reservation is still held, so this defers the
	// retirement to admissionDone, which runs as admit returns.
	a.retireEnded(ctx, *g)
	a.deleteUnused(ctx, g.Service.UID)
}

// deleteUnused closes and deletes the attachment of service uid when an
// admission created it, no request has been admitted on it and none holds or
// prepares it, without waiting for Config.Idle. A warm attachment is left to
// checkAttachment, as is one whose lock another call holds. When the path
// probe fails after the route was accepted, a retry gets a new attachment and
// pays the takeover wait unless the old gate's closure is already confirmed;
// that is rare, and keeping the attachment would hold the authority's
// release.
func (a *Adapter) deleteUnused(ctx context.Context, uid string) {
	a.mu.Lock()
	e := a.attachments[uid]
	a.mu.Unlock()
	if e == nil || !e.prep.tryLock() {
		return
	}
	defer e.prep.unlock()
	a.mu.Lock()
	keep := e.refs > 0 || !e.fresh
	a.mu.Unlock()
	if keep {
		return
	}
	a.closeAttachment(e, reasonAbandoned)
	if err := a.deleteAttachment(ctx, e); err != nil {
		a.log.Warn("could not delete abandoned attachment", "attachment", e.name, "error", err)
	}
}

// Causes of a failed preparation that preparationFailed adds.
var (
	// errClientGone is a client that went away, or whose own deadline
	// passed, during preparation.
	errClientGone = errors.New("the client went away during preparation")
	// errPreparationTimedOut is a preparation that ran out of
	// Config.Prepare.
	errPreparationTimedOut = errors.New("preparation timed out")
)

// preparationFailed marks err, from a preparation bounded by ctx for a
// request whose context is caller, as errClientGone or
// errPreparationTimedOut when either ended it, so the client's cause and
// the preparation metric agree. An error of a sub-call's own deadline is
// neither.
func preparationFailed(caller, ctx context.Context, err error) error {
	switch {
	case caller.Err() != nil:
		return fmt.Errorf("%w: %w", errClientGone, err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", errPreparationTimedOut, err)
	}
	return err
}

// Retry-After of the refusals Admit expects to clear on their own.
const (
	// retrySoon is a refusal that clears within moments, such as a
	// preparation that ran out of time while galactic-edge still programs
	// the attachment.
	retrySoon = time.Second
	// retryBusy is a connector whose other request is being prepared.
	retryBusy = 2 * time.Second
)

// withCause names the cause of an admission refused with outcome for the
// client, and says when to retry if the cause is temporary. A cause the
// Authorizer named, such as the authority's reason, is kept. No detail
// names the connector, VPC or attachment.
func (a *Adapter) withCause(outcome string, err error) error {
	stopping := a.stop.Err() != nil
	switch outcome {
	case admitUnauthenticated:
		return connectip.WithCause(err, "credential not accepted", 0)
	case admitForbidden:
		return connectip.WithCause(err, "access not granted", 0)
	case admitReleasePending:
		return connectip.WithCause(err, "previous session still being released", retrySoon)
	case admitAuthorizerFailed:
		return connectip.WithCause(err, "authority unavailable", retrySoon)
	case admitInvalidGrant:
		return connectip.WithCause(err, "invalid grant", 0)
	case admitNoLease:
		return connectip.WithCause(err, "provider instance not ready", retrySoon)
	case admitShuttingDown:
		return connectip.WithCause(err, "provider shutting down", retrySoon)
	case admitBusy:
		return connectip.WithCause(err, "another session of this connector is being prepared", retryBusy)
	case admitCancelled:
		return connectip.WithCause(err, "request cancelled", 0)
	case admitAttachmentFailed, admitRouteFailed:
		switch {
		case errors.Is(err, errClientGone):
			return connectip.WithCause(err, "request cancelled", 0)
		case stopping:
			return connectip.WithCause(err, "provider shutting down", retrySoon)
		case errors.Is(err, errPreparationTimedOut):
			return connectip.WithCause(err, "edge path still being prepared", retrySoon)
		case outcome == admitRouteFailed:
			return connectip.WithCause(err, "connector route unavailable", retrySoon)
		}
		return connectip.WithCause(err, "edge attachment refused", 0)
	case admitRouteRefused:
		return connectip.WithCause(err, "connector route refused", 0)
	case admitPathMTU:
		return connectip.WithCause(err, "path cannot carry the minimum inner MTU", 0)
	case admitProbeLimited:
		return connectip.WithCause(err, "too many path probes in progress", retrySoon)
	case admitReplaceFailed:
		return connectip.WithCause(err, "previous session did not stop", retrySoon)
	case admitChanged:
		return connectip.WithCause(err, "admission interrupted", retrySoon)
	}
	return connectip.WithCause(err, "admission refused", 0)
}

// replace ends the open requests of g's connector and waits, up to
// quiesceTimeout, for each to close: its packet I/O stopped, its device
// registration and queued packets discarded and its references dropped.
// A request that does not close in time fails the replacement and has its
// grant retired, since it may still hold a packet in flight; the connector
// then forwards through neither request.
// The wait has its own bound rather than the request's, so a request that
// spent most of its preparation time still gives the old one the full
// quiesce period.
func (a *Adapter) replace(g *Grant, clientID string) error {
	a.mu.Lock()
	var old []*session
	for _, s := range a.sessions {
		if s.grant.Connector == g.Connector {
			old = append(old, s)
		}
	}
	a.mu.Unlock()
	if len(old) == 0 {
		return nil
	}
	t := time.NewTimer(quiesceTimeout)
	defer t.Stop()
	for _, s := range old {
		// A newer request of the same client, such as its move from
		// HTTP/2 back to HTTP/3, tells the old one it is not another
		// client's takeover.
		if clientID != "" && s.clientID == clientID {
			s.end(reasonNewerSession)
		} else {
			s.end(reasonReplaced)
		}
		a.log.Info("replacing request", "session", s.info.ID, "connector", g.Connector)
	}
	for _, s := range old {
		select {
		case <-s.closed:
		case <-t.C:
			rctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
			defer cancel()
			if err := a.cfg.Authorizer.Retire(rctx, s.grant); err != nil {
				a.log.Warn("could not retire the grant of a request that did not stop", "session", s.info.ID,
					"connector", g.Connector, "error", err)
			}
			return fmt.Errorf("request %d did not stop within %v", s.info.ID, quiesceTimeout)
		case <-a.stop.Done():
			return fmt.Errorf("waiting for request %d to stop: the provider is shutting down", s.info.ID)
		}
	}
	return nil
}

// Revoke ends the open requests of connector, as when its authority
// reports the connector's grant revoked, and refuses the connector's
// admissions already under way. Each request's transport then closes it and
// releases what it held. It does not wait.
func (a *Adapter) Revoke(connector string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.revokeSeq++
	a.revokedAt[connector] = a.revokeSeq
	for _, s := range a.sessions {
		if s.grant.Connector == connector {
			s.end(reasonRevoked)
		}
	}
}

// Ready reports whether the adapter can admit a request now: it holds a
// valid instance lease and Shutdown has not started. A readiness probe reads
// it, so a pod without its lease takes no new clients.
func (a *Adapter) Ready() bool {
	_, held := a.heldLease()
	return held && !a.isClosing()
}

// isClosing reports whether Shutdown has started.
func (a *Adapter) isClosing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closing
}

// Shutdown stops admitting requests and waits, bounded by ctx, for those
// still being prepared to give up. It then ends every request, releases the
// routes, deletes the attachments and releases the lease, in that order, so
// that nothing is taken over while this pod still forwards. Every request
// that ended since BeginShutdown, or that Shutdown ends, retired its grant;
// Shutdown reports the retirements that failed. It stops waiting for
// requests being prepared refreshTimeout before ctx's deadline, so a grant
// deferred to one of them is still retired. Only a ctx already done, or with
// less time left than that, leaves such a grant to lapse at its validUntil.
// Call it after Run returned and the transports stopped serving.
func (a *Adapter) Shutdown(ctx context.Context) error {
	defer untrack(a)
	a.BeginShutdown()
	a.mu.Lock()
	a.closing = true
	a.mu.Unlock()
	a.flushGrace(ctx)
	// Requests still being prepared stop, so that what they created is in
	// the snapshot below.
	a.cancelStop()
	var errs []error
	admitted := make(chan struct{})
	go func() {
		a.admitting.Wait()
		close(admitted)
	}()
	wctx, stopWait := ctx, context.CancelFunc(func() {})
	if deadline, ok := ctx.Deadline(); ok {
		wctx, stopWait = context.WithDeadline(ctx, deadline.Add(-refreshTimeout))
	}
	select {
	case <-admitted:
	case <-wctx.Done():
		errs = append(errs, fmt.Errorf("requests still being admitted: %w", context.Cause(wctx)))
	}
	stopWait()
	a.mu.Lock()
	sessions := make([]*session, 0, len(a.sessions))
	for _, s := range a.sessions {
		sessions = append(sessions, s)
	}
	a.mu.Unlock()
	l := a.lease.Load()
	a.setLease(nil)
	for _, s := range sessions {
		s.close(ctx)
	}
	a.retireDeferred(ctx)
	a.mu.Lock()
	errs = append(errs, a.retireErrs...)
	routes := make([]*route, 0, len(a.routes))
	for _, r := range a.routes {
		routes = append(routes, r)
	}
	atts := make([]*attachment, 0, len(a.attachments))
	for _, e := range a.attachments {
		atts = append(atts, e)
	}
	a.mu.Unlock()
	for _, r := range routes {
		if err := r.prep.lock(ctx); err != nil {
			errs = append(errs, fmt.Errorf("release route %s: %w", r.name, err))
			continue
		}
		if err := a.releaseClaim(ctx, r); err != nil {
			errs = append(errs, err)
		}
		r.prep.unlock()
	}
	for _, e := range atts {
		if err := e.prep.lock(ctx); err != nil {
			errs = append(errs, fmt.Errorf("delete attachment %s: %w", e.name, err))
			continue
		}
		a.closeAttachment(e, reasonShuttingDown)
		if err := a.deleteAttachment(ctx, e); err != nil {
			errs = append(errs, err)
		}
		e.prep.unlock()
	}
	if l != nil {
		if err := a.cfg.Claims.Release(ctx, *l); err != nil {
			errs = append(errs, fmt.Errorf("release lease: %w", err))
		}
	}
	return errors.Join(errs...)
}

// BeginShutdown marks the adapter as shutting down. Call it before the
// transports stop: every request that ends from then on, as the server
// closes its connections, has a failed retirement reported by Shutdown.
// Shutdown calls it too.
func (a *Adapter) BeginShutdown() { a.retiring.Store(true) }

// retireEnded retires the grant g of a request that ended, bounded by ctx
// and refreshTimeout, so the authority releases the connector at once rather
// than when its sweep finds the authorization unrenewed, and another pod can
// admit the connector as soon as core revokes what this pod held. A failure
// is logged, and recorded for Shutdown to report once shutdown has begun.
// It leaves g alone while a request of the connector on this pod is open
// with the same authorization, which retires it as it ends: the authority
// renews a pod's authorization in place. While a newer request of the
// connector is being admitted, it defers g to that admission, which retires
// g when it ends unless the request it registered holds g's authorization.
func (a *Adapter) retireEnded(ctx context.Context, g Grant) { _ = a.retireEndedErr(ctx, g) }

// retireEndedErr is retireEnded, returning the error of a retirement that
// failed so the grace timer can retry it.
func (a *Adapter) retireEndedErr(ctx context.Context, g Grant) error {
	a.mu.Lock()
	held := a.holdsLocked(g)
	pending := !held && a.pending[g.Connector]
	switch {
	case pending:
		a.deferred[g.Connector] = g
	case !held:
		a.markRetiredLocked(g)
	}
	a.mu.Unlock()
	if held || pending {
		return nil
	}
	return a.retire(ctx, g)
}

// Retries of a retirement that failed after its grace: the first waits
// retireRetryMin, each next one doubles the wait up to retireRetryMax, and
// after maxRetireRetries the grant lapses at its validUntil.
const (
	retireRetryMin   = time.Second
	retireRetryMax   = 8 * time.Second
	maxRetireRetries = 5
)

// graceTimer is the pending retirement of a connector's grant.
type graceTimer struct {
	grant Grant
	stop  func() bool
	// attempt counts the retirements of grant that already failed.
	attempt int
}

// retireAfterGrace retires g, the grant of a request that ended, once
// RetireGrace passes without a request of its connector taking it over. An
// open request holding g retires it as it ends, so nothing is scheduled
// then. Without a grace, or during shutdown, it retires at once.
func (a *Adapter) retireAfterGrace(ctx context.Context, g Grant) {
	if a.cfg.RetireGrace < 0 || a.retiring.Load() {
		a.retireEnded(ctx, g)
		return
	}
	a.mu.Lock()
	if a.holdsLocked(g) {
		a.mu.Unlock()
		return
	}
	if a.pending[g.Connector] {
		// Decided under the same lock as the check: the admission in
		// flight retires g as it ends, unless its request holds it.
		a.deferred[g.Connector] = g
		a.mu.Unlock()
		return
	}
	if a.closing {
		a.mu.Unlock()
		a.retireEnded(ctx, g)
		return
	}
	stale := a.endGraceLocked(g)
	t := &graceTimer{grant: g}
	t.stop = a.after(a.cfg.RetireGrace, func() { a.graceElapsed(t) })
	a.graced[g.Connector] = t
	a.mu.Unlock()
	if stale != nil {
		a.retireEnded(ctx, *stale)
	}
}

// endGraceLocked stops the connector's grace timer, if any. It returns the
// grant the timer held when that is not g's authorization, since no one
// else will retire it. a.mu must be held.
func (a *Adapter) endGraceLocked(g Grant) *Grant {
	t, ok := a.graced[g.Connector]
	if !ok {
		return nil
	}
	t.stop()
	delete(a.graced, g.Connector)
	if t.grant.Authorization == g.Authorization {
		return nil
	}
	return &t.grant
}

// graceElapsed retires t's grant unless t was stopped or replaced first.
func (a *Adapter) graceElapsed(t *graceTimer) {
	a.mu.Lock()
	if a.graced[t.grant.Connector] != t {
		a.mu.Unlock()
		return
	}
	delete(a.graced, t.grant.Connector)
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	err := a.retireEndedErr(ctx, t.grant)
	cancel()
	if err != nil {
		a.retryRetire(t)
	}
}

// retryRetire schedules another retirement of t's grant after its backoff.
// It gives up when shutdown began, whose flush and report take over, or when
// a request holds the grant again. While another timer owns the connector
// the grant waits in no timer of its own: if the owner's authorization is
// the same, the owner retires it; if it differs, nothing else would, so it
// is retired once more at once, and lapses at its validUntil if that fails
// too.
func (a *Adapter) retryRetire(t *graceTimer) {
	if t.attempt >= maxRetireRetries {
		a.log.Warn("giving up retiring a grant; it lapses at its validUntil", "connector", t.grant.Connector,
			"attempts", t.attempt+1)
		return
	}
	a.mu.Lock()
	c := t.grant.Connector
	if a.retiring.Load() || a.closing || a.holdsLocked(t.grant) {
		a.mu.Unlock()
		return
	}
	if owner := a.graced[c]; owner != nil {
		differs := owner.grant.Authorization != t.grant.Authorization
		a.mu.Unlock()
		if differs {
			ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
			a.retireEnded(ctx, t.grant)
			cancel()
		}
		return
	}
	defer a.mu.Unlock()
	next := &graceTimer{grant: t.grant, attempt: t.attempt + 1}
	wait := min(retireRetryMin<<t.attempt, retireRetryMax)
	next.stop = a.after(wait, func() { a.graceElapsed(next) })
	a.graced[c] = next
}

// flushGrace retires every grant waiting out its grace now.
func (a *Adapter) flushGrace(ctx context.Context) {
	a.mu.Lock()
	grants := make([]Grant, 0, len(a.graced))
	for c, t := range a.graced {
		t.stop()
		grants = append(grants, t.grant)
		delete(a.graced, c)
	}
	a.mu.Unlock()
	for _, g := range grants {
		a.retireEnded(ctx, g)
	}
}

// retireMemory is how long a retirement is remembered. An Authorize call
// that began before the retirement returns within AuthorizeTimeout of its
// start, so no later answer can name the retired authorization.
func (a *Adapter) retireMemory() time.Duration { return a.cfg.AuthorizeTimeout + refreshTimeout }

func retireKey(g Grant) string { return g.Connector + "\x00" + g.Authorization }

// retiredRecentlyLocked reports whether g was retired within retireMemory,
// so an Authorize answer that names it predates the retirement. a.mu must
// be held.
func (a *Adapter) retiredRecentlyLocked(g Grant) bool {
	at, ok := a.retiredAt[retireKey(g)]
	return ok && a.cfg.Now().Sub(at) <= a.retireMemory()
}

// markRetiredLocked records that g is being retired, and forgets the
// retirements old enough that no admission can still hold their grant.
// a.mu must be held.
func (a *Adapter) markRetiredLocked(g Grant) {
	now := a.cfg.Now()
	for k, at := range a.retiredAt {
		if now.Sub(at) > a.retireMemory() {
			delete(a.retiredAt, k)
		}
	}
	a.retiredAt[retireKey(g)] = now
}

// retire retires g, bounded by ctx and refreshTimeout. With ctx already
// done it fails without calling the authority, and g lapses at its
// validUntil instead.
func (a *Adapter) retire(ctx context.Context, g Grant) error {
	err := ctx.Err()
	if err == nil {
		rctx, cancel := context.WithTimeout(ctx, refreshTimeout)
		err = a.cfg.Authorizer.Retire(rctx, g)
		cancel()
	}
	if err == nil {
		a.log.Info("grant retired", "connector", g.Connector, "serviceUID", g.Service.UID)
		return nil
	}
	retireFailures.Inc()
	a.log.Warn("could not retire a grant", "connector", g.Connector, "serviceUID", g.Service.UID,
		"error", err)
	// Nothing was retired, so a reconnect on g is not stale.
	a.mu.Lock()
	delete(a.retiredAt, retireKey(g))
	a.mu.Unlock()
	if !a.retiring.Load() {
		return err
	}
	a.mu.Lock()
	a.retireErrs = append(a.retireErrs, fmt.Errorf("retire the grant of connector %s: %w", g.Connector, err))
	a.mu.Unlock()
	return err
}

// holdsLocked reports whether an open request holds g's authorization. a.mu
// must be held.
func (a *Adapter) holdsLocked(g Grant) bool {
	for _, s := range a.sessions {
		if s.grant.Connector == g.Connector && s.grant.Authorization == g.Authorization {
			return true
		}
	}
	return false
}

// admissionDone ends connector's reservation once its request is registered
// or refused. A grant deferred to this admission is retired now, unless the
// request it registered holds the grant's authorization and will retire it
// as it ends.
func (a *Adapter) admissionDone(connector string) {
	a.mu.Lock()
	delete(a.pending, connector)
	g, ok := a.deferred[connector]
	delete(a.deferred, connector)
	a.mu.Unlock()
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	a.retireEnded(ctx, g)
}

// retireDeferred retires every grant still deferred to an admission, as
// when Shutdown gave up waiting for the admission to end. It retires a grant
// even while its admission still holds the reservation: admission has
// stopped, and whatever request that admission registers ends with the pod.
func (a *Adapter) retireDeferred(ctx context.Context) {
	a.mu.Lock()
	grants := make([]Grant, 0, len(a.deferred))
	for c, g := range a.deferred {
		grants = append(grants, g)
		delete(a.deferred, c)
	}
	a.mu.Unlock()
	for _, g := range grants {
		_ = a.retire(ctx, g)
	}
}

// check ends the requests whose attachment or route is no longer current
// and deletes attachments idle for longer than cfg.Idle.
func (a *Adapter) check(ctx context.Context) {
	a.mu.Lock()
	atts := make([]*attachment, 0, len(a.attachments))
	for _, e := range a.attachments {
		atts = append(atts, e)
	}
	routes := make([]*route, 0, len(a.routes))
	for _, r := range a.routes {
		if r.refs > 0 && r.active {
			routes = append(routes, r)
		}
	}
	a.mu.Unlock()
	for _, e := range atts {
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		a.checkAttachment(cctx, e)
		cancel()
	}
	for _, r := range routes {
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		a.checkRoute(cctx, r)
		cancel()
	}
}

// checkTimeout bounds the API calls of one attachment's or route's check,
// so a stalled call delays the others by at most that long.
const checkTimeout = 5 * time.Second

// wait sleeps for one poll interval or until ctx ends.
func (a *Adapter) wait(ctx context.Context, state string) error {
	t := time.NewTimer(a.cfg.Poll)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("%s: %w", state, context.Cause(ctx))
	case <-t.C:
		return nil
	}
}
