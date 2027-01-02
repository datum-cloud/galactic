// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package worker is Galactic Worker's reconciliation core and gRPC service,
// implementing docs/worker/contract.md.
//
// A mutating call is validated, authenticated, authorized against trusted
// sources and recorded durably before it returns; nothing is programmed on
// the call path. Reconciliation runs per VPC scope from a deduplicating
// queue. It resolves every destination, takes the scope's ticket from the
// ownership fence (internal/ownership), commits the complete desired
// state of the scope through the delivery modules and reads the host back to
// report programmed and observed state. Desired state is durable;
// programmed and observed state are rebuilt from the host after a restart.
package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"k8s.io/client-go/util/workqueue"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/worker/auth"
	"go.datum.net/galactic/internal/worker/diag"
	"go.datum.net/galactic/internal/worker/hostscope"
	"go.datum.net/galactic/internal/worker/module"
	"go.datum.net/galactic/internal/worker/routes"
	"go.datum.net/galactic/internal/worker/sources"
	"go.datum.net/galactic/internal/worker/store"
)

// Defaults from the contract.
const (
	// DefaultLease and DefaultRenewInterval are the XDP dispatcher's slot
	// lease values (D5).
	DefaultLease         = 120 * time.Second
	DefaultRenewInterval = 10 * time.Second
	// DefaultClaimLimit is the number of claims one caller may hold (D18).
	DefaultClaimLimit = 1024
	// DefaultRetryMin and DefaultRetryMax bound Worker's own programming
	// retries.
	DefaultRetryMin = time.Second
	DefaultRetryMax = 60 * time.Second
	// DefaultResyncInterval is how often every scope is reconciled again to
	// refresh observed state.
	DefaultResyncInterval = 30 * time.Second
	// DefaultHostGrace is how long a VPC's host state goes unused before
	// Worker reclaims it.
	DefaultHostGrace = 60 * time.Second
	// DefaultSettleTimeout is how long after a start Worker waits for every
	// scope to reconcile before it tells its modules to stop holding changes
	// back.
	DefaultSettleTimeout = 5 * time.Minute
	// MaxHostKeepDelay caps how long Worker waits before it tries again to
	// reclaim a VPC's host state that an earlier attempt kept.
	MaxHostKeepDelay = 10 * time.Minute
)

// Authenticator authenticates the caller of a call.
type Authenticator interface {
	Authenticate(ctx context.Context) (auth.Caller, error)
}

// Config configures a Worker.
type Config struct {
	// Node is this node's name.
	Node           string
	Lease          time.Duration
	RenewInterval  time.Duration
	ClaimLimit     int
	RetryMin       time.Duration
	RetryMax       time.Duration
	ResyncInterval time.Duration
	// Reconcilers is the number of scopes reconciled at once.
	Reconcilers int
	// HostGrace is how long a VPC's host state must go unused, with no
	// claim, attachment link or edge attachment, before Worker reclaims it.
	// It keeps the state across an attachment's replacement.
	HostGrace time.Duration
	// StatusFile is where Worker writes its status snapshot
	// (internal/worker/diag) for galactic-worker inspect. Empty writes
	// none; the gauges are refreshed either way.
	StatusFile string
	// StatusInterval is how often the gauges and snapshot are refreshed.
	StatusInterval time.Duration
	// SettleTimeout is how long after Start Worker waits for every scope to
	// reconcile once before it settles its modules anyway, so a scope that
	// keeps failing cannot hold them back for good.
	SettleTimeout time.Duration
}

func (c *Config) defaults() {
	if c.Lease == 0 {
		c.Lease = DefaultLease
	}
	if c.RenewInterval == 0 {
		c.RenewInterval = DefaultRenewInterval
	}
	if c.ClaimLimit == 0 {
		c.ClaimLimit = DefaultClaimLimit
	}
	if c.RetryMin == 0 {
		c.RetryMin = DefaultRetryMin
	}
	if c.RetryMax == 0 {
		c.RetryMax = DefaultRetryMax
	}
	if c.ResyncInterval == 0 {
		c.ResyncInterval = DefaultResyncInterval
	}
	if c.Reconcilers == 0 {
		c.Reconcilers = 4
	}
	if c.HostGrace == 0 {
		c.HostGrace = DefaultHostGrace
	}
	if c.StatusInterval == 0 {
		c.StatusInterval = DefaultStatusInterval
	}
	if c.SettleTimeout == 0 {
		c.SettleTimeout = DefaultSettleTimeout
	}
}

// Deps are a Worker's collaborators.
type Deps struct {
	Store   store.Store
	Fence   *ownership.Authority
	Sources sources.Sources
	Modules *module.Registry
	// Host is the VPCs' canonical host state. With it, Worker owns every
	// VPC scope on the node that no other writer owns, ensures the state for
	// its claims and reclaims it once unused. Without it, Worker only runs
	// its modules for scopes with claims.
	Host hostscope.Host
	Auth Authenticator
	// Routes holds the tenant routes the Routes service records, which the
	// Fabric module writes. Without it the Routes service refuses every
	// stream with ModuleNotRunning.
	Routes *routes.Table
	Log    *slog.Logger
	// Now is the clock, time.Now when nil.
	Now func() time.Time
	// PodAlive reports whether a process of the pod with the given UID runs
	// on this node. A routed_link or socket claim's link serves one pod, and
	// a call from another pod of its owner is refused while that pod runs.
	// Without it, such a call moves the claim to the calling pod.
	PodAlive func(podUID string) bool
}

// claim is one claim's desired state and last status.
type claim struct {
	rec    store.Record
	spec   *workerv1alpha1.ClaimSpec
	status *workerv1alpha1.ClaimStatus
}

func (c *claim) key() module.ClaimKey {
	return module.ClaimKey{Node: c.rec.Node, VPC: c.rec.VPC, AttachmentUID: c.rec.AttachmentUID}
}

// scopeState is Worker's view of one VPC scope.
type scopeState struct {
	// resyncing is set for a scope whose desired state was loaded at start,
	// until the first snapshot commit. Claim changes are refused meanwhile.
	resyncing bool
	// repair is set after a failed commit, until a commit succeeds.
	repair bool
	// unreferencedSince is when Worker first found the scope's host state
	// unused, or zero while something uses it.
	unreferencedSince time.Time
	// keepDelay is the wait after the last reclaim that kept the scope's host
	// state, doubled by each further one, or zero when none has. retryAt is
	// when the next attempt may run.
	keepDelay time.Duration
	retryAt   time.Time
	// committed is the digest of the desired state the scope's last
	// successful reconcile committed; a change planned against the same
	// desired state repairs drift.
	committed string
	// lastDrift is the last drift repaired in the scope.
	lastDrift *diag.Drift
}

// markReferenced records that something uses the scope's host state, which
// ends the wait for its grace and any back-off after a kept reclaim. The
// caller holds Worker's lock.
func (s *scopeState) markReferenced() {
	s.unreferencedSince, s.keepDelay, s.retryAt = time.Time{}, 0, time.Time{}
}

// Worker is the reconciliation core and gRPC service.
type Worker struct {
	workerv1alpha1.UnimplementedWorkerServer

	cfg   Config
	d     Deps
	owner string
	log   *slog.Logger
	queue workqueue.TypedRateLimitingInterface[string]

	keyLocks [256]sync.Mutex

	mu       sync.Mutex
	claims   map[module.ClaimKey]*claim
	scopes   map[string]*scopeState
	sessions map[string]*session
	lastSeen map[string]time.Time
	subs     map[*subscriber]struct{}
	revision uint64

	shutting atomic.Bool
	started  atomic.Bool
	// settleMu guards settling and settleDone: the scopes that have not yet
	// reconciled since Start, and whether the modules have been settled.
	settleMu   sync.Mutex
	settling   map[string]struct{}
	settleDone bool
	// statusDirty is set when a claim's status changes, so the next
	// diagnostics pass writes the snapshot.
	statusDirty atomic.Bool
	wg          sync.WaitGroup

	// subscribed, when set, runs after Observe registers a subscriber and
	// before it queues the first snapshot. Tests use it to publish in
	// between, and set it before any Observe starts.
	subscribed func()
}

// New returns a Worker. Start loads desired state and starts reconciling.
func New(cfg Config, d Deps) (*Worker, error) {
	cfg.defaults()
	if cfg.Node == "" {
		return nil, errors.New("worker: node name is required")
	}
	if d.Store == nil || d.Fence == nil || d.Sources == nil || d.Modules == nil || d.Auth == nil {
		return nil, errors.New("worker: store, fence, sources, modules and auth are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("worker: owner ID: %w", err)
	}
	w := &Worker{
		cfg:      cfg,
		d:        d,
		owner:    ownership.WorkerOwnerPrefix + cfg.Node + ":" + hex.EncodeToString(id),
		log:      d.Log.With("component", "galactic-worker"),
		claims:   map[module.ClaimKey]*claim{},
		scopes:   map[string]*scopeState{},
		sessions: map[string]*session{},
		lastSeen: map[string]time.Time{},
		subs:     map[*subscriber]struct{}{},
		revision: uint64(d.Now().UnixNano()),
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](cfg.RetryMin, cfg.RetryMax),
			workqueue.TypedRateLimitingQueueConfig[string]{}),
	}
	return w, nil
}

// Owner is this incarnation's fence owner ID.
func (w *Worker) Owner() string { return w.owner }

// Start loads desired state from the store, marks every scope that has
// claims as resyncing and starts the reconcilers, the lease checker and the
// periodic resync. They run until ctx is done.
func (w *Worker) Start(ctx context.Context) error {
	if !w.started.CompareAndSwap(false, true) {
		return errors.New("worker: already started")
	}
	recs, err := w.d.Store.List()
	if err != nil {
		return err
	}
	now := w.d.Now()
	w.mu.Lock()
	for _, r := range recs {
		spec := &workerv1alpha1.ClaimSpec{}
		if err := protojson.Unmarshal(r.Spec, spec); err != nil {
			w.mu.Unlock()
			return fmt.Errorf("worker: decode stored spec of %s/%s/%s: %w", r.Node, r.VPC, r.AttachmentUID, err)
		}
		c := &claim{rec: r, spec: spec}
		c.status = w.initialStatus(c, 0)
		w.claims[c.key()] = c
		w.scope(r.VPC).resyncing = true
		w.lastSeen[r.Owner] = now
	}
	scopes := w.scopeNames()
	w.mu.Unlock()
	updateClaimGauge(w)
	for _, s := range scopes {
		w.queue.Add(s)
	}
	w.discover(ctx)
	w.beginSettle(ctx)

	for range w.cfg.Reconcilers {
		w.wg.Go(func() { w.runReconciler(ctx) })
	}
	w.wg.Go(func() {
		<-ctx.Done()
		w.queue.ShutDown()
	})
	w.wg.Go(func() { w.every(ctx, w.cfg.RenewInterval, w.ExpireLeases) })
	w.wg.Go(func() { w.runDiagnostics(ctx) })
	w.wg.Go(func() {
		w.every(ctx, w.cfg.ResyncInterval, func() {
			w.discover(ctx)
			w.Changed("")
		})
	})
	return nil
}

// beginSettle starts waiting for every scope known at Start to reconcile once.
func (w *Worker) beginSettle(ctx context.Context) {
	w.mu.Lock()
	names := w.scopeNames()
	w.mu.Unlock()
	w.settleMu.Lock()
	w.settling = make(map[string]struct{}, len(names))
	for _, n := range names {
		w.settling[n] = struct{}{}
	}
	w.settleMu.Unlock()
	if len(names) == 0 {
		w.settle("no scopes")
		return
	}
	t := time.AfterFunc(w.cfg.SettleTimeout, func() { w.settle("timeout") })
	context.AfterFunc(ctx, func() { t.Stop() })
}

// reconciled records that vpc reconciled without error, and settles the
// modules once every scope known at Start has.
func (w *Worker) reconciled(vpc string) {
	w.settleMu.Lock()
	delete(w.settling, vpc)
	done := !w.settleDone && w.settling != nil && len(w.settling) == 0
	w.settleMu.Unlock()
	if done {
		w.settle("every scope reconciled")
	}
}

// settle tells the modules that hold changes back that they may stop, once,
// and reconciles every scope again so the held changes apply.
func (w *Worker) settle(why string) {
	w.settleMu.Lock()
	done := w.settleDone
	w.settleDone = true
	waiting := make([]string, 0, len(w.settling))
	for n := range w.settling {
		waiting = append(waiting, n)
	}
	w.settleMu.Unlock()
	if done {
		return
	}
	if len(waiting) > 0 {
		slices.Sort(waiting)
		w.log.Warn("settling modules before every scope reconciled", "reason", why, "unreconciled", waiting)
	} else {
		w.log.Info("settling modules", "reason", why)
	}
	for _, m := range w.d.Modules.Modules() {
		if s, ok := m.(module.Settler); ok {
			s.Settled()
		}
	}
	w.Changed("")
}

// Wait returns once every goroutine Start started has returned, which they do
// after Start's context is done and any reconcile in progress has finished.
func (w *Worker) Wait() { w.wg.Wait() }

// Shutdown makes every later mutating call fail with UNAVAILABLE and
// ShuttingDown. Forwarding continues: the datapath does not call Worker.
func (w *Worker) Shutdown() { w.shutting.Store(true) }

// Changed requeues the scope of vpc, or every scope when vpc is "". Trusted
// source watches call it; duplicate calls coalesce in the queue.
func (w *Worker) Changed(vpc string) {
	w.mu.Lock()
	var names []string
	if vpc == "" {
		names = w.scopeNames()
	} else if _, ok := w.scopes[vpc]; ok {
		names = []string{vpc}
	}
	w.mu.Unlock()
	for _, n := range names {
		w.queue.Add(n)
	}
}

// HostChanged requeues vpc's scope after a change to its host state that
// Worker did not make, such as a CNI attachment's link joining or leaving
// the VPC's VRF. It starts tracking the scope when Worker did not know it.
func (w *Worker) HostChanged(vpc string) {
	if w.d.Host == nil {
		return
	}
	w.mu.Lock()
	w.scope(vpc)
	w.mu.Unlock()
	w.queue.Add(vpc)
}

// RoutesChanged requeues vpc's scope after the tenant routes recorded for it
// changed, or a datapath event touched the routes programmed for it. It
// starts tracking the scope when Worker did not know it.
func (w *Worker) RoutesChanged(vpc string) {
	w.mu.Lock()
	w.scope(vpc)
	w.mu.Unlock()
	w.queue.Add(vpc)
}

// discover starts tracking, and queues, every VPC with host state on the
// node.
func (w *Worker) discover(ctx context.Context) {
	if w.d.Host == nil {
		return
	}
	vpcs, err := w.d.Host.Discover(ctx)
	if err != nil {
		w.log.Error("discover VPC host state", "error", err)
		return
	}
	// A scope a Worker incarnation owns or left mid-transfer, or a handback
	// left, may have no VRF, such as one whose CNI ADD waits for the
	// transfer to finish.
	scopes, err := w.d.Fence.Scopes()
	if err != nil {
		w.log.Error("list VPC write fence scopes", "error", err)
	}
	for _, name := range scopes {
		vpc, ok := strings.CutPrefix(name, "vpc-")
		if !ok {
			continue
		}
		rec, err := w.d.Fence.Read(name)
		if err == nil && (ownership.WorkerOwned(rec.Owner) || ownership.HandedBack(rec.Owner)) {
			vpcs = append(vpcs, vpc)
		}
	}
	for _, vpc := range vpcs {
		w.HostChanged(vpc)
	}
}

func (w *Worker) every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
}

// scope returns the state of a VPC scope, creating it. w.mu must be held.
func (w *Worker) scope(vpc string) *scopeState {
	s, ok := w.scopes[vpc]
	if !ok {
		s = &scopeState{}
		w.scopes[vpc] = s
	}
	return s
}

// scopeNames lists scopes that have claims. w.mu must be held.
func (w *Worker) scopeNames() []string {
	out := make([]string, 0, len(w.scopes))
	for n := range w.scopes {
		out = append(out, n)
	}
	return out
}

// keyLock serializes calls on one claim key.
func (w *Worker) keyLock(k module.ClaimKey) *sync.Mutex {
	h := uint32(2166136261)
	for _, b := range []byte(k.String()) {
		h = (h ^ uint32(b)) * 16777619
	}
	return &w.keyLocks[h%uint32(len(w.keyLocks))]
}

// nextRevision returns the next status revision. w.mu must be held.
func (w *Worker) nextRevision() uint64 {
	w.revision++
	return w.revision
}
