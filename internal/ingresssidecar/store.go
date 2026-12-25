// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// routeState tracks one pod's route lifecycle, keyed by its EndpointSlice's
// namespace/name.
type routeState struct {
	key       string
	vpc       string
	prefix    *net.IPNet
	sid       net.IP
	installed bool
	// pending is true while the latest desired value has not been fully
	// applied, typically because the shared eBPF datapath was not loaded yet.
	// The route still counts as desired, so Inventory does not mistake its
	// host state for an orphan, and every Sweep retries applying it.
	pending bool
	// absentSince is the zero Time while this route is desired. It is set the
	// moment a nil desired value is first observed, and cleared again if the
	// route is reactivated before Sweep tears it down.
	absentSince time.Time
	// pendingSince is when this route last became desired and apply-pending,
	// or the zero Time while it is not both. A retry or a newer update of a
	// route already pending keeps it: the claim has been unapplied since then.
	pendingSince time.Time
	// firstObserved is when this sidecar first had this route desired for its
	// current EndpointSlice, whose creationTimestamp and UID are sliceCreated
	// and sliceUID. announce holds until that slice's route first applies,
	// for the first-install log. measure holds while the pending update is
	// one route_apply_delay_seconds times: new, reactivated or changed.
	// Diagnostics only.
	firstObserved time.Time
	sliceCreated  time.Time
	sliceUID      string
	announce      bool
	measure       bool
}

// claim reports whether r counts as a desired route claim, and as one whose
// latest update is not applied yet.
func (r *routeState) claim() (desired, pending bool) {
	desired = r.absentSince.IsZero()
	return desired, desired && r.pending
}

// vrfState tracks one VPC's VRF device lifecycle, keyed by vpc.
type vrfState struct {
	tableID   uint32
	installed bool
	// absentSince is the zero Time while at least one route still references
	// this VPC, whether installed or itself within its grace period. Only once
	// every such route is gone does this VPC's teardown clock start.
	absentSince time.Time
}

// Store is the in-process desired-versus-applied reconciler for this sidecar's
// two granularities: route lifecycle keyed per pod, and VRF lifecycle keyed per
// VPC and rolled up from every route referencing it.
//
// Teardown is deliberately delayed by a grace period rather than applied
// synchronously, which is why SetDesired and Sweep replace a single reconcile
// call: SetDesired applies transitions up immediately and only starts a clock
// on transitions down, and Sweep acts once that clock expires.
type Store struct {
	mu      sync.Mutex
	backend Backend
	grace   time.Duration
	metrics *Metrics

	routes map[string]*routeState
	vrfs   map[string]*vrfState

	// convergence is nil unless SetConvergenceMetrics was called. The claim
	// counts are kept in step with routes at every change, and pendingQueue
	// holds each claim in the order it became pending, so publishing them
	// never scans every route.
	convergence   *ConvergenceMetrics
	clock         func() time.Time
	desiredClaims int
	pendingClaims int
	pendingQueue  []pendingEntry

	// inputs holds nil unless SetInputMetrics was called. It is the seed's
	// and the reconciler's, kept here so both reach it without taking s.mu.
	inputs atomic.Pointer[InputMetrics]

	// datapath is nil unless SetDatapathMetrics was called.
	datapath *DatapathMetrics

	// generation is the backend's DatapathGeneration as of the last time every
	// tracked VRF and route was known to be written against it, or empty
	// before the first successful read. reapplyPending is set when a reapply
	// pass left something unapplied, so the next Sweep retries it even though
	// the generation has not moved again.
	generation     string
	reapplyPending bool

	// nodeSourceMetrics is nil unless SetNodeSourceMetrics configured it.
	nodeSourceMetrics *NodeSourceMetrics
	// nodeSourceStatus is the last node source check's status, so a repeated
	// failure is logged once.
	nodeSourceStatus string

	// converged is set the first time Ready finds nothing pending and the node
	// source address registered. Ready then stays nil: later failures show in
	// the metrics, and dropping readiness would pull a working proxy out of
	// service.
	converged atomic.Bool
	// seeded is set by MarkSeeded once the startup seed has put every
	// EndpointSlice that exists into the Store. Before that an empty Store
	// does not mean nothing is wanted.
	seeded bool

	// created and readyHold bound the first-convergence hold; see Ready.
	created   time.Time
	readyHold time.Duration
}

// NewStore returns a Store that converges against backend, delaying teardown of
// any route or VRF by grace after it leaves desired state. metrics may be nil,
// as tests commonly pass.
func NewStore(backend Backend, grace time.Duration, metrics *Metrics) *Store {
	now := time.Now()
	return &Store{
		created:   now,
		backend:   backend,
		grace:     grace,
		metrics:   metrics,
		routes:    make(map[string]*routeState),
		vrfs:      make(map[string]*vrfState),
		clock:     time.Now,
		readyHold: readyHoldLimit,
	}
}

// MarkSeeded records that the startup seed has finished, so an empty Store
// now means nothing is wanted. RunStartup calls it.
func (s *Store) MarkSeeded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seeded = true
}

// readyHoldLimit bounds how long Ready holds a new Store back, counted from
// its creation, as the Worker claim check bounds its Resyncing hold. After a
// node reboot the eBPF maps appear within seconds, so a longer hold means
// something this sidecar cannot fix, and one tenant's route must not keep the
// node's proxy out of service for every VPC.
const readyHoldLimit = 5 * time.Minute

// Ready returns nil once the Store has applied every route it wants and
// registered this node's SRv6 source address, and from then on. Until then it
// says what is missing, so a proxy whose routes are incomplete after a node
// reboot is not reported Ready.
//
// The hold ends after readyHoldLimit even if something is still missing. The
// sidecar then logs what was missing, once, and its metrics keep reporting the
// pending routes and the node source status.
//
// A node whose sidecar has no node name never gets a source address, and
// nothing a sweep does can change that, so that status does not hold the
// sidecar back.
//
// The converged latch is read without s.mu, which a sweep holds across netlink
// calls and a resolver call, so a probe of a converged proxy never waits on one.
func (s *Store) Ready() error {
	if s.converged.Load() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.notReadyLocked()
	if err == nil {
		s.converged.Store(true)
		return nil
	}
	if s.clock().Sub(s.created) >= s.readyHold {
		slog.Warn("ingresssidecar: ready with the datapath incomplete, after the hold limit",
			"limit", s.readyHold, "missing", err)
		s.converged.Store(true)
		return nil
	}
	return err
}

// notReadyLocked says what the first convergence still lacks, or returns nil.
// Callers must hold s.mu.
func (s *Store) notReadyLocked() error {
	if !s.seeded {
		return errors.New("the startup seed of routes has not finished")
	}
	if s.pendingClaims > 0 {
		return fmt.Errorf("%d of %d routes are not applied yet", s.pendingClaims, s.desiredClaims)
	}
	if s.reapplyPending {
		return errors.New("routes are being reapplied after a datapath reload")
	}
	if s.anyInstalledLocked() {
		switch s.nodeSourceStatus {
		case NodeSourceOK, NodeSourceUnconfigured:
		case "":
			return errors.New("this node's SRv6 source address has not been checked yet")
		default:
			return fmt.Errorf("this node's SRv6 source address is not registered (%s)", s.nodeSourceStatus)
		}
	}
	return nil
}

// SetConvergenceMetrics has this Store report its desired and apply-pending
// claims, overdue teardown and backend operations to m. Call it once, before
// the first SetDesired.
func (s *Store) SetConvergenceMetrics(m *ConvergenceMetrics) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.convergence = m
	s.publishClaimsLocked()
}

// pendingEntry records that r became pending at since. It is stale once r
// has applied, stopped being desired, or become pending again later.
type pendingEntry struct {
	r     *routeState
	since time.Time
}

func (e pendingEntry) live() bool {
	_, pending := e.r.claim()
	return pending && e.r.pendingSince.Equal(e.since)
}

// claimChangedLocked updates the claim counts and pending starts after r
// changed from a claim that was wasDesired and wasPending. Callers must hold
// s.mu.
func (s *Store) claimChangedLocked(r *routeState, wasDesired, wasPending bool) {
	desired, pending := r.claim()
	s.desiredClaims += boolDelta(wasDesired, desired)
	s.pendingClaims += boolDelta(wasPending, pending)
	switch {
	case pending && !wasPending:
		r.pendingSince = s.clock()
		s.pendingQueue = append(s.pendingQueue, pendingEntry{r: r, since: r.pendingSince})
	case !pending && wasPending:
		if desired && r.measure {
			// Still desired, so the claim was applied rather than withdrawn.
			s.convergence.applied(s.clock().Sub(r.pendingSince))
		}
		r.measure = false
		r.pendingSince = time.Time{} // its queue entry is now stale
	}
}

// oldestPendingLocked returns when the longest-pending claim became pending,
// or the zero Time when none is pending. Stale entries are dropped from the
// front as they surface, and the queue is compacted once they outnumber the
// live ones, so the cost is constant per claim transition however the
// backlog drains. Callers must hold s.mu.
func (s *Store) oldestPendingLocked() time.Time {
	if s.pendingClaims == 0 {
		s.pendingQueue = s.pendingQueue[:0]
		return time.Time{}
	}
	if len(s.pendingQueue) > 2*s.pendingClaims+64 {
		live := s.pendingQueue[:0]
		for _, e := range s.pendingQueue {
			if e.live() {
				live = append(live, e)
			}
		}
		clear(s.pendingQueue[len(live):])
		s.pendingQueue = live
	}
	for len(s.pendingQueue) > 0 && !s.pendingQueue[0].live() {
		s.pendingQueue[0] = pendingEntry{}
		s.pendingQueue = s.pendingQueue[1:]
	}
	if len(s.pendingQueue) == 0 {
		return time.Time{}
	}
	return s.pendingQueue[0].since
}

// publishClaimsLocked publishes the claim counts and the oldest pending
// start. Callers must hold s.mu.
func (s *Store) publishClaimsLocked() {
	s.convergence.claims(s.desiredClaims, s.pendingClaims, s.oldestPendingLocked())
}

func boolDelta(was, is bool) int {
	switch {
	case is && !was:
		return 1
	case was && !is:
		return -1
	}
	return 0
}

// SetInputMetrics has the startup seed and the EndpointSlice reconciler
// report each slice's input state to m. Call it once, before either runs.
func (s *Store) SetInputMetrics(m *InputMetrics) {
	s.inputs.Store(m)
}

// inputMetrics returns what SetInputMetrics set.
func (s *Store) inputMetrics() *InputMetrics {
	return s.inputs.Load()
}

// SetDatapathMetrics has this Store report each sweep's datapath checks and
// reapply passes to m. Call it once, before the first Sweep.
func (s *Store) SetDatapathMetrics(m *DatapathMetrics) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.datapath = m
}

// SetDesired updates the desired state for the route identified by key, an
// EndpointSlice's namespace and name.
//
// A nil desired means the slice is gone or no longer selected, which starts, or
// leaves running, that route's teardown grace period rather than removing it
// immediately. A non-nil desired ensures the route's VRF and its own route
// exist immediately: no delay on the way up, only on the way down. A route
// reappearing before its grace period elapses, or a VPC gaining a new route
// before its VRF's does, cancels the pending teardown outright.
//
// A non-nil desired is recorded before it is applied, so a failed apply still
// leaves the route desired. Sweep retries it until it succeeds.
func (s *Store) SetDesired(ctx context.Context, key string, desired *DesiredRoute) (err error) {
	if s.metrics != nil {
		timer := prometheusTimer(s.metrics)
		defer func() { timer() }()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishClaimsLocked()

	if desired == nil {
		if r, ok := s.routes[key]; ok && r.absentSince.IsZero() {
			wasDesired, wasPending := r.claim()
			r.absentSince = time.Now()
			s.claimChangedLocked(r, wasDesired, wasPending)
		}
		return nil
	}

	// Read before the first write rather than after it: a reload landing
	// between the two then shows up on the next Sweep as a changed generation
	// instead of being mistaken for the one those writes went into.
	// A baseline, not a check: Sweep's own read reports a failure.
	if s.generation == "" {
		if gen, gerr := s.backend.DatapathGeneration(); gerr == nil {
			s.generation = gen
		}
	}

	var wasDesired, wasPending bool
	r, ok := s.routes[key]
	if ok {
		wasDesired, wasPending = r.claim()
	} else {
		r = &routeState{key: key}
		s.routes[key] = r
	}
	// A new key, a reactivated one, or a slice recreated under the same name
	// is a new slice to this sidecar: time it from now and log its install.
	// Any of those, or a changed route, is an update worth timing; a
	// reconcile that changes nothing is not, or it would drown the rest.
	fresh := !ok || !wasDesired || (desired.SliceUID != "" && desired.SliceUID != r.sliceUID)
	if fresh {
		r.firstObserved = s.clock()
		r.announce = true
	}
	if fresh || r.vpc != desired.VPC || r.prefix.String() != desired.Prefix.String() || !r.sid.Equal(desired.SID) {
		r.measure = true
	}
	r.vpc = desired.VPC
	r.prefix = desired.Prefix
	r.sid = desired.SID
	r.sliceCreated = desired.SliceCreated
	r.sliceUID = desired.SliceUID
	r.absentSince = time.Time{} // (re)activated -- cancel any pending teardown
	r.pending = true
	s.claimChangedLocked(r, wasDesired, wasPending)
	return s.applyLocked(r)
}

// applyLocked ensures r's VRF and r itself exist on the host, clearing
// r.pending once both do. Callers must hold s.mu.
func (s *Store) applyLocked(r *routeState) error {
	v, ok := s.vrfs[r.vpc]
	if !ok {
		v = &vrfState{}
		s.vrfs[r.vpc] = v
	}
	v.absentSince = time.Time{} // this VPC has a live pod again

	if !v.installed {
		tableID, verr := s.backend.EnsureVRF(r.vpc)
		s.convergence.operation(OpEnsureVRF, verr)
		if verr != nil {
			s.countError("ensure_vrf")
			return fmt.Errorf("ensure VRF for vpc %s: %w", r.vpc, verr)
		}
		v.installed = true
		v.tableID = tableID
		s.vrfActiveDelta(1)
	}

	rerr := s.backend.EnsureRoute(r.prefix, r.sid, v.tableID)
	s.convergence.operation(OpEnsureRoute, rerr)
	if rerr != nil {
		s.countError("ensure_route")
		return fmt.Errorf("ensure route for %s: %w", r.prefix, rerr)
	}

	wasDesired, wasPending := r.claim()
	r.pending = false
	s.claimChangedLocked(r, wasDesired, wasPending)
	if !r.installed {
		r.installed = true
		s.routeActiveDelta(1)
	}
	if r.announce {
		r.announce = false
		logFirstInstall(r, s.clock())
	}
	return nil
}

// logFirstInstall logs, at debug level, that r's route was applied for the
// first time for its current EndpointSlice at now, with when that slice was
// created and when this sidecar first observed it. The two delays split a
// slow install between projection plus the watch (sinceCreated minus
// sinceObserved) and this sidecar's own apply (sinceObserved).
func logFirstInstall(r *routeState, now time.Time) {
	attrs := []any{
		"endpointslice", r.key, "vpc", r.vpc, "prefix", r.prefix.String(),
		"observed", r.firstObserved, "installed", now, "sinceObserved", now.Sub(r.firstObserved),
	}
	if !r.sliceCreated.IsZero() {
		attrs = append(attrs, "sliceCreated", r.sliceCreated, "sinceCreated", now.Sub(r.sliceCreated))
	}
	slog.Debug("ingresssidecar: applied route for new EndpointSlice", attrs...)
}

// retryPendingLocked applies every desired route an earlier SetDesired failed
// to apply. Without it, a route that failed because the datapath was not
// loaded yet waits on the reconciler's own backoff, which grows to minutes.
// Callers must hold s.mu.
func (s *Store) retryPendingLocked() {
	for key, r := range s.routes {
		if !r.pending || !r.absentSince.IsZero() {
			continue
		}
		if err := s.applyLocked(r); err != nil {
			slog.Debug("ingresssidecar: retry pending route", "key", key, "vpc", r.vpc, "error", err)
		}
	}
}

// Sweep advances every pending teardown whose grace period has elapsed as of
// now, removing kernel state and forgetting it.
//
// Routes are processed first. A VPC's grace period only starts once Sweep
// observes no remaining route referencing it, installed or still within its own
// grace, so the two timers can never overlap and a VPC is never torn down while
// one of its routes might still come back.
//
// Sweep first reapplies every live VRF and route if the shared eBPF datapath
// has been reloaded since they were written; see checkDatapathLocked. It then
// retries every desired route an earlier SetDesired failed to apply.
//
// Call this periodically, never reactively: VRF teardown is an aggregate
// condition over many routes, not one watched object's transition.
func (s *Store) Sweep(ctx context.Context, now time.Time) {
	s.sweepLocked(now)
}

// sweepLocked is Sweep's work under s.mu.
func (s *Store) sweepLocked(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.checkDatapathLocked()
	s.retryPendingLocked()
	defer s.publishClaimsLocked()
	s.checkNodeSourceLocked(now)

	pendingRoutes, pendingVRFs := 0, 0
	overdueRoutes, overdueVRFs := 0, 0

	liveVPCs := make(map[string]struct{}, len(s.vrfs))
	for key, r := range s.routes {
		if r.absentSince.IsZero() {
			liveVPCs[r.vpc] = struct{}{}
			continue
		}
		if now.Sub(r.absentSince) < s.grace {
			liveVPCs[r.vpc] = struct{}{} // still in its own grace -- keeps the VPC live too
			pendingRoutes++
			continue
		}
		if r.installed && s.prefixClaimedElsewhereLocked(key, r, now) {
			// One backend address reaches this sidecar through more than one
			// EndpointSlice, sharing a single kernel route. Removing it while
			// another slice is live blackholes a healthy backend.
			s.routeActiveDelta(-1)
			delete(s.routes, key)
			continue
		}
		if r.installed {
			v, ok := s.vrfs[r.vpc]
			if !ok {
				slog.Error("ingresssidecar: sweep found route with no tracked VRF", "key", key, "vpc", r.vpc)
			} else if err := s.removeRouteLocked(r, v.tableID); err != nil {
				s.countError("remove_route")
				slog.Error("ingresssidecar: remove route", "key", key, "vpc", r.vpc, "error", err)
				liveVPCs[r.vpc] = struct{}{} // keep the VPC alive; retry next sweep
				pendingRoutes++
				overdueRoutes++
				continue
			}
			s.routeActiveDelta(-1)
		}
		delete(s.routes, key)
	}

	for vpc, v := range s.vrfs {
		if _, live := liveVPCs[vpc]; live {
			v.absentSince = time.Time{}
			continue
		}
		if v.absentSince.IsZero() {
			v.absentSince = now
			pendingVRFs++
			continue
		}
		if now.Sub(v.absentSince) < s.grace {
			pendingVRFs++
			continue
		}
		if v.installed {
			err := s.backend.RemoveVRF(vpc)
			s.convergence.operation(OpRemoveVRF, err)
			if err != nil {
				s.countError("remove_vrf")
				slog.Error("ingresssidecar: remove VRF", "vpc", vpc, "error", err)
				pendingVRFs++
				overdueVRFs++
				continue
			}
			s.vrfActiveDelta(-1)
		}
		delete(s.vrfs, vpc)
	}

	if s.metrics != nil {
		s.metrics.RoutePending.Set(float64(pendingRoutes))
		s.metrics.VRFPending.Set(float64(pendingVRFs))
	}
	s.convergence.overdueTeardown(overdueRoutes, overdueVRFs)
}

// removeRouteLocked removes r's kernel state from tableID, recording the
// operation. Callers must hold s.mu.
func (s *Store) removeRouteLocked(r *routeState, tableID uint32) error {
	err := s.backend.RemoveRoute(r.prefix, tableID)
	s.convergence.operation(OpRemoveRoute, err)
	return err
}

// Inventory seeds Store with every managed VRF device, and its installed
// routes, already present on the host at process start.
//
// Call it after every EndpointSlice existing at boot has been through
// SetDesired, and before the first Sweep. Anything already known by then is
// left alone, its claim having been made by that seeding. A call that fails
// can be repeated, after Sweeps have run: what it seeded before failing is
// then known, and left alone the same way.
//
// Anything Inventory itself has to seed is by construction missing that claim:
// either genuinely orphaned while this sidecar was down, or belonging to a slice
// that is gone or unready for some other reason. Such state is seeded with an
// ordinary grace period starting now, rather than torn down on sight, which
// gives a slightly late update a chance to reclaim it, and rather than kept
// alive forever.
func (s *Store) Inventory(ctx context.Context, now time.Time) error {
	infos, err := s.backend.ListVRFs()
	if err != nil {
		return fmt.Errorf("list existing VRFs: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, info := range infos {
		v, ok := s.vrfs[info.VPC]
		if !ok {
			v = &vrfState{tableID: info.TableID, installed: true, absentSince: now}
			s.vrfs[info.VPC] = v
			s.vrfActiveDelta(1)
		} else if !v.installed {
			// A failed SetDesired tracked this VPC without learning its
			// table ID. Use the host's, or its routes are listed from, and
			// later removed from, table 0.
			v.tableID = info.TableID
		}

		routes, err := s.backend.ListRoutes(v.tableID)
		if err != nil {
			return fmt.Errorf("list existing routes for vpc %s (table %d): %w", info.VPC, v.tableID, err)
		}
		for _, route := range routes {
			if s.routeKnownLocked(info.VPC, route.Prefix) {
				continue // a live EndpointSlice's reconcile already claimed this one
			}
			key := fmt.Sprintf("boot/%s/%s", info.VPC, route.Prefix.String())
			s.routes[key] = &routeState{
				vpc: info.VPC, prefix: route.Prefix, sid: route.SID,
				installed: true, absentSince: now,
			}
			s.routeActiveDelta(1)
		}
	}
	return nil
}

// PruneForeignDatapath removes the rows an earlier sidecar pod on this node left
// in the shared eBPF maps, keeping those of every VRF this one tracks.
//
// Call it once, after Inventory: by then every VRF in this pod's namespace is
// tracked, so a row it does not account for belongs to a pod that is gone. It
// holds the store's lock throughout, so a VRF SetDesired creates concurrently
// is either already tracked or registers its rows after the prune.
//
// It returns how many rows it removed, which a failure part way through can
// leave above zero.
func (s *Store) PruneForeignDatapath() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	keep := make(map[uint32]struct{}, len(s.vrfs))
	for _, v := range s.vrfs {
		if v.tableID != 0 {
			keep[v.tableID] = struct{}{}
		}
	}
	removed, err := s.backend.PruneDatapath(keep)
	if removed > 0 {
		slog.Info("ingresssidecar: removed rows an earlier sidecar pod left in the shared eBPF maps",
			"removed", removed)
	}
	if err != nil {
		s.countError("prune_datapath")
		return removed, fmt.Errorf("prune an earlier sidecar pod's eBPF map rows: %w", err)
	}
	return removed, nil
}

// checkDatapathLocked reapplies every live VRF and route when the backend's
// DatapathGeneration has changed since they were written, when another writer
// has removed this sidecar's rows from the shared maps, or when an earlier
// reapply pass left something unapplied. Callers must hold s.mu.
//
// Rows go missing without a reload when a sidecar pod starting on the same
// node takes this live sidecar's rows for a deleted pod's (see
// PruneForeignDatapath).
// Reading them back each sweep bounds that mistake to one sweep interval.
//
// Nothing else would notice. The CNI control daemon reloads the shared eBPF
// datapath independently of this sidecar, recreating its maps empty on a
// schema change and re-pinning usid_egress on every load, while this sidecar
// writes kernel state only on an EndpointSlice change, and ensures a VRF's
// datapath only when first creating it. Without this, a route lost to a reload
// stays lost until this process restarts, and usid_egress's miss on it falls
// through to the VRF's default route, looping traffic back into the VRF.
//
// A failed generation read is not acted on: it means the datapath is not
// loaded at all, which nothing here can repair, and the next successful read
// after it is loaded again will differ and trigger the reapply. It is still
// reported, as an error rather than as a healthy check.
//
// A pass's reason is generation_changed whenever the generation moved, even
// when a retry was also due; rows_missing when this check found rows gone;
// otherwise retry.
//
// The registration rows are read only while the generation is unchanged and
// no retry is due. On every other sweep, and after a reapply rewrote them, a
// last ok becomes unknown rather than standing for rows nobody read back.
func (s *Store) checkDatapathLocked() {
	defer func() { s.datapath.reapplyPending(s.reapplyPending) }()
	gen, err := s.backend.DatapathGeneration()
	if err != nil {
		s.datapath.checked(CheckGeneration, CheckError)
		s.datapath.rowsNotChecked()
		slog.Debug("ingresssidecar: read eBPF datapath generation", "err", err)
		return
	}
	s.datapath.checked(CheckGeneration, CheckOK)
	reason := ReapplyRetry
	switch {
	case gen != s.generation:
		reason = ReapplyGenerationChanged
		s.datapath.rowsNotChecked()
	case s.reapplyPending:
		s.datapath.rowsNotChecked()
	default:
		if s.rowsPresentLocked() {
			return
		}
		slog.Warn("ingresssidecar: this sidecar's rows are missing from the shared eBPF maps, reapplying")
		s.reapplyPending = true
		reason = ReapplyRowsMissing
	}
	if s.generation == "" && !s.anyInstalledLocked() {
		s.generation = gen // nothing written yet, so nothing to reapply
		return
	}

	slog.Info("ingresssidecar: eBPF datapath changed, reapplying every VRF and route",
		"previous", s.generation, "current", gen, "retry", s.reapplyPending)
	if s.metrics != nil {
		s.metrics.Reapplies.Inc()
	}
	s.generation = gen
	ok := s.reapplyLocked()
	s.reapplyPending = !ok
	s.datapath.reapplied(reason, ok)
	s.datapath.rowsNotChecked() // rewritten, not read back yet
}

// rowsPresentLocked reports whether the shared eBPF maps still hold the rows of
// every VRF reapplyLocked would reapply. A failed read counts as present, for
// the same reason a failed generation read is not acted on, but is reported
// as an error. Callers must hold s.mu.
func (s *Store) rowsPresentLocked() bool {
	var tableIDs []uint32
	for _, v := range s.vrfs {
		if v.installed && v.absentSince.IsZero() && v.tableID != 0 {
			tableIDs = append(tableIDs, v.tableID)
		}
	}
	if len(tableIDs) == 0 {
		s.datapath.rowsNotChecked() // nothing to read back
		return true
	}
	present, err := s.backend.DatapathRowsPresent(tableIDs)
	switch {
	case err != nil:
		s.datapath.checked(CheckRegistrationRows, CheckError)
		slog.Debug("ingresssidecar: read back eBPF map rows", "err", err)
		return true
	case !present:
		s.datapath.checked(CheckRegistrationRows, CheckMissing)
	default:
		s.datapath.checked(CheckRegistrationRows, CheckOK)
	}
	return present
}

// reapplyLocked re-runs EnsureVRF for every installed VRF with a live route,
// then EnsureRoute for every installed route still desired, reporting whether
// all of them succeeded. State within its teardown grace period is left alone:
// reinstalling it would only extend the life of something already on its way
// out. Callers must hold s.mu.
func (s *Store) reapplyLocked() bool {
	ok := true
	failedVPCs := make(map[string]struct{})
	for vpc, v := range s.vrfs {
		if !v.installed || !v.absentSince.IsZero() {
			continue
		}
		tableID, err := s.backend.EnsureVRF(vpc)
		s.convergence.operation(OpReapplyVRF, err)
		if err != nil {
			s.countError("reapply_vrf")
			slog.Error("ingresssidecar: reapply VRF", "vpc", vpc, "error", err)
			failedVPCs[vpc] = struct{}{}
			ok = false
			continue
		}
		if tableID != v.tableID {
			slog.Warn("ingresssidecar: VRF table ID changed on reapply", "vpc", vpc,
				"previous", v.tableID, "current", tableID)
			v.tableID = tableID
		}
	}

	for key, r := range s.routes {
		if !r.installed || !r.absentSince.IsZero() {
			continue
		}
		if _, failed := failedVPCs[r.vpc]; failed {
			continue // already counted against this pass; retried with its VRF
		}
		v, found := s.vrfs[r.vpc]
		if !found {
			slog.Error("ingresssidecar: reapply found route with no tracked VRF", "key", key, "vpc", r.vpc)
			continue
		}
		err := s.backend.EnsureRoute(r.prefix, r.sid, v.tableID)
		s.convergence.operation(OpReapplyRoute, err)
		if err != nil {
			s.countError("reapply_route")
			slog.Error("ingresssidecar: reapply route", "key", key, "vpc", r.vpc, "error", err)
			ok = false
		}
	}
	return ok
}

// anyInstalledLocked reports whether this Store has written any VRF to the
// backend. Callers must hold s.mu.
func (s *Store) anyInstalledLocked() bool {
	for _, v := range s.vrfs {
		if v.installed {
			return true
		}
	}
	return false
}

// prefixClaimedElsewhereLocked reports whether some other tracked route still
// needs the kernel state installed for r's VPC and prefix, either because it
// is desired or because its own grace period has not elapsed. Callers must
// hold s.mu.
func (s *Store) prefixClaimedElsewhereLocked(key string, r *routeState, now time.Time) bool {
	for otherKey, other := range s.routes {
		if otherKey == key || other.vpc != r.vpc || other.prefix.String() != r.prefix.String() {
			continue
		}
		if other.absentSince.IsZero() || now.Sub(other.absentSince) < s.grace {
			return true
		}
	}
	return false
}

// routeKnownLocked reports whether an already-tracked route shares vpc and
// prefix with the given kernel route, meaning a live EndpointSlice claims it
// and it is not orphaned. Callers must hold s.mu.
func (s *Store) routeKnownLocked(vpc string, prefix *net.IPNet) bool {
	for _, r := range s.routes {
		if r.vpc == vpc && r.prefix.String() == prefix.String() {
			return true
		}
	}
	return false
}

func (s *Store) countError(kind string) {
	if s.metrics != nil {
		s.metrics.ReconcileErrs.WithLabelValues(kind).Inc()
	}
}

// vrfActiveDelta and routeActiveDelta adjust the active-count gauges by delta,
// doing nothing when metrics were not configured.
func (s *Store) vrfActiveDelta(delta float64) {
	if s.metrics != nil {
		s.metrics.VRFActive.Add(delta)
	}
}

func (s *Store) routeActiveDelta(delta float64) {
	if s.metrics != nil {
		s.metrics.RouteActive.Add(delta)
	}
}

// prometheusTimer starts a wall-clock timer and returns a function that, on
// its own call, records the elapsed duration against m.ReconcileTime.
func prometheusTimer(m *Metrics) func() {
	start := time.Now()
	return func() { m.ReconcileTime.Observe(time.Since(start).Seconds()) }
}
