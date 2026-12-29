// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gobgp

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

const (
	// vrfRouteRetry bounds how long a failed VRF route waits for another
	// attempt when no main-table change was observed.
	vrfRouteRetry = 30 * time.Second
	// vrfRouteDebounce coalesces the burst of route changes an underlay
	// convergence produces into one retry pass.
	vrfRouteDebounce = time.Second
)

// Kernel-facing steps of the VRF route installer. Package vars so tests can
// drive it without root or a pinned egress_route_table.
var (
	vrfRouteAdd   = srv6.RouteEgressAddECMP
	vrfRouteDel   = srv6.RouteEgressDel
	vrfRoutePrune = srv6.PruneEgressECMPGroups
)

// labelRouter is the log attribute and metric label naming a BGPRouter by its
// namespace/name.
const labelRouter = "router"

// routeInstallFailing counts, per BGPRouter and kind of route, the routes whose
// best path is known but whose last install failed. kind is "vrf" for tenant
// routes in a VRF's egress_route_table and "plain" for routes with no route
// target. A value that stays above zero means part of a VPC, or an egress shard
// or VIP, is unreachable from this node.
var routeInstallFailing = metrics.NewGaugeVec(prometheus.GaugeOpts{
	Name: "galactic_router_route_install_failing",
	Help: "Routes whose best path is known but whose last install into the kernel or datapath failed.",
}, []string{labelRouter, "kind"})

// installFailingReporter returns a report func setting router's
// routeInstallFailing gauge for kind.
func installFailingReporter(router, kind string) func(int) {
	gauge := routeInstallFailing.WithLabelValues(router, kind)
	gauge.Set(0)
	return func(n int) { gauge.Set(float64(n)) }
}

// TenantRouteSink receives every tenant route the router installs or
// withdraws, by VPC. galactic-worker's route handoff implements it.
type TenantRouteSink interface {
	Upsert(vpc string, tableID uint32, prefix netip.Prefix, sid net.IP)
	Withdraw(vpc string, prefix netip.Prefix)
	// ForgetTable withdraws every route of vpc it holds in tableID, for a VRF
	// removed or moved to another table.
	ForgetTable(vpc string, tableID uint32)
}

// VPCFence runs mutate under vpc's write fence. It returns an error wrapping
// ownership.ErrWorkerOwned, and runs nothing, when a galactic-worker
// incarnation owns vpc's scope; Worker then writes the VPC's tenant routes
// from what the sink handed it.
type VPCFence func(vpc string, mutate func() error) error

// OwnershipFence returns the VPCFence of auth, the node's VPC write fence.
func OwnershipFence(auth *ownership.Authority) VPCFence {
	return func(vpc string, mutate func() error) error {
		return auth.ExclusiveIf(ownership.VPCScope(vpc), ownership.RefuseWorkerOwned, mutate)
	}
}

// vrfRouteKey names one tenant route: its prefix in one VRF's table.
type vrfRouteKey struct {
	tableID uint32
	prefix  netip.Prefix
}

// vrfRoutes installs this node's tenant VRF routes into egress_route_table and
// retries any whose install failed.
//
// An install fails while the SID's uplink or its neighbor is not yet usable,
// typically while the underlay converges after a restart. BGP never redelivers
// an unchanged best path, so a failed route is kept in pending and retried
// whenever the main table changes, and on a timer, until it installs or its
// path is withdrawn.
//
// A route several originators advertise is installed toward all of their SIDs,
// as an ECMP group in the datapath. One installed without every SID, because
// some did not resolve yet, stays pending until all of them do, but is not
// counted in routeInstallFailing, since it forwards over the SIDs that
// resolved. A route none of whose SIDs installed is counted. A route with
// several SIDs is also reinstalled on every retry pass, so its paths follow
// next-hop changes in the main table: galactic-cni's neighbor refresh leaves
// ECMP groups to this runtime.
//
// mu serializes every write this runtime makes to egress_route_table, so a
// retry can never reinstall a route the watcher has withdrawn meanwhile.
// A retry takes it per route rather than for the whole pass, since an
// unresolvable neighbor costs up to two seconds each and the watcher must not
// wait for all of them.
type vrfRoutes struct {
	mu sync.Mutex
	// pending maps each route whose last install failed, or left out a
	// gateway, to its gateways.
	pending map[vrfRouteKey][]net.IP
	// partial holds the keys of pending whose route is installed toward some
	// of its gateways. They are retried but not reported as failing, because
	// they forward.
	partial map[vrfRouteKey]struct{}
	// multi maps each route installed toward more than one gateway to its
	// gateways.
	multi map[vrfRouteKey][]net.IP
	// origins holds every live originator's gateway for each route.
	origins routeOrigins[vrfRouteKey]
	// pendingDel holds each route whose last removal failed.
	pendingDel map[vrfRouteKey]struct{}

	// vpcOf names the VPC whose VRF uses a table, or "" when it is unknown.
	// sink, when set, is handed every route installed or withdrawn. fence,
	// when set, guards every write; a write it refuses because Worker owns
	// the VPC is Worker's to make. Each is nil when the router runs without
	// Worker or the fence.
	vpcOf func(tableID uint32) string
	sink  TenantRouteSink
	fence VPCFence

	// report, when non-nil, is given the number of pending routes that are not
	// partial installs after every change.
	report func(int)

	// retry and debounce default to vrfRouteRetry and vrfRouteDebounce, and
	// are replaceable in tests.
	retry    time.Duration
	debounce time.Duration
}

func newVRFRoutes(report func(int)) *vrfRoutes {
	return &vrfRoutes{
		pending:    make(map[vrfRouteKey][]net.IP),
		partial:    make(map[vrfRouteKey]struct{}),
		multi:      make(map[vrfRouteKey][]net.IP),
		pendingDel: make(map[vrfRouteKey]struct{}),
		origins:    newRouteOrigins[vrfRouteKey](),
		report:     report,
		retry:      vrfRouteRetry,
		debounce:   vrfRouteDebounce,
	}
}

// install records origin's path toward gw for key and writes key's route
// toward every live originator's gateway, recording it for retry on failure.
func (v *vrfRoutes) install(key vrfRouteKey, origin string, gw net.IP) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.installLocked(key, v.origins.add(key, origin, gw, defaultRank))
}

// withdraw drops origin's path for key. While another originator still
// advertises key, its route keeps the remaining originators' gateways;
// otherwise retrying stops and the route is removed. A removal that fails is
// retried with the pending installs.
func (v *vrfRoutes) withdraw(key vrfRouteKey, origin string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if gws, changed, remaining := v.origins.remove(key, origin); remaining {
		if changed {
			v.installLocked(key, gws)
		}
		return nil
	}
	delete(v.multi, key)
	if _, ok := v.pending[key]; ok {
		failing := v.failingLocked()
		delete(v.pending, key)
		delete(v.partial, key)
		if v.failingLocked() != failing {
			v.reportLocked()
		}
	}
	vpc := v.vpc(key.tableID)
	if v.sink != nil && vpc != "" {
		v.sink.Withdraw(vpc, key.prefix)
	}
	err := v.write(vpc, func() error { return vrfRouteDel(prefixToIPNet(key.prefix), key.tableID) })
	if err != nil {
		v.pendingDel[key] = struct{}{}
		return err
	}
	delete(v.pendingDel, key)
	return nil
}

// vpc returns the VPC of tableID, or "".
func (v *vrfRoutes) vpc(tableID uint32) string {
	if v.vpcOf == nil {
		return ""
	}
	return v.vpcOf(tableID)
}

// write runs mutate under vpc's fence. A write the fence refuses because
// Worker owns the VPC succeeds without running, since Worker writes it from
// what the sink was handed.
func (v *vrfRoutes) write(vpc string, mutate func() error) error {
	if v.fence == nil || vpc == "" {
		return mutate()
	}
	err := v.fence(vpc, mutate)
	if errors.Is(err, ownership.ErrWorkerOwned) {
		slog.Debug("vrfRoutes: galactic-worker owns the VPC; leaving the route to it", "vpc", vpc)
		return nil
	}
	return err
}

// forgetTable stops retrying every route in tableID and forgets its
// originators, for a VRF of vpc being removed or moved, and withdraws the
// routes handed to the sink for it.
func (v *vrfRoutes) forgetTable(vpc string, tableID uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.origins.forget(func(key vrfRouteKey) bool { return key.tableID == tableID })
	if v.sink != nil && vpc != "" {
		v.sink.ForgetTable(vpc, tableID)
	}
	for key := range v.multi {
		if key.tableID == tableID {
			delete(v.multi, key)
		}
	}
	failing := v.failingLocked()
	for key := range v.pending {
		if key.tableID == tableID {
			delete(v.pending, key)
			delete(v.partial, key)
		}
	}
	for key := range v.pendingDel {
		if key.tableID == tableID {
			delete(v.pendingDel, key)
		}
	}
	if v.failingLocked() != failing {
		v.reportLocked()
	}
}

// installLocked logs the start and end of a failure rather than every attempt.
func (v *vrfRoutes) installLocked(key vrfRouteKey, gws []net.IP) {
	_, wasFailing := v.pending[key]
	failing := v.failingLocked()
	delete(v.pendingDel, key)
	vpc := v.vpc(key.tableID)
	if v.sink != nil && vpc != "" && len(gws) > 0 {
		// The Worker route contract carries one SID per route, so a
		// Worker-owned VPC gets the most recently advertised originator's.
		v.sink.Upsert(vpc, key.tableID, key.prefix, gws[0])
	}
	err := v.write(vpc, func() error {
		return vrfRouteAdd(prefixToIPNet(key.prefix), gws, key.tableID)
	})
	partial := errors.Is(err, egressroutemap.ErrECMPPathsUnresolved)
	if len(gws) > 1 && (err == nil || partial) {
		v.multi[key] = gws
	} else {
		delete(v.multi, key)
	}
	if err != nil {
		if !wasFailing {
			msg := "vrfRoutes: route install failed; retrying as the underlay changes"
			if partial {
				msg = "vrfRoutes: route installed without every gateway; retrying the rest as the underlay changes"
			}
			slog.Warn(msg, "prefix", key.prefix, "gateways", gws, "table", key.tableID, "err", err)
		}
		v.pending[key] = gws
		if partial {
			v.partial[key] = struct{}{}
		} else {
			delete(v.partial, key)
		}
		if v.failingLocked() != failing {
			v.reportLocked()
		}
		return
	}
	if wasFailing {
		delete(v.pending, key)
		delete(v.partial, key)
		if v.failingLocked() != failing {
			v.reportLocked()
		}
		slog.Info("vrfRoutes: route installed after earlier failures",
			"prefix", key.prefix, "gateways", gws, "table", key.tableID)
	}
}

// failingLocked counts the pending routes that forward nothing: every pending
// route except the partial installs.
func (v *vrfRoutes) failingLocked() int {
	return len(v.pending) - len(v.partial)
}

func (v *vrfRoutes) reportLocked() {
	if v.report != nil {
		v.report(v.failingLocked())
	}
}

// retryPending makes one attempt at every pending route, and reinstalls every
// route with more than one gateway so its paths' next hops stay current. A
// route withdrawn, installed or given new gateways since the snapshot was
// taken is left to whoever changed it.
func (v *vrfRoutes) retryPending() {
	v.mu.Lock()
	snapshot := maps.Clone(v.multi)
	maps.Copy(snapshot, v.pending)
	v.mu.Unlock()

	for key, gws := range snapshot {
		v.mu.Lock()
		current, ok := v.pending[key]
		if !ok {
			current, ok = v.multi[key]
		}
		if ok && sameGateways(current, gws) {
			v.installLocked(key, gws)
		}
		v.mu.Unlock()
	}

	v.mu.Lock()
	deletes := maps.Clone(v.pendingDel)
	v.mu.Unlock()
	for key := range deletes {
		v.mu.Lock()
		if _, ok := v.pendingDel[key]; ok {
			if err := v.write(v.vpc(key.tableID), func() error {
				return vrfRouteDel(prefixToIPNet(key.prefix), key.tableID)
			}); err == nil {
				delete(v.pendingDel, key)
			}
		}
		v.mu.Unlock()
	}
}

// prune deletes the ECMP groups no route names, such as one left behind when
// an earlier run exited between publishing a group and deleting the one it
// replaced. It holds mu, so none of this runtime's own writes is in flight.
func (v *vrfRoutes) prune() {
	v.mu.Lock()
	defer v.mu.Unlock()
	n, err := vrfRoutePrune()
	switch {
	case err != nil:
		slog.Warn("vrfRoutes: could not prune unused ECMP groups", "err", err)
	case n > 0:
		slog.Info("vrfRoutes: pruned unused ECMP groups", "count", n)
	}
}

// run retries pending routes until ctx is done.
func (v *vrfRoutes) run(ctx context.Context) {
	v.prune()
	ticker := time.NewTicker(v.retry)
	defer ticker.Stop()
	debounce := time.NewTimer(0)
	<-debounce.C
	defer debounce.Stop()

	changes := v.subscribe(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changes:
			if !ok {
				// The subscription died; the next tick restores it.
				changes = nil
				continue
			}
			debounce.Reset(v.debounce)
		case <-debounce.C:
			v.retryPending()
		case <-ticker.C:
			if changes == nil {
				changes = v.subscribe(ctx)
			}
			v.retryPending()
			// A group can also be orphaned by another writer replacing
			// its route, as galactic-edge does with a pass-through entry
			// when a prefix moves to this node.
			v.prune()
		}
	}
}

// subscribe starts watching the main table, returning nil if that fails so
// run falls back to its timer until the next attempt.
func (v *vrfRoutes) subscribe(ctx context.Context) <-chan struct{} {
	changes, err := watchMainRouteChanges(ctx)
	if err != nil {
		slog.Warn("vrfRoutes: cannot watch main-table route changes; retrying failed routes on a timer only",
			"interval", v.retry, "err", err)
		return nil
	}
	return changes
}
