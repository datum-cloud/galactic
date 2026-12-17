// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"github.com/cilium/ebpf/link"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/gateway"
	"go.datum.net/galactic/internal/plumbing/ebpf/edgeattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/edgemetrics"
	"go.datum.net/galactic/internal/plumbing/ebpf/edgeprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/ebpf/xmitdrops"
	"go.datum.net/galactic/internal/plumbing/sysctl"
)

// gatewayDatapathKeepAlive holds the loaded objects and every attached link for
// the life of this process, once the attach path succeeds.
//
// Nothing here is closed explicitly, but a value not stored somewhere reachable
// is exactly as good as closed: the eBPF program, map, and link types all
// register a finalizer that closes the underlying descriptor once the garbage
// collector sees nothing pointing at them, with no error surfaced anywhere.
//
// The datapath implementation keeps only the VIP table alive on its own, so
// without this var the program and the link, the two things actually keeping
// this node's XDP attachment live on the wire, would eventually be collected
// and silently detached. Every control-plane signal would still look normal:
// the pod healthy, rules applying, metrics populated, while ingress traffic for
// a registered rule is never intercepted at all and routes past the node
// ordinarily.
var gatewayDatapathKeepAlive struct {
	objs       *edgeprog.EdgedsrObjects
	publicSet  targetSet
	returnSet  targetSet
	dispatcher *xdpdispatch.Dispatcher
	xmitDrops  *xmitdrops.Counter
}

// setupGatewayDatapath loads and attaches the edge Maglev datapath to
// publicInterfaces and returns the Datapath this node's engine should use.
//
// publicInterfaces and srv6Address are both required: configuration validation
// rejects either being empty before this runs, since this binary exists only to
// run the gateway role.
//
// srv6Address is written into the encapsulation config as this node's plain
// SRv6-reachable source. It is never a translation source and is not what makes
// the return path work.
//
// See installGateway for the attachment itself.
func setupGatewayDatapath(
	ctx context.Context, publicInterfaces, internalInterfaces []string, srv6Address, attachMode string,
	ipv4 *ipv4Forwarding, coverage *datapathCoverage,
) (gateway.Datapath, error) {
	encapSrc, err := netip.ParseAddr(srv6Address)
	if err != nil {
		return nil, fmt.Errorf("parse gateway SRv6 address %q: %w", srv6Address, err)
	}
	var datapath *gateway.KernelDatapath
	err = installGateway(ctx, publicInterfaces, internalInterfaces, attachMode, ipv4, coverage,
		func(objs *edgeprog.EdgedsrObjects) (edgemetrics.VPCAttribution, error) {
			dp, err := gateway.NewKernelDatapath(objs, encapSrc)
			if err != nil {
				return nil, fmt.Errorf("construct kernel datapath: %w", err)
			}
			datapath = dp
			return dp, nil
		})
	if err != nil {
		return nil, err
	}
	return datapath, nil
}

// setupReturnPath loads the edge program and attaches only edge_return, to
// internalInterfaces, for a node whose datapath is turned off. The node
// load-balances nothing, but a backend node can still send VIP replies through
// it, and without edge_return the kernel drops every TCP one (see
// edgedsr.c's edge_return comment). In dispatch mode the gateway's
// load-balancing slot is emptied and only the return slot is filled and
// leased. See installGateway for the attachment itself.
func setupReturnPath(
	ctx context.Context, internalInterfaces []string, attachMode string, ipv4 *ipv4Forwarding,
	coverage *datapathCoverage,
) (*gateway.KernelReturnPath, error) {
	var returnPath *gateway.KernelReturnPath
	err := installGateway(ctx, nil, internalInterfaces, attachMode, ipv4, coverage,
		func(objs *edgeprog.EdgedsrObjects) (edgemetrics.VPCAttribution, error) {
			returnPath = gateway.NewKernelReturnPath(objs)
			return nil, nil
		})
	if err != nil {
		return nil, err
	}
	return returnPath, nil
}

// installGateway loads the edge program, attaches edge_lb to every one of
// publicInterfaces and edge_return to internalInterfaces, and calls build with
// the loaded objects. No publicInterfaces attaches edge_return alone. build's
// attribution labels the metrics collector registered on metricsReg, which
// reads the maps live at every scrape; nil leaves the vpc label empty. A
// failure in build undoes the attachment.
//
// A public interface is usually attached to directly, but one naming a Linux
// bonding master is expanded to that bond's slaves instead, native-mode XDP
// being unable to attach to a bonding master. Every sysctl and every attachment
// then targets the resolved set rather than the named interface.
//
// The loaded objects and both attachment sets are stashed in
// gatewayDatapathKeepAlive rather than closed here: they, and the attachment
// itself, must survive for the life of this process.
//
// The resolution is redone for the life of ctx (watchTargets), so a bond
// member enslaved or replaced after startup gets the datapath too. coverage
// records which resolved targets are still without it.
//
// internalInterfaces name this node's compute-facing links, if any. Each is
// resolved and attached the same way as publicInterfaces, but with the
// edge_return program: where the compute tier routes through this node, a
// backend's reply to a VIP crosses it as ordinary forwarded traffic, and
// connection tracking has no record of the forward half to judge it against
// (see edgedsr.c's edge_return comment). An empty list attaches nothing and
// leaves the packet path unchanged.
func installGateway(
	ctx context.Context, publicInterfaces, internalInterfaces []string, attachMode string,
	ipv4 *ipv4Forwarding, coverage *datapathCoverage,
	build func(*edgeprog.EdgedsrObjects) (edgemetrics.VPCAttribution, error),
) error {
	withLB := len(publicInterfaces) > 0
	var (
		targets   []string
		perPublic map[string][]string
	)
	if withLB {
		var errs map[string]error
		perPublic, errs = resolvePublicTargets(publicInterfaces, nil)
		for _, iface := range publicInterfaces {
			if err := errs[iface]; err != nil {
				return fmt.Errorf("resolve edge gateway public interface %q: %w", iface, err)
			}
		}
		targets = joinPublicTargets(publicInterfaces, perPublic)
	}

	returnTargets, err := resolveReturnTargets(internalInterfaces)
	if err != nil {
		return err
	}
	// edge_return forwards anything sourced from a VIP. On a public uplink an
	// external client could source a packet from a VIP and have it forwarded
	// unexamined, so an internal interface may never resolve to a public one.
	if overlap := publicReturnOverlap(targets, returnTargets); len(overlap) > 0 {
		return fmt.Errorf("edge gateway internal interfaces %v resolve to %v, which the public interfaces %v "+
			"also resolve to; the return program must never run on a public uplink", internalInterfaces,
			overlap, publicInterfaces)
	}

	// One attach mode for every XDP attachment on the host, the public and
	// internal targets alike (xdpmode). A target that does not exist, or a
	// NIC whose driver cannot be read, fails startup rather than settling the
	// mode without it.
	modeDecision, err := xdpmode.Select(append(slices.Clone(targets), returnTargets...)...)
	if err != nil {
		return fmt.Errorf("select the XDP attach mode for this host: %w", err)
	}
	mode := modeDecision.Mode
	slog.Info("Selected the XDP attach mode for this host", "mode", mode.String(), "reason", modeDecision.Reason)
	for _, skipped := range modeDecision.Skipped {
		slog.Warn("Left a NIC with no driver out of the XDP attach mode decision", "reason", skipped)
	}

	// Required for the FIB lookup in the datapath's header push to succeed
	// on the interface the program actually runs on. The lookup uses the
	// ingress interface, meaning whichever resolved target the packet
	// arrived on, so this must be applied to every one of them: once the
	// named interface is a bond, its slaves rather than the master are
	// what the kernel reports as ingress. A target left without forwarding
	// fails startup: the datapath would drop every packet arriving there
	// while the process reported healthy.
	for _, target := range targets {
		if err := sysctl.ConfigureFIBLookupUplinkSysctls(target); err != nil {
			return fmt.Errorf("configure IPv6 forwarding on public interface %q: %w", target, err)
		}
	}

	// edge_return calls the same FIB lookup, scoped to the interface the reply
	// arrived on, so every internal interface needs the same sysctls. Without
	// them the lookup returns BPF_FIB_LKUP_RET_NOT_FWDED for every reply and the
	// return path counts a drop per packet.
	for _, target := range returnTargets {
		if err := sysctl.ConfigureFIBLookupUplinkSysctls(target); err != nil {
			return fmt.Errorf("configure IPv6 forwarding on internal interface %q: %w", target, err)
		}
	}

	// IPv4 forwarding is not touched here: ipv4 turns it on when the
	// reconciler first loads an IPv4 VIP.
	ipv4.track(append(slices.Clone(targets), returnTargets...))

	var (
		objs                 *edgeprog.EdgedsrObjects
		publicSet, returnSet targetSet
		dispatcher           *xdpdispatch.Dispatcher
	)
	// abandon undoes a dispatcher join when a later setup step fails: the
	// leases stop and the slots are emptied, so a half-set-up gateway never
	// claims packets while the process exits.
	abandon := func() {}
	if attachMode == config.GatewayXDPAttachDispatch {
		leaseCtx, stopLeases := context.WithCancel(ctx)
		var leaseDone <-chan struct{}
		lease := xdpdispatch.NewLeaseMetrics(edgemetrics.Namespace)
		objs, dispatcher, publicSet, returnSet, leaseDone, err = joinDispatcher(leaseCtx, xdpdispatch.PinDir,
			edgeattach.PinDir, mode, withLB, len(returnTargets) > 0, lease)
		if err != nil {
			stopLeases()
			return err
		}
		abandon = func() {
			stopLeases()
			<-leaseDone
			if err := xdpattach.ClearDispatcherSlots(ctx, xdpdispatch.PinDir, xdpdispatch.SlotGatewayLB,
				xdpdispatch.SlotGatewayReturn); err != nil {
				slog.Warn("Cannot empty the edge gateway's dispatcher slots after a failed setup", "err", err)
			}
		}
	} else {
		objs, publicSet, returnSet, err = attachDirect(ctx, xdpdispatch.PinDir, edgeattach.PinDir, mode, targets,
			returnTargets)
	}
	if err != nil {
		return err
	}

	attribution, err := build(objs)
	if err != nil {
		abandon()
		return err
	}
	metrics.MustRegister(edgemetrics.NewCollectorFromObjects(objs, attribution))

	// A redirect the kernel fails after edge_lb or edge_return has returned
	// counts as forwarded in drops_total. These tracepoint counters are the
	// only record of it, but the datapath works without them, so a node that
	// cannot attach them still runs.
	if xmitDrops, err := xmitdrops.Attach(); err != nil {
		slog.Warn("Cannot count the XDP redirects the kernel drops; "+
			edgemetrics.Namespace+"_redirect_xmit_drops_total will be absent", "err", err)
	} else {
		metrics.MustRegister(xmitdrops.NewCollector(edgemetrics.Namespace, "gateway", xmitDrops))
		gatewayDatapathKeepAlive.xmitDrops = xmitDrops
	}

	gatewayDatapathKeepAlive.objs = objs
	gatewayDatapathKeepAlive.publicSet = publicSet
	gatewayDatapathKeepAlive.returnSet = returnSet
	gatewayDatapathKeepAlive.dispatcher = dispatcher

	for _, target := range append(slices.Clone(targets), returnTargets...) {
		coverage.configured[target] = true
	}
	var missing []string
	if publicSet != nil {
		missing = publicSet.reconcile(ctx, targets)
	}
	if returnSet != nil {
		missing = append(missing, returnSet.reconcile(ctx, returnTargets)...)
	}
	coverage.set(missing)
	go watchTargets(ctx, publicInterfaces, perPublic, internalInterfaces, publicSet, returnSet, coverage, ipv4)

	return nil
}

// targetSet keeps one of the gateway's programs on a set of interfaces and
// reports the ones it does not cover: xdpattach.Set in direct mode,
// xdpattach.DispatchSet in dispatch mode.
type targetSet interface {
	reconcile(ctx context.Context, targets []string) (missing []string)
}

type directSet struct{ *xdpattach.Set }

func (s directSet) reconcile(_ context.Context, targets []string) []string {
	s.Reconcile(targets)
	return uncovered(targets, s.Attached())
}

type dispatchSet struct{ *xdpattach.DispatchSet }

func (s dispatchSet) reconcile(ctx context.Context, targets []string) []string {
	return s.Reconcile(ctx, targets)
}

// attachDirect loads the programs with their own dispatcher maps and attaches
// them to the targets themselves, unpinned, after releasing an idle
// dispatcher from those targets. A dispatcher still serving the egress shard
// there is refused rather than taken: detaching it would cut egress.
// Attachment is all-or-nothing, as it has always been in this mode, and every
// attach is in mode. With no targets, edge_lb is attached nowhere and the
// returned public set is nil.
func attachDirect(ctx context.Context, dispatchDir, edgeDir string, mode xdpmode.Mode,
	targets, returnTargets []string,
) (
	*edgeprog.EdgedsrObjects, targetSet, targetSet, error,
) {
	if err := xdpattach.ReleaseIdleDispatcher(ctx, dispatchDir, mode, append(slices.Clone(targets), returnTargets...),
		xdpdispatch.SlotGatewayLB, xdpdispatch.SlotGatewayReturn); err != nil {
		return nil, nil, nil, fmt.Errorf("%w; set %s=%s", err, config.EnvGatewayXDPAttach,
			config.GatewayXDPAttachDispatch)
	}

	objs, err := edgeattach.Load(edgeDir, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load edge gateway eBPF datapath: %w", err)
	}

	var (
		xdpLinks  []link.Link
		publicSet targetSet
	)
	if len(targets) > 0 {
		xdpLinks, err = edgeattach.Attach(objs.EdgeLb, targets, mode)
		if err != nil {
			_ = objs.Close()
			return nil, nil, nil, fmt.Errorf("attach edge gateway datapath to public interfaces %v: %w", targets, err)
		}
		set, err := xdpattach.NewSet(objs.EdgeLb, targets, xdpLinks, mode)
		if err != nil {
			closeAll(xdpLinks)
			_ = objs.Close()
			return nil, nil, nil, err
		}
		publicSet = directSet{set}
	}
	if len(returnTargets) == 0 {
		return objs, publicSet, nil, nil
	}

	returnLinks, err := edgeattach.Attach(objs.EdgeReturn, returnTargets, mode)
	if err != nil {
		closeAll(xdpLinks)
		_ = objs.Close()
		return nil, nil, nil, fmt.Errorf("attach edge gateway return datapath to internal interfaces %v: %w",
			returnTargets, err)
	}
	returnSet, err := xdpattach.NewSet(objs.EdgeReturn, returnTargets, returnLinks, mode)
	if err != nil {
		closeAll(append(xdpLinks, returnLinks...))
		_ = objs.Close()
		return nil, nil, nil, err
	}
	return objs, publicSet, directSet{returnSet}, nil
}

// joinDispatcher opens the node's XDP dispatcher under dispatchDir, loads the
// programs against its maps, with their own maps pinned under edgeDir, fills
// the gateway's slots, and renews their leases for the life of ctx. The
// return slot is filled whether or not this node has internal interfaces:
// without the role on any interface it never runs. Without withLB the
// load-balancing slot is emptied instead, leased by nothing, and the returned
// public set is nil. Nothing is attached here; the returned sets put the
// dispatcher on the targets and read coverage back. The returned channel
// closes once every lease loop has stopped, which a caller waits on before
// closing the dispatcher. mode is the host's XDP attach mode, which the
// dispatcher attaches in and migrates its links to.
func joinDispatcher(ctx context.Context, dispatchDir, edgeDir string, mode xdpmode.Mode, withLB, withReturn bool,
	lease *xdpdispatch.LeaseMetrics,
) (
	*edgeprog.EdgedsrObjects, *xdpdispatch.Dispatcher, targetSet, targetSet, <-chan struct{}, error,
) {
	dispatcher, err := xdpdispatch.Open(ctx, dispatchDir, mode)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("open the node's XDP dispatcher: %w", err)
	}
	fail := func(err error) (*edgeprog.EdgedsrObjects, *xdpdispatch.Dispatcher, targetSet, targetSet,
		<-chan struct{}, error,
	) {
		_ = dispatcher.Close()
		return nil, nil, nil, nil, nil, err
	}

	objs, err := edgeattach.Load(edgeDir, dispatcher.Maps())
	if err != nil {
		return fail(fmt.Errorf("load edge gateway eBPF datapath: %w", err))
	}
	lock, err := dispatcher.Lock(ctx)
	if err != nil {
		_ = objs.Close()
		return fail(err)
	}
	slots := []xdpdispatch.Slot{xdpdispatch.SlotGatewayReturn}
	lbErr := lock.Clear(xdpdispatch.SlotGatewayLB)
	if withLB {
		slots = append(slots, xdpdispatch.SlotGatewayLB)
		lbErr = lock.Fill(xdpdispatch.SlotGatewayLB, objs.EdgeLb)
	}
	err = errors.Join(lbErr, lock.Fill(xdpdispatch.SlotGatewayReturn, objs.EdgeReturn))
	lock.Unlock()
	if err != nil {
		_ = objs.Close()
		return fail(fmt.Errorf("install edge gateway datapath in the XDP dispatcher: %w", err))
	}

	var public targetSet
	if withLB {
		ps, err := xdpattach.NewDispatchSet(dispatcher, xdpdispatch.SlotGatewayLB, xdpdispatch.RolePublicLB,
			objs.EdgeLb)
		if err != nil {
			_ = objs.Close()
			return fail(err)
		}
		public = dispatchSet{ps}
	}
	var ret targetSet
	if withReturn {
		rs, err := xdpattach.NewDispatchSet(dispatcher, xdpdispatch.SlotGatewayReturn,
			xdpdispatch.RoleInternalReturn, objs.EdgeReturn)
		if err != nil {
			_ = objs.Close()
			return fail(err)
		}
		ret = dispatchSet{rs}
	}

	// A lapsed lease shows as missing interfaces within one coverage resync,
	// since every Reconcile reads the lease back.
	var leases sync.WaitGroup
	for _, slot := range slots {
		leases.Go(func() {
			dispatcher.Lease(ctx, slot, lease.Observe(slot, func(err error) {
				slog.Error("Cannot renew an edge gateway slot's lease in the XDP dispatcher; "+
					"the dispatcher skips the slot once it lapses", "slot", slot, "err", err)
			}))
		})
	}
	leaseDone := make(chan struct{})
	go func() {
		leases.Wait()
		close(leaseDone)
	}()
	slog.Info("Edge gateway datapath installed in the XDP dispatcher", "pinDir", dispatchDir, "mode", mode.String())
	return objs, dispatcher, public, ret, leaseDone, nil
}

// publicReturnOverlap returns the return targets that are also public targets.
func publicReturnOverlap(targets, returnTargets []string) []string {
	var overlap []string
	for _, t := range returnTargets {
		if slices.Contains(targets, t) {
			overlap = append(overlap, t)
		}
	}
	return overlap
}

// turnOffDatapath turns this node's gateway load balancing off. A
// dispatch-mode predecessor left the gateway's programs in the XDP dispatcher
// with live leases, so slots are emptied here and the dispatcher passes their
// traffic on at once. Every other slot, and the dispatcher itself, are left
// alone. A failure is logged, not returned: the leases lapse on their own
// within xdpdispatch.LeaseTTL.
func turnOffDatapath(ctx context.Context, pinDir string, slots ...xdpdispatch.Slot) {
	if err := xdpattach.ClearDispatcherSlots(ctx, pinDir, slots...); err != nil {
		slog.Error("Cannot empty the edge gateway's slots in the XDP dispatcher; "+
			"they stop claiming packets once their leases lapse", "lease", xdpdispatch.LeaseTTL, "err", err)
	}
	slog.Info("Edge gateway datapath is turned off; this node load-balances nothing and advertises no VIP",
		"env", config.EnvGatewayDatapathEnabled, "slots", slots)
}

// datapathCoverage is which of the datapath's resolved targets it is not
// attached to, kept by watchTargets and read by the readiness reporter. Its
// onChange, when set, is called whenever that changes, from watchTargets'
// goroutine.
type datapathCoverage struct {
	onChange func()

	mu      sync.Mutex
	missing []string
	// configured is the targets whose forwarding sysctls have been applied.
	// Only watchTargets touches it once setup returns.
	configured map[string]bool
}

func newDatapathCoverage(onChange func()) *datapathCoverage {
	return &datapathCoverage{onChange: onChange, configured: map[string]bool{}}
}

// Missing reports the resolved targets the datapath is not attached to.
func (c *datapathCoverage) Missing() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.missing)
}

func (c *datapathCoverage) set(missing []string) {
	c.mu.Lock()
	changed := !slices.Equal(c.missing, missing)
	c.missing = slices.Clone(missing)
	c.mu.Unlock()
	if !changed {
		return
	}
	if len(missing) > 0 {
		slog.Warn("Edge gateway datapath is not attached to every resolved interface; traffic arriving on these "+
			"bypasses it", "missing", missing)
	} else {
		slog.Info("Edge gateway datapath is attached to every resolved interface")
	}
	if c.onChange != nil {
		c.onChange()
	}
}

// configure applies the forwarding sysctls the datapath's FIB lookup needs to
// every target not configured yet, returning the targets that have them. One
// that fails is left out, so the datapath is never attached where its lookup
// would refuse every packet, and retried on the next pass.
func (c *datapathCoverage) configure(targets []string) []string {
	ready := make([]string, 0, len(targets))
	for _, target := range targets {
		if !c.configured[target] {
			if err := sysctl.ConfigureFIBLookupUplinkSysctls(target); err != nil {
				slog.Error("Cannot configure forwarding on interface; leaving it without the datapath",
					"interface", target, "err", err)
				continue
			}
			c.configured[target] = true
		}
		ready = append(ready, target)
	}
	return ready
}

// watchTargets re-resolves the public and internal interfaces on every netlink
// link or route change, until ctx is done, and attaches each set's program to
// any resolved target it does not hold yet. A nil set is skipped. A
// resolution failure, such as a bond in the moment between losing a member and
// enslaving its replacement, keeps every attachment and skips that pass.
func watchTargets(ctx context.Context, publicInterfaces []string, perPublic map[string][]string,
	internalInterfaces []string, publicSet, returnSet targetSet, coverage *datapathCoverage, ipv4 *ipv4Forwarding,
) {
	xdpattach.OnNetlinkChange(ctx, func() {
		var (
			targets []string
			err     error
		)
		if publicSet != nil {
			// A public interface that cannot be resolved now keeps the
			// targets it last resolved to, so one uplink's trouble never
			// detaches edge_lb from another's.
			var errs map[string]error
			perPublic, errs = resolvePublicTargets(publicInterfaces, perPublic)
			for _, iface := range publicInterfaces {
				if err := errs[iface]; err != nil {
					slog.Warn("Re-resolve edge gateway public interface failed; keeping its current attachments",
						"interface", iface, "err", err)
				}
			}
			targets = joinPublicTargets(publicInterfaces, perPublic)
		}
		var returnTargets []string
		if returnSet != nil {
			if returnTargets, err = resolveReturnTargets(internalInterfaces); err != nil {
				slog.Warn("Re-resolve edge gateway internal interfaces failed; keeping current attachments",
					"err", err)
				return
			}
			if overlap := publicReturnOverlap(targets, returnTargets); len(overlap) > 0 {
				slog.Warn("Internal interfaces now resolve to public ones; keeping the return program off them",
					"interfaces", overlap)
				returnTargets = slices.DeleteFunc(returnTargets, func(t string) bool { return slices.Contains(overlap, t) })
			}
		}

		// A target whose forwarding sysctls failed is left out of the set and
		// counted missing; configure retries it on the next pass.
		var missing []string
		if publicSet != nil {
			ready := coverage.configure(targets)
			missing = append(publicSet.reconcile(ctx, ready), uncovered(targets, ready)...)
		}
		if returnSet != nil {
			ready := coverage.configure(returnTargets)
			missing = append(missing, returnSet.reconcile(ctx, ready)...)
			missing = append(missing, uncovered(returnTargets, ready)...)
		}
		coverage.set(dedupe(missing))
		ipv4.track(append(slices.Clone(targets), returnTargets...))
	})
}

// dedupe drops repeated names, keeping the first of each.
func dedupe(names []string) []string {
	var out []string
	for _, n := range names {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// uncovered returns every one of targets not in covered, in targets' order.
func uncovered(targets, covered []string) []string {
	var out []string
	for _, t := range targets {
		if !slices.Contains(covered, t) {
			out = append(out, t)
		}
	}
	return out
}

// resolvePublicTargets resolves each of publicInterfaces to the interfaces
// edge_lb attaches to (edgeattach.ResolveTargets), keyed by the public
// interface. One that fails to resolve keeps its entry in previous, if any, and
// its error is returned under its name; the others resolve regardless.
func resolvePublicTargets(publicInterfaces []string, previous map[string][]string) (
	map[string][]string, map[string]error,
) {
	resolved := make(map[string][]string, len(publicInterfaces))
	var errs map[string]error
	for _, iface := range publicInterfaces {
		targets, err := resolveTargetsFn(iface)
		if err != nil {
			if errs == nil {
				errs = make(map[string]error)
			}
			errs[iface] = err
			if prev, ok := previous[iface]; ok {
				resolved[iface] = prev
			}
			continue
		}
		resolved[iface] = targets
	}
	return resolved, errs
}

// joinPublicTargets lists every target in perPublic once, in the order of
// publicInterfaces and then of each one's targets.
func joinPublicTargets(publicInterfaces []string, perPublic map[string][]string) []string {
	var targets []string
	for _, iface := range publicInterfaces {
		for _, t := range perPublic[iface] {
			if !slices.Contains(targets, t) {
				targets = append(targets, t)
			}
		}
	}
	return targets
}

// resolveTargetsFn is edgeattach.ResolveTargets, a variable so tests can stand
// in for the netlink lookup.
var resolveTargetsFn = edgeattach.ResolveTargets

// resolveReturnTargets expands every configured internal interface the way the
// public interfaces are, a bonding master resolving to its slaves. The result
// is flattened across all of them, since there can legitimately be several: a
// compute node dual-homed to two edge nodes puts one internal link on each, and
// an edge node fronting several compute racks has one per rack.
func resolveReturnTargets(internalInterfaces []string) ([]string, error) {
	var targets []string
	for _, iface := range internalInterfaces {
		resolved, err := edgeattach.ResolveTargets(iface)
		if err != nil {
			return nil, fmt.Errorf("resolve edge gateway internal interface %q: %w", iface, err)
		}
		targets = append(targets, resolved...)
	}
	return targets, nil
}

// closeAll best-effort closes every link, to unwind a partially set-up datapath
// when attaching succeeded but a later step failed.
func closeAll(links []link.Link) {
	for _, l := range links {
		_ = l.Close()
	}
}

// ipv4Forwarding turns on the IPv4 forwarding sysctls the datapath's IPv4 FIB
// lookups need (an IPv4 reply edge_return forwards, and the Fragmentation
// Needed edge_lb sends an IPv4 client), on every resolved target and
// host-wide, but only once the reconciler is about to load an IPv4 VIP
// (enable). A node that serves no IPv4 VIP, with the switch on or off, keeps
// its IPv4 forwarding as it found it, so an upgrade alone does not change it.
//
// Once on, it stays on for the life of the process, including after the last
// IPv4 VIP goes: net.ipv4.ip_forward is host-wide, and turning it back off
// could cut another datapath on the node that depends on it. The kernel
// keeps the values across a restart of the process, though not of the node.
//
// A nil *ipv4Forwarding, for a node with IPv4 VIPs off, does nothing.
type ipv4Forwarding struct {
	mu         sync.Mutex
	on         bool
	targets    []string
	configured map[string]bool
}

func newIPv4Forwarding() *ipv4Forwarding {
	return &ipv4Forwarding{configured: map[string]bool{}}
}

// track records the datapath's currently resolved targets. Once forwarding is
// on, a target not configured yet, such as a bond member enslaved after
// startup, gets it now; a failure is logged and retried on the next call. A
// target no longer resolved is forgotten, so an interface deleted and
// created again under the same name, which starts with forwarding off, is
// written again once it returns.
func (f *ipv4Forwarding) track(targets []string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.targets = dedupe(targets)
	for target := range f.configured {
		if !slices.Contains(f.targets, target) {
			delete(f.configured, target)
		}
	}
	if !f.on {
		return
	}
	if err := f.applyLocked(); err != nil {
		slog.Error("Cannot turn on IPv4 forwarding on an edge gateway interface; IPv4 VIP replies through it "+
			"are dropped until it succeeds", "err", err)
	}
}

// enable turns IPv4 forwarding on for every tracked target. It is safe to
// call on every pass: a target already configured is not written again.
func (f *ipv4Forwarding) enable() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.on {
		slog.Info("Turning on IPv4 forwarding for this node's IPv4 VIPs", "interfaces", f.targets)
	}
	f.on = true
	return f.applyLocked()
}

func (f *ipv4Forwarding) applyLocked() error {
	for _, target := range f.targets {
		if f.configured[target] {
			continue
		}
		if err := sysctl.ConfigureFIBLookupUplinkSysctlsIPv4(target); err != nil {
			return fmt.Errorf("configure IPv4 forwarding on interface %q: %w", target, err)
		}
		f.configured[target] = true
	}
	return nil
}
