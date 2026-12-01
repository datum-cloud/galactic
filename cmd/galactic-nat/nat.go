// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/safchain/ethtool"
	"go.miloapis.com/instrumentation/labels"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/controller"
	"go.datum.net/galactic/internal/plumbing/ebpf/natattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/natsrcfiltermap"
	"go.datum.net/galactic/internal/plumbing/ebpf/vlanegress"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/ebpf/xmitdrops"
	"go.datum.net/galactic/internal/plumbing/nicstats"
	"go.datum.net/galactic/internal/plumbing/sysctl"
	"go.datum.net/galactic/internal/plumbing/transport"
)

// natDatapathKeepAlive holds the loaded objects and the attached link for the
// life of this process, once the attach path succeeds.
//
// Nothing here is closed explicitly, but a value not stored somewhere reachable
// is as good as closed: the eBPF program, map, and link types all register a
// finalizer that closes the underlying descriptor once the garbage collector
// sees nothing pointing at them, with no error surfaced anywhere.
//
// Without this var, the programs and the link, the two things keeping this
// shard's XDP attachment live on the wire, would eventually be collected and
// silently detached while the shard's Ready condition still reported healthy.
var natDatapathKeepAlive struct {
	objs      *natprog.NatObjects
	set       *xdpattach.Set
	dispatch  *xdpdispatch.Dispatcher
	xmitDrops *xmitdrops.Counter
	// modeClaim holds this host's XDP attach mode for the shard until the
	// process exits.
	modeClaim *xdpmode.HostClaim
}

// xdpModeComponent names the shard in this host's XDP attach mode claims
// (xdpmode.Claim).
const xdpModeComponent = "galactic-nat"

// natDatapath is this node's attached egress translation datapath, as
// controller.EgressShardReconciler drives it (controller.EgressDatapath).
//
// Attachment starts at startup and needs no identity: until Program writes
// one, shard_config_table holds a row serving no family and the datapath claims
// no packet. watchUplinks keeps it current from then on, so uplinks and missing
// change under the reconciler's feet, hence the mutex.
type natDatapath struct {
	shardConfig *natmap.ShardConfigTable
	// echoResponder is process configuration written alongside every identity
	// Program writes, not part of the identity itself.
	echoResponder bool

	mu       sync.Mutex
	attached bool
	// uplinks is the most recently resolved uplink set, and configured the
	// ones whose forwarding sysctls have been applied.
	uplinks    []string
	configured map[string]bool
	// missing is the resolved uplinks the datapath does not cover, and
	// coverageUplinks the uplink set missing was computed against.
	missing         []string
	coverageUplinks []string
	// nat64 is whether the programmed identity serves NAT64, which an uplink
	// found later needs IPv4 forwarding for, as Program gives the rest.
	nat64 bool

	// resolveErrors counts watchUplinks' failed re-resolutions, which keep
	// the previous coverage. Nil counts nothing.
	resolveErrors prometheus.Counter

	// vlanEgress is nat.c's vlan_egress, which syncVLANEgress keeps in step
	// with the resolved uplinks. Nil skips it.
	vlanEgress *ebpf.Map

	// retire takes the datapath off every interface outside the resolved
	// uplinks once they are all covered (retireFor). Nil retires nothing.
	retire *uplinkRetirer
}

// Attached reports whether startup completed its load and attach pass. It is
// set once and never cleared; MissingUplinks is what reports a gap since.
func (d *natDatapath) Attached() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.attached
}

// MissingUplinks reports the resolved uplinks the datapath does not cover: not
// attached in direct mode, not reaching this shard's dispatcher slot in
// dispatch mode, not hooked by the edge gateway in chain mode.
func (d *natDatapath) MissingUplinks() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.missing)
}

// Uplinks reports the most recently resolved uplink set.
func (d *natDatapath) Uplinks() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.uplinks)
}

// Coverage reports the uplinks the latest coverage pass checked and the ones
// among them the datapath misses, read together so the two always agree.
func (d *natDatapath) Coverage() (uplinks, missing []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.coverageUplinks), slices.Clone(d.missing)
}

// setCoverage records missing as the uplinks the datapath misses among
// uplinks, reporting whether missing changed.
func (d *natDatapath) setCoverage(uplinks, missing []string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.coverageUplinks = slices.Clone(uplinks)
	if slices.Equal(d.missing, missing) {
		return false
	}
	d.missing = slices.Clone(missing)
	return true
}

// adoptUplinks records uplinks as the current set and applies the forwarding
// sysctls to every one not configured yet. It returns the uplinks safe to run
// the datapath on: one whose sysctls failed is left out, and retried on the
// next call, since the datapath's FIB lookup would refuse every packet on it.
func (d *natDatapath) adoptUplinks(uplinks []string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.uplinks = slices.Clone(uplinks)

	ready := make([]string, 0, len(uplinks))
	for _, iface := range uplinks {
		if !d.configured[iface] {
			if err := configureUplinkSysctls(iface, d.nat64); err != nil {
				slog.Error("Cannot configure forwarding on uplink; leaving it uncovered", "interface", iface, "err", err)
				continue
			}
			d.configured[iface] = true
		}
		ready = append(ready, iface)
	}
	return ready
}

// configureUplinkSysctls applies the forwarding sysctls the datapath's FIB
// lookup needs on iface: always IPv6, and IPv4 too once NAT64 is served.
func configureUplinkSysctls(iface string, nat64 bool) error {
	if err := sysctl.ConfigureFIBLookupUplinkSysctls(iface); err != nil {
		return fmt.Errorf("configure IPv6 forwarding on uplink interface %q: %w", iface, err)
	}
	if nat64 {
		if err := sysctl.ConfigureFIBLookupUplinkSysctlsIPv4(iface); err != nil {
			return fmt.Errorf("configure IPv4 forwarding on uplink interface %q: %w", iface, err)
		}
	}
	return nil
}

// Program writes identity into shard_config_table. A blind overwrite: see
// natmap.ShardConfigTable.Set.
func (d *natDatapath) Program(identity controller.EgressShardIdentity) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	// The IPv4 counterpart of the forwarding sysctls startup sets, needed for
	// the same reason on the one leg that leaves this datapath as IPv4: a
	// NAT64 forward packet resolves its next hop with an IPv4 FIB lookup,
	// which a kernel with IPv4 forwarding off refuses. The datapath counts
	// that refusal, but a shard whose every IPv4 flow dies at the last
	// instruction is a shard that does not work. Set only once a shard
	// actually serves NAT64, so a node that never does keeps IPv4
	// forwarding as it was.
	if identity.ShardAddressIPv4.IsValid() {
		for _, iface := range d.uplinks {
			if err := sysctl.ConfigureFIBLookupUplinkSysctlsIPv4(iface); err != nil {
				return fmt.Errorf("configure IPv4 forwarding on uplink interface %q: %w", iface, err)
			}
		}
		d.nat64 = true
	}

	cfg := natmap.ShardConfig{
		ShardSID:      identity.ShardSID,
		ShardPubAddr6: identity.ShardAddressIPv6,
		ShardPubAddr4: identity.ShardAddressIPv4,
		NAT64Prefix:   identity.NAT64Prefix,
		EchoResponder: d.echoResponder,

		TranslateWellKnownPrefix: identity.TranslateWellKnownPrefix,
	}
	if current, ok, err := d.shardConfig.Get(); err == nil && ok && current == cfg {
		return nil
	}
	if err := d.shardConfig.Set(cfg); err != nil {
		return err
	}
	slog.Info("Egress translation datapath programmed",
		"shardSID", identity.ShardSID,
		"nat66", identity.ShardAddressIPv6.IsValid(),
		"nat64", identity.ShardAddressIPv4.IsValid(),
		"wellKnownPrefix", identity.TranslateWellKnownPrefix,
		"echoResponder", d.echoResponder,
	)
	return nil
}

// Clear removes the programmed identity, so the datapath claims no packet.
func (d *natDatapath) Clear() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, ok, err := d.shardConfig.Get(); err == nil && !ok {
		return nil
	}
	if err := d.shardConfig.Clear(); err != nil {
		return err
	}
	slog.Info("Egress translation datapath cleared; claiming no packets")
	return nil
}

// Programmed reads back the identity shard_config_table holds. A read failure
// reports no identity, which publishes as an empty status rather than as one
// the datapath might not be translating with.
func (d *natDatapath) Programmed() (controller.EgressShardIdentity, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	cfg, ok, err := d.shardConfig.Get()
	if err != nil || !ok {
		return controller.EgressShardIdentity{}, false
	}
	return controller.EgressShardIdentity{
		ShardSID:         cfg.ShardSID,
		ShardAddressIPv6: cfg.ShardPubAddr6,
		ShardAddressIPv4: cfg.ShardPubAddr4,
		NAT64Prefix:      cfg.NAT64Prefix,

		TranslateWellKnownPrefix: cfg.TranslateWellKnownPrefix,
	}, true
}

// setupNatDatapath loads and attaches the egress translation datapath to every
// one of this node's uplinks and registers this shard's metrics. It returns
// the datapath the reconciler programs from the node's EgressShard.
//
// Uplinks come from natattach.SelectUplinks: the override when one is
// configured, otherwise the same auto-detection the CNI's SRv6 datapath uses.
// Those logical uplinks are the shard's transport sides. Each must pass the
// transport contract (checkUplinkTransport) before anything is attached: one
// that breaks a rule, including one that does not exist, fails startup naming
// the interface and the rule. Only then is each bond expanded to its members
// (natattach.UplinkTargets), which are what the program attaches to.
// Every one is attached, not only the one this node's traffic uses today: a
// packet arriving on an uplink with no program reaches no translation at all
// and leaves untranslated and uncounted, so a multi-homed shard node that
// attached to one uplink would lose the shard role the moment routing moved.
// The startup attach is all-or-nothing -- natattach.Attach unwinds its own
// partial work -- so a shard that cannot claim every uplink it starts with
// fails to start rather than running with a hole in its coverage.
//
// Startup is only the first pass. Auto-detection reads routes, so a shard that
// starts before BGP converges resolves some of its uplinks or none. With none
// it waits for the first (waitForUplinks); with some, watchUplinks attaches
// the rest as routing reveals them. onCoverage is called whenever the set of
// uplinks the datapath misses changes, which MissingUplinks then reports.
//
// In dispatch mode (config.NATXDPAttachDispatch) the program is not attached
// either. It fills this shard's slot in the node's shared XDP dispatcher, whose
// pinned root holds every uplink, and the slot's lease is renewed for the life
// of the process. The root and the slot outlive the process, so a restart
// never detaches a selected uplink; the next process swaps its program into
// the slot, and takes its role, and the root where no datapath uses it any
// more, off every interface it no longer selects.
// Nothing here is all-or-nothing: an uplink the dispatcher cannot hold yet is
// reported missing and retried.
//
// In direct mode, an idle dispatcher on the resolved uplinks is released
// first (releaseIdleDispatcher).
//
// The loaded objects and the attachment set are stashed in
// natDatapathKeepAlive rather than closed here: they, and the attachment
// itself, must survive for the life of this process.
func setupNatDatapath(ctx context.Context, cfg *config.NATConfig,
	onCoverage func()) (*natDatapath, error) {
	logical, uplinks, err := waitForUplinks(ctx, cfg.UplinkInterfaces)
	if err != nil {
		return nil, err
	}

	// One attach mode for every XDP attachment on the host, shared with the
	// edge gateway's (xdpmode). An uplink that does not exist, or a NIC whose
	// driver cannot be read, fails startup rather than settling the mode
	// without it, and so does the edge gateway on this host attaching in the
	// other mode.
	modeDecision, err := xdpmode.Select(cfg.XDPModeSetting, uplinks...)
	if err != nil {
		return nil, fmt.Errorf("select the XDP attach mode for this host: %w", err)
	}
	modeDecision.Log()
	claim, err := xdpmode.Claim(ctx, xdpmode.ClaimDir, xdpModeComponent, modeDecision)
	if err != nil {
		return nil, fmt.Errorf("claim the XDP attach mode for this host: %w", err)
	}
	natDatapathKeepAlive.modeClaim = claim
	mode := modeDecision.Mode

	// Required for the FIB lookup in both the forward and return paths to
	// succeed on the interface the program actually runs on. The lookup uses
	// the ingress interface, meaning whichever uplink the packet arrived on, so
	// this must be applied to every one of them rather than to a primary:
	// once an uplink is a bond, its slaves rather than the master are what the
	// kernel reports as ingress, and uplinks already holds the slaves.
	d := &natDatapath{configured: map[string]bool{}, echoResponder: cfg.EchoResponder}
	for _, iface := range uplinks {
		if err := configureUplinkSysctls(iface, false); err != nil {
			return nil, err
		}
		d.configured[iface] = true
	}
	d.uplinks = uplinks
	d.coverageUplinks = uplinks

	objs, err := natattach.Load(natattach.PinDir)
	if err != nil {
		return nil, fmt.Errorf("load egress translation eBPF datapath: %w", err)
	}

	if err := setupSourceFilter(cfg.SRv6SourceFilter, uplinks, natsrcfiltermap.NewKernelFilter(objs)); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("configure SRv6 source filter: %w", err)
	}

	// Before the attach, not after: the dispatcher tail-calls into these, and a
	// packet arriving at an empty slot passes through untranslated.
	if err := natattach.PopulateProgArray(objs); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("populate egress translation tail-call array: %w", err)
	}

	// shard_config_table is deliberately not written here. Its pinned row is
	// whatever this node's previous process programmed, so a restart keeps
	// translating established flows until the first reconcile re-derives it
	// from the EgressShard spec -- or clears it, if that shard is gone.
	d.shardConfig = natmap.NewShardConfigTable(natmap.KernelTable{Map: objs.ShardConfigTable})
	d.vlanEgress = objs.VlanEgress
	// waitForUplinks refused a broken rule already. One that appeared since
	// is kept in natTransport, which readiness reads (TransportInvalid).
	_, _ = d.syncVLANEgress(logical)

	var (
		set         *xdpattach.Set
		dispatchSet *xdpattach.DispatchSet
		dispatcher  *xdpdispatch.Dispatcher
		xdpLinks    []link.Link
	)
	switch cfg.XDPAttach {
	case config.NATXDPAttachDispatch:
		// The lease runs for the life of the process, so its done channel
		// is not needed here.
		lease := xdpdispatch.NewLeaseMetrics(metricsNamespace)
		if dispatcher, dispatchSet, _, err = joinDispatcher(ctx, xdpdispatch.PinDir, mode, objs.NatIngress,
			lease); err != nil {
			_ = objs.Close()
			return nil, err
		}
		d.missing = dispatchSet.Reconcile(ctx, uplinks)
	default:
		if err := releaseIdleDispatcher(ctx, xdpdispatch.PinDir, mode, uplinks); err != nil {
			_ = objs.Close()
			return nil, err
		}
		// In direct mode the shard uses the dispatcher nowhere, so its role
		// comes off every interface a dispatch-mode predecessor gave it to.
		if pending, err := xdpattach.ReleaseDispatcherRoles(ctx, xdpdispatch.PinDir, mode,
			xdpdispatch.RoleEgress); err != nil || len(pending) > 0 {
			slog.Warn("Cannot take the XDP dispatcher off every interface the egress shard left it on",
				"pending", pending, "err", err)
		}
		xdpLinks, err = natattach.Attach(objs.NatIngress, uplinks, mode)
		if err != nil {
			_ = objs.Close()
			return nil, fmt.Errorf("attach egress translation datapath to uplink interfaces %v: %w", uplinks, err)
		}
		if set, err = xdpattach.NewSet(objs.NatIngress, uplinks, xdpLinks, mode); err != nil {
			closeAll(xdpLinks)
			_ = objs.Close()
			return nil, err
		}
	}

	metrics.MustRegister(newNatCollector(objs))
	registerUplinkQueueStats(d)
	registerXmitDrops()
	d.resolveErrors = natattach.NewUplinkResolveErrors(metricsNamespace)

	natDatapathKeepAlive.objs = objs
	natDatapathKeepAlive.set = set
	natDatapathKeepAlive.dispatch = dispatcher

	slog.Info("Egress translation datapath attached",
		"interfaces", uplinks,
		"autoDetected", len(cfg.UplinkInterfaces) == 0,
		"xdpAttach", cfg.XDPAttach,
		"srv6SourceFilter", cfg.SRv6SourceFilter,
	)

	d.attached = true
	// The dispatcher's links outlive the process, so a role an earlier
	// process gave an interface this one does not select, such as a bond
	// member after the uplink moved to a VLAN netdevice, or an interface an
	// earlier auto-detection picked, comes off once every selected uplink is
	// covered: here, or on the first watchUplinks pass that covers them.
	d.retire = retireFor(ctx, cfg.UplinkInterfaces, set, dispatchSet)
	d.retire.afterCoverage(uplinks, d.missing)
	go d.watchUplinks(ctx, cfg.UplinkInterfaces, coverageFor(ctx, set, dispatchSet), onCoverage)
	return d, nil
}

// TransportInvalid reports the transport contract rule the shard's logical
// uplinks broke at their latest re-resolution, nil while they pass. Readiness
// is NOT_SERVING while it is non-nil (followCoverage).
func (d *natDatapath) TransportInvalid() *transport.ValidationError {
	return natTransport.Invalid()
}

// syncVLANEgress resolves the shard's logical uplinks through the transport
// contract, publishes them through natTransport, and fills nat.c's
// vlan_egress from them: every one that is a VLAN netdevice, a tagged uplink,
// gets a row naming its lower device and VLAN ID. A translated packet whose
// route leaves through it is then sent through the lower device with that tag
// pushed in XDP, since a native redirect to a VLAN netdevice transmits
// nothing. A nil vlan_egress map skips the map and only resolves and reports.
//
// uplinks are the logical uplinks (natattach.SelectUplinks), never the bond
// members the program attaches to: a member is not a side, and the contract
// reports the interface the shard was pointed at. The list can hold both
// sides, so each uplink is reported as unassigned. The first call logs each
// uplink's mode, VLAN ID, parent and members, later ones log and count what
// changed. A failure is logged and counted once while it persists.
//
// It returns the contract rule the uplinks broke, nil when none, and whether
// that changed since the previous call.
func (d *natDatapath) syncVLANEgress(uplinks []string) (*transport.ValidationError, bool) {
	set, ifindexes, err := resolveUplinkSides(uplinks)
	invalid, changed := natTransport.Record(set, err)
	if err != nil {
		slog.Warn("Cannot resolve every uplink for VLAN egress; routes through the ones left out are "+
			"redirected to the VLAN device as the FIB names it", "err", err)
	}
	if d.vlanEgress != nil {
		if err := vlanegress.Sync(d.vlanEgress, set, ifindexes); err != nil {
			slog.Warn("Cannot update the egress translation VLAN egress map", "err", err)
		}
	}
	return invalid, changed
}

// resolveUplinkSides resolves uplinks through the transport contract
// (vlanegress.Resolve). An uplink listed twice is refused as
// transport.RuleSidesOverlap: whichever side each entry was meant for, one
// netdevice cannot be two of them (contract section 1, rule 2). The first entry
// of a repeated name is still resolved, so its vlan_egress row stays.
func resolveUplinkSides(uplinks []string) (*transport.Set, []int, error) {
	var (
		unique []string
		errs   []error
	)
	for _, name := range uplinks {
		if slices.Contains(unique, name) {
			errs = append(errs, &transport.ValidationError{
				Side: transport.SideUnassigned, Interface: name, Rule: transport.RuleSidesOverlap,
				Detail: "listed more than once in the uplink interfaces",
			})
			continue
		}
		unique = append(unique, name)
	}
	set, ifindexes, err := vlanegress.ResolveWith(transportLinks,
		vlanegress.Side{Side: transport.SideUnassigned, Names: unique})
	return set, ifindexes, errors.Join(append(errs, err)...)
}

// checkUplinkTransport resolves and reports the logical uplinks, before
// anything is attached, and returns the contract rule they break, nil when
// none. A netlink failure that is not a contract rule is reported and returns
// nil: the attach path meets it again and fails on its own.
func checkUplinkTransport(uplinks []string) *transport.ValidationError {
	set, _, err := resolveUplinkSides(uplinks)
	invalid, _ := natTransport.Record(set, err)
	return invalid
}

// natTransport publishes the shard's derived uplink transport state.
var natTransport = transport.NewTracker("galactic-nat")

// transportLinks is the netlink view the uplinks are resolved through; tests
// substitute a fake.
var transportLinks = transport.Netlink

// registerUplinkQueueStats exports the per-queue receive counters of every
// uplink d currently resolves. A single stalled NIC receive queue drops packets
// before the datapath sees them, so drops_total stays flat through it (#673);
// these counters are what show it. Failing to set them up costs only those
// counters, so it is logged rather than failing the shard.
func registerUplinkQueueStats(d *natDatapath) {
	et, err := ethtool.NewEthtool()
	if err != nil {
		slog.Warn("Cannot open ethtool; uplink receive queue metrics are disabled", "err", err)
		return
	}
	metrics.MustRegister(nicstats.NewCollector(metricsNamespace, et, d.Uplinks))
}

// registerXmitDrops counts the XDP redirects the kernel drops after the
// shard's program returned XDP_REDIRECT: a translated packet redirected to an
// uplink, or a local pair's NAT end, that cannot take it. The program counts
// such a packet as translated and redirected, so these tracepoint counters
// are the only record of the loss. The shard runs without them, so a failure
// to attach is logged rather than failing it.
func registerXmitDrops() {
	c, err := xmitdrops.Attach()
	if err != nil {
		slog.Warn("Cannot count the XDP redirects the kernel drops; "+
			metricsNamespace+"_redirect_xmit_drops_total will be absent", "err", err)
		return
	}
	metrics.MustRegister(xmitdrops.NewCollector(metricsNamespace, "egress translation shard", c))
	natDatapathKeepAlive.xmitDrops = c
}

// joinDispatcher opens the node's XDP dispatcher, fills this shard's slot with
// program, and starts renewing the slot's lease for the life of ctx, recording
// each renewal in lease, which may be nil. It
// returns the set that keeps the dispatcher on the uplinks, and a channel
// closed once the lease loop has stopped, which a caller waits on before
// closing the dispatcher. mode is the host's XDP attach mode, which the
// dispatcher attaches in and migrates its links to.
func joinDispatcher(ctx context.Context, pinDir string, mode xdpmode.Mode, program *ebpf.Program,
	lease *xdpdispatch.LeaseMetrics,
) (
	*xdpdispatch.Dispatcher, *xdpattach.DispatchSet, <-chan struct{}, error,
) {
	dispatcher, err := xdpdispatch.Open(ctx, pinDir, mode)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open the node's XDP dispatcher: %w", err)
	}
	lock, err := dispatcher.Lock(ctx)
	if err != nil {
		_ = dispatcher.Close()
		return nil, nil, nil, err
	}
	err = lock.Fill(xdpdispatch.SlotNAT, program)
	lock.Unlock()
	if err != nil {
		_ = dispatcher.Close()
		return nil, nil, nil, fmt.Errorf("install egress translation datapath in the XDP dispatcher: %w", err)
	}
	set, err := xdpattach.NewDispatchSet(dispatcher, xdpdispatch.SlotNAT, xdpdispatch.RoleEgress, program)
	if err != nil {
		_ = dispatcher.Close()
		return nil, nil, nil, err
	}

	// A lapsed lease shows as missing uplinks within one coverage resync,
	// since every Reconcile reads the lease back.
	leaseDone := make(chan struct{})
	go func() {
		defer close(leaseDone)
		dispatcher.Lease(ctx, xdpdispatch.SlotNAT, lease.Observe(xdpdispatch.SlotNAT, func(err error) {
			slog.Error("Cannot renew the egress translation slot's lease in the XDP dispatcher; "+
				"the dispatcher skips the slot once it lapses", "err", err)
		}))
	}()
	slog.Info("Egress translation datapath installed in the XDP dispatcher", "pinDir", pinDir, "mode", mode.String())
	return dispatcher, set, leaseDone, nil
}

// releaseIdleDispatcher detaches an idle XDP dispatcher from uplinks before a
// direct attach (xdpattach.ReleaseIdleDispatcher), refusing while another
// datapath's slot is live there.
func releaseIdleDispatcher(ctx context.Context, pinDir string, mode xdpmode.Mode, uplinks []string) error {
	if err := xdpattach.ReleaseIdleDispatcher(ctx, pinDir, mode, uplinks, xdpdispatch.SlotNAT); err != nil {
		return fmt.Errorf("%w; set %s=%s", err, config.EnvNATXDPAttach, config.NATXDPAttachDispatch)
	}
	return nil
}

// coverageFor returns how watchUplinks brings the ready uplinks under the
// datapath and reads back which it covers: through set in direct mode, and
// dispatchSet in dispatch mode.
func coverageFor(ctx context.Context, set *xdpattach.Set, dispatchSet *xdpattach.DispatchSet) func([]string) []string {
	if set != nil {
		return func(ready []string) []string {
			set.Reconcile(ready)
			return set.Attached()
		}
	}
	return func(ready []string) []string {
		return uncovered(ready, dispatchSet.Reconcile(ctx, ready))
	}
}

// uplinkRetirer takes the datapath off the interfaces it no longer selects,
// only on a pass that covers every selected uplink, so an old hook never comes
// off while the new selection still lacks one.
type uplinkRetirer struct {
	retire func(uplinks []string)
	// always retires on every covered pass. Otherwise only the first covered
	// pass retires, which clears what an earlier process left behind.
	always bool
	done   bool
}

// afterCoverage retires against uplinks when missing is empty and r is due.
// Calls are serialized: startup makes the first, watchUplinks' goroutine the
// rest.
func (r *uplinkRetirer) afterCoverage(uplinks, missing []string) {
	if r == nil || len(missing) > 0 || (r.done && !r.always) {
		return
	}
	r.retire(uplinks)
	r.done = true
}

// retireFor returns how the datapath is taken off interfaces it no longer
// selects: through set in direct mode, and dispatchSet in dispatch mode.
//
// The first covered pass always retires. Later ones retire only with an
// explicit override. An auto-detected uplink set follows routes, and a route
// flap that briefly drops an uplink would bounce it twice, so while the
// process runs an auto-detected uplink keeps its hook until a restart selects
// without it.
func retireFor(ctx context.Context, override []string, set *xdpattach.Set,
	dispatchSet *xdpattach.DispatchSet,
) *uplinkRetirer {
	r := &uplinkRetirer{always: len(override) > 0}
	if set != nil {
		r.retire = func(uplinks []string) { set.Retire(uplinks) }
	} else {
		r.retire = func(uplinks []string) { dispatchSet.Retire(ctx, uplinks) }
	}
	return r
}

// uplinkRetryInterval is how often waitForUplinks resolves again while none
// resolve.
const uplinkRetryInterval = 2 * time.Second

// waitForUplinks selects this node's logical uplinks and expands them to the
// interfaces the program attaches to, waiting while auto-detection finds none:
// a shard that starts before its node has learned any fabric route is
// ordinary, and the startup probe bounds the wait. The logical uplinks are
// checked against the transport contract first (checkUplinkTransport), and a
// broken rule is returned at once, naming the interface and the rule. Any
// other failure, and every failure of an override, is returned at once too:
// retrying cannot fix a configuration error.
func waitForUplinks(ctx context.Context, override []string) (logical, targets []string, err error) {
	logged := false
	for {
		logical, err = natattach.SelectUplinks(override)
		if err == nil {
			if invalid := checkUplinkTransport(logical); invalid != nil {
				return nil, nil, fmt.Errorf("uplink interfaces break the transport contract: %w", invalid)
			}
			targets, err = natattach.UplinkTargets(logical)
		}
		if err == nil {
			return logical, targets, nil
		}
		if len(override) != 0 || !errors.Is(err, natattach.ErrNoUplinks) {
			return nil, nil, fmt.Errorf("resolve uplink interfaces: %w", err)
		}
		if !logged {
			slog.Info("Waiting for a fabric route to auto-detect an uplink from")
			logged = true
		}
		select {
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("waiting for an uplink to auto-detect: %w", ctx.Err())
		case <-time.After(uplinkRetryInterval):
		}
	}
}

// watchUplinks keeps the datapath on every uplink ResolveUplinks returns, for
// the life of ctx, re-resolving on every netlink link or route change. cover
// brings the ready uplinks under the datapath and returns the ones it covers
// (coverageFor). onCoverage is called whenever the missing uplinks change, or
// the logical uplinks start or stop breaking the transport contract
// (TransportInvalid). A broken rule keeps the current attachments.
func (d *natDatapath) watchUplinks(ctx context.Context, override []string, cover func([]string) []string,
	onCoverage func(),
) {
	xdpattach.OnNetlinkChange(ctx, func() {
		d.resyncUplinks(override, cover, onCoverage)
	})
}

// resyncUplinks is one watchUplinks pass.
func (d *natDatapath) resyncUplinks(override []string, cover func([]string) []string, onCoverage func()) {
	logical, err := natattach.SelectUplinks(override)
	if err == nil {
		invalid, changed := d.syncVLANEgress(logical)
		if changed {
			if invalid != nil {
				slog.Error("Egress translation uplinks break the transport contract; reporting not ready",
					"side", string(invalid.Side), "interface", invalid.Interface, labels.Reason, string(invalid.Rule))
			} else {
				slog.Info("Egress translation uplinks pass the transport contract again")
			}
			if onCoverage != nil {
				onCoverage()
			}
		}
		if invalid != nil {
			return
		}
	}
	var uplinks []string
	if err == nil {
		uplinks, err = natattach.UplinkTargets(logical)
	}
	if err != nil {
		slog.Warn("Re-resolve uplink interfaces failed; keeping current coverage", "err", err)
		if d.resolveErrors != nil {
			d.resolveErrors.Inc()
		}
		return
	}
	ready := d.adoptUplinks(uplinks)

	missing := uncovered(uplinks, cover(ready))
	d.retire.afterCoverage(uplinks, missing)

	if !d.setCoverage(uplinks, missing) {
		return
	}
	switch {
	case len(missing) == 0:
		slog.Info("Egress translation datapath covers every uplink", "uplinks", uplinks)
	default:
		slog.Warn("Egress translation datapath does not cover every uplink; traffic arriving on these "+
			"leaves untranslated", "missing", missing)
	}
	if onCoverage != nil {
		onCoverage()
	}
}

// uncovered returns every one of uplinks not in covered, in uplinks' order.
func uncovered(uplinks, covered []string) []string {
	var out []string
	for _, u := range uplinks {
		if !slices.Contains(covered, u) {
			out = append(out, u)
		}
	}
	return out
}

// closeAll best-effort closes every link, to unwind a partially set-up datapath
// when attaching succeeded but a later step failed.
func closeAll(links []link.Link) {
	for _, l := range links {
		_ = l.Close()
	}
}

// disabledDatapath is the datapath of a shard turned off by configuration
// (config.EnvNATDatapathEnabled). It holds nothing and translates nothing, and
// reports no missing uplinks, so the pod stays ready while the EgressShard
// reports the shard as disabled.
type disabledDatapath struct{}

func (disabledDatapath) Attached() bool           { return false }
func (disabledDatapath) MissingUplinks() []string { return nil }
func (disabledDatapath) Clear() error             { return nil }

func (disabledDatapath) Program(controller.EgressShardIdentity) error {
	return errors.New("the egress translation datapath is turned off")
}

func (disabledDatapath) Programmed() (controller.EgressShardIdentity, bool) {
	return controller.EgressShardIdentity{}, false
}

// turnOffDatapath turns this node's shard off; the shard then runs with
// disabledDatapath. A dispatch-mode
// predecessor left the shard's program in the XDP dispatcher with a live
// lease, so the slot is emptied here and the dispatcher passes the shard's
// traffic on at once rather than once the lease lapses. Every other slot, and
// the dispatcher itself, are left alone. A direct-mode predecessor's
// attachment ended with its process, so there is nothing to undo for it.
//
// A failure to empty the slot is logged, not returned: the shard is meant to
// be off, the lease lapses on its own within xdpdispatch.LeaseTTL, and a
// shard that crash-looped instead would keep its advertisement up no longer
// but would page for nothing.
func turnOffDatapath(ctx context.Context, pinDir string) {
	if err := xdpattach.ClearDispatcherSlots(ctx, pinDir, xdpdispatch.SlotNAT); err != nil {
		slog.Error("Cannot empty the egress translation slot in the XDP dispatcher; "+
			"it stops claiming packets once its lease lapses", "lease", xdpdispatch.LeaseTTL, "err", err)
	}
	slog.Info("Egress translation datapath is turned off; this shard attaches nothing and translates nothing",
		"env", config.EnvNATDatapathEnabled)
}
