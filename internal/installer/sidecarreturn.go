// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/cni/vpcfence"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/ifindexvrfmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/metrics"
	"go.datum.net/galactic/internal/plumbing/ebpf/tpmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/plumbing/nldump"
	"go.datum.net/galactic/internal/plumbing/vrf"
)

// The ingress sidecar's return path, host side.
//
// internal/ingresssidecar gives an Envoy pod one Linux VRF per tenant VPC
// inside its own netns, and advertises a per-VPC gateway address into EVPN so a
// backend's reply has an SRv6 route to follow. A remote node encapsulates that
// reply toward this node's SID for the advertised Argument.
//
// The receiving half cannot live in the sidecar. usid_ingress runs in the host
// netns, while the sidecar's VRFs, routing tables, and veth pairs are in the
// pod's, and a container there cannot install host-netns routes. The sidecar
// also registers only what usid_egress reads, under a synthetic Block
// usid_ingress never matches.
//
// This side reads annotations rather than going to look, for the mirror-image
// reason. Pointing a reply at the right pod needs that pod's host-side veth and
// MAC, and reading those from here would require entering its namespace. The
// sidecar already sees both values directly and publishes them on the
// advertisement it writes, so the node agent does not cross that namespace
// boundary even though its datapath lifecycle needs CAP_SYS_ADMIN.
//
// Per advertised gateway address, a decapsulated reply needs:
//
//  1. locator_table and function_table entries for this node's Block and
//     Node-ID, so usid_ingress claims the packet rather than passing it to a
//     stack with no tunnel device to hand it to. A node hosting only sidecars
//     has no CNI attachment, so nothing else writes these.
//  2. A vrf_table entry under this node's real Block, keyed on the Argument the
//     advertisement was published with, pointing at the return table (see
//     below).
//  3. In that table, a route for the gateway address out the host side of the
//     pod's veth, so bpf_fib_lookup resolves to an interface
//     bpf_redirect_peer can cross.
//  4. A permanent neighbor for that address on the same interface, because
//     bpf_fib_lookup does not trigger NDP and an unresolved neighbor is a
//     silent drop.
//  5. An infra row in tp_iface_table for that interface. usid_ingress decides
//     traffic policy on the interface it delivers to, and denies one without
//     a row. One gateway serves many tenants' VPCs, so no tenant policy can
//     govern it; the backend's own interface already decides both directions
//     of the flow. The exemption is exact because the only routes any table
//     holds to such an interface are the gateway /128s this file installs, so
//     usid_ingress delivers nothing else there.
//
// The return table is the one the Argument's vrf_table entry has to name, and
// that entry has one value for every packet arriving with the Argument, the
// gateway's replies and the VPC's own traffic alike. The Argument belongs to
// the VPC's BGPVRFInstance on this node, which the sidecar shares with any CNI
// workload or edge attachment of the same VPC here. So when this node has a
// host VRF for the VPC, the return table is that VRF's table: CNI ADD, the
// edge agent and the eBPF GC sweep all point the entry there, and a second
// value from this file would flip the entry back and forth and drop whichever
// side's traffic the entry did not name at the time. The gateway's /128 goes
// into the host table instead, which leaks nothing across VPCs, since the
// table is the gateway's own VPC's. Only with no host VRF for the VPC does
// this file use a dedicated table of its own, and the entry moves between the
// two as the host VRF comes and goes.
//
// The Argument is the subtlety worth stating, because getting it wrong is
// invisible. The sidecar keys its own vrf_table registrations on its pod-netns
// table ID, while the advertisement, and so the SID a remote node encapsulates
// toward, carries the BGPVRFInstance VRFID. Those are different numbers for the
// same VPC. This file keys on the advertised VRFID, which is what arrives on
// the wire.

const (
	// sidecarReturnTableBase and sidecarReturnTableMax bound the Linux routing
	// table IDs this file allocates from. Tenant VRF table IDs are handed out
	// up to vrf.HostTableIDMax, so anything at or below it would collide.
	//
	// Nothing in the kernel reserves the range, so other software on the node
	// may put a VRF or routes here too. The prune therefore never treats a
	// table in it as this file's by its ID alone; see ownSidecarReturnRoute.
	//
	// Sized to hold one table per Argument, the most sidecar VRFs a node can
	// have.
	sidecarReturnTableBase = 0xF000
	sidecarReturnTableMax  = sidecarReturnTableBase + uformat.ArgumentMax

	// sidecarReturnRouteProtocol marks every return route this file installs,
	// in its own range and in host VRF tables alike. One above
	// srv6.PlainRouteProtocol.
	sidecarReturnRouteProtocol netlink.RouteProtocol = 251
)

// sidecarReturnTableID maps an advertised Argument to the routing table holding
// that VPC's return route. One table per Argument, so pruning a withdrawn VPC
// cannot disturb another's route.
func sidecarReturnTableID(vrfID uint16) (uint32, error) {
	if vrfID < uformat.ArgumentMin || vrfID > uformat.ArgumentMax {
		return 0, fmt.Errorf("sidecar return path: VRFID %d outside the valid Argument range [%#x,%#x]",
			vrfID, uint16(uformat.ArgumentMin), uint16(uformat.ArgumentMax))
	}
	return uint32(sidecarReturnTableBase) + uint32(vrfID), nil
}

// errHostVRFLookup marks a failure to tell whether the endpoint's VPC has a
// host VRF on this node. The pass then cannot know which table holds a route
// it must keep, so it skips the route prune.
var errHostVRFLookup = errors.New("look up the VPC's host VRF")

// hostVRFTableFn returns the routing table of vpc's host VRF, and false when
// this node has none. A variable so tests can stand in for the kernel.
var hostVRFTableFn = func(vpc string) (uint32, bool, error) {
	table, err := vrf.TableID(vpc)
	switch {
	case errors.Is(err, vrf.ErrNotFound):
		return 0, false, nil
	case err != nil:
		return 0, false, err
	}
	return table, true, nil
}

// sidecarReturnTable returns the table e's return route belongs in, and so
// the table its vrf_table entry must name: the host VRF's table when the node
// has a host VRF for e's VPC, and otherwise this file's own table for e's
// Argument.
func sidecarReturnTable(e sidecarEndpoint) (uint32, error) {
	if e.vpc != "" {
		table, ok, err := hostVRFTableFn(e.vpc)
		if err != nil {
			return 0, fmt.Errorf("%w for gateway address %s: %w", errHostVRFLookup, e.addr, err)
		}
		if ok {
			// The prune only looks for this file's routes in host VRF
			// tables, so a route anywhere else could never be removed.
			if !isHostVRFTable(table) {
				return 0, fmt.Errorf("host VRF table %d for gateway address %s is not a table vrf.Add allocates",
					table, e.addr)
			}
			return table, nil
		}
	}
	return sidecarReturnTableID(e.vrfID)
}

// isHostVRFTable reports whether table is one vrf.Add can give a host VRF: in
// its range, and not one of the kernel's own tables inside it.
func isHostVRFTable(table uint32) bool {
	if table < vrf.HostTableIDMin || table > vrf.HostTableIDMax {
		return false
	}
	return table != unix.RT_TABLE_DEFAULT && table != unix.RT_TABLE_MAIN && table != unix.RT_TABLE_LOCAL
}

// sidecarEndpoint is one gateway address this node's sidecar has advertised:
// the Argument a remote node encodes into the SID it encapsulates replies
// toward, plus where on this node that pod can be reached.
type sidecarEndpoint struct {
	advName string
	addr    netip.Addr
	vrfID   uint16
	// vpc is the VPC the advertisement serves, set only when this node's
	// BGPVRFInstance for that VPC holds vrfID, which proves the Argument is
	// that VPC's. Empty otherwise, and then the endpoint never shares a host
	// VRF's table.
	vpc string
	// table is the return table sidecarReturnTable chose for this pass.
	table uint32
	// hostIfindex is the ifindex, in the host namespace, of the peer of the
	// pod's primary interface, which is what bpf_redirect_peer must target to
	// enter that pod. hostMAC is the pod-side end's hardware address.
	//
	// Both come from the advertisement's annotations rather than being
	// discovered here, because reading them from this side means entering the
	// pod's namespace, which needs a privilege this container does not
	// carry.
	hostIfindex int
	hostMAC     net.HardwareAddr
}

// reconcileSidecarReturnPath is Run's non-fatal wrapper. A node with no
// sidecar, a not-yet-created BGPRouter, or a transient API error must never
// stop the installer daemon, and the caller's ticker retries.
func reconcileSidecarReturnPath(ctx context.Context, st ebpfDatapathState) {
	if st.k8sClient == nil || st.nodeName == "" {
		return
	}
	// Before the return path, so a deleted pod's advertisements are gone by
	// the time it lists them, rather than failing to install every tick.
	if st.sidecarReap != nil {
		err := st.sidecarReap.reap(ctx, st.k8sClient, st.namespace, st.nodeName)
		st.sidecarReturn.Operation(metrics.SidecarReturnOpReap, err)
		if err != nil {
			slog.Warn("Could not remove what a deleted ingress sidecar pod left behind", "err", err)
		}
	}
	if err := ensureSidecarReturnPath(
		ctx, st.k8sClient, st.namespace, st.nodeName, st.sidecarReturn, time.Now,
	); err != nil {
		slog.Warn("Could not install the ingress sidecar's return path; "+
			"replies to this node's sidecar gateway addresses will be dropped until this succeeds", "err", err)
	}
}

// ensureSidecarReturnPath brings the host side of every advertised sidecar
// gateway address on this node up to date and prunes what no longer belongs.
// Idempotent, and safe on a node with no sidecar: with no matching
// advertisement it installs nothing and only prunes.
//
// rec records the pass's result, its endpoint counts and each step, at the
// time now reports when the pass ends. It may be nil.
func ensureSidecarReturnPath(
	ctx context.Context, k8s client.Client, namespace, nodeName string,
	rec *metrics.SidecarReturn, now func() time.Time,
) error {
	endpoints, err := sidecarGatewayEndpoints(ctx, k8s, namespace, nodeName)
	if err != nil {
		rec.DiscoveryFailed()
		return err
	}
	desired := len(endpoints)

	// Prune first and unconditionally: a withdrawn advertisement must stop
	// being routed here even on a node whose identity has gone away, and
	// pruning is the only step that is correct with an empty endpoint set.
	// It also removes the route from whichever table an endpoint just moved
	// away from, as its host VRF came or went.
	live := make(map[uint32]netip.Addr, len(endpoints))
	tableErrs := make([]error, len(endpoints))
	var lookupErr error
	for i := range endpoints {
		table, terr := sidecarReturnTable(endpoints[i])
		if terr != nil {
			tableErrs[i] = terr
			if errors.Is(terr, errHostVRFLookup) {
				lookupErr = errors.Join(lookupErr, terr)
			}
			continue
		}
		endpoints[i].table = table
		live[table] = endpoints[i].addr
	}
	liveIfindexes := make(map[uint32]bool, len(endpoints))
	for _, e := range endpoints {
		liveIfindexes[uint32(e.hostIfindex)] = true //nolint:gosec // a kernel ifindex
	}
	routePrune := lookupErr
	if routePrune == nil {
		routePrune = pruneSidecarReturnRoutesFn(live)
	} else {
		routePrune = fmt.Errorf("skip pruning return routes: %w", lookupErr)
	}
	perr := errors.Join(routePrune, pruneSidecarReturnInfraFn(liveIfindexes))
	rec.Operation(metrics.SidecarReturnOpPrune, perr)
	if perr != nil {
		slog.Warn("Could not prune stale sidecar return routes or traffic policy rows", "err", perr)
	}
	// result is the pass's outcome once every endpoint installed; a failed
	// prune leaves it partial.
	result := metrics.SidecarReturnSuccess
	if perr != nil {
		result = metrics.SidecarReturnPartial
	}

	if len(endpoints) == 0 {
		rec.Completed(now(), result, 0, 0)
		return nil
	}

	block, nodeID, ok, err := nodeLocatorIdentity(ctx, k8s, namespace, nodeName)
	if err != nil {
		rec.Completed(now(), metrics.SidecarReturnError, desired, 0)
		return err
	}
	if !ok {
		// No SRv6 identity for this node yet. The advertisements exist but
		// nothing can be keyed off a Block we do not have; the ticker
		// retries.
		rec.Completed(now(), metrics.SidecarReturnWaitingIdentity, desired, 0)
		return nil
	}

	dp, err := openSidecarReturnDatapath(block, nodeID)
	rec.Operation(metrics.SidecarReturnOpRegister, err)
	if err != nil {
		rec.Completed(now(), metrics.SidecarReturnError, desired, 0)
		return err
	}
	defer func() { _ = dp.Close() }()

	var errs []error
	applied := 0
	for i, e := range endpoints {
		err := tableErrs[i]
		if err == nil {
			// The vrf_table row the install writes is shared state of the
			// endpoint's VPC on the node.
			err = underAdvertisementFence(ctx, e.advName, func() error { return dp.install(block, e) })
		}
		rec.Operation(metrics.SidecarReturnOpInstall, err)
		if err != nil {
			// Per-endpoint and never fatal to the sweep: one Envoy pod still
			// starting must not stop another VPC's return path from being
			// installed.
			errs = append(errs, fmt.Errorf("advertisement %s: %w", e.advName, err))
			continue
		}
		applied++
	}
	if len(errs) > 0 {
		result = metrics.SidecarReturnPartial
	}
	rec.Completed(now(), result, desired, applied)
	if len(errs) > 0 {
		return fmt.Errorf("sidecar return path: %w", errors.Join(errs...))
	}
	return nil
}

// sidecarReturnDatapath is the datapath half of a pass, behind an interface so
// tests can drive a pass's accounting without root or pinned maps.
type sidecarReturnDatapath interface {
	// install wires up one endpoint; see installSidecarReturn.
	install(block uint64, e sidecarEndpoint) error
	io.Closer
}

// openSidecarReturnDatapath opens the pinned uSID maps and registers this
// node's locator and function entries. A variable so tests can replace it.
var openSidecarReturnDatapath = func(block uint64, nodeID uint16) (sidecarReturnDatapath, error) {
	registry, closer, err := usidmap.OpenPinnedRegistry(attach.PinDir)
	if err != nil {
		return nil, fmt.Errorf("open pinned uSID maps for the sidecar return path: %w", err)
	}

	// Per-node, not per-endpoint, and the reason a sidecar-only node needs this
	// file at all: without these, usid_ingress rejects every arriving uSID
	// packet before reaching any Argument-specific decision.
	if err := registry.Locator.Register(block, nodeID); err != nil {
		_ = closer.Close()
		return nil, fmt.Errorf("register locator_table entry for the sidecar return path: %w", err)
	}
	if err := registry.Function.Register(block, uformat.FunctionEndDT46); err != nil {
		_ = closer.Close()
		return nil, fmt.Errorf("register function_table entry for the sidecar return path: %w", err)
	}
	policy, err := openPinnedTrafficPolicy()
	if err != nil {
		_ = closer.Close()
		return nil, err
	}
	return kernelSidecarReturn{registry: registry, policy: policy, Closer: closer}, nil
}

// openPinnedTrafficPolicy opens the pinned traffic policy maps. It returns nil
// maps, and no error, on a node whose datapath has none pinned.
func openPinnedTrafficPolicy() (*tpmap.Maps, error) {
	m, err := tpmap.OpenPinned(attach.PinDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open pinned traffic policy maps for the sidecar return path: %w", err)
	}
	return m, nil
}

// kernelSidecarReturn is the production sidecarReturnDatapath.
type kernelSidecarReturn struct {
	registry *usidmap.Registry
	// policy is nil on a node without traffic policy maps.
	policy *tpmap.Maps
	io.Closer
}

func (k kernelSidecarReturn) install(block uint64, e sidecarEndpoint) error {
	return installSidecarReturn(k.registry, k.policy, block, e)
}

func (k kernelSidecarReturn) Close() error {
	if k.policy != nil {
		k.policy.Close()
	}
	return k.Closer.Close()
}

// pruneSidecarReturnRoutesFn and pruneSidecarReturnInfraFn are
// pruneSidecarReturnRoutes and pruneSidecarReturnInfra, variables so tests can
// replace them.
var (
	pruneSidecarReturnRoutesFn = pruneSidecarReturnRoutes
	pruneSidecarReturnInfraFn  = pruneSidecarReturnInfra
)

// installSidecarReturn wires up one endpoint: the route, the neighbor, the
// traffic policy infra row, and the vrf_table entry that together point a
// decapsulated reply at the pod holding that gateway address. e.table is the
// return table sidecarReturnTable chose. policy may be nil on a node without
// traffic policy maps.
func installSidecarReturn(registry *usidmap.Registry, policy *tpmap.Maps, block uint64, e sidecarEndpoint) error {
	// The interface the annotation names must still exist. The advertisement
	// outlives any single Envoy pod, so between a pod being replaced and its
	// sidecar republishing, this names a veth that is gone. Installing against
	// a stale ifindex would put a route for a tenant address on whatever now
	// holds that index.
	if _, err := netlink.LinkByIndex(e.hostIfindex); err != nil {
		return fmt.Errorf("host-side interface %d for gateway address %s is not present: %w",
			e.hostIfindex, e.addr, err)
	}

	table := e.table
	if table == 0 {
		return fmt.Errorf("gateway address %s: no return table chosen", e.addr)
	}

	// First, so that an ifindex a tenant interface holds, which a stale
	// annotation can name, gets no gateway route or neighbor pointed at it,
	// and so that no reply meets the interface without a row once vrf_table
	// lets usid_ingress deliver there.
	if policy != nil {
		if err := policy.PutInfra(uint32(e.hostIfindex)); err != nil { //nolint:gosec // a kernel ifindex
			return fmt.Errorf("gateway address %s: %w", e.addr, err)
		}
	}
	if err := ensureSidecarReturnRoute(table, e.addr, e.hostIfindex); err != nil {
		return err
	}
	if err := ensureSidecarReturnNeighbor(e.addr, e.hostIfindex, e.hostMAC); err != nil {
		return err
	}

	return ensureSidecarReturnRow(registry.VRF, block, e.vrfID, table)
}

// vrfRows is the part of usidmap.VRFTable ensureSidecarReturnRow uses, so
// tests can drive it without pinned maps.
type vrfRows interface {
	Get(block uint64, argument uint16) (usidmap.VRFEntry, bool, error)
	Register(block uint64, argument uint16, vrfTableID uint32, egressKind uint32) error
}

// ensureSidecarReturnRow makes the vrf_table entry for (block, argument) name
// table, and writes nothing when it already does. Reading first is what keeps
// this file from rewriting an entry the host VRF's writers hold on the same
// table on every pass.
//
// A missing entry is written with EgressKindVeth, as the other writers do,
// and a rewritten one keeps its egress kind. usid_ingress picks its redirect
// from the interface the route resolves to rather than from this field.
func ensureSidecarReturnRow(rows vrfRows, block uint64, argument uint16, table uint32) error {
	row, ok, err := rows.Get(block, argument)
	if err != nil {
		return fmt.Errorf("read vrf_table entry (block %#x, argument %d): %w", block, argument, err)
	}
	if ok && row.VRFTableID == table {
		return nil
	}
	kind := usidmap.EgressKindVeth
	if ok {
		kind = row.EgressKind
		slog.Info("Moving the sidecar return path's vrf_table entry to its return table",
			"block", block, "argument", argument, "from", row.VRFTableID, "to", table)
	}
	if err := rows.Register(block, argument, table, kind); err != nil {
		return fmt.Errorf("register vrf_table entry (block %#x, argument %d): %w", block, argument, err)
	}
	return nil
}

// ensureSidecarReturnRoute installs the /128 device route bpf_fib_lookup
// resolves against, in the endpoint's return table. Replaced rather than
// added, so a pod that came back on a different host-side veth is followed
// rather than duplicated.
func ensureSidecarReturnRoute(table uint32, addr netip.Addr, hostIfindex int) error {
	route := &netlink.Route{
		Dst:       &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(addr.BitLen(), addr.BitLen())},
		LinkIndex: hostIfindex,
		Table:     int(table),
		Protocol:  sidecarReturnRouteProtocol,
	}
	if err := netlink.RouteReplace(route); err != nil {
		return fmt.Errorf("install return route %s dev %d table %d: %w", addr, hostIfindex, table, err)
	}
	return nil
}

// ensureSidecarReturnNeighbor primes the neighbor entry bpf_fib_lookup needs
// but will not resolve itself. Permanent, unlike the tap sweep's entries: the
// pod-side MAC is read authoritatively rather than solicited, so a stale entry
// is not a risk, and a replaced pod is followed on the next tick.
func ensureSidecarReturnNeighbor(addr netip.Addr, hostIfindex int, mac net.HardwareAddr) error {
	neigh := &netlink.Neigh{
		LinkIndex:    hostIfindex,
		Family:       netlink.FAMILY_V6,
		State:        netlink.NUD_PERMANENT,
		IP:           addr.AsSlice(),
		HardwareAddr: mac,
	}
	if err := netlink.NeighSet(neigh); err != nil {
		return fmt.Errorf("add permanent neighbor %s -> %s on ifindex %d: %w", addr, mac, hostIfindex, err)
	}
	return nil
}

// pruneSidecarReturnRoutes removes every return route this file installed that
// live does not account for, so a withdrawn VPC stops being routed into a pod
// that may since have been replaced by an unrelated one.
//
// One listing across all tables rather than one per table: the range spans
// every possible Argument, so per-table would be thousands of netlink round
// trips per tick to find a handful of routes.
//
// staleSidecarReturnRoute carries the safety argument, and is a pure predicate
// so the cases it must not match can be enumerated in a test.
func pruneSidecarReturnRoutes(live map[uint32]netip.Addr) error {
	routes, err := nldump.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list routes to prune the sidecar return path: %w", err)
	}
	vrfTables, err := vrfBoundTablesFn()
	if err != nil {
		return fmt.Errorf("list VRFs to prune the sidecar return path: %w", err)
	}
	return deleteStaleSidecarReturnRoutes(routes, live, vrfTables, netlink.RouteDel, slog.Default())
}

// vrfBoundTablesFn returns the routing tables a VRF device on this node is
// bound to. A variable so tests can stand in for the kernel.
var vrfBoundTablesFn = func() (map[uint32]bool, error) {
	links, err := vrf.ListVRFLinks()
	if err != nil {
		return nil, err
	}
	tables := make(map[uint32]bool, len(links))
	for _, l := range links {
		tables[l.Table] = true
	}
	return tables, nil
}

// deleteStaleSidecarReturnRoutes deletes, through del, each of routes that
// staleSidecarReturnRoute selects, and logs what it removed on log at Info.
// Every deletion is attempted; the error joins every failure.
func deleteStaleSidecarReturnRoutes(
	routes []netlink.Route, live map[uint32]netip.Addr, vrfTables map[uint32]bool,
	del func(*netlink.Route) error, log *slog.Logger,
) error {
	var errs []error
	var removed []string
	for i := range routes {
		r := routes[i]
		if !staleSidecarReturnRoute(r, live, vrfTables) {
			continue
		}
		if err := del(&r); err != nil {
			errs = append(errs, fmt.Errorf("delete stale return route %v from table %d: %w",
				r.Dst, r.Table, err))
			continue
		}
		removed = append(removed, fmt.Sprintf("%s table %d proto %d", r.Dst, r.Table, r.Protocol))
	}
	if len(removed) > 0 {
		log.Info("Removed stale sidecar return routes", "count", len(removed), "routes", removed)
	}
	return errors.Join(errs...)
}

// pruneSidecarReturnInfra removes the infra rows this file wrote for host
// interfaces that no advertised gateway still uses, so an interface stops
// being exempt once nothing routes replies to it. A node without traffic
// policy maps has nothing to prune.
func pruneSidecarReturnInfra(live map[uint32]bool) error {
	policy, err := openPinnedTrafficPolicy()
	if err != nil || policy == nil {
		return err
	}
	defer policy.Close()
	rows, err := policy.InfraInterfaces()
	if err != nil {
		return err
	}
	var errs []error
	for _, ifindex := range staleSidecarReturnInfra(rows, live) {
		if err := policy.RemoveInfra(ifindex); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// staleSidecarReturnInfra selects, from the ifindexes with infra rows, those
// this file wrote that live no longer accounts for. Rows at or above
// ifindexvrfmap.SidecarIfindexBase are the ingress sidecar's own veth peers,
// which it writes and owns, and are never selected.
func staleSidecarReturnInfra(rows []uint32, live map[uint32]bool) []uint32 {
	var stale []uint32
	for _, ifindex := range rows {
		if ifindex >= ifindexvrfmap.SidecarIfindexBase || live[ifindex] {
			continue
		}
		stale = append(stale, ifindex)
	}
	return stale
}

// staleSidecarReturnRoute reports whether r is a route this file installed for
// an endpoint live no longer accounts for. vrfTables holds the tables a VRF
// device on the node is bound to.
//
// Every condition guards against deleting something else; see
// ownSidecarReturnRoute for which routes count as this file's. A route whose
// table holds an address live still wants is left alone. In a host VRF table
// only the marked route for the live address is kept, since the table itself
// belongs to the VPC, not to this file.
func staleSidecarReturnRoute(r netlink.Route, live map[uint32]netip.Addr, vrfTables map[uint32]bool) bool {
	if !ownSidecarReturnRoute(r, vrfTables) {
		return false
	}
	keep, wanted := live[uint32(r.Table)]
	if !wanted {
		return true // no live endpoint maps to this table at all
	}
	got, ok := netip.AddrFromSlice(r.Dst.IP)
	if !ok {
		return false
	}
	return got.Unmap() != keep
}

// ownSidecarReturnRoute reports whether r is a return route this file
// installed. vrfTables holds the tables a VRF device on the node is bound to.
//
// The table range alone does not decide it, because nothing outside this file
// reserves the range. The kernel's own local and connected routes, and any
// route another agent writes, can sit in it. So a route counts as this file's
// when it carries sidecarReturnRouteProtocol, in this file's range or in a
// host VRF table, or when it is a legacy route (see legacySidecarReturnRoute)
// in this file's range.
func ownSidecarReturnRoute(r netlink.Route, vrfTables map[uint32]bool) bool {
	if r.Dst == nil || r.Table <= 0 {
		return false
	}
	table := uint32(r.Table) //nolint:gosec // a kernel table ID, checked positive
	ownRange := table >= sidecarReturnTableBase && table <= sidecarReturnTableMax
	switch {
	case r.Protocol == sidecarReturnRouteProtocol:
		return ownRange || isHostVRFTable(table)
	case ownRange:
		return legacySidecarReturnRoute(r, vrfTables)
	}
	return false
}

// legacySidecarReturnRoute reports whether r has the exact shape of a return
// route a release before v0.12.0 installed. Those releases set no protocol,
// so the kernel reports their routes as proto boot. Installing replaces a live
// endpoint's route with a marked one, but a route whose endpoint was withdrawn
// before the upgrade keeps the old shape, and only this check removes it.
//
// Every such route was an IPv6 /128 unicast route out one device, with no
// gateway, in a table no VRF is bound to. A table a VRF is bound to is someone
// else's, since this file never created a VRF in its range.
func legacySidecarReturnRoute(r netlink.Route, vrfTables map[uint32]bool) bool {
	if r.Protocol != unix.RTPROT_BOOT || r.Type != unix.RTN_UNICAST {
		return false
	}
	if r.LinkIndex <= 0 || r.Gw != nil || len(r.MultiPath) > 0 {
		return false
	}
	if ones, bits := r.Dst.Mask.Size(); bits != 128 || ones != 128 {
		return false
	}
	return !vrfTables[uint32(r.Table)] //nolint:gosec // a kernel table ID, checked positive
}

// sidecarGatewayEndpoints returns every gateway advertisement the ingress
// sidecar on this node has published.
//
// Identified by name rather than by shape. A sidecar's advertisement is a
// single /128 with an Argument and End.DT46, which is exactly what a real CNI
// attachment publishes for a pod address, and those must not be touched here,
// since the CNI path already registers a vrf_table entry pointing at the pod's
// host-netns VRF. The name is the only discriminator that cannot confuse the
// two.
func sidecarGatewayEndpoints(
	ctx context.Context, k8s client.Client, namespace, nodeName string,
) ([]sidecarEndpoint, error) {
	advs := &bgpv1alpha1.BGPAdvertisementList{}
	if err := k8s.List(ctx, advs, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPAdvertisements in namespace %s: %w", namespace, err)
	}

	routerNames, err := galacticRouterNamesForNode(ctx, k8s, namespace, nodeName)
	if err != nil {
		return nil, err
	}
	instances := &bgpv1alpha1.BGPVRFInstanceList{}
	if err := k8s.List(ctx, instances, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPVRFInstances in namespace %s: %w", namespace, err)
	}
	argumentOf := make(map[string]int32, len(instances.Items))
	for i := range instances.Items {
		inst := &instances.Items[i]
		if inst.Spec.RouterRef == nil {
			continue
		}
		if _, mine := routerNames[inst.Spec.RouterRef.Name]; mine {
			argumentOf[inst.Name] = inst.Spec.VRFID
		}
	}

	segment := crdnames.IngressAdvertisementSegment()
	var out []sidecarEndpoint
	for i := range advs.Items {
		a := &advs.Items[i]
		if _, mine := routerNames[a.Spec.RouterRef.Name]; !mine {
			continue
		}
		if !isIngressAdvertisementName(a.Name, nodeName, segment) {
			continue
		}
		if a.Spec.VRFID == nil {
			continue
		}
		hostIfindex, hostMAC, ok := ingressEntryPointAnnotations(a.Annotations)
		if !ok {
			// An advertisement from a sidecar that has not recorded its entry
			// point yet. Skipped quietly rather than errored: it resolves
			// itself the next time that sidecar republishes.
			slog.Debug("Sidecar gateway advertisement carries no host-side entry point yet",
				"advertisement", a.Name)
			continue
		}
		for _, p := range a.Spec.Prefixes {
			pref, err := netip.ParsePrefix(string(p))
			if err != nil || !pref.Addr().Is6() || pref.Bits() != pref.Addr().BitLen() {
				// A gateway address is always a single host route. Anything
				// else is not something this return path can point at a
				// pod.
				continue
			}
			out = append(out, sidecarEndpoint{
				advName:     a.Name,
				addr:        pref.Addr().Unmap(),
				vrfID:       uint16(*a.Spec.VRFID),
				vpc:         advertisedVPC(a.Name, nodeName, *a.Spec.VRFID, argumentOf),
				hostIfindex: hostIfindex,
				hostMAC:     hostMAC,
			})
		}
	}
	return out, nil
}

// advertisedVPC returns the VPC the sidecar advertisement named advName
// serves, or "" when that cannot be confirmed. argumentOf maps the names of
// this node's BGPVRFInstances to their Arguments.
//
// The name's leading segment encodes the VPC, but a name can also decode to
// a VPC it was never written for, such as one written before the encoding.
// Sharing the wrong VPC's host table would deliver this Argument's traffic
// into another tenant's VRF, so the VPC counts only when the advertisement's
// name is exactly what crdnames renders for it and the node's BGPVRFInstance
// for it holds the advertised Argument.
func advertisedVPC(advName, nodeName string, argument int32, argumentOf map[string]int32) string {
	head, _, _ := strings.Cut(advName, "-")
	vpc, err := intf.HexToBase62(head)
	if err != nil || vpc == "" {
		return ""
	}
	if crdnames.BGPAdvertisementName(vpc, crdnames.IngressAttachment, nodeName) != advName {
		return ""
	}
	if held, ok := argumentOf[crdnames.BGPVRFInstanceName(vpc, nodeName)]; !ok || held != argument {
		return ""
	}
	return vpc
}

// isIngressAdvertisementName reports whether name is what
// crdnames.BGPAdvertisementName renders for the ingress attachment on nodeName.
// Matched from the end, because a node name may contain the separator while the
// two leading segments never can.
func isIngressAdvertisementName(name, nodeName, segment string) bool {
	rest, ok := strings.CutSuffix(name, "-"+nodeName)
	if !ok {
		return false
	}
	idx := strings.LastIndex(rest, "-")
	if idx < 0 {
		return false
	}
	return rest[idx+1:] == segment
}

// nodeLocatorIdentity returns the Block and Node-ID this node's SIDs are built
// from. ok is false, with a nil error, when this node has no SRv6 identity
// configured yet.
func nodeLocatorIdentity(
	ctx context.Context, k8s client.Client, namespace, nodeName string,
) (block uint64, nodeID uint16, ok bool, err error) {
	prefix, err := nodeLocatorPrefix(ctx, k8s, namespace, nodeName)
	if err != nil {
		return 0, 0, false, err
	}
	if !prefix.IsValid() {
		return 0, 0, false, nil
	}
	// Derived from the prefix already assembled rather than re-read from the
	// BGPRouter, so the two cannot disagree about which locator this node
	// owns.
	block, err = uformat.Block(prefix.Addr())
	if err != nil {
		return 0, 0, false, fmt.Errorf("derive uSID Block from node locator %s: %w", prefix, err)
	}
	nodeID, err = uformat.NodeID(prefix.Addr())
	if err != nil {
		return 0, 0, false, fmt.Errorf("derive uSID Node-ID from node locator %s: %w", prefix, err)
	}
	return block, nodeID, true, nil
}

// ingressEntryPointAnnotations reads the host-side ifindex and MAC the sidecar
// recorded on its advertisement. ok is false when either is absent or unusable,
// which the caller treats as not yet published rather than as a failure.
//
// Both are validated rather than trusted. They arrive from another component
// through the API server and are about to become a route and a permanent
// neighbor for a tenant address, so a zero or negative ifindex, or a malformed
// hardware address, must not reach netlink.
func ingressEntryPointAnnotations(annotations map[string]string) (int, net.HardwareAddr, bool) {
	if annotations == nil {
		return 0, nil, false
	}
	raw, ok := annotations[crdnames.AnnotationIngressHostIfindex]
	if !ok {
		return 0, nil, false
	}
	ifindex, err := strconv.Atoi(raw)
	if err != nil || ifindex <= 0 {
		return 0, nil, false
	}
	rawMAC, ok := annotations[crdnames.AnnotationIngressHostMAC]
	if !ok {
		return 0, nil, false
	}
	mac, err := net.ParseMAC(rawMAC)
	if err != nil {
		return 0, nil, false
	}
	return ifindex, mac, true
}

// galacticRouterNamesForNode returns the names of the Galactic-owned
// BGPRouters (no routerClassName) targeting nodeName. Advertisements are
// matched to the node through these names rather than by assuming a router is
// named after its node, which nothing enforces.
func galacticRouterNamesForNode(
	ctx context.Context, k8s client.Client, namespace, nodeName string,
) (map[string]struct{}, error) {
	routers := &bgpv1alpha1.BGPRouterList{}
	if err := k8s.List(ctx, routers, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPRouters in namespace %s: %w", namespace, err)
	}
	names := make(map[string]struct{})
	for _, r := range bgpv1alpha1.LegacyOwnedRouters(routers.Items) {
		if r.Spec.TargetRef.Name == nodeName {
			names[r.Name] = struct{}{}
		}
	}
	return names, nil
}

// underAdvertisementFence runs write under the write fence of the VPC whose
// encoded segment leads the BGPAdvertisement name advName. A name whose
// segment does not decode, which no current writer produces, names no fence,
// and write runs without one.
func underAdvertisementFence(ctx context.Context, advName string, write func() error) error {
	segment, _, _ := strings.Cut(advName, "-")
	vpc, err := intf.HexToBase62(segment)
	if err != nil {
		return write()
	}
	return vpcfence.Write(ctx, vpc, write)
}
