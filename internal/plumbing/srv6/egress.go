// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/nldump"
	"go.datum.net/galactic/internal/plumbing/transport"
)

// ErrNoShardResolvable is wrapped by EgressPrefixRouteAdd and
// EgressPrefixRouteAddTo when not one configured shard SID has a resolvable
// route and neighbor.
var ErrNoShardResolvable = errors.New("no egress shard SID is resolvable")

// pinDir is the bpffs directory the egress route helpers open
// egress_route_table from. A package var so tests can redirect it and avoid
// needing a real bpffs mount or root.
var pinDir = attach.PinDir

// RouteEgressAdd installs an egress_route_table entry for prefix in Linux VRF
// table tableID, so usid_egress encapsulates matching traffic toward the SRv6
// SID gateway. It replaces a kernel SEG6 encap route, which is unusable here:
// the seg6 lwtunnel reuses one dst_cache across the input and output
// resolution paths, whose routing contexts differ once every tenant has its
// own VRF.
//
// gateway must be a real SRv6 SID. An unspecified address (:: or 0.0.0.0,
// including the IPv4-mapped form) means the caller never resolved a
// destination SID, and installing it would blackhole prefix behind a route to
// nowhere. Register resolves gateway's link and L2 addresses as part of the
// write, so an unreachable gateway also fails here rather than at packet
// time.
//
// A default route over an SRv6 uplink reaches gateway.
func RouteEgressAdd(prefix *net.IPNet, gateway net.IP, tableID uint32) error {
	// Checked before touching bpffs, duplicating Register's own guard, so a
	// caller passing a bad gateway gets the right error without needing a
	// pinned map or root.
	if gateway == nil || gateway.IsUnspecified() {
		return fmt.Errorf("refusing to install egress route for %s: gateway %s is not a usable SRv6 SID", prefix, gateway)
	}
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return fmt.Errorf("srv6: RouteEgressAdd: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return table.Register(tableID, prefix, gateway, egressroutemap.AllowDefaultRoute())
}

// RouteEgressAddECMP installs an egress_route_table entry for prefix in Linux
// VRF table tableID that spreads flows across every SID in gateways whose next
// hop resolves, as RouteEgressAdd does for one. gateways is in the caller's
// order of preference: a datapath without ECMP groups uses the first that
// resolves. See egressroutemap.EgressRouteTable.RegisterECMP, including its
// ErrECMPPathsUnresolved for an entry written without every gateway.
//
// Like RouteEgressAdd, it accepts a gateway reached by a default route.
func RouteEgressAddECMP(prefix *net.IPNet, gateways []net.IP, tableID uint32) error {
	if len(gateways) == 0 {
		return fmt.Errorf("refusing to install egress route for %s: no gateway", prefix)
	}
	for _, gateway := range gateways {
		if gateway == nil || gateway.IsUnspecified() {
			return fmt.Errorf("refusing to install egress route for %s: gateway %s is not a usable SRv6 SID",
				prefix, gateway)
		}
	}
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return fmt.Errorf("srv6: RouteEgressAddECMP: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return table.RegisterECMP(tableID, prefix, gateways, egressroutemap.AllowDefaultRoute())
}

// PruneEgressECMPGroups deletes every ECMP group no egress_route_table entry
// names, and returns how many it deleted. See
// egressroutemap.EgressRouteTable.PruneECMPGroups for the caller's duty.
func PruneEgressECMPGroups() (int, error) {
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return 0, fmt.Errorf("srv6: PruneEgressECMPGroups: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return table.PruneECMPGroups()
}

// RouteEgressDel removes the egress_route_table entry for prefix from Linux
// VRF table tableID. The counterpart to RouteEgressAdd.
//
// It keeps a pass-through entry galactic-edge owns: the prefix is then held
// by an edge attachment on this node, and withdrawing another node's route
// for it, as when the prefix moves here, must not hand the VRF's workloads
// on this node to its ::/0 shard route.
func RouteEgressDel(prefix *net.IPNet, tableID uint32) error {
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return fmt.Errorf("srv6: RouteEgressDel: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return table.UnregisterUnlessPassThroughAs(tableID, prefix, egressroutemap.PassThroughEdge)
}

// RouteEgressDelIfSID is RouteEgressDel for an entry that still encapsulates
// toward sid, alone or as one path of an ECMP group, and leaves any other entry
// for prefix in tableID alone. A caller removing routes from a table it no
// longer owns uses it, so that an entry another writer has since installed
// there is kept. The entry is read just before it is deleted, as the map
// offers no compare-and-delete.
func RouteEgressDelIfSID(prefix *net.IPNet, tableID uint32, sid net.IP) error {
	if sid == nil || sid.IsUnspecified() {
		return nil // no SID was ever installed toward, so no entry is this caller's
	}
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return fmt.Errorf("srv6: RouteEgressDelIfSID: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return table.UnregisterIfSID(tableID, prefix, sid, egressroutemap.PassThroughEdge)
}

// EgressDefaultRouteAdd installs egress_route_table's default (::/0) entry for
// Linux VRF table tableID, encapsulating toward the first usable address in
// shardSIDs. It gives a tenant VRF a route out for any destination with no
// more specific entry, so traffic reaches the egress shard tier that decaps and
// translates it.
//
// See EgressPrefixRouteAdd, which this delegates to, for shard selection and
// error behavior.
func EgressDefaultRouteAdd(tableID uint32, shardSIDs []net.IP) error {
	return EgressPrefixRouteAdd(tableID, egressroutemap.DefaultPrefix, shardSIDs)
}

// EgressPrefixRouteAdd installs egress_route_table's entry for prefix on Linux
// VRF table tableID, encapsulating toward the first usable address in
// shardSIDs.
//
// Two kinds of prefix are installed in practice: ::/0, reaching the IPv6
// internet through NAT66, and each of the fabric's NAT64 prefixes, reaching
// the IPv4 internet.
// Both point at the same shard SID -- a shard decides which translation a
// packet gets from its inner destination, not from which route carried it --
// so the NAT64 entry exists to make that prefix reachable where no default
// route covers it, not to steer it elsewhere.
//
// shardSIDs lists the candidate shards. An empty slice installs nothing
// and returns nil, treating "nothing configured yet" as success. A nil or
// unspecified entry is a misconfiguration and fails immediately.
//
// Shards are tried in order and the first that registers wins, rather than
// load being spread across them: correctness matters more here than
// distribution, and per-flow selection would need a hash inside usid_egress.
// A shard whose SID cannot be resolved is skipped, and only an exhausted list
// is an error, because a node that is itself one of the configured shards can
// never resolve a route to its own advertised SID: BGP does not reflect a
// self-originated path back into the originating node's received paths.
// Register resolves link and L2 information as part of the write, which is
// what makes an unresolvable shard fail here. A shard matching only a default
// route counts as unresolvable.
func EgressPrefixRouteAdd(tableID uint32, prefix *net.IPNet, shardSIDs []net.IP) error {
	if len(shardSIDs) == 0 {
		return nil
	}
	if prefix == nil {
		return errors.New("srv6: EgressPrefixRouteAdd: prefix is nil")
	}
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return fmt.Errorf("srv6: EgressPrefixRouteAdd: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return EgressPrefixRouteAddTo(table, tableID, prefix, shardSIDs, netip.Addr{})
}

// EgressPrefixRouteAddTo is EgressPrefixRouteAdd against an egress_route_table
// the caller has already opened, with this node's own shard. Shard selection
// and error behavior are otherwise identical. An empty shardSIDs installs
// nothing and returns nil.
//
// local is the shard SID of tableID's egress_local_shard row, or the zero
// Addr when the table has none. A shard on local's locator is taken as the
// VPC's own: it gets the PassThroughLocalNAT entry RegisterLocalShard writes
// rather than an encapsulating one, since the node holds no route to its own
// shard. Without a row the node's own shard is tried like any other, and is
// skipped as unresolvable.
func EgressPrefixRouteAddTo(
	table *egressroutemap.EgressRouteTable, tableID uint32, prefix *net.IPNet, shardSIDs []net.IP, local netip.Addr,
) error {
	if len(shardSIDs) == 0 {
		return nil
	}
	if prefix == nil {
		return errors.New("srv6: EgressPrefixRouteAddTo: prefix is nil")
	}

	var unresolved []error
	for _, sid := range shardSIDs {
		// Checked before writing the entry, as in RouteEgressAdd.
		if sid == nil || sid.IsUnspecified() {
			return fmt.Errorf("refusing to install egress route for %s: shard SID %s is not a usable SRv6 SID",
				prefix, sid)
		}
		if local.IsValid() {
			placed, err := table.RegisterLocalShard(tableID, prefix, sid, local)
			if err != nil {
				return err
			}
			if placed {
				return nil
			}
		}
		if err := table.Register(tableID, prefix, sid); err != nil {
			unresolved = append(unresolved, fmt.Errorf("shard %s: %w", sid, err))
			continue
		}
		return nil
	}
	return fmt.Errorf("%w yet for %s, out of %d configured: %w",
		ErrNoShardResolvable, prefix, len(shardSIDs), errors.Join(unresolved...))
}

// EgressDefaultRouteDel removes egress_route_table's default (::/0) entry for
// Linux VRF table tableID. The counterpart to EgressDefaultRouteAdd.
func EgressDefaultRouteDel(tableID uint32) error {
	table, closer, err := egressroutemap.OpenPinnedEgressRouteTable(pinDir)
	if err != nil {
		return fmt.Errorf("srv6: EgressDefaultRouteDel: %w", err)
	}
	defer closer.Close() //nolint:errcheck // best-effort close of our own fd, immediately after use
	return table.Unregister(tableID, egressroutemap.DefaultPrefix)
}

// ResolvePublicUplinks returns this node's public_uplink_table rows: each the
// link index and the destination and source MACs a DSR backend's VIP-sourced
// reply is redirected toward, regardless of that reply's own destination. See
// struct public_uplink_value in usid.c for how the datapath picks among them.
//
// The datapath needs one next hop per uplink for every reply, so this picks
// each uplink's router instead of doing a destination-specific route lookup:
// the gateway of the IPv6 default route through the uplink, or, with no
// default route there, the uplink's only neighbor. See resolveUplinkNeighbor
// for the exact rule.
//
// When galactic-cni names a public side (attach.PublicInterface), the reply
// leaves through it and nothing else, so the only row is the public side's:
// the selection is resolved through the transport contract
// (attach.SelectedSides), so a public side that is not selected or overlaps
// the fabric side is an error, and a tagged public side resolves to its VLAN
// netdevice, where a tc redirect adds the side's own tag. The public side must
// then have carrier and a resolved router.
//
// With no public side named, there is one row per SRv6/underlay-facing
// interface, in attach.ResolveInterfaces order, so this cannot disagree with
// where the datapath is attached. An uplink without carrier or a resolved
// router gets a down row, so a reply is never sent toward an edge node that is
// gone while another uplink still reaches one. Interfaces past
// egressroutemap.PublicUplinkRows get no row.
//
// An uplink whose router comes from an IPv6 default route outranks one whose
// router is only its sole resolved neighbor: while any uplink resolves through
// a default route, an uplink without one gets a down row. The interfaces
// include those found only through BGP-learned routes, and on such a private
// segment the sole neighbor is another node in the site, not a router. One
// that does not run the return program for the VIP drops the reply. The sole
// neighbor rule is used only when no default-route uplink resolves, the same
// failover a single row gave before.
//
// Returns an error, and no rows, when no uplink qualifies: a caller then keeps
// the rows it holds, as it did before more than one uplink was used.
func ResolvePublicUplinks() ([]egressroutemap.UplinkRow, error) {
	public, err := publicSide()
	if err != nil {
		return nil, err
	}
	if public != "" {
		linkIndex, dmac, smac, _, err := resolveUplinkNeighbor(public)
		if err != nil {
			return nil, err
		}
		return []egressroutemap.UplinkRow{{LinkIndex: linkIndex, DMAC: dmac, SMAC: smac}}, nil
	}
	names, err := attach.ResolveInterfaces()
	if err != nil {
		return nil, fmt.Errorf("resolve SRv6/underlay-facing interface: %w", err)
	}
	if len(names) == 0 {
		return nil, errors.New("attach.ResolveInterfaces returned no interfaces")
	}
	if len(names) > egressroutemap.PublicUplinkRows {
		names = names[:egressroutemap.PublicUplinkRows]
	}

	type candidate struct {
		row        egressroutemap.UplinkRow
		viaDefault bool
	}
	candidates := make([]*candidate, len(names))
	anyDefault := false
	var errs []error
	for i, name := range names {
		linkIndex, dmac, smac, viaDefault, err := resolveUplinkNeighbor(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		candidates[i] = &candidate{
			row:        egressroutemap.UplinkRow{LinkIndex: linkIndex, DMAC: dmac, SMAC: smac},
			viaDefault: viaDefault,
		}
		anyDefault = anyDefault || viaDefault
	}

	rows := make([]egressroutemap.UplinkRow, len(names))
	live := false
	for i, c := range candidates {
		if c == nil || (anyDefault && !c.viaDefault) {
			continue
		}
		rows[i] = c.row
		live = true
	}
	if !live {
		return nil, errors.Join(errs...)
	}
	return rows, nil
}

// ResolvePublicUplink returns the first live row ResolvePublicUplinks
// resolves: the public side when galactic-cni names one, and otherwise the
// first uplink, in attach.ResolveInterfaces order, that has carrier and a
// resolved router, preferring one whose router is its IPv6 default gateway.
// Returns an error when no uplink qualifies.
func ResolvePublicUplink() (linkIndex int, dmac, smac net.HardwareAddr, err error) {
	rows, err := ResolvePublicUplinks()
	if err != nil {
		return 0, nil, nil, err
	}
	for _, r := range rows {
		if r.Live() {
			return r.LinkIndex, r.DMAC, r.SMAC, nil
		}
	}
	return 0, nil, nil, errors.New("no public uplink resolved")
}

// ErrNoFabricUplink is wrapped by ResolveFabricUplink when the node names a
// public side and no fabric interface qualifies: there is none, or each is
// unusable (see errUnusable). A netlink failure is returned without
// it, so the stored row is kept. The caller then writes
// egressroutemap.NoUplink, so a private-service tunnel packet is dropped
// rather than sent out the public side.
var ErrNoFabricUplink = errors.New("a public side is named and no fabric uplink qualifies")

// ResolveFabricUplink returns the link index and MACs of this node's fabric
// next hop, which fabric_uplink_table holds for traffic that must stay on the
// fabric, such as a private-service tunnel packet. With a public side named,
// it is the first interface attach.ResolveInterfaces lists that has carrier
// and a resolved router, leaving out the public side: its logical interface
// and the physical members under it that no fabric side shares. With no
// public side named it is ResolvePublicUplink's uplink.
func ResolveFabricUplink() (linkIndex int, dmac, smac net.HardwareAddr, err error) {
	public, set, err := publicSet()
	if err != nil {
		return 0, nil, nil, err
	}
	if public == "" {
		return ResolvePublicUplink()
	}
	excluded := make(map[string]bool)
	for _, r := range set.Side(transport.SidePublic) {
		excluded[r.Interface] = true
		for _, m := range r.Members {
			excluded[m] = true
		}
	}
	for _, r := range set.Side(transport.SideFabric) {
		delete(excluded, r.Interface)
		for _, m := range r.Members {
			delete(excluded, m)
		}
	}
	linkIndex, dmac, smac, err = firstUplink(func(name string) bool { return excluded[name] })
	if err != nil && onlyUnusable(err) {
		return 0, nil, nil, fmt.Errorf("%w: %w", ErrNoFabricUplink, err)
	}
	return linkIndex, dmac, smac, err
}

// errUnusable marks an uplink that exists but cannot carry traffic now: it
// has no carrier, its default gateway or only neighbor is not resolved, or it
// has no default route and several neighbors, so its router is ambiguous.
var errUnusable = errors.New("uplink unusable")

// onlyUnusable reports whether every error joined in err marks an unusable
// uplink, or no candidate at all, rather than a netlink failure that a retry
// may clear.
func onlyUnusable(err error) bool {
	if errors.Is(err, errNoCandidates) {
		return true
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return errors.Is(err, errUnusable)
	}
	for _, e := range joined.Unwrap() {
		if !errors.Is(e, errUnusable) {
			return false
		}
	}
	return true
}

// publicSide returns the public interface galactic-cni names, after checking
// the selection against the transport contract, or "" when none is named.
func publicSide() (string, error) {
	public, _, err := publicSet()
	return public, err
}

// publicSet returns the public side's logical interface and the resolved
// selection, or "" and a nil set when no public side is named.
func publicSet() (string, *transport.Set, error) {
	public, err := attach.PublicInterface("")
	if err != nil || public == "" {
		return "", nil, err
	}
	set, err := attach.SelectedSides()
	if err != nil {
		return "", nil, fmt.Errorf("resolve transport sides: %w", err)
	}
	sides := set.Side(transport.SidePublic)
	if len(sides) == 0 {
		return "", nil, fmt.Errorf("public interface %q did not resolve as the public side", public)
	}
	return sides[0].Interface, set, nil
}

// errNoCandidates is firstUplink's error when every resolved interface was
// skipped.
var errNoCandidates = errors.New("attach.ResolveInterfaces returned no candidate interfaces")

// firstUplink returns the first interface attach.ResolveInterfaces lists,
// skipping those skip reports, that has carrier and a resolved router.
func firstUplink(skip func(name string) bool) (linkIndex int, dmac, smac net.HardwareAddr, err error) {
	names, err := attach.ResolveInterfaces()
	if err != nil {
		return 0, nil, nil, fmt.Errorf("resolve SRv6/underlay-facing interface: %w", err)
	}
	var errs []error
	candidates := 0
	for _, name := range names {
		if skip != nil && skip(name) {
			continue
		}
		candidates++
		linkIndex, dmac, smac, _, err := resolveUplinkNeighbor(name)
		if err == nil {
			return linkIndex, dmac, smac, nil
		}
		errs = append(errs, err)
	}
	if candidates == 0 {
		return 0, nil, nil, errNoCandidates
	}
	return 0, nil, nil, errors.Join(errs...)
}

// resolveUplinkNeighbor returns name's link index, its router's MAC and its
// own MAC. The router is chosen as follows:
//
//  1. When an IPv6 default route in the main table leaves through name, the
//     router is the first of that route's gateways on name, in route order,
//     whose neighbor entry is resolved. Other neighbors on the link are never
//     used, so a shared subnet's other hosts cannot be picked.
//  2. When that route exists but none of its gateways on name is resolved yet,
//     it returns the "not converged" error, even if other neighbors are.
//  3. With no default route through name, it returns the MAC every resolved
//     neighbor entry shares, which covers a point-to-point uplink whose one
//     router has both a link-local and a global entry.
//  4. With no default route and resolved entries with different MACs, it
//     returns an error naming name rather than guess.
//
// It also returns an error when the link has no carrier. viaDefault reports
// whether the router came from an IPv6 default route (rule 1), rather than
// from the link's only neighbor (rule 3).
func resolveUplinkNeighbor(name string) (linkIndex int, dmac, smac net.HardwareAddr, viaDefault bool, err error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0, nil, nil, false, fmt.Errorf("look up interface %q: %w", name, err)
	}
	if link.Attrs().RawFlags&unix.IFF_LOWER_UP == 0 {
		return 0, nil, nil, false, fmt.Errorf("%w: %s (an SRv6/underlay-facing interface) has no carrier", errUnusable, name)
	}
	smac = link.Attrs().HardwareAddr
	linkIndex = link.Attrs().Index

	neighs, err := nldump.NeighList(linkIndex, netlink.FAMILY_V6)
	if err != nil {
		return 0, nil, nil, false, fmt.Errorf("list neighbors on %s: %w", name, err)
	}
	var usable []netlink.Neigh
	for _, n := range neighs {
		if usableUplinkNeighbor(n) {
			usable = append(usable, n)
		}
	}
	notConverged := fmt.Errorf(
		"%w: no resolved neighbor found on %s (an SRv6/underlay-facing interface) -- the underlay hasn't converged yet",
		errUnusable, name)

	gateways, err := defaultRouteGateways(linkIndex)
	if err != nil {
		return 0, nil, nil, false, fmt.Errorf("list IPv6 default routes through %s: %w", name, err)
	}
	if len(gateways) > 0 {
		for _, gw := range gateways {
			for _, n := range usable {
				if n.IP.Equal(gw) {
					return linkIndex, n.HardwareAddr, smac, true, nil
				}
			}
		}
		return 0, nil, nil, false, notConverged
	}

	if len(usable) == 0 {
		return 0, nil, nil, false, notConverged
	}
	dmac = usable[0].HardwareAddr
	for _, n := range usable[1:] {
		if n.HardwareAddr.String() != dmac.String() {
			return 0, nil, nil, false, fmt.Errorf(
				"%w: %s (an SRv6/underlay-facing interface) has no IPv6 default route and resolved neighbors with "+
					"different MAC addresses (%s, %s), so its router is ambiguous", errUnusable, name, dmac, n.HardwareAddr)
		}
	}
	return linkIndex, dmac, smac, false, nil
}

// usableUplinkNeighbor reports whether n is a resolved unicast IPv6 neighbor.
// Every IPv6 interface auto-populates a permanent, already-resolved multicast
// neighbor entry for its group memberships, whether or not any real next hop
// was ever discovered, so multicast entries are skipped.
func usableUplinkNeighbor(n netlink.Neigh) bool {
	return len(n.HardwareAddr) == 6 && n.IP != nil && !n.IP.IsMulticast() && n.State&netlink.NUD_FAILED == 0
}

// defaultRouteGateways returns, in route order, the gateways of the main
// table's IPv6 default routes that leave through the link with index
// linkIndex, including the next hops of a multipath default route.
func defaultRouteGateways(linkIndex int) ([]net.IP, error) {
	routes, err := nldump.RouteList(nil, netlink.FAMILY_V6)
	if err != nil {
		return nil, err
	}
	var gateways []net.IP
	for _, r := range routes {
		if !IsUplinkDefaultRoute(r) {
			continue
		}
		if r.Gw != nil && r.LinkIndex == linkIndex {
			gateways = append(gateways, r.Gw)
		}
		for _, hop := range r.MultiPath {
			if hop != nil && hop.Gw != nil && hop.LinkIndex == linkIndex {
				gateways = append(gateways, hop.Gw)
			}
		}
	}
	return gateways, nil
}

// IsUplinkDefaultRoute reports whether r is an IPv6 default route in the main
// table, the kind whose gateway resolveUplinkNeighbor picks as the uplink's
// router. A route change matching it can move the next hop in
// public_uplink_table or fabric_uplink_table.
func IsUplinkDefaultRoute(r netlink.Route) bool {
	if r.Family != netlink.FAMILY_V6 || (r.Table != 0 && r.Table != unix.RT_TABLE_MAIN) {
		return false
	}
	if r.Dst == nil {
		return true
	}
	ones, _ := r.Dst.Mask.Size()
	return ones == 0
}
