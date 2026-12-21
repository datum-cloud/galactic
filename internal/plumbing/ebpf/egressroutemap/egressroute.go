// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/nldump"
)

// neighborResolveTimeout and neighborResolvePollInterval bound how long
// resolveNeighbor waits for a solicited neighbor entry to resolve. A real
// exchange on a healthy link is well under 100ms, so this is headroom rather
// than an expected wait.
const (
	neighborResolveTimeout      = 2 * time.Second
	neighborResolvePollInterval = 100 * time.Millisecond
)

// ErrNeighborUnresolved reports that a SID's route leaves through an SRv6
// uplink but its next hop's neighbor entry did not resolve, after soliciting
// it or, for ResolveNextHop, in the neighbor cache. A route that is withdrawn,
// or reaches the SID only through a default route, never wraps it.
var ErrNeighborUnresolved = errors.New("no resolved neighbor entry")

// neighborSolicitDialTimeout bounds solicitNeighbor's Dial. A UDP dial does not
// block on the network, but this guards the pathological case of an unreachable
// or filtered link.
const neighborSolicitDialTimeout = 200 * time.Millisecond

// egressRouteFamilyINET6 and egressRouteFamilyINET4 mirror the datapath's
// family constants. bpf2go generates no symbol for a #define, so the raw values
// are named once here.
const (
	egressRouteFamilyINET6 = uint8(0)
	egressRouteFamilyINET4 = uint8(1)
)

// egressRouteKeyFixedBits is how many bits of egress_route_key are always
// matched in full ahead of the variable-length address: table_id plus family.
// It must match the datapath's own computation exactly.
const egressRouteKeyFixedBits = 8 * (4 + 1)

// DefaultPrefix is the IPv6 default route Register installs when called with
// it. Defined here rather than imported from internal/plumbing/srv6, which has
// no eBPF dependency today and should not acquire one for a shared constant.
var DefaultPrefix = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}

// EgressRouteTable is the read/write API for egress_route_table. A specific
// destination prefix and the ::/0 default are the same primitive here, unlike
// their netlink counterparts, since a longest-prefix-match trie already gives
// the more specific entry priority.
type EgressRouteTable struct {
	table usidmap.Table
	// ecmp is egress_ecmp_groups, or nil against a datapath without it. See
	// WithECMPGroups.
	ecmp ECMPGroupStore
}

// NewEgressRouteTable wraps table as an EgressRouteTable. Production callers
// pass a kernel table over the loaded map; tests pass a fake.
func NewEgressRouteTable(table usidmap.Table) *EgressRouteTable {
	return &EgressRouteTable{table: table}
}

// buildKey composes egress_route_table's longest-prefix-match key for
// (tableID, prefix). The layout must match the datapath's struct
// egress_route_key byte for byte.
func buildKey(tableID uint32, prefix *net.IPNet) (prog.UsidEgressRouteKey, error) {
	if prefix == nil {
		return prog.UsidEgressRouteKey{}, errors.New("egressroutemap: egress_route_table: prefix is nil")
	}
	ones, bits := prefix.Mask.Size()
	if bits == 0 {
		return prog.UsidEgressRouteKey{}, fmt.Errorf("egressroutemap: egress_route_table: prefix %s has a bad mask", prefix)
	}

	key := prog.UsidEgressRouteKey{
		TableId:   tableID,
		Prefixlen: uint32(egressRouteKeyFixedBits + ones),
	}
	if v4 := prefix.IP.To4(); v4 != nil {
		key.Family = egressRouteFamilyINET4
		copy(key.Addr[:4], v4)
		return key, nil
	}
	v6 := prefix.IP.To16()
	if v6 == nil {
		return prog.UsidEgressRouteKey{}, fmt.Errorf("egressroutemap: egress_route_table: %s is not a valid prefix", prefix)
	}
	key.Family = egressRouteFamilyINET6
	copy(key.Addr[:], v6)
	return key, nil
}

// sidTo16 returns sid's raw 16 bytes in wire order, or an error if sid is not a
// genuine IPv6 address. SRv6 SIDs are IPv6-only in this architecture.
func sidTo16(sid net.IP) ([16]byte, error) {
	if sid == nil {
		return [16]byte{}, errors.New("egressroutemap: egress_route_table: sid is nil")
	}
	a, ok := netip.AddrFromSlice(sid)
	if !ok {
		return [16]byte{}, fmt.Errorf("egressroutemap: egress_route_table: %v is not a valid IP address", sid)
	}
	a = a.Unmap()
	if !a.Is6() || a.IsUnspecified() {
		return [16]byte{}, fmt.Errorf(
			"egressroutemap: egress_route_table: %s is not a usable SRv6 SID (must be a specified IPv6 address)", a)
	}
	return a.As16(), nil
}

// defaultRoutePolicy says whether a default route over an SRv6 uplink counts
// as a route to a SID.
type defaultRoutePolicy bool

const (
	// rejectDefault treats a default-route match as no route (egress shards).
	rejectDefault defaultRoutePolicy = false
	// allowDefault accepts a default-route match (remote nodes' SIDs).
	allowDefault defaultRoutePolicy = true
)

// ResolveOption changes how Register, RegisterECMP and ResolveNextHop resolve
// a SID's next hop.
type ResolveOption func(*resolveConfig)

type resolveConfig struct {
	policy defaultRoutePolicy
}

func newResolveConfig(opts []ResolveOption) resolveConfig {
	var cfg resolveConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return cfg
}

// AllowDefaultRoute accepts a SID whose route is a default route leaving
// through an SRv6 uplink. Callers resolving a remote node's SID pass it; shard
// selection never does. AcceptDefaultRoute is the process-wide counterpart.
func AllowDefaultRoute() ResolveOption {
	return func(c *resolveConfig) { c.policy = allowDefault }
}

// resolveLinkAndL2Fn is an override point so tests can substitute a fake
// resolver instead of touching the host network stack. Needed because Register
// calls the real netlink functions whether or not the usidmap.Table it was
// given is a fake.
var resolveLinkAndL2Fn = resolveLinkAndL2

// OverrideResolverForTest replaces the next-hop resolver Register, Refresh and
// the shard groups use, for tests in other packages that drive them against
// fake maps, and returns a function restoring it. fn answers for every
// default-route policy, and every SID counts as having a specific route. Never
// call it outside a test.
func OverrideResolverForTest(
	fn func(sid net.IP) (linkIndex int, dmac, smac net.HardwareAddr, err error),
) (restore func()) {
	prev, prevSpecific := resolveLinkAndL2Fn, specificRouteFn
	resolveLinkAndL2Fn = func(sid net.IP, _ defaultRoutePolicy) (int, net.HardwareAddr, net.HardwareAddr, error) {
		return fn(sid)
	}
	specificRouteFn = func(net.IP) error { return nil }
	return func() { resolveLinkAndL2Fn, specificRouteFn = prev, prevSpecific }
}

// uplinkIndexesFn is an override point so tests can state which links count as
// SRv6 uplinks without a host that has any. Production always leaves it at
// attach.UplinkIndexes.
var uplinkIndexesFn = attach.UplinkIndexes

// resolveLinkAndL2 resolves sid's immediate next hop: the link plus the
// destination and source MAC a packet must carry to reach it, from netlink and
// the kernel's neighbor cache.
//
// IPv6 resolution does not recurse through an indirect gateway on its own,
// which is why the flattening is needed. It duplicates srv6.resolveNextHop
// rather than calling it because that package already imports this one, so the
// reverse import would be a cycle. Resolving the L2 addresses as well as the
// link is what lets usid_egress avoid resolving them per packet; see struct
// egress_route_value in usid.c.
//
// A route that leaves through an interface the SRv6 datapath is not attached to
// is rejected as no route at all. An ordinary lookup cannot fail on a node
// whose management NIC carries an IPv6 default route, so a SID the fabric has
// not advertised yet resolves through management instead of failing, and the
// caller has no way to tell the two apart. Writing that result produces a
// correctly encapsulated packet on a network that has never heard of the
// destination locator, lost with no error at either end and no counter moving.
// It also defeats every caller that iterates candidate SIDs expecting an
// unreachable one to fail: with a default route in place, all of them
// "resolve".
//
// policy decides whether a default route over an uplink counts.
func resolveLinkAndL2(sid net.IP, policy defaultRoutePolicy) (linkIndex int, dmac, smac net.HardwareAddr, err error) {
	hop, err := resolveNextHop(sid, true, policy)
	if err != nil {
		// An unresolved neighbor still names the link and its MAC, so a caller
		// can keep the entry it already has (see neighborGrace).
		return hop.LinkIndex, nil, hop.SMAC, err
	}
	return hop.LinkIndex, hop.DMAC, hop.SMAC, nil
}

// ErrNoUplinkRoute is a SID with no specific route over an SRv6 uplink.
var ErrNoUplinkRoute = errors.New("no route over an SRv6 uplink")

// NextHop is where a packet encapsulated toward a SID leaves the node.
type NextHop struct {
	// LinkIndex is the SRv6 uplink the route to the SID leaves through.
	LinkIndex int
	// Gateway is the underlay next hop, the SID itself when it is on-link.
	Gateway net.IP
	// DMAC and SMAC are the next hop's and the uplink's MAC addresses.
	DMAC, SMAC net.HardwareAddr
}

// ResolveNextHop resolves sid's underlay next hop from the kernel's routes and
// neighbor cache, as Register does, without soliciting the neighbor. The error
// wraps ErrNoUplinkRoute when no specific route over an SRv6 uplink reaches
// sid, and ErrNeighborUnresolved when the next hop has no resolved neighbor;
// with the latter, the returned NextHop still names the link and gateway.
//
// A default route counts as no route unless opts include AllowDefaultRoute.
func ResolveNextHop(sid net.IP, opts ...ResolveOption) (NextHop, error) {
	return resolveNextHop(sid, false, newResolveConfig(opts).policy)
}

// resolveNextHop resolves sid's next hop, soliciting the neighbor when solicit
// is set. policy decides whether a default route over an uplink counts.
func resolveNextHop(sid net.IP, solicit bool, policy defaultRoutePolicy) (NextHop, error) {
	uplinks, err := uplinkIndexesFn()
	if err != nil {
		return NextHop{}, fmt.Errorf("resolve SRv6 uplinks to validate the route to %s: %w", sid, err)
	}

	routes, err := netlink.RouteGet(sid)
	if err != nil {
		return NextHop{}, fmt.Errorf("%w: no route to %s: %w", ErrNoUplinkRoute, sid, err)
	}
	if len(routes) == 0 {
		return NextHop{}, fmt.Errorf("%w: no route to %s", ErrNoUplinkRoute, sid)
	}
	linkIndex := routes[0].LinkIndex
	if _, ok := uplinks[linkIndex]; !ok {
		return NextHop{}, fmt.Errorf(
			"%w: no route to %s over an SRv6 uplink: it resolves out link %d, which the datapath is not "+
				"attached to (the fabric has most likely not advertised this SID yet and the lookup fell "+
				"through to a default route)", ErrNoUplinkRoute, sid, linkIndex)
	}
	if policy == rejectDefault {
		if err := rejectDefaultRoute(sid); err != nil {
			return NextHop{}, fmt.Errorf("%w: %w", ErrNoUplinkRoute, err)
		}
	}
	nextHop := routes[0].Gw
	if nextHop == nil {
		nextHop = sid // gateway itself is on-link
	}

	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil {
		return NextHop{}, fmt.Errorf("look up link %d: %w", linkIndex, err)
	}
	hop := NextHop{LinkIndex: linkIndex, Gateway: nextHop, SMAC: link.Attrs().HardwareAddr}

	if solicit {
		// resolveNeighbor wraps ErrNeighborUnresolved itself, only when
		// soliciting the neighbor did not resolve it.
		hop.DMAC, err = resolveNeighbor(linkIndex, nextHop)
	} else {
		hop.DMAC, err = lookupNeighbor(linkIndex, nextHop)
		if err == nil && hop.DMAC == nil {
			err = fmt.Errorf("%w for %s on link %d", ErrNeighborUnresolved, nextHop, linkIndex)
		} else if err != nil {
			err = fmt.Errorf("%w: %w", ErrNeighborUnresolved, err)
		}
	}
	if err != nil {
		hop.DMAC = nil
		return hop, fmt.Errorf("%w (next-hop for sid %s)", err, sid)
	}
	return hop, nil
}

// rejectDefaultRoute fails when the route sid matches is a default route,
// even one leaving through an SRv6 uplink. The fabric advertises every SID it
// can reach as a specific route, so a lookup that only finds the default has
// lost that advertisement: the SID's node is gone, and the upstream router
// behind the default has never heard of its locator. Accepting it would keep
// a dead shard reachable and its tenants pinned to it for as long as the node
// is down. Only egress shard SIDs are checked; see AllowDefaultRoute.
//
// A kernel that cannot answer a FIB-match lookup cannot tell the two apart, so
// the check is skipped there rather than failing every SID. So is a process
// that called AcceptDefaultRoute.
func rejectDefaultRoute(sid net.IP) error {
	if defaultRouteAccepted.Load() {
		return nil
	}
	matched, err := netlink.RouteGetWithOptions(sid, &netlink.RouteGetOptions{FIBMatch: true})
	if err != nil || len(matched) == 0 {
		return nil
	}
	if dst := matched[0].Dst; dst == nil || isDefault(dst) {
		return fmt.Errorf(
			"no route to %s over an SRv6 uplink: only a default route matches it, so the fabric no longer "+
				"advertises it", sid)
	}
	return nil
}

// defaultRouteAccepted is set by AcceptDefaultRoute.
var defaultRouteAccepted atomic.Bool

// AcceptDefaultRoute makes a default route an acceptable route to any SID for
// the rest of the process, turning off rejectDefaultRoute. A process that
// resolves shard SIDs too passes AllowDefaultRoute per call instead.
//
// It is for a process that resolves SIDs from a network namespace that never
// holds fabric routes. The ingress sidecar runs in Envoy's pod namespace, whose
// only route is the default toward the host, and the host carries the fabric's
// specific routes. There a default-route match is the only answer a reachable
// SID can ever give, so rejecting it would refuse every backend.
func AcceptDefaultRoute() {
	defaultRouteAccepted.Store(true)
}

// DefaultRouteAccepted reports whether AcceptDefaultRoute has been called.
func DefaultRouteAccepted() bool {
	return defaultRouteAccepted.Load()
}

func isDefault(dst *net.IPNet) bool {
	ones, _ := dst.Mask.Size()
	return ones == 0
}

// resolveNeighbor returns nextHop's resolved L2 address on linkIndex, actively
// soliciting the kernel to populate it when a passive cache read finds
// nothing.
//
// A cache read alone is not enough. A new pod namespace, or any link that has
// never sent traffic toward nextHop, starts with an empty cache, and installing
// an egress route generates no traffic that would populate it. A same-node next
// hop can otherwise stay unresolved for a pod's entire uptime while a single
// manual ping resolves it instantly.
func resolveNeighbor(linkIndex int, nextHop net.IP) (net.HardwareAddr, error) {
	if mac, err := lookupNeighbor(linkIndex, nextHop); err != nil {
		return nil, err
	} else if mac != nil {
		return mac, nil
	}

	solicitNeighbor(linkIndex, nextHop)

	deadline := time.Now().Add(neighborResolveTimeout)
	for {
		mac, err := lookupNeighbor(linkIndex, nextHop)
		if err != nil {
			return nil, err
		}
		if mac != nil {
			return mac, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w for %s on link %d after soliciting it", ErrNeighborUnresolved, nextHop, linkIndex)
		}
		time.Sleep(neighborResolvePollInterval)
	}
}

// solicitNeighbor asks the kernel to resolve nextHop's L2 address the way
// ordinary traffic would, by sending it a packet. Installing an egress route
// generates no traffic of its own, so nothing else does this on Register's
// behalf.
//
// An administrative NeighSet with NUD_NONE and NTF_USE, the documented "mark as
// used, please resolve" signal, does not work here: against a live veth pair
// with an empty cache it parks the entry in NUD_INCOMPLETE and never carries it
// further, while sending a real packet resolves it in well under a
// millisecond.
//
// The destination port needs no listener, and what becomes of the datagram past
// this host's output path is irrelevant. Constructing and writing it is what
// drives the kernel to resolve the neighbor before the packet reaches the wire.
// Errors from Dial and Write are ignored deliberately: resolveNeighbor's poll
// loop is the only judge of whether this worked.
//
// The destination carries linkIndex as its zone. A link-local next hop needs
// one: without a scope ID the kernel refuses the connect with EINVAL, so
// nothing is sent and the next hop never resolves. The kernel ignores the zone
// for any other address.
func solicitNeighbor(linkIndex int, nextHop net.IP) {
	dialer := &net.Dialer{Timeout: neighborSolicitDialTimeout}
	host := nextHop.String() + "%" + strconv.Itoa(linkIndex)
	conn, err := dialer.DialContext(context.Background(), "udp6", net.JoinHostPort(host, "9"))
	if err != nil {
		return
	}
	defer conn.Close() //nolint:errcheck // best-effort solicit; nothing to react to either way
	_, _ = conn.Write([]byte{0})
}

// lookupNeighbor reads linkIndex's IPv6 neighbor cache for nextHop without
// soliciting. It is resolveNeighbor's passive fast path and its poll step once
// a solicit is in flight.
func lookupNeighbor(linkIndex int, nextHop net.IP) (net.HardwareAddr, error) {
	neighs, err := nldump.NeighList(linkIndex, netlink.FAMILY_V6)
	if err != nil {
		return nil, fmt.Errorf("list neighbors on link %d: %w", linkIndex, err)
	}
	for _, n := range neighs {
		if n.IP.Equal(nextHop) && len(n.HardwareAddr) == 6 {
			return n.HardwareAddr, nil
		}
	}
	return nil, nil
}

// Register installs or replaces egress_route_table's entry for prefix in Linux
// VRF table tableID, encapsulating toward sid.
//
// It resolves sid's link and L2 addresses here, at registration time, and
// stores them in the entry, because usid_egress cannot resolve them at packet
// time. Register therefore fails when there is no route or no resolvable
// neighbor yet, and a caller iterating candidate SIDs must tolerate that.
//
// A default route counts as no route unless opts include AllowDefaultRoute.
func (t *EgressRouteTable) Register(tableID uint32, prefix *net.IPNet, sid net.IP, opts ...ResolveOption) error {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register: %w", err)
	}
	rawSID, err := sidTo16(sid)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register: %w", err)
	}
	linkIndex, dmac, smac, err := resolveLinkAndL2Fn(sid, newResolveConfig(opts).policy)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register: resolve link/L2 for sid %s: %w", sid, err)
	}

	value := prog.UsidEgressRouteValue{Sid: rawSID, LinkIfindex: uint32(linkIndex)}
	copy(value.Dmac[:], dmac)
	copy(value.Smac[:], smac)

	if err := t.table.Put(key, value); err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register table=%d prefix=%s: %w", tableID, prefix, err)
	}
	return nil
}

// RegisterPassThrough installs or replaces egress_route_table's entry for
// prefix in Linux VRF table tableID as a local pass-through. Unlike Register it
// never encapsulates: it exists so this exact prefix wins the longest-prefix
// lookup over a shorter entry, in practice the VRF's ::/0 NAT66 default.
// usid_egress recognises it by link_ifindex == 0 and defers to the kernel
// instead of redirecting.
//
// Callers register their own attachment's IPAM-assigned prefix here at CNI ADD
// time, for every VRF that prefix lives in. Without it, two attachments sharing
// a VRF on one node, with a working connected route between them, have that
// traffic hijacked by the ::/0 default and redirected toward a NAT66 shard
// instead of delivered locally.
//
// Nothing is resolved here, unlike Register: a pass-through entry carries no
// SID and is never encapsulated toward.
func (t *EgressRouteTable) RegisterPassThrough(tableID uint32, prefix *net.IPNet) error {
	return t.RegisterPassThroughAs(tableID, prefix, PassThroughCNI)
}

// PassThroughOwner names the writer of a pass-through entry. It is kept in the
// entry's first SID byte, which usid_egress never reads for a pass-through, so
// a writer can find and remove its own entries without touching another's.
type PassThroughOwner byte

const (
	// PassThroughCNI owns the entries RegisterPassThrough writes: a
	// workload attachment's prefixes and gateways.
	PassThroughCNI PassThroughOwner = 0
	// PassThroughEdge owns the entries galactic-edge writes: an edge
	// attachment's address, and each prefix of a route the attachment
	// holds. galactic-router's withdrawals keep them
	// (UnregisterUnlessPassThroughAs).
	PassThroughEdge PassThroughOwner = 1
	// PassThroughLocal owns the entries Worker's Local module writes for the
	// prefixes its own handoffs serve, such as a routed link's pod address.
	// usid_egress passes them to the kernel like any pass-through.
	PassThroughLocal PassThroughOwner = 2
	// PassThroughLocalNAT owns the entries that steer a VPC's traffic into
	// its service-internal veth pair: a tenant's packet that usid_egress
	// passes through one of them is redirected into the pair by the Local
	// tc program on the tenant's interface (internal/plumbing/ebpf/localprog).
	// The resolver that selects a Local NAT shard writes them.
	PassThroughLocalNAT PassThroughOwner = 3
)

// RegisterPassThroughAs is RegisterPassThrough for an entry owner owns.
func (t *EgressRouteTable) RegisterPassThroughAs(tableID uint32, prefix *net.IPNet, owner PassThroughOwner) error {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register pass-through: %w", err)
	}
	var value prog.UsidEgressRouteValue
	value.Sid[0] = byte(owner)
	if err := t.table.Put(key, value); err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register pass-through table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	return nil
}

// UnregisterPassThroughAs removes the entry for (tableID, prefix) only while
// it is a pass-through entry owner owns, and reports whether it removed one.
// It reads the entry just before deleting it, so an encapsulating entry
// another writer installed for the same prefix since the caller last looked is
// kept; one installed between that read and the delete is not, as the map
// offers no compare-and-delete.
func (t *EgressRouteTable) UnregisterPassThroughAs(
	tableID uint32, prefix *net.IPNet, owner PassThroughOwner,
) (bool, error) {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return false, fmt.Errorf("egressroutemap: egress_route_table: unregister pass-through: %w", err)
	}
	// A lookup bounded by the key's own length answers with the exact entry
	// when there is one. Otherwise it answers with a shorter entry, and the
	// delete below then finds no entry of the key's own.
	var value prog.UsidEgressRouteValue
	if err := t.table.Lookup(key, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("egressroutemap: egress_route_table: unregister pass-through table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	if value.LinkIfindex != 0 || PassThroughOwner(value.Sid[0]) != owner {
		return false, nil
	}
	if err := t.table.Delete(key); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("egressroutemap: egress_route_table: unregister pass-through table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	return true, nil
}

// Entries returns every entry of Linux VRF table tableID by its exact prefix,
// with whether it is a pass-through entry and, if so, its owner. It walks the
// whole map, every table's entries, once.
func (t *EgressRouteTable) Entries(tableID uint32) (map[netip.Prefix]Entry, error) {
	entries := map[netip.Prefix]Entry{}
	var (
		key   prog.UsidEgressRouteKey
		value prog.UsidEgressRouteValue
	)
	iter := t.table.Iterate()
	for iter.Next(&key, &value) {
		if key.TableId != tableID {
			continue
		}
		ipnet := keyPrefix(key)
		addr, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		ones, _ := ipnet.Mask.Size()
		entries[netip.PrefixFrom(addr.Unmap(), ones)] = Entry{
			Owner: PassThroughOwner(value.Sid[0]), PassThrough: value.LinkIfindex == 0,
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("egressroutemap: egress_route_table: list table %d: %w", tableID, err)
	}
	return entries, nil
}

// Entry describes one egress_route_table entry for Entries.
type Entry struct {
	// PassThrough is false for an entry that encapsulates.
	PassThrough bool
	// Owner is the pass-through entry's owner; meaningless when PassThrough
	// is false.
	Owner PassThroughOwner
}

// Lookup reads the entry egress_route_table resolves (tableID, prefix) to and
// reports whether there is one. Against the kernel map this is a
// longest-prefix match bounded by prefix's own length, so a shorter entry
// covering prefix, such as ::/0, answers for it. Prefixes reports which
// prefixes have an entry of their own.
func (t *EgressRouteTable) Lookup(tableID uint32, prefix *net.IPNet) (sid net.IP, ok bool, err error) {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return nil, false, fmt.Errorf("egressroutemap: egress_route_table: lookup: %w", err)
	}
	var value prog.UsidEgressRouteValue
	if err := t.table.Lookup(key, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("egressroutemap: egress_route_table: lookup table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	sid = make(net.IP, 16)
	copy(sid, value.Sid[:])
	return sid, true, nil
}

// Row is the egress_route_table entry a lookup answered with.
type Row struct {
	// SID is the entry's SID: the destination of an encapsulating entry.
	SID net.IP
	// LinkIndex, DMAC and SMAC are the next hop stored with an encapsulating
	// entry.
	LinkIndex  int
	DMAC, SMAC net.HardwareAddr
	// PassThrough is an entry usid_egress defers to the kernel.
	PassThrough bool
	// Sentinel is an entry naming an egress shard group.
	Sentinel bool
}

// LookupRow is Lookup returning the whole entry: the entry egress_route_table
// resolves (tableID, prefix) to with a longest-prefix match bounded by
// prefix's length, as usid_egress does for a packet to prefix's address.
func (t *EgressRouteTable) LookupRow(tableID uint32, prefix *net.IPNet) (Row, bool, error) {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return Row{}, false, fmt.Errorf("egressroutemap: egress_route_table: lookup: %w", err)
	}
	var value prog.UsidEgressRouteValue
	if err := t.table.Lookup(key, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return Row{}, false, nil
		}
		return Row{}, false, fmt.Errorf("egressroutemap: egress_route_table: lookup table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	row := Row{
		SID:         append(net.IP(nil), value.Sid[:]...),
		LinkIndex:   int(value.LinkIfindex),
		DMAC:        append(net.HardwareAddr(nil), value.Dmac[:]...),
		SMAC:        append(net.HardwareAddr(nil), value.Smac[:]...),
		PassThrough: value.LinkIfindex == 0,
		Sentinel:    isGroupSentinel(value),
	}
	return row, true, nil
}

// Prefixes returns every prefix egress_route_table holds an entry of its own
// for, in CIDR string form, keyed by Linux VRF table ID. It walks the whole
// map once. Unlike Lookup it never answers for one prefix with a shorter one.
func (t *EgressRouteTable) Prefixes() (map[uint32]map[string]struct{}, error) {
	byTable := map[uint32]map[string]struct{}{}
	var (
		key   prog.UsidEgressRouteKey
		value prog.UsidEgressRouteValue
	)
	iter := t.table.Iterate()
	for iter.Next(&key, &value) {
		prefix := keyPrefix(key)
		if byTable[key.TableId] == nil {
			byTable[key.TableId] = map[string]struct{}{}
		}
		byTable[key.TableId][prefix.String()] = struct{}{}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("egressroutemap: egress_route_table: list prefixes: %w", err)
	}
	return byTable, nil
}

// UnregisterUnlessPassThroughAs is Unregister, except that it keeps a
// pass-through entry owner owns. The map's lookup is longest-prefix, so a
// pass-through answer is either the key's own entry or a shorter one; in the
// second case the key has no entry to remove. It reads the entry just before
// deleting it, so an owner's entry written between that read and the delete
// is removed, as the map offers no compare-and-delete.
func (t *EgressRouteTable) UnregisterUnlessPassThroughAs(tableID uint32, prefix *net.IPNet,
	owner PassThroughOwner) error {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: unregister: %w", err)
	}
	var value prog.UsidEgressRouteValue
	switch err := t.table.Lookup(key, &value); {
	case errors.Is(err, ebpf.ErrKeyNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("egressroutemap: egress_route_table: unregister table=%d prefix=%s: %w", tableID, prefix, err)
	case value.LinkIfindex == 0 && PassThroughOwner(value.Sid[0]) == owner:
		return nil
	}
	return t.Unregister(tableID, prefix)
}

// Unregister removes egress_route_table's entry for (tableID, prefix). An entry
// that is already absent is not an error, matching the other map writers in
// this codebase. An entry naming an ECMP group takes its group with it.
func (t *EgressRouteTable) Unregister(tableID uint32, prefix *net.IPNet) error {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: unregister: %w", err)
	}
	groupID, hadGroup := t.ownedECMPGroup(key)
	if err := t.table.Delete(key); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return fmt.Errorf("egressroutemap: egress_route_table: unregister table=%d prefix=%s: %w", tableID, prefix, err)
	}
	t.deleteECMPGroup(groupID, hadGroup)
	return nil
}

// UnregisterIfSID removes the entry for (tableID, prefix) only while it
// encapsulates toward sid, alone or as one path of its ECMP group, or toward
// any SID when sid is nil. It keeps a shard group sentinel, a pass-through
// entry owner owns, and every pass-through entry when sid is nil. It reads the
// entry just before deleting it, as the map offers no compare-and-delete.
func (t *EgressRouteTable) UnregisterIfSID(tableID uint32, prefix *net.IPNet, sid net.IP,
	owner PassThroughOwner) error {
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: unregister: %w", err)
	}
	var rawSID [16]byte
	if sid != nil {
		if rawSID, err = sidTo16(sid); err != nil {
			return fmt.Errorf("egressroutemap: egress_route_table: unregister: %w", err)
		}
	}
	var value prog.UsidEgressRouteValue
	switch err := t.table.Lookup(key, &value); {
	case errors.Is(err, ebpf.ErrKeyNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("egressroutemap: egress_route_table: unregister table=%d prefix=%s: %w", tableID, prefix, err)
	case isGroupSentinel(value):
		return nil
	case value.LinkIfindex == 0 && (sid == nil || PassThroughOwner(value.Sid[0]) == owner):
		return nil
	case isECMPSentinel(value):
		if sid != nil && !t.ecmpGroupHasSID(key, rawSID) {
			return nil
		}
	case sid != nil && value.Sid != rawSID:
		return nil
	}
	// The lookup is longest-prefix, so the entry read may be a shorter one
	// covering prefix; deleting the exact key then finds nothing.
	return t.Unregister(tableID, prefix)
}

// NodeSourceAddress is the read/write API for node_src_addr_table: this node's
// underlay-facing source address, the value usid_egress writes into every outer
// header it pushes.
type NodeSourceAddress struct {
	table usidmap.Table
}

// NewNodeSourceAddress wraps table as a NodeSourceAddress. Production callers
// use OpenPinnedNodeSourceAddress; tests pass a fake.
func NewNodeSourceAddress(table usidmap.Table) *NodeSourceAddress {
	return &NodeSourceAddress{table: table}
}

// nodeSourceAddressKey is node_src_addr_table's only valid key --
// BPF_MAP_TYPE_ARRAY, one entry, matching usid.c's own `src_key = 0`.
const nodeSourceAddressKey = uint32(0)

// Set writes this node's source address. Called once at datapath registration
// time rather than per CNI ADD or DEL, since the value is a per-node constant.
//
// addr must be a specified IPv6 address. usid_egress treats an all-zero entry
// as "not configured yet" and fails open rather than encapsulate with a garbage
// source, and an array map has no genuine missing-key state to signal that any
// other way.
func (n *NodeSourceAddress) Set(addr net.IP) error {
	raw, err := sidTo16(addr) // identical validation: a specified, non-unspecified IPv6 address
	if err != nil {
		return fmt.Errorf("egressroutemap: node_src_addr_table: set: %w", err)
	}
	if err := n.table.Put(nodeSourceAddressKey, raw); err != nil {
		return fmt.Errorf("egressroutemap: node_src_addr_table: set %s: %w", addr, err)
	}
	return nil
}

// Get reads this node's registered source address and reports whether one has
// ever been Set. An unset, all-zero entry reports ok false rather than an
// all-zero address.
func (n *NodeSourceAddress) Get() (addr net.IP, ok bool, err error) {
	var raw [16]byte
	if err := n.table.Lookup(nodeSourceAddressKey, &raw); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("egressroutemap: node_src_addr_table: get: %w", err)
	}
	a, _ := netip.AddrFromSlice(raw[:])
	if !a.IsValid() || a.IsUnspecified() {
		return nil, false, nil
	}
	return net.IP(raw[:]), true, nil
}

// PublicUplink is the read/write API for public_uplink_table: this node's
// fabric-uplink next hops, one row per SRv6/underlay-facing interface.
// usid_egress redirects a DSR backend's VIP-sourced reply to one of the live
// rows, chosen per flow, right after apply_vip_xlat rewrites its source,
// bypassing egress_route_table's NAT66 default. Without it such a reply is
// re-translated through a shard and the client discards it. Which row a flow
// takes is public_uplink_slot_table's, which PublicUplink rewrites with the
// rows.
type PublicUplink struct {
	table, slots usidmap.Table
}

// NewPublicUplink wraps table (public_uplink_table) and slots
// (public_uplink_slot_table) as a PublicUplink. Production callers use
// OpenPinnedPublicUplink; tests pass fakes.
func NewPublicUplink(table, slots usidmap.Table) *PublicUplink {
	return &PublicUplink{table: table, slots: slots}
}

// PublicUplinkRows is public_uplink_table's row count, USID_PUBLIC_UPLINK_ROWS
// in usid.c: the most uplinks a node's replies are spread across.
const PublicUplinkRows = 8

// UplinkRow is one public_uplink_table row: the interface to redirect out of,
// and the destination and source MAC that reach its next hop. A zero LinkIndex
// marks the row down, and usid_egress never picks it.
type UplinkRow struct {
	LinkIndex  int
	DMAC, SMAC net.HardwareAddr
}

// Live reports whether usid_egress may pick r.
func (r UplinkRow) Live() bool { return r.LinkIndex != 0 }

// equal reports whether r and o write the same row.
func (r UplinkRow) equal(o UplinkRow) bool {
	if !r.Live() || !o.Live() {
		return r.Live() == o.Live()
	}
	return r.LinkIndex == o.LinkIndex && bytes.Equal(r.DMAC, o.DMAC) && bytes.Equal(r.SMAC, o.SMAC)
}

// value is r as public_uplink_table holds it.
func (r UplinkRow) value() prog.UsidPublicUplinkValue {
	if !r.Live() {
		return prog.UsidPublicUplinkValue{}
	}
	value := prog.UsidPublicUplinkValue{LinkIfindex: uint32(r.LinkIndex)}
	copy(value.Dmac[:], r.DMAC)
	copy(value.Smac[:], r.SMAC)
	return value
}

// validateRows checks rows fit the table and every live row has 6-byte MACs.
func validateRows(rows []UplinkRow) error {
	if len(rows) > PublicUplinkRows {
		return fmt.Errorf("egressroutemap: public_uplink_table: %d rows, at most %d fit", len(rows), PublicUplinkRows)
	}
	for i, r := range rows {
		if r.LinkIndex < 0 {
			return fmt.Errorf("egressroutemap: public_uplink_table: row %d: negative link index %d", i, r.LinkIndex)
		}
		if r.Live() && (len(r.DMAC) != 6 || len(r.SMAC) != 6) {
			return fmt.Errorf("egressroutemap: public_uplink_table: row %d: dmac and smac must both be 6 bytes, "+
				"got %d and %d", i, len(r.DMAC), len(r.SMAC))
		}
	}
	return nil
}

// SetRows writes every row of the table: rows[i] into row i, and a down row
// into each row past len(rows). It also writes every slot of
// public_uplink_slot_table to the live row prog.AssignPublicUplinkSlots picks.
// Called at datapath registration time, the same lifecycle as
// NodeSourceAddress.Set; UpdateRows rewrites the rows as the uplinks change.
// Live rows are written first, then the slots, then the down rows, so a slot
// never points at a row that is down or not yet written.
func (p *PublicUplink) SetRows(rows []UplinkRow) error {
	if err := validateRows(rows); err != nil {
		return err
	}
	_, err := p.writeRows(rows, nil)
	return err
}

// UpdateRows writes rows as SetRows does, but only the rows and slots that
// differ from what the tables hold, and reports whether it wrote any. A node
// whose uplink loses its carrier or neighbor calls it with the rows it
// resolves now.
func (p *PublicUplink) UpdateRows(rows []UplinkRow) (changed bool, err error) {
	if err := validateRows(rows); err != nil {
		return false, err
	}
	current, _, err := p.Rows()
	if err != nil {
		return false, err
	}
	return p.writeRows(rows, current)
}

// writeRows writes each row of rows (padded with down rows) that differs from
// current, and each slot that differs from what public_uplink_slot_table
// holds: live rows, then slots, then down rows. A nil current writes every row
// and every slot.
func (p *PublicUplink) writeRows(rows, current []UplinkRow) (bool, error) {
	want := make([]UplinkRow, PublicUplinkRows)
	copy(want, rows)
	live := make([]bool, PublicUplinkRows)
	for i, r := range want {
		live[i] = r.Live()
	}
	changed := false
	writeRows := func(wantLive bool) error {
		for i, r := range want {
			if r.Live() != wantLive || (current != nil && r.equal(current[i])) {
				continue
			}
			if err := p.table.Put(uint32(i), r.value()); err != nil {
				return fmt.Errorf("egressroutemap: public_uplink_table: write row %d: %w", i, err)
			}
			changed = true
		}
		return nil
	}
	if err := writeRows(true); err != nil {
		return changed, err
	}
	for slot, row := range prog.AssignPublicUplinkSlots(live) {
		if current != nil {
			var have uint32
			err := p.slots.Lookup(uint32(slot), &have)
			if err == nil && have == row {
				continue
			}
			if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return changed, fmt.Errorf("egressroutemap: public_uplink_slot_table: read slot %d: %w", slot, err)
			}
			if errors.Is(err, ebpf.ErrKeyNotExist) && row == 0 {
				continue
			}
		}
		if err := p.slots.Put(uint32(slot), row); err != nil {
			return changed, fmt.Errorf("egressroutemap: public_uplink_slot_table: write slot %d: %w", slot, err)
		}
		changed = true
	}
	return changed, writeRows(false)
}

// Rows reads every row of the table, PublicUplinkRows of them, and reports
// whether any is live. A row never written reads as down.
func (p *PublicUplink) Rows() (rows []UplinkRow, anyLive bool, err error) {
	rows = make([]UplinkRow, PublicUplinkRows)
	for i := range rows {
		var value prog.UsidPublicUplinkValue
		if err := p.table.Lookup(uint32(i), &value); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return nil, false, fmt.Errorf("egressroutemap: public_uplink_table: read row %d: %w", i, err)
		}
		if value.LinkIfindex == 0 {
			continue
		}
		rows[i] = UplinkRow{
			LinkIndex: int(value.LinkIfindex),
			DMAC:      append(net.HardwareAddr{}, value.Dmac[:]...),
			SMAC:      append(net.HardwareAddr{}, value.Smac[:]...),
		}
		anyLive = true
	}
	return rows, anyLive, nil
}

// NoUplink is the link index fabric_uplink_table holds when the node has a
// public side and no usable fabric next hop: usid_egress then drops a
// private-service tunnel packet instead of falling back to the public side.
// It matches FABRIC_UPLINK_NONE in usid.c.
const NoUplink = uint32(0xFFFFFFFF)

// FabricUplink is the read/write API for fabric_uplink_table, a one-row map in
// public_uplink_table's row shape: this node's fabric next hop, where
// service_remote_encap sends a private-service tunnel packet. It differs from
// public_uplink_table's rows only on a node with a public side, whose DSR
// replies leave through that side while tunnel packets must stay on the
// fabric.
type FabricUplink struct {
	table usidmap.Table
}

// NewFabricUplink wraps table as fabric_uplink_table. Production callers use
// OpenPinnedFabricUplink; tests pass a fake.
func NewFabricUplink(table usidmap.Table) *FabricUplink {
	return &FabricUplink{table: table}
}

// fabricUplinkKey is fabric_uplink_table's only valid key. The map is a
// one-entry array, matching node_src_addr_table.
const fabricUplinkKey = uint32(0)

// Set writes the next hop. linkIndex is the interface to redirect out of, and
// dmac and smac the Ethernet addressing to reach that next hop, both exactly 6
// bytes. Called at datapath registration time; Update rewrites it as the
// uplink changes.
//
// linkIndex 0 is rejected: service_remote_encap reads it as "not configured
// yet" and falls back to public_uplink_table rather than redirect out a
// nonexistent interface.
func (f *FabricUplink) Set(linkIndex int, dmac, smac net.HardwareAddr) error {
	if linkIndex == 0 {
		return fmt.Errorf("egressroutemap: %s: set: linkIndex must not be 0", prog.UsidMapFabricUplinkTable)
	}
	if len(dmac) != 6 || len(smac) != 6 {
		return fmt.Errorf("egressroutemap: %s: set: dmac and smac must both be 6 bytes, got %d and %d",
			prog.UsidMapFabricUplinkTable, len(dmac), len(smac))
	}
	value := prog.UsidPublicUplinkValue{LinkIfindex: uint32(linkIndex)}
	copy(value.Dmac[:], dmac)
	copy(value.Smac[:], smac)
	if err := f.table.Put(fabricUplinkKey, value); err != nil {
		return fmt.Errorf("egressroutemap: %s: set: %w", prog.UsidMapFabricUplinkTable, err)
	}
	return nil
}

// Update writes the next hop as Set does, unless it already holds exactly
// that, and reports whether it wrote. A node whose uplink loses its carrier or
// neighbor calls it with the next hop it resolves now.
func (f *FabricUplink) Update(linkIndex int, dmac, smac net.HardwareAddr) (changed bool, err error) {
	cur, curDmac, curSmac, ok, err := f.Get()
	if err != nil {
		return false, err
	}
	if ok && cur == linkIndex && bytes.Equal(curDmac, dmac) && bytes.Equal(curSmac, smac) {
		return false, nil
	}
	if err := f.Set(linkIndex, dmac, smac); err != nil {
		return false, err
	}
	return true, nil
}

// Get reads the registered next hop and reports whether one has ever been Set.
// An unset entry reports ok false; one holding NoUplink reports ok true with
// linkIndex NoUplink, so a refresh rewrites it once a fabric next hop
// resolves.
func (f *FabricUplink) Get() (linkIndex int, dmac, smac net.HardwareAddr, ok bool, err error) {
	var value prog.UsidPublicUplinkValue
	if err := f.table.Lookup(fabricUplinkKey, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, nil, nil, false, nil
		}
		return 0, nil, nil, false, fmt.Errorf("egressroutemap: %s: get: %w", prog.UsidMapFabricUplinkTable, err)
	}
	if value.LinkIfindex == 0 {
		return 0, nil, nil, false, nil
	}
	dmac = append(net.HardwareAddr{}, value.Dmac[:]...)
	smac = append(net.HardwareAddr{}, value.Smac[:]...)
	return int(value.LinkIfindex), dmac, smac, true, nil
}

// SetNone writes NoUplink unless the row already holds it, and reports
// whether it wrote.
func (f *FabricUplink) SetNone() (changed bool, err error) {
	var value prog.UsidPublicUplinkValue
	if err := f.table.Lookup(fabricUplinkKey, &value); err == nil && value.LinkIfindex == NoUplink {
		return false, nil
	}
	if err := f.table.Put(fabricUplinkKey, prog.UsidPublicUplinkValue{LinkIfindex: NoUplink}); err != nil {
		return false, fmt.Errorf("egressroutemap: %s: set none: %w", prog.UsidMapFabricUplinkTable, err)
	}
	return true, nil
}

// RefreshResult reports what one Refresh sweep saw and did.
type RefreshResult struct {
	// Scanned is every entry the sweep read, pass-through entries included.
	Scanned int
	// Refreshed is the entries whose link or L2 addresses had changed and were
	// rewritten, Reselected entries included.
	Refreshed int
	// Reselected is the entries moved to a different egress shard, because a
	// shard ahead of the one they pointed at became reachable or the one they
	// pointed at stopped being.
	Reselected int
	// Unresolved is the encapsulating entries whose SID could not be resolved
	// this time round. Their existing value is left in place.
	Unresolved int
	// Skipped is the entries left alone because another network namespace owns
	// them, counted separately from the pass-through entries that have nothing
	// to resolve.
	Skipped int
	// Grouped is the shard-bound entries rewritten to the shard group
	// sentinel, in hashed mode.
	Grouped int
	// Ungrouped is the shard group sentinels rewritten back to a single shard,
	// in ordered mode.
	Ungrouped int
	// InGroup is the shard group sentinels left in place: in hashed mode
	// because they already name their class's group, or because no group
	// serves their class; in ordered mode because no configured shard
	// resolves for them yet.
	InGroup int
	// Removed is the shard group sentinels deleted in hashed mode because
	// their route's class is no longer configured.
	Removed int
	// LocalNAT is the class routes rewritten to a PassThroughLocalNAT entry,
	// in ordered mode, because their table's egress_local_shard row makes
	// this node's own shard the first usable one.
	LocalNAT int
	// LocalRestored is the PassThroughLocalNAT class routes rewritten back
	// to a shard SID or a group sentinel, because their table lost its row
	// or a shard ahead of the local one resolves.
	LocalRestored int
	// GroupRoutes counts, by group ID, the sentinels egress_route_table holds
	// once the sweep's writes are done: those left in place and those just
	// written. Valid only when Refresh returns no error.
	GroupRoutes map[uint32]int
}

// SentinelRoutes is the total of GroupRoutes: every route still naming a
// shard group.
func (r RefreshResult) SentinelRoutes() int {
	n := 0
	for _, c := range r.GroupRoutes {
		n += c
	}
	return n
}

// RefreshOption adjusts one Refresh sweep.
type RefreshOption func(*refreshConfig)

type refreshConfig struct {
	groupFor func(prefix *net.IPNet) (uint32, bool)
	layout   *ClassLayout
	// tenantRouteTables are tables whose tenant routes another writer
	// re-resolves.
	tenantRouteTables map[uint32]struct{}
	// localShards, when set, is egress_local_shard's rows by VRF table. Nil
	// leaves every PassThroughLocalNAT entry alone and places nothing on
	// this node's own shard.
	localShards map[uint32]uformat.LocatorKey
}

// WithLocalShards hands the sweep egress_local_shard's rows. In ordered
// mode, a class route in a table with a row goes to the first configured
// shard that is usable, where the row's shard counts as usable; when that is
// the row's shard, the route becomes a PassThroughLocalNAT entry carrying the
// tenant's Argument, which local_link_rx sends into the VPC's pair. A
// PassThroughLocalNAT class route carrying an Argument is the sweep's own: it
// is rewritten back to a shard SID once its table has no row, or a shard
// ahead of the local one resolves, and onto the class's group in hashed
// mode. A row whose shard SID is not a well-formed uSID is ignored. A table
// with no row is swept exactly as without this option.
func WithLocalShards(rows map[uint32]LocalShard) RefreshOption {
	return func(c *refreshConfig) {
		c.localShards = make(map[uint32]uformat.LocatorKey, len(rows))
		for table, row := range rows {
			if key, err := uformat.LocatorKeyFromAddr(row.ShardSID); err == nil {
				c.localShards[table] = key
			}
		}
	}
}

// localClassRoute builds the PassThroughLocalNAT entry for a class route,
// with the tenant's Argument where a sentinel keeps it, in SID bytes 8 and 9.
// usid_egress and local_link_rx read neither for a pass-through.
func localClassRoute(argument uint16) prog.UsidEgressRouteValue {
	var value prog.UsidEgressRouteValue
	value.Sid[0] = byte(PassThroughLocalNAT)
	value.Sid[8] = byte(argument>>8) & 0x0F
	value.Sid[9] = byte(argument)
	return value
}

// localClassArgument returns the Argument a PassThroughLocalNAT class route
// the sweep wrote carries, and false for any other entry: another owner's, or
// one with no Argument, such as an entry Galactic Worker wrote itself.
func localClassArgument(key prog.UsidEgressRouteKey, value prog.UsidEgressRouteValue) (uint16, bool) {
	if value.LinkIfindex != 0 || PassThroughOwner(value.Sid[0]) != PassThroughLocalNAT {
		return 0, false
	}
	if _, ok := ClassForRoute(keyPrefix(key)); !ok {
		return 0, false
	}
	argument := uint16(value.Sid[8]&0x0F)<<8 | uint16(value.Sid[9])
	return argument, argument != 0
}

// RegisterLocalShard installs the PassThroughLocalNAT class route for prefix
// in Linux VRF table tableID when sid is on local's locator, local being the
// shard SID of the table's egress_local_shard row. The entry carries sid's
// Argument and is the one an ordered-mode Refresh writes and keeps while the
// row's shard comes first, so a VPC with a row takes this node's own shard
// from its first attachment. Nothing is resolved: the shard is reached
// through the VPC's veth pair, not an uplink.
//
// It writes nothing and returns false, with a nil error, when sid is on
// another locator, prefix is not a translation class route, or sid carries no
// Argument, which a later sweep would need to restore the route to a shard
// SID. The caller then tries sid as a remote shard.
func (t *EgressRouteTable) RegisterLocalShard(
	tableID uint32, prefix *net.IPNet, sid net.IP, local netip.Addr,
) (bool, error) {
	if _, class := ClassForRoute(prefix); !class {
		return false, nil
	}
	fields, err := decodeSID(sid)
	if err != nil || fields.Argument == 0 {
		return false, nil
	}
	want, err := uformat.LocatorKeyFromAddr(local)
	if err != nil {
		return false, nil
	}
	if got, err := uformat.NewLocatorKey(fields.Block, fields.NodeID); err != nil || got != want {
		return false, nil
	}
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return false, fmt.Errorf("egressroutemap: egress_route_table: register local shard: %w", err)
	}
	if err := t.table.Put(key, localClassRoute(fields.Argument)); err != nil {
		return false, fmt.Errorf("egressroutemap: egress_route_table: register local shard table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	return true, nil
}

// WithoutTenantRoutes leaves the tenant routes of tables alone: in each, the
// sweep refreshes only egress shard entries and sentinels, and skips every
// other encapsulating entry. Galactic Worker's Fabric module writes and
// re-resolves the tenant routes of the VPCs it owns.
func WithoutTenantRoutes(tables map[uint32]struct{}) RefreshOption {
	return func(c *refreshConfig) {
		c.tenantRouteTables = tables
	}
}

// ClassLayout is the hashed-mode assignment of translation classes to shard
// groups that a sweep enforces on existing sentinels.
type ClassLayout struct {
	// Configured is every class this node routes.
	Configured map[TranslationClass]bool
	// Assigned is the group each configured class owns. A configured class
	// lacks one only while every group is still held by a retired class.
	Assigned map[TranslationClass]uint32
	// Published is the class of every group that has a snapshot.
	Published map[uint32]TranslationClass
}

// WithClassLayout makes the sweep keep every sentinel on a group of its own
// route's class. A sentinel whose route's class is not configured is deleted,
// so its group can be retired. One naming a group published for another class
// is moved to its class's assigned group, even an empty one, which drops
// rather than translate the wrong class. Every other sentinel is left to
// WithShardGroups, or to ordered mode without it.
func WithClassLayout(layout ClassLayout) RefreshOption {
	return func(c *refreshConfig) {
		c.layout = &layout
	}
}

// WithShardGroups runs the sweep in hashed mode. groupFor names the group
// serving a route's prefix, or reports false when no group serves it. An entry
// bound to one of the sweep's shards whose prefix has a group is rewritten to
// a sentinel naming that group, keeping its Argument; a sentinel naming
// another group is moved to the right one; a sentinel whose prefix has no
// group is left alone. Without it, the sweep runs in ordered mode and rewrites
// every sentinel back to the first shard that resolves.
func WithShardGroups(groupFor func(prefix *net.IPNet) (uint32, bool)) RefreshOption {
	return func(c *refreshConfig) {
		c.groupFor = groupFor
	}
}

// keyPrefix returns the prefix an egress_route_table key covers.
func keyPrefix(key prog.UsidEgressRouteKey) *net.IPNet {
	ones := int(key.Prefixlen) - egressRouteKeyFixedBits
	prefix := &net.IPNet{IP: net.IP(append([]byte(nil), key.Addr[:]...)), Mask: net.CIDRMask(ones, 128)}
	if key.Family == egressRouteFamilyINET4 {
		prefix = &net.IPNet{IP: net.IP(append([]byte(nil), key.Addr[:4]...)), Mask: net.CIDRMask(ones, 32)}
	}
	prefix.IP = prefix.IP.Mask(prefix.Mask)
	return prefix
}

// Refresh re-resolves the encapsulating entries this caller's network namespace
// owns and rewrites the ones that have moved. An entry keeps its prefix, and
// keeps its SID unless that SID is an egress shard's; see shardSIDs below.
//
// foreignTableIDs names the Linux VRF routing tables belonging to a writer in
// another network namespace, in practice SidecarOwnedTableIDs' result. Entries
// keyed on them are counted and skipped. A link index and L2 pair are only
// meaningful in the namespace that resolved them, so re-resolving another
// writer's entry here rewrites it to an interface that does not exist where its
// packets are forwarded, and every such packet is dropped until that writer
// registers again. Callers that cannot determine the set must not sweep at all
// rather than pass nil.
//
// shardSIDs is the configured egress shard list, in the operator's order of
// preference -- the same list, in the same order, CNI ADD chose from. An entry
// whose SID is one of those shards, whatever its Argument, is re-pointed at the
// first shard in the list that resolves now, carrying its own Argument across
// unchanged since that is what identifies its tenant to the shard. ADD picks
// the first shard that resolves at the moment it runs and nothing revisited
// that choice, so an ADD landing while the fabric had advertised only some
// shards pinned its VRF to whichever arrived first, for the life of the node:
// shard routes arrive in no particular order, and one ahead in the list showing
// up a moment later changed nothing. The same rule moves an entry off a shard
// whose route has been withdrawn, and back again once it returns. A move
// strands the entry's existing connections, their state living on the shard it
// left; that is the cost of honouring the order, and a failover strands them
// anyway. nil keeps every entry's SID as it is.
//
// It exists because those addresses are resolved once, by whoever wrote the
// entry, and an entry written by a short-lived CNI plugin process has nobody to
// re-resolve it afterwards. A tenant VRF's ::/0 route toward an egress shard is
// written at the first attachment's ADD, which on a freshly booted node happens
// minutes before BGP converges a route to that shard's SID -- so it is resolved
// against a routing table that does not have one yet, and stays that way for
// the life of the node. The same staleness follows any later change: a
// next-hop moving to another uplink, a neighbor's MAC changing, a link
// flapping.
//
// Pass-through entries are skipped. They carry no SID and are never
// encapsulated toward, so they have nothing to resolve; see RegisterPassThrough.
//
// An entry whose SID does not resolve -- for a shard entry, one for which no
// configured shard resolves -- is counted and left alone rather than removed or
// zeroed. A transient resolution failure is not evidence that the route is
// wrong, and a half-written entry forwards worse than a stale one.
//
// Writes are collected during iteration and applied after it, never inside it:
// modifying a BPF map while iterating it can make the iterator repeat or skip
// entries.
//
// A concurrent Unregister of an entry this sweep has already read is
// resurrected by the write that follows. The window is small and the result is
// inert -- an entry keyed on a routing table no packet reaches any more, since
// the VRF it belonged to is being torn down -- so it is not worth a
// compare-and-swap the map API does not offer.
func (t *EgressRouteTable) Refresh(
	foreignTableIDs map[uint32]struct{}, shardSIDs []net.IP, opts ...RefreshOption,
) (RefreshResult, error) {
	var (
		result = RefreshResult{GroupRoutes: map[uint32]int{}}
		cfg    refreshConfig
	)
	for _, opt := range opts {
		opt(&cfg)
	}

	shards := newShardSelector(shardSIDs)

	type pending struct {
		key   prog.UsidEgressRouteKey
		value prog.UsidEgressRouteValue
	}
	var (
		updates []pending
		removes []prog.UsidEgressRouteKey
	)

	var (
		key   prog.UsidEgressRouteKey
		value prog.UsidEgressRouteValue
	)
	iter := t.table.Iterate()
	for iter.Next(&key, &value) {
		result.Scanned++
		if value.LinkIfindex == 0 {
			// A pass-through: nothing was resolved, nothing to refresh,
			// unless it is one of the sweep's own local class routes.
			if update, ok := t.refreshPassThrough(key, value, foreignTableIDs, cfg, shards, &result); ok {
				updates = append(updates, pending{key: key, value: update})
			}
			continue
		}
		if isECMPSentinel(value) {
			// galactic-router owns ECMP groups and re-resolves their
			// paths itself whenever the main table changes.
			continue
		}
		if _, foreign := foreignTableIDs[key.TableId]; foreign {
			result.Skipped++
			if isGroupSentinel(value) {
				// Not ours to move, but a group it names must not be retired
				// under it.
				groupID, _ := sentinelGroup(value)
				result.InGroup++
				result.GroupRoutes[groupID]++
			}
			continue // resolved in another network namespace; not ours to rewrite
		}

		if isGroupSentinel(value) {
			if cfg.layout != nil && cfg.layout.retired(keyPrefix(key)) {
				removes = append(removes, key)
				groupID, _ := sentinelGroup(value)
				slog.Info("egressroutemap: refresh: egress route removed, its translation class is no longer configured",
					"table", key.TableId, "prefix", keyPrefix(key), "group", groupID)
				continue
			}
			update, ok := t.refreshSentinel(key, value, cfg, shards, &result)
			if ok {
				updates = append(updates, pending{key: key, value: update})
			}
			continue
		}

		sid := make(net.IP, 16)
		copy(sid, value.Sid[:])

		if _, tenant := cfg.tenantRouteTables[key.TableId]; tenant {
			if fields, err := decodeSID(sid); err != nil || !shards.isShard(fields) {
				result.Skipped++
				continue // a tenant route its owner keeps current
			}
		}

		if update, ok := grouped(key, sid, cfg, shards, &result); ok {
			updates = append(updates, pending{key: key, value: update})
			continue
		}

		if update, ok := orderedLocal(key, sid, cfg, shards, &result); ok {
			updates = append(updates, pending{key: key, value: update})
			continue
		}

		target, next, err := shards.resolve(sid)
		if err != nil {
			result.Unresolved++
			slog.Warn("egressroutemap: refresh: leaving entry at its current next hop, sid did not resolve",
				"table", key.TableId, "sid", sid, "err", err)
			continue
		}
		reselected := !target.Equal(sid)
		if !reselected && uint32(next.link) == value.LinkIfindex &&
			bytes.Equal(next.dmac, value.Dmac[:]) && bytes.Equal(next.smac, value.Smac[:]) {
			continue
		}

		updated := value
		copy(updated.Sid[:], target.To16())
		updated.LinkIfindex = uint32(next.link)
		copy(updated.Dmac[:], next.dmac)
		copy(updated.Smac[:], next.smac)
		updates = append(updates, pending{key: key, value: updated})

		if reselected {
			result.Reselected++
			slog.Info("egressroutemap: refresh: egress route moved to a preferred egress shard",
				"table", key.TableId, "fromSid", sid, "toSid", target, "toLink", next.link)
			continue
		}
		slog.Info("egressroutemap: refresh: egress route next hop moved",
			"table", key.TableId, "sid", sid,
			"fromLink", value.LinkIfindex, "toLink", next.link,
			// Stringified explicitly: a net.HardwareAddr is a byte slice, and
			// slog renders it as an escaped string rather than as a MAC.
			"fromDmac", net.HardwareAddr(value.Dmac[:]).String(), "toDmac", next.dmac.String())
	}
	if err := iter.Err(); err != nil {
		return result, fmt.Errorf("egressroutemap: egress_route_table: refresh: iterate: %w", err)
	}

	for _, u := range updates {
		if err := t.table.Put(u.key, u.value); err != nil {
			return result, fmt.Errorf("egressroutemap: egress_route_table: refresh table=%d: %w", u.key.TableId, err)
		}
		result.Refreshed++
	}
	for _, k := range removes {
		if err := t.table.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return result, fmt.Errorf("egressroutemap: egress_route_table: refresh: remove table=%d: %w", k.TableId, err)
		}
		result.Removed++
	}
	return result, nil
}

// retired reports whether a route toward prefix belongs to a class this node
// no longer routes.
func (l *ClassLayout) retired(prefix *net.IPNet) bool {
	class, ok := ClassForRoute(prefix)
	return ok && !l.Configured[class]
}

// misplaced returns the group a sentinel for prefix naming groupID must move
// to when groupID is not published for prefix's class.
func (l *ClassLayout) misplaced(prefix *net.IPNet, groupID uint32) (target uint32, move bool) {
	class, ok := ClassForRoute(prefix)
	if !ok {
		return 0, false
	}
	if published, present := l.Published[groupID]; present && published == class {
		return 0, false
	}
	target, ok = l.Assigned[class]
	return target, ok && target != groupID
}

// refreshSentinel decides what one shard group sentinel becomes. In hashed
// mode a sentinel naming the sweep's group stays, and one naming another
// group is moved to it. In ordered mode it goes back to the first configured
// shard that resolves, with the sentinel's Argument; when none resolves it is
// counted unresolved and left alone, as any other entry would be.
func (t *EgressRouteTable) refreshSentinel(
	key prog.UsidEgressRouteKey, value prog.UsidEgressRouteValue, cfg refreshConfig, shards *shardSelector,
	result *RefreshResult,
) (prog.UsidEgressRouteValue, bool) {
	groupID, argument := sentinelGroup(value)
	if cfg.layout != nil {
		if target, move := cfg.layout.misplaced(keyPrefix(key), groupID); move {
			result.Grouped++
			result.GroupRoutes[target]++
			slog.Warn("egressroutemap: refresh: egress route named a group of another translation class; moved to its own",
				"table", key.TableId, "fromGroup", groupID, "toGroup", target)
			return groupSentinel(target, argument), true
		}
	}
	if cfg.groupFor != nil {
		target, ok := cfg.groupFor(keyPrefix(key))
		if !ok || target == groupID {
			result.InGroup++
			result.GroupRoutes[groupID]++
			return value, false
		}
		result.Grouped++
		result.GroupRoutes[target]++
		return groupSentinel(target, argument), true
	}

	if _, class := ClassForRoute(keyPrefix(key)); class && argument != 0 &&
		shards.localFirst(cfg.localShards, key.TableId) {
		result.Ungrouped++
		result.LocalNAT++
		slog.Info("egressroutemap: refresh: egress route moved off the egress shard group onto this node's own shard",
			"table", key.TableId, "group", groupID)
		return localClassRoute(argument), true
	}
	target, next, err := shards.resolveArgument(argument)
	if err != nil {
		result.Unresolved++
		result.InGroup++
		result.GroupRoutes[groupID]++
		slog.Warn("egressroutemap: refresh: leaving egress route on its shard group, no configured shard resolves",
			"table", key.TableId, "group", groupID, "err", err)
		return value, false
	}
	updated := prog.UsidEgressRouteValue{LinkIfindex: uint32(next.link)} //nolint:gosec // a kernel ifindex
	copy(updated.Sid[:], target.To16())
	copy(updated.Dmac[:], next.dmac)
	copy(updated.Smac[:], next.smac)
	result.Ungrouped++
	slog.Info("egressroutemap: refresh: egress route moved off the egress shard group onto one shard",
		"table", key.TableId, "group", groupID, "toSid", target, "toLink", next.link)
	return updated, true
}

// refreshPassThrough decides what a pass-through entry becomes: nothing,
// unless it is one of the sweep's own PassThroughLocalNAT class routes in a
// table this namespace owns, which refreshLocalClassRoute decides.
func (t *EgressRouteTable) refreshPassThrough(
	key prog.UsidEgressRouteKey, value prog.UsidEgressRouteValue, foreignTableIDs map[uint32]struct{},
	cfg refreshConfig, shards *shardSelector, result *RefreshResult,
) (prog.UsidEgressRouteValue, bool) {
	if cfg.localShards == nil {
		return prog.UsidEgressRouteValue{}, false
	}
	argument, ours := localClassArgument(key, value)
	if !ours {
		return prog.UsidEgressRouteValue{}, false // another writer's pass-through
	}
	if _, foreign := foreignTableIDs[key.TableId]; foreign {
		result.Skipped++
		return prog.UsidEgressRouteValue{}, false
	}
	return t.refreshLocalClassRoute(key, argument, cfg, shards, result)
}

// grouped returns the sentinel a hashed-mode entry toward a configured shard
// becomes when its prefix's class has a group.
func grouped(
	key prog.UsidEgressRouteKey, sid net.IP, cfg refreshConfig, shards *shardSelector, result *RefreshResult,
) (prog.UsidEgressRouteValue, bool) {
	if cfg.groupFor == nil {
		return prog.UsidEgressRouteValue{}, false
	}
	fields, err := decodeSID(sid)
	if err != nil || !shards.isShard(fields) {
		return prog.UsidEgressRouteValue{}, false
	}
	groupID, ok := cfg.groupFor(keyPrefix(key))
	if !ok {
		return prog.UsidEgressRouteValue{}, false
	}
	result.Grouped++
	result.GroupRoutes[groupID]++
	slog.Info("egressroutemap: refresh: egress route moved onto an egress shard group",
		"table", key.TableId, "fromSid", sid, "group", groupID)
	return groupSentinel(groupID, fields.Argument), true
}

// orderedLocal returns the PassThroughLocalNAT entry an ordered-mode class
// route toward a configured shard becomes when its table's row makes this
// node's own shard the first usable one. Only a route carrying a tenant
// Argument moves: the Argument is all that brings it back to a shard SID
// later.
func orderedLocal(
	key prog.UsidEgressRouteKey, sid net.IP, cfg refreshConfig, shards *shardSelector, result *RefreshResult,
) (prog.UsidEgressRouteValue, bool) {
	if cfg.groupFor != nil {
		return prog.UsidEgressRouteValue{}, false
	}
	fields, err := decodeSID(sid)
	if err != nil || !shards.isShard(fields) || fields.Argument == 0 {
		return prog.UsidEgressRouteValue{}, false
	}
	if _, class := ClassForRoute(keyPrefix(key)); !class || !shards.localFirst(cfg.localShards, key.TableId) {
		return prog.UsidEgressRouteValue{}, false
	}
	result.LocalNAT++
	slog.Info("egressroutemap: refresh: egress route moved onto this node's own shard",
		"table", key.TableId, "fromSid", sid)
	return localClassRoute(fields.Argument), true
}

// refreshLocalClassRoute decides what one of the sweep's PassThroughLocalNAT
// class routes becomes. In hashed mode it moves onto its class's group when
// one serves it, and is left alone otherwise. In ordered mode it stays while
// its table's row makes the local shard the first usable one, and otherwise
// goes back to the first configured shard that resolves; when none does it is
// counted unresolved and left alone, still steering into the pair.
func (t *EgressRouteTable) refreshLocalClassRoute(
	key prog.UsidEgressRouteKey, argument uint16, cfg refreshConfig, shards *shardSelector, result *RefreshResult,
) (prog.UsidEgressRouteValue, bool) {
	if cfg.groupFor != nil {
		groupID, ok := cfg.groupFor(keyPrefix(key))
		if !ok {
			return prog.UsidEgressRouteValue{}, false
		}
		result.Grouped++
		result.LocalRestored++
		result.GroupRoutes[groupID]++
		slog.Info("egressroutemap: refresh: egress route moved off this node's own shard onto an egress shard group",
			"table", key.TableId, "group", groupID)
		return groupSentinel(groupID, argument), true
	}
	if shards.localFirst(cfg.localShards, key.TableId) {
		return prog.UsidEgressRouteValue{}, false
	}
	target, next, err := shards.resolveArgument(argument)
	if err != nil {
		result.Unresolved++
		slog.Warn("egressroutemap: refresh: leaving egress route on this node's own shard, no configured shard resolves",
			"table", key.TableId, "err", err)
		return prog.UsidEgressRouteValue{}, false
	}
	updated := prog.UsidEgressRouteValue{LinkIfindex: uint32(next.link)} //nolint:gosec // a kernel ifindex
	copy(updated.Sid[:], target.To16())
	copy(updated.Dmac[:], next.dmac)
	copy(updated.Smac[:], next.smac)
	result.LocalRestored++
	result.Reselected++
	slog.Info("egressroutemap: refresh: egress route moved off this node's own shard",
		"table", key.TableId, "toSid", target, "toLink", next.link)
	return updated, true
}

// localFirst reports whether tableID has an egress_local_shard row whose
// shard comes before every configured shard that resolves, in preference
// order. A table with no row, or whose row names no configured shard, is
// false.
func (s *shardSelector) localFirst(rows map[uint32]uformat.LocatorKey, tableID uint32) bool {
	local, ok := rows[tableID]
	if !ok {
		return false
	}
	for _, shard := range s.shards {
		key, err := uformat.NewLocatorKey(shard.Block, shard.NodeID)
		if err == nil && key == local {
			return true
		}
		addr, err := uformat.Encode(shard)
		if err != nil {
			continue
		}
		if s.lookup(addr, net.IP(addr.AsSlice())).err == nil {
			return false
		}
	}
	return false
}

// nextHop is one resolveLinkAndL2Fn answer.
type nextHop struct {
	link       int
	dmac, smac net.HardwareAddr
}

// shardSelector picks the egress shard a shard-bound entry should point at, for
// one Refresh sweep.
//
// Shards are compared on everything but the Argument: Block, Node-ID and
// Function name a shard, and the Argument is the tenant's VRFID that ADD wrote
// into its copy of the shard's SID. See attachreg.ShardSIDsForTenant.
//
// A shard's resolution is cached for the sweep by its locator, Block plus
// Node-ID, rather than per SID. Every VRF's copy of a shard differs only below
// that, the fabric routes a shard on exactly that /64, and an unresolvable
// neighbor costs a solicit plus a poll, so resolving each VRF's copy
// separately would multiply the cost of one unreachable shard by the number
// of VRFs on the node.
type shardSelector struct {
	shards []uformat.Fields
	cache  map[uformat.LocatorKey]resolution
}

// resolution is a cached resolveLinkAndL2Fn outcome.
type resolution struct {
	hop nextHop
	err error
}

// newShardSelector decodes shardSIDs once for the sweep. An entry that is not a
// well-formed uSID is dropped: ADD already refuses to install a route toward
// one, so no entry in the map can be bound to it.
func newShardSelector(shardSIDs []net.IP) *shardSelector {
	s := &shardSelector{cache: make(map[uformat.LocatorKey]resolution)}
	for _, sid := range shardSIDs {
		fields, err := decodeSID(sid)
		if err != nil {
			slog.Warn("egressroutemap: refresh: ignoring malformed egress shard SID", "sid", sid, "err", err)
			continue
		}
		s.shards = append(s.shards, fields)
	}
	return s
}

// resolve returns the SID an entry currently pointing at sid should point at,
// and its next hop. For an entry bound to a configured shard, that is the
// first shard in preference order that resolves, with sid's Argument. For any
// other entry it is sid itself, which may resolve through a default route.
func (s *shardSelector) resolve(sid net.IP) (net.IP, nextHop, error) {
	fields, err := decodeSID(sid)
	if err != nil || !s.isShard(fields) {
		link, dmac, smac, err := resolveLinkAndL2Fn(sid, allowDefault)
		return sid, nextHop{link: link, dmac: dmac, smac: smac}, err
	}
	return s.resolveArgument(fields.Argument)
}

// resolveArgument returns the first configured shard, in preference order,
// that resolves, with argument written into its SID, and its next hop.
func (s *shardSelector) resolveArgument(argument uint16) (net.IP, nextHop, error) {
	var errs []error
	for _, shard := range s.shards {
		shard.Argument = argument
		addr, err := uformat.Encode(shard)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		candidate := net.IP(addr.AsSlice())
		res := s.lookup(addr, candidate)
		if res.err != nil {
			errs = append(errs, fmt.Errorf("shard %s: %w", candidate, res.err))
			continue
		}
		return candidate, res.hop, nil
	}
	return nil, nextHop{}, fmt.Errorf("no configured egress shard resolves: %w", errors.Join(errs...))
}

// lookup resolves candidate, reusing the answer for any earlier candidate on
// the same locator this sweep.
func (s *shardSelector) lookup(addr netip.Addr, candidate net.IP) resolution {
	// Encode's output is always 16 bytes, so this cannot fail in practice;
	// an uncached lookup is the safe answer if it ever does.
	locator, keyErr := uformat.LocatorKeyFromAddr(addr)
	if res, ok := s.cache[locator]; ok && keyErr == nil {
		return res
	}
	link, dmac, smac, err := resolveLinkAndL2Fn(candidate, rejectDefault)
	res := resolution{hop: nextHop{link: link, dmac: dmac, smac: smac}, err: err}
	if keyErr == nil {
		s.cache[locator] = res
	}
	return res
}

// isShard reports whether fields names one of the configured shards, ignoring
// the Argument.
func (s *shardSelector) isShard(fields uformat.Fields) bool {
	for _, shard := range s.shards {
		if shard.Block == fields.Block && shard.NodeID == fields.NodeID && shard.Function == fields.Function {
			return true
		}
	}
	return false
}

// decodeSID decodes a uSID held as a net.IP.
func decodeSID(sid net.IP) (uformat.Fields, error) {
	addr, ok := netip.AddrFromSlice(sid.To16())
	if !ok {
		return uformat.Fields{}, fmt.Errorf("%s is not a 16-byte address", sid)
	}
	return uformat.Decode(addr.Unmap())
}
