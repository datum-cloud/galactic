// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/nldump"
)

// Plain routes are the kernel routes installed for EVPN Type 5 paths carrying
// no route target: today the anycast ingress VIPs and each egress shard's SID
// /64 and masquerade address. Their next hop is an ordinary fabric address,
// so they need no encapsulation, but they cover destinations the underlay
// usually originates itself.
//
// They live in their own table, consulted only after the main table has had
// the chance to match with anything more specific than a default route. Two
// policy rules per family do that, ahead of the main table's own rule:
//
//	PlainRouteSuppressRulePriority: lookup main suppress_prefixlength 0
//	PlainRouteLookupRulePriority:   lookup PlainRouteTable
//
// The underlay's route, when there is one, therefore always wins, and a plain
// route only carries traffic the underlay has no specific route for.
//
// Keeping them out of the main table is the only way to defer to the
// underlay. FRR's zebra imports every main-table route it did not install as a
// "kernel" route with administrative distance 0, which beats any BGP route.
// A plain route there stops zebra installing the underlay's own route for the
// same prefix, whatever its metric, so a stale next hop is never corrected.
// zebra does not import a table it was not configured for, so it ignores this
// one.
const (
	// PlainRouteTable is the kernel routing table plain routes are installed
	// into. VRF tables are allocated upward from 1, and the sidecar return
	// tables start at 0xF000, so neither reaches it in practice.
	PlainRouteTable uint32 = 0xFFFE0000
	// PlainRouteProtocol marks every plain route as galactic-router's, so
	// `ip route show table all proto 250` lists exactly the routes it owns and
	// its garbage collection never touches anything else.
	PlainRouteProtocol netlink.RouteProtocol = 250
	// PlainRouteSuppressRulePriority is the priority of the rule letting the
	// main table match first with anything but its default route.
	PlainRouteSuppressRulePriority = 32000
	// PlainRouteLookupRulePriority is the priority of the rule consulting
	// PlainRouteTable. It must sit between PlainRouteSuppressRulePriority and
	// the main table's own rule at 32766, which still supplies the default
	// route.
	PlainRouteLookupRulePriority = 32001
)

// mainTable is RT_TABLE_MAIN, the table plain routes were installed into
// before they had their own.
const mainTable = unix.RT_TABLE_MAIN

// EnsurePlainRouteRules installs the two policy rules, for both IPv4 and IPv6,
// that consult PlainRouteTable after the main table's specific routes and
// before its default route. Idempotent: a rule already present is left alone.
func EnsurePlainRouteRules() error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		existing, err := nldump.RuleList(family)
		if err != nil {
			return fmt.Errorf("list %s policy rules: %w", familyName(family), err)
		}

		suppress := netlink.NewRule()
		suppress.Family = family
		suppress.Priority = PlainRouteSuppressRulePriority
		suppress.Table = mainTable
		suppress.SuppressPrefixlen = 0

		lookup := netlink.NewRule()
		lookup.Family = family
		lookup.Priority = PlainRouteLookupRulePriority
		lookup.Table = int(PlainRouteTable)

		for _, want := range []*netlink.Rule{suppress, lookup} {
			if ruleExists(existing, want) {
				continue
			}
			if err := netlink.RuleAdd(want); err != nil && !errors.Is(err, unix.EEXIST) {
				return fmt.Errorf("add %s policy rule %d lookup %d: %w",
					familyName(family), want.Priority, want.Table, err)
			}
		}
	}
	return nil
}

// ruleExists reports whether rules already holds one equivalent to want.
func ruleExists(rules []netlink.Rule, want *netlink.Rule) bool {
	for _, r := range rules {
		if r.Priority == want.Priority && r.Table == want.Table &&
			r.SuppressPrefixlen == want.SuppressPrefixlen {
			return true
		}
	}
	return false
}

// PlainRouteReplace installs or updates the plain route for prefix toward
// gateway in PlainRouteTable, and reports whether it changed anything.
//
// gateway is the path's BGP next hop: a fabric address, usually reached
// through a separate underlay route rather than on-link. The kernel does not
// resolve an IPv6 gateway recursively, so the route is written with the links
// and next hops of the route the kernel would use for gateway right now: one
// when that route is single-path, every live leg when it is multipath. That
// choice goes stale when the underlay changes, so the caller must call this
// again whenever it might have; an unchanged route is left alone, so calling
// it often costs nothing.
//
// gateway must be a real address; an unspecified one would blackhole prefix.
// A gateway that resolves only through PlainRouteTable itself is refused, so
// plain routes never depend on each other.
func PlainRouteReplace(prefix *net.IPNet, gateway net.IP) (bool, error) {
	if prefix == nil {
		return false, errors.New("refusing to install plain route: prefix is nil")
	}
	if gateway == nil || gateway.IsUnspecified() {
		return false, fmt.Errorf("refusing to install route for %s: gateway %s is not a usable next-hop", prefix, gateway)
	}
	legs, table, err := resolveNextHops(gateway)
	if err != nil {
		return false, err
	}
	if table == PlainRouteTable {
		return false, fmt.Errorf("gateway %s for %s resolves only through another plain route", gateway, prefix)
	}

	route := &netlink.Route{
		Dst:      prefix,
		Table:    int(PlainRouteTable),
		Protocol: PlainRouteProtocol,
	}
	v4 := prefix.IP.To4() != nil
	if len(legs) == 1 {
		route.LinkIndex = legs[0].LinkIndex
		route.Gw, route.Via = nextHopFields(v4, legs[0].Gw, gateway)
	} else {
		for _, leg := range legs {
			nh := &netlink.NexthopInfo{LinkIndex: leg.LinkIndex, Hops: leg.Hops}
			nh.Gw, nh.Via = nextHopFields(v4, leg.Gw, gateway)
			route.MultiPath = append(route.MultiPath, nh)
		}
	}

	existing, err := plainRoutesFor(prefix)
	if err != nil {
		return false, err
	}
	if len(existing) == 1 && sameForwarding(&existing[0], route) {
		return false, nil
	}
	if err := routeReplace(route); err != nil {
		return false, fmt.Errorf("install plain route %s via %s: %w", prefix, describeNextHops(route), err)
	}
	return true, nil
}

// nextHopFields returns how a plain route names nextHop: as Gw, or as Via for
// an IPv6 next hop of an IPv4 prefix. A nil nextHop means gateway is on-link,
// and a plain route still needs it stated explicitly, or the kernel treats
// prefix itself as directly reachable here.
func nextHopFields(v4Prefix bool, nextHop, gateway net.IP) (net.IP, netlink.Destination) {
	if len(nextHop) == 0 {
		nextHop = gateway
	}
	if v4Prefix && nextHop.To4() == nil {
		return nil, &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: nextHop}
	}
	return nextHop, nil
}

// nextHop is one leg of the route the kernel uses for a gateway. Gw is nil
// when the gateway is on-link through LinkIndex. Hops is the leg's weight as
// the kernel encodes it, weight minus one.
type nextHop struct {
	LinkIndex int
	Gw        net.IP
	Hops      int
}

// Kernel-facing calls, package vars so tests can drive PlainRouteReplace
// through a fake routing table.
var (
	routeGetFIBMatch = func(dst net.IP) ([]netlink.Route, error) {
		return netlink.RouteGetWithOptions(dst, &netlink.RouteGetOptions{FIBMatch: true})
	}
	routeGet          = netlink.RouteGet
	routeReplace      = netlink.RouteReplace
	routeListFiltered = nldump.RouteListFiltered
)

// resolveNextHops flattens gateway into the next hops the kernel would
// forward through right now, plus the table the lookup matched in.
//
// The lookup asks for the matching route itself (RTM_F_FIB_MATCH) rather than
// the single path the kernel would pick for one flow, so a multipath route
// yields every leg instead of whichever one the flow hash chose. Legs the
// kernel marks dead are skipped. A matching route that names no link, as one
// using a kernel nexthop object does when nexthop_compat_mode is off, falls
// back to the single path an ordinary lookup picks.
//
// IPv6 route installation does not recurse through an indirect gateway:
// passing gateway as a route's Gw with no LinkIndex set fails with "no route
// to host" whenever gateway is reachable only via a separate route, such as
// through a link-local next-hop. BGP next-hops are usually exactly that
// shape.
func resolveNextHops(gateway net.IP) ([]nextHop, uint32, error) {
	routes, err := routeGetFIBMatch(gateway)
	if err != nil {
		return nil, 0, fmt.Errorf("no route to gateway %s: %w", gateway, err)
	}
	if len(routes) == 0 {
		return nil, 0, fmt.Errorf("no route to gateway %s", gateway)
	}
	legs, table := matchedNextHops(&routes[0])
	if len(legs) > 0 {
		return legs, table, nil
	}
	routes, err = routeGet(gateway)
	if err != nil {
		return nil, 0, fmt.Errorf("no route to gateway %s: %w", gateway, err)
	}
	if len(routes) == 0 {
		return nil, 0, fmt.Errorf("no route to gateway %s", gateway)
	}
	r := routes[0]
	return []nextHop{{LinkIndex: r.LinkIndex, Gw: gatewayAddr(r.Gw, r.Via)}},
		uint32(r.Table), nil //nolint:gosec // a kernel table ID is a uint32
}

// matchedNextHops returns the live legs of r, a route a FIB-match lookup
// returned, and its table. It returns no legs when any leg it would use names
// no link.
func matchedNextHops(r *netlink.Route) ([]nextHop, uint32) {
	table := uint32(r.Table) //nolint:gosec // a kernel table ID is a uint32
	if len(r.MultiPath) == 0 {
		if r.LinkIndex == 0 {
			return nil, table
		}
		return []nextHop{{LinkIndex: r.LinkIndex, Gw: gatewayAddr(r.Gw, r.Via)}}, table
	}
	legs := make([]nextHop, 0, len(r.MultiPath))
	for _, nh := range r.MultiPath {
		if nh.Flags&unix.RTNH_F_DEAD != 0 {
			continue
		}
		if nh.LinkIndex == 0 {
			return nil, table
		}
		legs = append(legs, nextHop{LinkIndex: nh.LinkIndex, Gw: gatewayAddr(nh.Gw, nh.Via), Hops: nh.Hops})
	}
	return legs, table
}

// gatewayAddr returns a route's or leg's next-hop address, whether the kernel
// reported it as a gateway or, for an IPv6 next hop of an IPv4 route, a via.
func gatewayAddr(gw net.IP, via netlink.Destination) net.IP {
	if len(gw) == 0 {
		if v := viaOf(via); v != nil {
			return v.Addr
		}
	}
	return gw
}

// sameForwarding reports whether existing already forwards the way desired
// would. Multipath legs compare as a set, whatever order the kernel lists
// them in.
func sameForwarding(existing, desired *netlink.Route) bool {
	if existing.Protocol != desired.Protocol {
		return false
	}
	if len(existing.MultiPath) != len(desired.MultiPath) {
		return false
	}
	if len(desired.MultiPath) == 0 {
		return existing.LinkIndex == desired.LinkIndex &&
			sameNextHop(existing.Gw, viaOf(existing.Via), desired.Gw, viaOf(desired.Via))
	}
	matched := make([]bool, len(existing.MultiPath))
	for _, want := range desired.MultiPath {
		found := false
		for i, have := range existing.MultiPath {
			if matched[i] || have.LinkIndex != want.LinkIndex || have.Hops != want.Hops {
				continue
			}
			if sameNextHop(have.Gw, viaOf(have.Via), want.Gw, viaOf(want.Via)) {
				matched[i] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func sameNextHop(gwA net.IP, viaA *netlink.Via, gwB net.IP, viaB *netlink.Via) bool {
	if !gwA.Equal(gwB) {
		return false
	}
	if viaA == nil || viaB == nil {
		return viaA == nil && viaB == nil
	}
	return viaA.Equal(viaB)
}

// viaOf returns d as a *netlink.Via, or nil when it holds none.
func viaOf(d netlink.Destination) *netlink.Via {
	via, _ := d.(*netlink.Via)
	return via
}

// describeNextHops renders route's next hops for an error message.
func describeNextHops(route *netlink.Route) string {
	if len(route.MultiPath) == 0 {
		if via := viaOf(route.Via); via != nil {
			return via.String()
		}
		return route.Gw.String()
	}
	hops := make([]string, 0, len(route.MultiPath))
	for _, nh := range route.MultiPath {
		if via := viaOf(nh.Via); via != nil {
			hops = append(hops, via.String())
			continue
		}
		hops = append(hops, nh.Gw.String())
	}
	return strings.Join(hops, ",")
}

// plainRoutesFor returns the routes in PlainRouteTable for exactly prefix.
func plainRoutesFor(prefix *net.IPNet) ([]netlink.Route, error) {
	routes, err := routeListFiltered(prefixFamily(prefix),
		&netlink.Route{Table: int(PlainRouteTable), Dst: prefix},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	if err != nil {
		return nil, fmt.Errorf("list plain routes for %s: %w", prefix, err)
	}
	return routes, nil
}

// PlainRouteDel removes the plain route for prefix from PlainRouteTable. A
// route that is already gone is not an error.
func PlainRouteDel(prefix *net.IPNet) error {
	err := netlink.RouteDel(&netlink.Route{
		Dst:      prefix,
		Table:    int(PlainRouteTable),
		Protocol: PlainRouteProtocol,
	})
	if err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("delete plain route %s: %w", prefix, err)
	}
	return nil
}

// PlainRouteList returns the destination of every route in PlainRouteTable
// carrying PlainRouteProtocol, across both families.
func PlainRouteList() ([]*net.IPNet, error) {
	var dsts []*net.IPNet
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := nldump.RouteListFiltered(family,
			&netlink.Route{Table: int(PlainRouteTable), Protocol: PlainRouteProtocol},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			return nil, fmt.Errorf("list %s plain routes: %w", familyName(family), err)
		}
		for i := range routes {
			if routes[i].Dst != nil {
				dsts = append(dsts, routes[i].Dst)
			}
		}
	}
	return dsts, nil
}

// RemoveLegacyPlainRoute deletes the main-table route for exactly prefix that
// an earlier galactic-router left behind, reporting how many it removed.
//
// Those routes were written with no protocol, so the kernel recorded them as
// "boot", and they keep zebra from installing the underlay's route for the
// same prefix. Only an unencapsulated unicast "boot" route for prefix itself
// matches; a route FRR or the kernel installed carries its own protocol and is
// left alone.
func RemoveLegacyPlainRoute(prefix *net.IPNet) (int, error) {
	routes, err := nldump.RouteListFiltered(prefixFamily(prefix),
		&netlink.Route{Table: mainTable, Dst: prefix},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	if err != nil {
		return 0, fmt.Errorf("list main-table routes for %s: %w", prefix, err)
	}
	removed := 0
	for i := range routes {
		r := routes[i]
		if r.Protocol != unix.RTPROT_BOOT || r.Type != unix.RTN_UNICAST || r.Encap != nil {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			return removed, fmt.Errorf("delete legacy main-table route %s: %w", prefix, err)
		}
		removed++
	}
	return removed, nil
}

func prefixFamily(prefix *net.IPNet) int {
	if prefix.IP.To4() != nil {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

func familyName(family int) string {
	if family == netlink.FAMILY_V4 {
		return "IPv4"
	}
	return "IPv6"
}
