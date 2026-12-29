// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gobgp

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

const (
	originA = "192.0.2.10"
	originB = "192.0.2.20"
)

var (
	sidA = netip.MustParseAddr("fc00:0:a:42::")
	sidB = netip.MustParseAddr("fc00:0:b:42::")
)

// remoteEVPNPath builds the EVPN Type 5 best-path event a remote originator
// produces for prefix, as buildEVPNPaths does on that originator: its own route
// distinguisher, its own next hop, and its SID in the Prefix-SID attribute.
func remoteEVPNPath(
	t *testing.T, origin string, prefix netip.Prefix, sid netip.Addr, rts []string, withdraw bool,
	extra ...bgp.PathAttributeInterface,
) *apiutil.Path {
	t.Helper()
	rd, err := bgp.ParseRouteDistinguisher(deriveRD(origin, nil))
	if err != nil {
		t.Fatalf("ParseRouteDistinguisher: %v", err)
	}
	nlri, err := bgp.NewEVPNIPPrefixRoute(
		rd, bgp.EthernetSegmentIdentifier{}, 0, uint8(prefix.Bits()), prefix.Addr(), gatewayForPrefix(prefix), 0,
	)
	if err != nil {
		t.Fatalf("NewEVPNIPPrefixRoute: %v", err)
	}
	mpreach, err := bgp.NewPathAttributeMpReachNLRI(
		bgp.RF_EVPN, []bgp.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr(origin),
	)
	if err != nil {
		t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
	}
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
		mpreach,
		prefixSIDAttr(sid),
	}
	if len(rts) > 0 {
		attrs = append(attrs, extCommAttr(t, rts...))
	}
	attrs = append(attrs, extra...)
	return &apiutil.Path{
		Family:     bgp.RF_EVPN,
		Nlri:       nlri,
		Attrs:      attrs,
		Age:        time.Now().Unix(),
		Withdrawal: withdraw,
	}
}

// TestProcessEVPNPath_VRFRouteSurvivesOneOriginatorWithdrawing is the
// regression test for #1751: two originators advertise one tenant prefix, and
// withdrawing either must leave the route toward the other, while withdrawing
// both removes it.
func TestProcessEVPNPath_VRFRouteSurvivesOneOriginatorWithdrawing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		first     string
		remaining netip.Addr
	}{
		{name: "latest originator withdraws", first: originB, remaining: sidA},
		{name: "earlier originator withdraws", first: originA, remaining: sidB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeEgressTable(t)
			f.setUsable(addrToNetIP(sidA))
			f.setUsable(addrToNetIP(sidB))
			r := &GoBGPRuntime{rtIndex: map[string]uint32{testRT100: tenantRoute.tableID}, vrf: newVRFRoutes(nil)}
			rts := []string{testRT100}

			r.processEVPNPath(remoteEVPNPath(t, originA, tenantRoute.prefix, sidA, rts, false), "test")
			r.processEVPNPath(remoteEVPNPath(t, originB, tenantRoute.prefix, sidB, rts, false), "test")

			firstSID := map[string]netip.Addr{originA: sidA, originB: sidB}[tc.first]
			r.processEVPNPath(remoteEVPNPath(t, tc.first, tenantRoute.prefix, firstSID, rts, true), "test")
			gw, ok := f.entry(tenantRoute)
			if !ok {
				t.Fatalf("route removed while another originator still advertises it")
			}
			if gw != addrToNetIP(tc.remaining).String() {
				t.Errorf("route gateway = %s, want the remaining originator's SID %s", gw, tc.remaining)
			}

			other := map[string]string{originA: originB, originB: originA}[tc.first]
			r.processEVPNPath(remoteEVPNPath(t, other, tenantRoute.prefix, tc.remaining, rts, true), "test")
			if gw, ok := f.entry(tenantRoute); ok {
				t.Errorf("route toward %s kept after its last originator withdrew", gw)
			}
		})
	}
}

// TestProcessEVPNPath_PlainRouteSurvivesOneOriginatorWithdrawing is the
// plain-route form of #1751: an anycast address advertised by two nodes must
// keep its route when one of them withdraws.
func TestProcessEVPNPath_PlainRouteSurvivesOneOriginatorWithdrawing(t *testing.T) {
	k := newFakePlainKernel(t)
	p, _ := newTestPlainRoutes(time.Now())
	k.setResolve(addrToNetIP(sidA).String(), "via-a")
	k.setResolve(addrToNetIP(sidB).String(), "via-b")
	r := &GoBGPRuntime{plain: p}

	r.processEVPNPath(remoteEVPNPath(t, originA, shardSIDPrefix, sidA, nil, false), "test")
	r.processEVPNPath(remoteEVPNPath(t, originB, shardSIDPrefix, sidB, nil, false), "test")
	r.processEVPNPath(remoteEVPNPath(t, originB, shardSIDPrefix, sidB, nil, true), "test")
	p.sync()
	if nh, ok := k.nextHop(shardSIDPrefix); !ok || nh != "via-a" {
		t.Fatalf("next hop = %q (present %v), want the remaining originator's via-a", nh, ok)
	}

	r.processEVPNPath(remoteEVPNPath(t, originA, shardSIDPrefix, sidA, nil, true), "test")
	p.sync()
	if nh, ok := k.nextHop(shardSIDPrefix); ok {
		t.Errorf("route via %q kept after its last originator withdrew", nh)
	}
}

// TestProcessEVPNPath_PlainRoutePrefersBetterRankedOriginator is the
// regression test for #2025: two shards advertise one exit prefix, the active
// one with the higher local preference and the lower MED, and the standby's
// advertisement arriving last must not take the next hop.
func TestProcessEVPNPath_PlainRoutePrefersBetterRankedOriginator(t *testing.T) {
	active := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeLocalPref(200), bgp.NewPathAttributeMultiExitDisc(0),
	}
	standby := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeLocalPref(100), bgp.NewPathAttributeMultiExitDisc(100),
	}
	tests := []struct {
		name  string
		order []string // origins, in arrival order
	}{
		{name: "standby arrives last", order: []string{originA, originB}},
		{name: "active arrives last", order: []string{originB, originA}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := newFakePlainKernel(t)
			p, _ := newTestPlainRoutes(time.Now())
			k.setResolve(addrToNetIP(sidA).String(), "via-active")
			k.setResolve(addrToNetIP(sidB).String(), "via-standby")
			r := &GoBGPRuntime{plain: p}

			for _, origin := range tt.order {
				if origin == originA {
					r.processEVPNPath(remoteEVPNPath(t, originA, shardSIDPrefix, sidA, nil, false, active...), "test")
				} else {
					r.processEVPNPath(remoteEVPNPath(t, originB, shardSIDPrefix, sidB, nil, false, standby...), "test")
				}
			}
			p.sync()
			if nh, ok := k.nextHop(shardSIDPrefix); !ok || nh != "via-active" {
				t.Fatalf("next hop = %q (present %v), want the better-ranked originator's via-active", nh, ok)
			}

			// Withdrawing the active shard moves the route to the standby.
			r.processEVPNPath(remoteEVPNPath(t, originA, shardSIDPrefix, sidA, nil, true, active...), "test")
			p.sync()
			if nh, ok := k.nextHop(shardSIDPrefix); !ok || nh != "via-standby" {
				t.Errorf("next hop after the active shard withdrew = %q (present %v), want via-standby", nh, ok)
			}
		})
	}
}

// TestVRFRoutes_UnknownOriginatorWithdrawKeepsRoute checks a withdrawal from
// an originator never seen for the route leaves the live one alone.
func TestVRFRoutes_UnknownOriginatorWithdrawKeepsRoute(t *testing.T) {
	f := newFakeEgressTable(t)
	f.setUsable(tenantSID)
	v := newVRFRoutes(nil)

	v.install(tenantRoute, "rd-a", tenantSID)
	if err := v.withdraw(tenantRoute, "rd-b"); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if _, ok := f.entry(tenantRoute); !ok {
		t.Errorf("route removed by a withdrawal from an originator that never advertised it")
	}
}

// TestVRFRoutes_ForgetTableForgetsOriginators checks a removed VRF's
// originators do not keep its routes alive once it is registered again.
func TestVRFRoutes_ForgetTableForgetsOriginators(t *testing.T) {
	f := newFakeEgressTable(t)
	f.setUsable(tenantSID)
	other := net.ParseIP("fc00:0:b:42::")
	f.setUsable(other)
	v := newVRFRoutes(nil)

	v.install(tenantRoute, "rd-a", tenantSID)
	v.forgetTable("", tenantRoute.tableID)
	v.install(tenantRoute, "rd-b", other)
	if err := v.withdraw(tenantRoute, "rd-b"); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if gw, ok := f.entry(tenantRoute); ok {
		t.Errorf("route toward %s kept by an originator of the removed VRF", gw)
	}
}

// TestProcessEVPNPath_VRFRouteUsesEveryOriginator is the ECMP regression test
// for #1751: a tenant prefix two originators advertise is installed toward
// both SIDs, most recently advertised first, rather than toward the last one
// alone. Withdrawing one leaves the other, and withdrawing both removes the
// route.
func TestProcessEVPNPath_VRFRouteUsesEveryOriginator(t *testing.T) {
	f := newFakeEgressTable(t)
	f.setUsable(addrToNetIP(sidA))
	f.setUsable(addrToNetIP(sidB))
	r := &GoBGPRuntime{rtIndex: map[string]uint32{testRT100: tenantRoute.tableID}, vrf: newVRFRoutes(nil)}
	rts := []string{testRT100}

	r.processEVPNPath(remoteEVPNPath(t, originA, tenantRoute.prefix, sidA, rts, false), "test")
	r.processEVPNPath(remoteEVPNPath(t, originB, tenantRoute.prefix, sidB, rts, false), "test")
	want := addrToNetIP(sidB).String() + "," + addrToNetIP(sidA).String()
	if gw, _ := f.entry(tenantRoute); gw != want {
		t.Fatalf("route gateways = %q, want both originators' SIDs %q", gw, want)
	}

	r.processEVPNPath(remoteEVPNPath(t, originB, tenantRoute.prefix, sidB, rts, true), "test")
	if gw, _ := f.entry(tenantRoute); gw != addrToNetIP(sidA).String() {
		t.Fatalf("route gateways = %q after B withdrew, want only A's SID %s", gw, sidA)
	}

	r.processEVPNPath(remoteEVPNPath(t, originA, tenantRoute.prefix, sidA, rts, true), "test")
	if gw, ok := f.entry(tenantRoute); ok {
		t.Errorf("route toward %s kept after its last originator withdrew", gw)
	}
}

// TestVRFRoutes_PartialInstallRetriesMissingGateway checks a route installed
// without one originator's SID, because it did not resolve yet, stays pending
// and gains that SID once it resolves, and is not counted as failing while it
// forwards. A route no SID of which resolves is counted.
func TestVRFRoutes_PartialInstallRetriesMissingGateway(t *testing.T) {
	f := newFakeEgressTable(t)
	a, b := addrToNetIP(sidA), addrToNetIP(sidB)
	f.setUsable(a)
	var failing int
	v := newVRFRoutes(func(n int) { failing = n })

	v.install(tenantRoute, "rd-a", a)
	v.install(tenantRoute, "rd-b", b)
	if gw, _ := f.entry(tenantRoute); gw != a.String() {
		t.Fatalf("route gateways = %q, want only the resolved %s", gw, a)
	}
	if failing != 0 {
		t.Errorf("failing = %d, want 0 while a gateway is missing but the route forwards", failing)
	}

	f.setUsable(b)
	v.retryPending()
	if gw, _ := f.entry(tenantRoute); gw != b.String()+","+a.String() {
		t.Errorf("route gateways = %q after retry, want both", gw)
	}
	if failing != 0 {
		t.Errorf("failing = %d after every gateway installed, want 0", failing)
	}

	// A route none of whose SIDs resolves forwards nothing and counts.
	dead := vrfRouteKey{tableID: tenantRoute.tableID, prefix: netip.MustParsePrefix("2001:db8:300::/64")}
	v.install(dead, "rd-c", addrToNetIP(netip.MustParseAddr("fc00:0:c:42::")))
	if failing != 1 {
		t.Errorf("failing = %d with an unresolvable route, want 1", failing)
	}
}

// TestVRFRoutes_RetryReinstallsMultiGatewayRoutes checks a route with several
// gateways is reinstalled on every retry pass, so its paths' next hops follow
// the main table, while a single-gateway route is left to the CNI refresh.
func TestVRFRoutes_RetryReinstallsMultiGatewayRoutes(t *testing.T) {
	f := newFakeEgressTable(t)
	a, b := addrToNetIP(sidA), addrToNetIP(sidB)
	f.setUsable(a)
	f.setUsable(b)
	v := newVRFRoutes(nil)
	single := vrfRouteKey{tableID: tenantRoute.tableID, prefix: netip.MustParsePrefix("2001:db8:200::/64")}

	v.install(tenantRoute, "rd-a", a)
	v.install(tenantRoute, "rd-b", b)
	v.install(single, "rd-a", a)
	before := f.addCount()
	v.retryPending()
	if got := f.addCount() - before; got != 1 {
		t.Errorf("retry pass made %d installs, want 1, for the two-gateway route only", got)
	}
}

func TestRouteOrigins_GatewaysNewestFirstWithoutRepeats(t *testing.T) {
	o := newRouteOrigins[string]()
	a, b := addrToNetIP(sidA), addrToNetIP(sidB)

	o.add("k", "rd-a", a, defaultRank)
	o.add("k", "rd-b", b, defaultRank)
	if got := o.add("k", "rd-c", a, defaultRank); !sameGateways(got, []net.IP{a, b}) {
		t.Errorf("gateways = %v, want [%s %s]", got, a, b)
	}
	gws, changed, remaining := o.remove("k", "rd-a")
	if !remaining || changed || !sameGateways(gws, []net.IP{a, b}) {
		t.Errorf("remove(rd-a) = %v, changed %v, remaining %v; want [%s %s], unchanged, remaining",
			gws, changed, remaining, a, b)
	}
	gws, changed, remaining = o.remove("k", "rd-c")
	if !remaining || !changed || !sameGateways(gws, []net.IP{b}) {
		t.Errorf("remove(rd-c) = %v, changed %v, remaining %v; want [%s], changed, remaining",
			gws, changed, remaining, b)
	}
	if _, _, remaining = o.remove("k", "rd-b"); remaining {
		t.Errorf("remove(rd-b) reports another originator remaining")
	}
}

func TestRouteOrigins_GatewaysBestRankedFirst(t *testing.T) {
	a, b, c := addrToNetIP(sidA), addrToNetIP(sidB), addrToNetIP(netip.MustParseAddr("fc00:0:c:42::"))
	active := routeRank{localPref: 200, med: 0}
	standby := routeRank{localPref: 100, med: 100}
	laterStandby := routeRank{localPref: 100, med: 200}

	for name, order := range map[string][]string{"active first": {"rd-a", "rd-b", "rd-c"}, "active last": {"rd-c", "rd-b", "rd-a"}} {
		t.Run(name, func(t *testing.T) {
			ranks := map[string]routeRank{"rd-a": active, "rd-b": standby, "rd-c": laterStandby}
			gws := map[string]net.IP{"rd-a": a, "rd-b": b, "rd-c": c}
			o := newRouteOrigins[string]()
			var got []net.IP
			for _, origin := range order {
				got = o.add("k", origin, gws[origin], ranks[origin])
			}
			if want := []net.IP{a, b, c}; !sameGateways(got, want) {
				t.Errorf("gateways = %v, want %v", got, want)
			}
		})
	}

	// Equal ranks keep the most recently advertised first.
	o := newRouteOrigins[string]()
	o.add("k", "rd-a", a, active)
	if got := o.add("k", "rd-b", b, active); !sameGateways(got, []net.IP{b, a}) {
		t.Errorf("equal ranks: gateways = %v, want newest first [%s %s]", got, b, a)
	}
}

func TestPathRank(t *testing.T) {
	tests := []struct {
		name  string
		attrs []bgp.PathAttributeInterface
		want  routeRank
	}{
		{name: "neither attribute", want: defaultRank},
		{name: "both", attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeLocalPref(50), bgp.NewPathAttributeMultiExitDisc(300),
		}, want: routeRank{localPref: 50, med: 300}},
		{name: "MED only", attrs: []bgp.PathAttributeInterface{bgp.NewPathAttributeMultiExitDisc(7)},
			want: routeRank{localPref: 100, med: 7}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pathRank(tt.attrs); got != tt.want {
				t.Errorf("pathRank = %+v, want %+v", got, tt.want)
			}
		})
	}
}
