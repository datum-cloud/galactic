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
