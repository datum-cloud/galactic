// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"errors"
	"net"
	"slices"
	"strconv"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	fakeUplinkA = 7
	fakeUplinkB = 8
	fakeLegA    = "fe80::a"
	fakeLegB    = "fe80::b"
)

// fakeRouting stands in for the kernel: underlay is what a FIB-match lookup
// for any gateway returns, flowPath what an ordinary lookup returns, and
// plain holds PlainRouteTable keyed by destination.
type fakeRouting struct {
	underlay netlink.Route
	flowPath netlink.Route
	plain    map[string]netlink.Route
	replaced int
}

func withFakeRouting(t *testing.T) *fakeRouting {
	t.Helper()
	f := &fakeRouting{plain: map[string]netlink.Route{}}
	prevFIB, prevGet, prevReplace, prevList := routeGetFIBMatch, routeGet, routeReplace, routeListFiltered
	t.Cleanup(func() {
		routeGetFIBMatch, routeGet, routeReplace, routeListFiltered = prevFIB, prevGet, prevReplace, prevList
	})
	routeGetFIBMatch = func(net.IP) ([]netlink.Route, error) { return []netlink.Route{f.underlay}, nil }
	routeGet = func(net.IP) ([]netlink.Route, error) {
		if f.flowPath.LinkIndex == 0 {
			return nil, errors.New("unexpected ordinary route lookup")
		}
		return []netlink.Route{f.flowPath}, nil
	}
	routeReplace = func(r *netlink.Route) error {
		f.replaced++
		f.plain[r.Dst.String()] = *r
		return nil
	}
	routeListFiltered = func(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if r, ok := f.plain[filter.Dst.String()]; ok {
			return []netlink.Route{r}, nil
		}
		return nil, nil
	}
	return f
}

func leg(link int, gw string) *netlink.NexthopInfo {
	return &netlink.NexthopInfo{LinkIndex: link, Gw: net.ParseIP(gw)}
}

func twoPathUnderlay() netlink.Route {
	return netlink.Route{Table: unix.RT_TABLE_MAIN, MultiPath: []*netlink.NexthopInfo{
		leg(fakeUplinkA, fakeLegA), leg(fakeUplinkB, fakeLegB),
	}}
}

func singlePathUnderlay(link int, gw string) netlink.Route {
	return netlink.Route{Table: unix.RT_TABLE_MAIN, LinkIndex: link, Gw: net.ParseIP(gw)}
}

// legsOf renders r's next hops as "link/gw" in sorted order.
func legsOf(r netlink.Route) []string {
	render := func(link int, gw net.IP, via netlink.Destination) string {
		if v := viaOf(via); v != nil {
			return strconv.Itoa(link) + "/via/" + v.Addr.String()
		}
		return strconv.Itoa(link) + "/" + gw.String()
	}
	if len(r.MultiPath) == 0 {
		return []string{render(r.LinkIndex, r.Gw, r.Via)}
	}
	var out []string
	for _, nh := range r.MultiPath {
		out = append(out, render(nh.LinkIndex, nh.Gw, nh.Via))
	}
	slices.Sort(out)
	return out
}

func mustReplace(t *testing.T, prefix *net.IPNet, wantChanged bool) {
	t.Helper()
	changed, err := PlainRouteReplace(prefix, net.ParseIP(plainTestGateway))
	if err != nil {
		t.Fatalf("PlainRouteReplace: %v", err)
	}
	if changed != wantChanged {
		t.Fatalf("PlainRouteReplace changed = %t, want %t", changed, wantChanged)
	}
}

func TestPlainRouteReplace_TwoPathGatewayInstallsBothLegs(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = twoPathUnderlay()

	mustReplace(t, prefix, true)
	got := f.plain[prefix.String()]
	if want := []string{"7/" + fakeLegA, "8/" + fakeLegB}; !slices.Equal(legsOf(got), want) {
		t.Fatalf("plain route legs = %v, want %v", legsOf(got), want)
	}
	if got.LinkIndex != 0 || got.Gw != nil {
		t.Errorf("multipath plain route also sets link %d gw %v, want only MultiPath", got.LinkIndex, got.Gw)
	}
	if got.Table != int(PlainRouteTable) || got.Protocol != PlainRouteProtocol {
		t.Errorf("plain route table %d protocol %d, want %d, %d",
			got.Table, got.Protocol, PlainRouteTable, PlainRouteProtocol)
	}

	mustReplace(t, prefix, false)

	stored := f.plain[prefix.String()]
	stored.MultiPath = []*netlink.NexthopInfo{stored.MultiPath[1], stored.MultiPath[0]}
	f.plain[prefix.String()] = stored
	mustReplace(t, prefix, false)
}

func TestPlainRouteReplace_FollowsLegWithdrawAndReturn(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = twoPathUnderlay()
	mustReplace(t, prefix, true)

	f.underlay = singlePathUnderlay(fakeUplinkB, fakeLegB)
	mustReplace(t, prefix, true)
	got := f.plain[prefix.String()]
	if len(got.MultiPath) != 0 || got.LinkIndex != fakeUplinkB || !got.Gw.Equal(net.ParseIP(fakeLegB)) {
		t.Fatalf("after a leg withdrew, plain route = link %d gw %v multipath %v, want link %d gw %s single-path",
			got.LinkIndex, got.Gw, got.MultiPath, fakeUplinkB, fakeLegB)
	}
	mustReplace(t, prefix, false)

	f.underlay = twoPathUnderlay()
	mustReplace(t, prefix, true)
	if want := []string{"7/" + fakeLegA, "8/" + fakeLegB}; !slices.Equal(legsOf(f.plain[prefix.String()]), want) {
		t.Fatalf("after a leg returned, legs = %v, want %v", legsOf(f.plain[prefix.String()]), want)
	}
}

func TestPlainRouteReplace_SinglePathUnchanged(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = singlePathUnderlay(fakeUplinkA, fakeLegA)

	mustReplace(t, prefix, true)
	got := f.plain[prefix.String()]
	if len(got.MultiPath) != 0 || got.LinkIndex != fakeUplinkA || !got.Gw.Equal(net.ParseIP(fakeLegA)) || got.Via != nil {
		t.Fatalf("plain route = link %d gw %v via %v multipath %v, want link %d gw %s",
			got.LinkIndex, got.Gw, got.Via, got.MultiPath, fakeUplinkA, fakeLegA)
	}
	mustReplace(t, prefix, false)
	if f.replaced != 1 {
		t.Errorf("replaced %d times, want 1", f.replaced)
	}
}

func TestPlainRouteReplace_OnLinkGatewayNamedExplicitly(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = netlink.Route{Table: unix.RT_TABLE_MAIN, LinkIndex: fakeUplinkA}

	mustReplace(t, prefix, true)
	if got := f.plain[prefix.String()]; !got.Gw.Equal(net.ParseIP(plainTestGateway)) {
		t.Fatalf("on-link gateway: plain route gw = %v, want %s", got.Gw, plainTestGateway)
	}
}

func TestPlainRouteReplace_WeightsCarriedPerLeg(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = twoPathUnderlay()
	f.underlay.MultiPath[0].Hops = 2
	mustReplace(t, prefix, true)

	f.underlay = twoPathUnderlay()
	mustReplace(t, prefix, true)
	for _, nh := range f.plain[prefix.String()].MultiPath {
		if nh.Hops != 0 {
			t.Errorf("leg %v keeps weight %d after the underlay equalised, want 0", nh.Gw, nh.Hops)
		}
	}
}

func TestPlainRouteReplace_SkipsDeadLeg(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = twoPathUnderlay()
	f.underlay.MultiPath[0].Flags = unix.RTNH_F_DEAD

	mustReplace(t, prefix, true)
	if want := []string{"8/" + fakeLegB}; !slices.Equal(legsOf(f.plain[prefix.String()]), want) {
		t.Fatalf("legs = %v with one leg dead, want %v", legsOf(f.plain[prefix.String()]), want)
	}
}

func TestPlainRouteReplace_IPv4PrefixOverIPv6Legs(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR("192.0.2.0/24")
	f.underlay = twoPathUnderlay()

	changed, err := PlainRouteReplace(prefix, net.ParseIP("198.51.100.9"))
	if err != nil || !changed {
		t.Fatalf("PlainRouteReplace = %t, %v, want true, nil", changed, err)
	}
	if want := []string{"7/via/" + fakeLegA, "8/via/" + fakeLegB}; !slices.Equal(legsOf(f.plain[prefix.String()]), want) {
		t.Fatalf("legs = %v, want %v", legsOf(f.plain[prefix.String()]), want)
	}
}

func TestPlainRouteReplace_LinklessMatchFallsBackToFlowLookup(t *testing.T) {
	f := withFakeRouting(t)
	prefix := mustCIDR(plainTestPrefix)
	f.underlay = netlink.Route{Table: unix.RT_TABLE_MAIN}
	f.flowPath = singlePathUnderlay(fakeUplinkA, fakeLegA)

	mustReplace(t, prefix, true)
	if want := []string{"7/" + fakeLegA}; !slices.Equal(legsOf(f.plain[prefix.String()]), want) {
		t.Fatalf("legs = %v, want %v", legsOf(f.plain[prefix.String()]), want)
	}
}

func TestPlainRouteReplace_RefusesMultipathThroughPlainTable(t *testing.T) {
	f := withFakeRouting(t)
	f.underlay = twoPathUnderlay()
	f.underlay.Table = int(PlainRouteTable)

	if _, err := PlainRouteReplace(mustCIDR(plainTestPrefix), net.ParseIP(plainTestGateway)); err == nil {
		t.Fatal("PlainRouteReplace via a gateway behind a plain route = nil error, want refusal")
	}
	if f.replaced != 0 {
		t.Errorf("replaced %d times, want 0", f.replaced)
	}
}
