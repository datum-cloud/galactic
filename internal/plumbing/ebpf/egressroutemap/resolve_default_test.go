// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
)

func TestResolveLinkAndL2_RejectsADefaultRouteOverAnUplink(t *testing.T) {
	requireRoot(t)

	nearNS, linkIndex, farIP := setUpVethPair(t,
		"vrfdr0", "fd00:beef:3::1/64",
		"vrfdr0p", "fd00:beef:3::2/64")

	restore := uplinkIndexesFn
	uplinkIndexesFn = func() (map[int]struct{}, error) { return map[int]struct{}{linkIndex: {}}, nil }
	t.Cleanup(func() { uplinkIndexesFn = restore })

	sid := net.ParseIP("2001:db8:ff02:2002:e001::")
	_, locator, _ := net.ParseCIDR("2001:db8:ff02:2002::/64")

	var defaultErr, specificErr error
	err := nearNS.Do(func(_ ns.NetNS) error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIndex, Gw: farIP}); err != nil {
			return fmt.Errorf("add default route: %w", err)
		}
		_, _, _, defaultErr = resolveLinkAndL2(sid, rejectDefault)

		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIndex, Dst: locator, Gw: farIP}); err != nil {
			return fmt.Errorf("add locator route: %w", err)
		}
		_, _, _, specificErr = resolveLinkAndL2(sid, rejectDefault)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if defaultErr == nil || !strings.Contains(defaultErr.Error(), "only a default route matches") {
		t.Errorf("resolve through only a default route over an uplink: err = %v, want a default-route rejection", defaultErr)
	}
	if specificErr != nil {
		t.Errorf("resolve through the advertised locator: %v", specificErr)
	}
}

// TestResolveLinkAndL2_AllowDefaultAcceptsADefaultRouteOverAnUplink is the
// regression test for #1853: a remote node's SID at a site reached over the
// Internet matches only the default route, and that is its intended path.
func TestResolveLinkAndL2_AllowDefaultAcceptsADefaultRouteOverAnUplink(t *testing.T) {
	requireRoot(t)

	nearNS, linkIndex, farIP := setUpVethPair(t,
		"vrfdr2", "fd00:beef:5::1/64",
		"vrfdr2p", "fd00:beef:5::2/64")

	restore := uplinkIndexesFn
	uplinkIndexesFn = func() (map[int]struct{}, error) { return map[int]struct{}{linkIndex: {}}, nil }
	t.Cleanup(func() { uplinkIndexesFn = restore })

	sid := net.ParseIP("2001:db8:ff02:2003:e001::")

	var (
		gotLink    int
		resolveErr error
	)
	err := nearNS.Do(func(_ ns.NetNS) error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIndex, Gw: farIP}); err != nil {
			return fmt.Errorf("add default route: %w", err)
		}
		gotLink, _, _, resolveErr = resolveLinkAndL2(sid, allowDefault)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolveErr != nil {
		t.Fatalf("resolve through only a default route over an uplink with allowDefault: %v", resolveErr)
	}
	if gotLink != linkIndex {
		t.Errorf("resolved link = %d, want the uplink %d", gotLink, linkIndex)
	}
}

// TestResolveLinkAndL2_RejectsANonUplinkDefaultRouteUnderEveryPolicy: allowing
// a default route never extends to one leaving through a link the datapath is
// not attached to, such as a management NIC.
func TestResolveLinkAndL2_RejectsANonUplinkDefaultRouteUnderEveryPolicy(t *testing.T) {
	requireRoot(t)

	nearNS, linkIndex, farIP := setUpVethPair(t,
		"vrfdr3", "fd00:beef:6::1/64",
		"vrfdr3p", "fd00:beef:6::2/64")

	// No link in this namespace is an uplink.
	restore := uplinkIndexesFn
	uplinkIndexesFn = func() (map[int]struct{}, error) { return map[int]struct{}{}, nil }
	t.Cleanup(func() { uplinkIndexesFn = restore })

	sid := net.ParseIP("2001:db8:ff02:2004:e001::")

	errs := map[string]error{}
	err := nearNS.Do(func(_ ns.NetNS) error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIndex, Gw: farIP}); err != nil {
			return fmt.Errorf("add default route: %w", err)
		}
		_, _, _, errs["resolveLinkAndL2 rejectDefault"] = resolveLinkAndL2(sid, rejectDefault)
		_, _, _, errs["resolveLinkAndL2 allowDefault"] = resolveLinkAndL2(sid, allowDefault)
		_, errs["ResolveNextHop"] = ResolveNextHop(sid)
		_, errs["ResolveNextHop AllowDefaultRoute"] = ResolveNextHop(sid, AllowDefaultRoute())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range errs {
		if !errors.Is(got, ErrNoUplinkRoute) {
			t.Errorf("%s through a non-uplink default route: err = %v, want ErrNoUplinkRoute", name, got)
		}
	}
}

// TestRegisterECMP_AllowDefaultRouteInstallsADefaultOnlySID covers the EVPN
// VRF route install path of #1853: a gateway SID matched only by a default
// route over an uplink is installed when the caller allows it, and left out
// when it does not.
func TestRegisterECMP_AllowDefaultRouteInstallsADefaultOnlySID(t *testing.T) {
	requireRoot(t)

	nearNS, linkIndex, farIP := setUpVethPair(t,
		"vrfdr4", "fd00:beef:7::1/64",
		"vrfdr4p", "fd00:beef:7::2/64")

	restore := uplinkIndexesFn
	uplinkIndexesFn = func() (map[int]struct{}, error) { return map[int]struct{}{linkIndex: {}}, nil }
	t.Cleanup(func() { uplinkIndexesFn = restore })

	sid := net.ParseIP("2001:db8:ff02:2005:e001::")
	_, prefix, _ := net.ParseCIDR("2001:db8:a::1/128")
	const tableID = 12

	strict := NewEgressRouteTable(newFakeTable())
	allowing := NewEgressRouteTable(newFakeTable())
	var strictErr, allowErr error
	err := nearNS.Do(func(_ ns.NetNS) error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIndex, Gw: farIP}); err != nil {
			return fmt.Errorf("add default route: %w", err)
		}
		strictErr = strict.RegisterECMP(tableID, prefix, []net.IP{sid})
		allowErr = allowing.RegisterECMP(tableID, prefix, []net.IP{sid}, AllowDefaultRoute())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if strictErr == nil {
		t.Error("RegisterECMP without AllowDefaultRoute installed a SID matched only by a default route")
	}
	if allowErr != nil {
		t.Fatalf("RegisterECMP with AllowDefaultRoute: %v", allowErr)
	}
	got, ok, err := allowing.Lookup(tableID, prefix)
	if err != nil || !ok {
		t.Fatalf("Lookup after RegisterECMP = (%v, %t, %v), want the installed entry", got, ok, err)
	}
	if !got.Equal(sid) {
		t.Errorf("installed SID = %s, want %s", got, sid)
	}
}

func TestResolveLinkAndL2_AcceptsADefaultRouteWhenTheProcessAllowsIt(t *testing.T) {
	requireRoot(t)

	nearNS, linkIndex, farIP := setUpVethPair(t,
		"vrfdr1", "fd00:beef:4::1/64",
		"vrfdr1p", "fd00:beef:4::2/64")

	restore := uplinkIndexesFn
	uplinkIndexesFn = func() (map[int]struct{}, error) { return map[int]struct{}{linkIndex: {}}, nil }
	t.Cleanup(func() { uplinkIndexesFn = restore })

	acceptDefaultRouteForTest(t)

	sid := net.ParseIP("2001:db8:ff02:2002:e001::")

	var resolveErr error
	err := nearNS.Do(func(_ ns.NetNS) error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIndex, Gw: farIP}); err != nil {
			return fmt.Errorf("add default route: %w", err)
		}
		_, _, _, resolveErr = resolveLinkAndL2(sid, rejectDefault)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolveErr != nil {
		t.Errorf("resolve through only a default route with default routes accepted: %v", resolveErr)
	}
}

func TestRejectDefaultRoute_SkippedOnceDefaultRoutesAreAccepted(t *testing.T) {
	acceptDefaultRouteForTest(t)

	if !DefaultRouteAccepted() {
		t.Fatal("DefaultRouteAccepted() = false after AcceptDefaultRoute")
	}
	if err := rejectDefaultRoute(net.ParseIP("2001:db8:ff02:2002:e001::")); err != nil {
		t.Errorf("rejectDefaultRoute with default routes accepted: %v", err)
	}
}

func acceptDefaultRouteForTest(t *testing.T) {
	t.Helper()
	prev := defaultRouteAccepted.Load()
	AcceptDefaultRoute()
	t.Cleanup(func() { defaultRouteAccepted.Store(prev) })
}
