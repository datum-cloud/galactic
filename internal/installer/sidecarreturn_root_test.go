// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tpmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/vrf"
)

// testGatewayLink names the host side of the gateway pod's veth in the root
// tests.
const testGatewayLink = "gw-h"

// TestInstallSidecarReturn_MarksTheInterfaceInfra installs a return path in
// a private namespace against freshly loaded maps: the gateway's host
// interface gets an infra row alongside its route. An endpoint naming an
// interface that holds a tenant row is refused before anything points at
// that interface, and the tenant row is left intact.
func TestInstallSidecarReturn_MarksTheInterfaceInfra(t *testing.T) {
	requireRoot(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(); _ = netns.Set(orig) }()

	pinDir := fmt.Sprintf("/sys/fs/bpf/galactic-installer-sidecarreturn-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	objs, err := attach.Load(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	registry, closer, err := usidmap.OpenPinnedRegistry(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	policy, err := tpmap.OpenPinned(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()

	links := map[string]int{}
	for _, name := range []string{testGatewayLink, "tenant-h"} {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{name, name + "p"} {
			l, err := netlink.LinkByName(n)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(l); err != nil {
				t.Fatal(err)
			}
			links[n] = l.Attrs().Index
		}
	}
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	const block = 0xfc0000010000

	gateway := sidecarEndpoint{
		advName: "gateway", addr: netip.MustParseAddr(testReturnAddr2), vrfID: 2,
		table:       sidecarReturnTableBase + 2,
		hostIfindex: links[testGatewayLink], hostMAC: mac,
	}
	if err := installSidecarReturn(registry, policy, block, gateway); err != nil {
		t.Fatalf("install: %v", err)
	}
	var row prog.UsidTpIfaceValue
	if err := policy.Interfaces.Lookup(uint32(links[testGatewayLink]), &row); err != nil || row.Kind != tpmap.KindInfra {
		t.Errorf("gateway interface row = %+v, %v; want infra", row, err)
	}
	if routes := returnRoutes(t, gateway.vrfID); len(routes) != 1 || routes[0].LinkIndex != links[testGatewayLink] {
		t.Errorf("gateway return routes = %v, want one via gw-h", routes)
	}

	const token = 0x5eed
	if err := policy.PutInterface(uint32(links["tenant-h"]), token, tpmap.KindTenant); err != nil {
		t.Fatal(err)
	}
	stale := sidecarEndpoint{
		advName: "stale", addr: netip.MustParseAddr(testReturnAddr3), vrfID: 3,
		table:       sidecarReturnTableBase + 3,
		hostIfindex: links["tenant-h"], hostMAC: mac,
	}
	if err := installSidecarReturn(registry, policy, block, stale); !errors.Is(err, tpmap.ErrTenantInterface) {
		t.Fatalf("install over a tenant interface: err = %v, want ErrTenantInterface", err)
	}
	if routes := returnRoutes(t, stale.vrfID); len(routes) != 0 {
		t.Errorf("refused endpoint left return routes %v, want none", routes)
	}
	if err := policy.Interfaces.Lookup(uint32(links["tenant-h"]), &row); err != nil ||
		row.Kind != tpmap.KindTenant || row.PolicyToken != token {
		t.Errorf("tenant row = %+v, %v; want it unchanged", row, err)
	}
}

// TestInstallSidecarReturn_SharesTheHostVRFTable installs a return path whose
// VPC has a host VRF, in a private namespace against freshly loaded maps. The
// gateway's route lands in the host VRF's table with this file's protocol
// mark, the vrf_table entry the host VRF's writer left is not rewritten, and
// the prune removes only that route once no endpoint wants it, leaving the
// VRF's own unreachable default.
func TestInstallSidecarReturn_SharesTheHostVRFTable(t *testing.T) {
	requireRoot(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(); _ = netns.Set(orig) }()

	pinDir := fmt.Sprintf("/sys/fs/bpf/galactic-installer-sidecarshared-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	objs, err := attach.Load(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	registry, closer, err := usidmap.OpenPinnedRegistry(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()

	const hostTable = 4
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "host-vrf"}, Table: hostTable}); err != nil {
		t.Fatal(err)
	}
	unreachable := &netlink.Route{
		Dst:      &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		Table:    hostTable,
		Type:     unix.RTN_UNREACHABLE,
		Priority: vrf.UnreachableDefaultMetric,
	}
	if err := netlink.RouteAdd(unreachable); err != nil {
		t.Fatal(err)
	}
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: testGatewayLink}, PeerName: testGatewayLink + "p"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{testGatewayLink, testGatewayLink + "p"} {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	gw, err := netlink.LinkByName(testGatewayLink)
	if err != nil {
		t.Fatal(err)
	}
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	const block = 0xfc0000010000
	const argument = 5

	// The host VRF's writer has the entry, with its own egress kind.
	if err := registry.VRF.Register(block, argument, hostTable, usidmap.EgressKindTap); err != nil {
		t.Fatal(err)
	}
	before, _, err := registry.VRF.Get(block, argument)
	if err != nil {
		t.Fatal(err)
	}

	gateway := sidecarEndpoint{
		advName: "gateway", addr: netip.MustParseAddr(testReturnAddr2), vrfID: argument,
		table: hostTable, hostIfindex: gw.Attrs().Index, hostMAC: mac,
	}
	if err := installSidecarReturn(registry, nil, block, gateway); err != nil {
		t.Fatalf("install: %v", err)
	}
	after, ok, err := registry.VRF.Get(block, argument)
	if err != nil || !ok {
		t.Fatalf("vrf_table entry: %v, present %v", err, ok)
	}
	if after.VRFTableID != hostTable || after.EgressKind != usidmap.EgressKindTap ||
		after.Generation != before.Generation {
		t.Errorf("vrf_table entry = %+v, want the host writer's %+v untouched", after, before)
	}

	tableRoutes := func() []netlink.Route {
		t.Helper()
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6,
			&netlink.Route{Table: hostTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatal(err)
		}
		return routes
	}
	var gatewayRoutes int
	for _, r := range tableRoutes() {
		if r.LinkIndex == gw.Attrs().Index {
			gatewayRoutes++
			if r.Protocol != sidecarReturnRouteProtocol {
				t.Errorf("gateway route protocol = %d, want %d", r.Protocol, sidecarReturnRouteProtocol)
			}
		}
	}
	if gatewayRoutes != 1 {
		t.Fatalf("gateway routes in the host table = %d, want 1: %v", gatewayRoutes, tableRoutes())
	}

	if err := pruneSidecarReturnRoutes(map[uint32]netip.Addr{hostTable: gateway.addr}); err != nil {
		t.Fatal(err)
	}
	if got := len(tableRoutes()); got != 2 {
		t.Errorf("routes after a prune that keeps the gateway = %d, want 2: %v", got, tableRoutes())
	}
	if err := pruneSidecarReturnRoutes(map[uint32]netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	left := tableRoutes()
	if len(left) != 1 || left[0].Type != unix.RTN_UNREACHABLE {
		t.Errorf("routes after the gateway is withdrawn = %v, want only the unreachable default", left)
	}
}

// returnRoutes lists the routes in the return table for vrfID.
func returnRoutes(t *testing.T, vrfID uint16) []netlink.Route {
	t.Helper()
	table, err := sidecarReturnTableID(vrfID)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{Table: int(table)}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	return routes
}
