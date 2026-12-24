// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net"
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
)

// These tests run usid_egress under BPF_PROG_RUN against the rows the Go
// DedicatedTable wrote, in both of the modes a node can place other workloads
// in.

// ruledBlock covers tenant(0) to tenant(16383); tenant(20000) and up are
// another workload's.
var ruledBlock = netip.MustParsePrefix("2001:db8:aaaa::/114")

func (dp *datapath) dedicated() *DedicatedTable {
	return NewDedicatedTable(
		usidmap.KernelTable{Map: dp.objs.EgressDedicatedPlace},
		usidmap.KernelTable{Map: dp.objs.EgressDedicatedLocators})
}

func (dp *datapath) pinWorkload(t *testing.T, shard netip.Addr, all ...netip.Addr) {
	t.Helper()
	row, err := ResolveShardRoute(net.IP(shard.AsSlice()))
	if err != nil {
		t.Fatalf("ResolveShardRoute: %v", err)
	}
	if _, err := dp.dedicated().Sync(
		map[DedicatedKey]DedicatedRow{{TableID: dpTableID, Block: ruledBlock}: row}, all); err != nil {
		t.Fatalf("Sync: %v", err)
	}
}

func TestDedicatedDatapath_HashedModeKeepsEverySourceOnOneShard(t *testing.T) {
	dp := loadDatapath(t)
	a, b, c := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b, c)
	dp.apply(t, GroupPolicy{}, candidates(nil, a, b, c))
	dp.pinWorkload(t, c, a, b, c)

	for i := range 300 {
		src := tenant(i)
		verdict, shard, argument := dp.send(t, udp6(src, internet, uint16(1000+i), 443)) //nolint:gosec // test index
		if verdict != tcActRedirect || shard != c {
			t.Fatalf("ruled source %s: verdict %d shard %s, want redirect to %s", src, verdict, shard, c)
		}
		if argument != dpArgument {
			t.Fatalf("ruled source %s: Argument %#x, want the VRF's %#x", src, argument, dpArgument)
		}
	}
	// A workload without a row is placed by the group exactly as before.
	for i := range 300 {
		src := tenant(20000 + i)
		_, shard, _ := dp.send(t, udp6(src, internet, uint16(1000+i), 443)) //nolint:gosec // test index
		want := predict(t, ShardPinKey{TableID: dpTableID, Src: src}, HashSource, a, b, c)
		if shard != want {
			t.Fatalf("unruled source %s went to %s, want %s", src, shard, want)
		}
	}
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatDedicated); got != 300 {
		t.Fatalf("dedicated placements = %d, want 300", got)
	}
}

func TestDedicatedDatapath_OrderedModeLeavesOtherRoutesAlone(t *testing.T) {
	dp := loadDatapath(t)
	a, b, c, elsewhere := shardSID(0x10), shardSID(0x11), shardSID(0x12), shardSID(0x77)
	reachable(t, a, b, c, elsewhere)
	if err := dp.routes.Register(dpTableID, DefaultPrefix, net.IP(a.AsSlice())); err != nil {
		t.Fatalf("Register(::/0): %v", err)
	}
	_, peer, _ := net.ParseCIDR("2001:db8:dddd::/48")
	if err := dp.routes.Register(dpTableID, peer, net.IP(elsewhere.AsSlice())); err != nil {
		t.Fatalf("Register(peer): %v", err)
	}
	dp.pinWorkload(t, c, a, b, c)

	src := tenant(5)
	if _, shard, _ := dp.send(t, udp6(src, internet, 1000, 443)); shard != c {
		t.Fatalf("internet-bound packet went to %s, want the workload's shard %s", shard, c)
	}
	// A route toward another node is not a NAT shard's, so the row is not used.
	if _, shard, _ := dp.send(t, udp6(src, netip.MustParseAddr("2001:db8:dddd::9"), 1000, 443)); shard != elsewhere {
		t.Fatalf("peer-bound packet went to %s, want %s", shard, elsewhere)
	}
	// Another workload keeps the ordered route.
	if _, shard, _ := dp.send(t, udp6(tenant(20000), internet, 1000, 443)); shard != a {
		t.Fatalf("unruled packet went to %s, want %s", shard, a)
	}
}

func TestDedicatedDatapath_RemovingTheRowReturnsToOrdinaryPlacement(t *testing.T) {
	dp := loadDatapath(t)
	a, b, c := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b, c)
	dp.apply(t, GroupPolicy{}, candidates(nil, a, b, c))
	dp.pinWorkload(t, c, a, b, c)
	src := tenant(5)
	if _, shard, _ := dp.send(t, udp6(src, internet, 1000, 443)); shard != c {
		t.Fatalf("pinned packet went to %s, want %s", shard, c)
	}
	if _, err := dp.dedicated().Sync(nil, []netip.Addr{a, b, c}); err != nil {
		t.Fatal(err)
	}
	want := predict(t, ShardPinKey{TableID: dpTableID, Src: src}, HashSource, a, b, c)
	if _, shard, _ := dp.send(t, udp6(src, internet, 1000, 443)); shard != want {
		t.Fatalf("after removal the packet went to %s, want the group's %s", shard, want)
	}
}

// A row whose shard runs on this node is not encapsulated: usid_egress marks
// the packet for the Local module, as it does for a group member that is both
// LOCAL and ALIVE, and the other sources of the group keep their placement.
func TestDedicatedDatapath_LocalRowHandsThePacketToTheLocalModule(t *testing.T) {
	dp := loadDatapath(t)
	local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b)
	dp.apply(t, GroupPolicy{}, candidates(nil, a, b))
	if _, err := dp.dedicated().Sync(
		map[DedicatedKey]DedicatedRow{{TableID: dpTableID, Block: ruledBlock}: {SID: local, LinkIndex: DedicatedLocalLink}},
		[]netip.Addr{local, a, b}); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	for i := range 50 {
		if !dp.onLocal(t, udp6(tenant(i), internet, uint16(1000+i), 443)) { //nolint:gosec // test index
			t.Fatalf("ruled source %s was not handed to the local shard", tenant(i))
		}
	}
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatDedicated); got != 50 {
		t.Fatalf("dedicated placements = %d, want 50", got)
	}
	// Another workload is placed by the group and is encapsulated.
	if dp.onLocal(t, udp6(tenant(20000), internet, 1000, 443)) {
		t.Fatal("an unruled source was handed to the local shard")
	}
}

// localFirstRoute rewrites the VPC's default route to go to the node's own
// shard through the kernel, as an ordered-mode sweep does when the local shard
// is the first usable one.
func (dp *datapath) localFirstRoute(t *testing.T, local netip.Addr) {
	t.Helper()
	placed, err := dp.routes.RegisterLocalShard(dpTableID, DefaultPrefix, tenantSID(local, dpArgument), local)
	if err != nil || !placed {
		t.Fatalf("RegisterLocalShard: placed %v, err %v", placed, err)
	}
}

// A route already rewritten to the local shard no longer ends the egress
// program's work for a ruled workload: its row names the shard, and a shard
// other than the local one gets the packet encapsulated. A workload without a
// row stays on the route and is handed to the kernel as before.
func TestDedicatedDatapath_LocalFirstRouteHonorsTheRowsShard(t *testing.T) {
	dp := loadDatapath(t)
	local, remote := shardSID(0x10), shardSID(0x12)
	reachable(t, remote)
	dp.localFirstRoute(t, local)
	dp.pinWorkload(t, remote, local, remote)

	for i := range 50 {
		src := tenant(i)
		verdict, shard, argument := dp.send(t, udp6(src, internet, uint16(1000+i), 443)) //nolint:gosec // test index
		if verdict != tcActRedirect || shard != remote {
			t.Fatalf("ruled source %s: verdict %d shard %s, want redirect to %s", src, verdict, shard, remote)
		}
		if argument != dpArgument {
			t.Fatalf("ruled source %s: Argument %#x, want the VRF's %#x", src, argument, dpArgument)
		}
	}
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatDedicated); got != 50 {
		t.Fatalf("dedicated placements = %d, want 50", got)
	}

	for i := range 50 {
		src := tenant(20000 + i)
		ret, _, cb := dp.run(t, udp6(src, internet, uint16(1000+i), 443)) //nolint:gosec // test index
		if ret != tcActUnspec || cb[0] == cbLocalShard {
			t.Fatalf("unruled source %s: verdict %#x cb %#x, want the kernel route to the local shard", src, ret, cb[0])
		}
	}
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatDedicated); got != 50 {
		t.Fatalf("dedicated placements after unruled traffic = %d, want still 50", got)
	}
}

// A ruled workload whose row names the local shard stays on the local route,
// and the other sources on it are unchanged.
func TestDedicatedDatapath_LocalFirstRouteWithLocalRowStaysLocal(t *testing.T) {
	dp := loadDatapath(t)
	local, remote := shardSID(0x10), shardSID(0x12)
	reachable(t, remote)
	dp.localFirstRoute(t, local)
	if _, err := dp.dedicated().Sync(
		map[DedicatedKey]DedicatedRow{{TableID: dpTableID, Block: ruledBlock}: {SID: local, LinkIndex: DedicatedLocalLink}},
		[]netip.Addr{local, remote}); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	for _, id := range []int{5, 20000} {
		ret, _, _ := dp.run(t, udp6(tenant(id), internet, 1000, 443))
		if ret != tcActUnspec {
			t.Fatalf("source %s: verdict %#x, want the kernel route to the local shard", tenant(id), ret)
		}
	}
}
