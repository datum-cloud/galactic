// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"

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
		ret, _, cb := dp.run(t, udp6(tenant(id), internet, 1000, 443))
		if ret != tcActUnspec || cb[0] == cbLocalShard {
			t.Fatalf("source %s: verdict %#x cb %#x, want the kernel route to the local shard", tenant(id), ret, cb[0])
		}
	}
	// Only the ruled source read a row; both took the pass-through route.
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatDedicated); got != 1 {
		t.Fatalf("dedicated placements = %d, want 1", got)
	}
	if got := dp.passThroughHits(t); got != 2 {
		t.Fatalf("pass-through hits = %d, want 2", got)
	}
}

// dropReasonPassthroughEntry mirrors DROP_REASON_TRACE_PASSTHROUGH_ENTRY in
// usid.c, which usid_egress counts each time a packet leaves on a pass-through
// route.
const dropReasonPassthroughEntry = 19

func (dp *datapath) passThroughHits(t *testing.T) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := dp.objs.DropReasons.Lookup(uint32(dropReasonPassthroughEntry), &perCPU); err != nil {
		t.Fatalf("read drop_reasons: %v", err)
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	return total
}

const (
	tpModeEnforce = 2
	tpDirEgress   = 1
	tpKindTenant  = 1
	tpFlagAllow   = 1 << 0
	tpFlagPath    = 1 << 1
	tpPathNAT     = 2
	tpTestToken   = 0x5eed
	tpCounterRow  = 7
)

// tpEnforce turns the traffic policy to enforce on the attachment's interface,
// with the NAT locator table marked synced or not. The table itself is left
// empty, so no shard's locator is in it.
func (dp *datapath) tpEnforce(t *testing.T, synced bool) {
	t.Helper()
	state := prog.UsidTpStateValue{Mode: tpModeEnforce}
	if synced {
		state.NatLocatorsSynced = 1
	}
	if err := dp.objs.TpState.Put(uint32(0), state); err != nil {
		t.Fatalf("write tp_state: %v", err)
	}
	iface := prog.UsidTpIfaceValue{PolicyToken: tpTestToken, Kind: tpKindTenant}
	if err := dp.objs.TpIfaceTable.Put(uint32(1), iface); err != nil {
		t.Fatalf("write tp_iface_table: %v", err)
	}
}

// tpEgressRule binds a one-rule egress snapshot to the attachment: the rule
// matches the PublicNAT path and allows or denies it.
func (dp *datapath) tpEgressRule(t *testing.T, allow bool) {
	t.Helper()
	dp.tpEgressRuleFor(t, tpPathNAT, allow)
}

// tpEgressRuleFor is tpEgressRule for a rule that matches the given path.
func (dp *datapath) tpEgressRuleFor(t *testing.T, path uint8, allow bool) {
	t.Helper()
	inner, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.Array, KeySize: 4, ValueSize: uint32(binary.Size(prog.UsidTpEntry{})), MaxEntries: 257,
	})
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	defer inner.Close() //nolint:errcheck // the outer map holds a reference
	header := prog.UsidTpHeader{PolicyToken: tpTestToken, CounterBase: tpCounterRow, Count: 1}
	if err := inner.Put(uint32(0), header); err != nil {
		t.Fatalf("write header: %v", err)
	}
	entry := prog.UsidTpEntry{Flags: tpFlagPath, Path: path}
	if allow {
		entry.Flags |= tpFlagAllow
	}
	if err := inner.Put(uint32(1), entry); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	if err := dp.objs.TpBindingTable.Put(prog.UsidTpBindingKey{Ifindex: 1, Direction: tpDirEgress}, inner); err != nil {
		t.Fatalf("bind snapshot: %v", err)
	}
}

func (dp *datapath) tpHits(t *testing.T) uint64 {
	t.Helper()
	var per []prog.UsidTpCounter
	if err := dp.objs.TpRuleCounters.Lookup(uint32(tpCounterRow), &per); err != nil {
		t.Fatalf("read rule counter: %v", err)
	}
	var n uint64
	for _, c := range per {
		n += c.Packets
	}
	return n
}

// A ruled workload that the local-first route sends to its row's shard gets
// the traffic policy's verdict for the PublicNAT path, as it would placed from
// a shard group, whether or not the NAT locator table has synced and whether
// or not the row's shard is in it. The group placement classifies by the
// sentinel, never by a locator, and so does this one.
func TestDedicatedDatapath_LocalFirstRouteFollowsTheTrafficPolicyOfTheRowsShard(t *testing.T) {
	_, peer, _ := net.ParseCIDR("2001:db8:dddd::/48")
	peerDst := netip.MustParseAddr("2001:db8:dddd::9")

	for _, synced := range []bool{true, false} {
		for _, allow := range []bool{true, false} {
			dp := loadDatapath(t)
			local, remote := shardSID(0x10), shardSID(0x12)
			reachable(t, remote)
			dp.localFirstRoute(t, local)
			// A second route placed by the shard group, to compare against.
			if err := dp.routes.RegisterGroup(dpTableID, peer, NAT66ShardGroup, dpArgument); err != nil {
				t.Fatalf("RegisterGroup(peer): %v", err)
			}
			dp.apply(t, GroupPolicy{}, candidates(nil, remote))
			dp.pinWorkload(t, remote, local, remote)
			dp.tpEnforce(t, synced)
			dp.tpEgressRule(t, allow)

			want := uint32(tcActShot)
			if allow {
				want = tcActRedirect
			}
			src := tenant(5)
			viaLocalRoute, shard, _ := dp.send(t, udp6(src, internet, 1000, 443))
			viaGroup, _, _ := dp.send(t, udp6(src, peerDst, 1001, 443))
			label := fmt.Sprintf("synced=%v allow=%v", synced, allow)
			if viaLocalRoute != want || viaGroup != want {
				t.Fatalf("%s: local-first route verdict %d, group route verdict %d, want both %d",
					label, viaLocalRoute, viaGroup, want)
			}
			if allow && shard != remote {
				t.Fatalf("%s: went to %s, want the row's %s", label, shard, remote)
			}
			if got := dp.tpHits(t); got != 2 {
				t.Fatalf("%s: rule hits = %d, want 2, one per packet", label, got)
			}
		}
	}
}

const tpPathPrivate = 1

// A ruled workload whose row names the node's own shard is NAT traffic to the
// traffic policy on the local-first route, as it is placed on the local shard
// through a group: same verdict, same rule hit, with or without the NAT
// locator table synced, and the packet stays on the pass-through route.
func TestDedicatedDatapath_LocalRowOnLocalFirstRouteClassifiesAsPublicNAT(t *testing.T) {
	_, peer, _ := net.ParseCIDR("2001:db8:dddd::/48")
	peerDst := netip.MustParseAddr("2001:db8:dddd::9")

	for _, synced := range []bool{true, false} {
		for _, allow := range []bool{true, false} {
			dp := loadDatapath(t)
			local, remote := shardSID(0x10), shardSID(0x12)
			reachable(t, remote)
			dp.localFirstRoute(t, local)
			// A second route placed by the shard group, to compare against.
			if err := dp.routes.RegisterGroup(dpTableID, peer, NAT66ShardGroup, dpArgument); err != nil {
				t.Fatalf("RegisterGroup(peer): %v", err)
			}
			dp.apply(t, GroupPolicy{}, candidates(nil, remote))
			if _, err := dp.dedicated().Sync(
				map[DedicatedKey]DedicatedRow{{TableID: dpTableID, Block: ruledBlock}: {SID: local, LinkIndex: DedicatedLocalLink}},
				[]netip.Addr{local, remote}); err != nil {
				t.Fatalf("Sync: %v", err)
			}
			dp.tpEnforce(t, synced)
			dp.tpEgressRule(t, allow)

			want := uint32(tcActShot)
			if allow {
				want = tcActUnspec
			}
			label := fmt.Sprintf("synced=%v allow=%v", synced, allow)
			src := tenant(5)
			viaLocalRoute, _, cb := dp.run(t, udp6(src, internet, 1000, 443))
			viaGroup, _, _ := dp.run(t, udp6(src, peerDst, 1001, 443))
			if viaLocalRoute != want || viaGroup != want {
				t.Fatalf("%s: local-row verdict %#x, group verdict %#x, want both %#x",
					label, viaLocalRoute, viaGroup, want)
			}
			if cb[0] == cbLocalShard {
				t.Fatalf("%s: the local route was marked for the local module, want it left on the kernel route", label)
			}
			if got := dp.tpHits(t); got != 2 {
				t.Fatalf("%s: NAT rule hits = %d, want 2, one per packet", label, got)
			}
			if allow {
				if got := dp.passThroughHits(t); got != 1 {
					t.Fatalf("%s: pass-through hits = %d, want 1", label, got)
				}
			}
		}
	}
}

// A workload without a row stays Private on the local route: a rule for the
// NAT path never sees it, and a rule for the Private path does.
func TestDedicatedDatapath_UnruledWorkloadOnLocalFirstRouteStaysPrivate(t *testing.T) {
	for _, pathRule := range []bool{false, true} {
		dp := loadDatapath(t)
		local, remote := shardSID(0x10), shardSID(0x12)
		reachable(t, remote)
		dp.localFirstRoute(t, local)
		if _, err := dp.dedicated().Sync(
			map[DedicatedKey]DedicatedRow{{TableID: dpTableID, Block: ruledBlock}: {SID: local, LinkIndex: DedicatedLocalLink}},
			[]netip.Addr{local, remote}); err != nil {
			t.Fatalf("Sync: %v", err)
		}
		dp.tpEnforce(t, true)
		path, want := uint8(tpPathNAT), uint32(tcActShot)
		if pathRule {
			path, want = tpPathPrivate, tcActUnspec
		}
		dp.tpEgressRuleFor(t, path, true)

		ret, _, _ := dp.run(t, udp6(tenant(20000), internet, 1000, 443))
		wantHits := uint64(0)
		if pathRule {
			wantHits = 1
		}
		if ret != want || dp.tpHits(t) != wantHits {
			t.Fatalf("rule on path %d: verdict %#x hits %d, want %#x and %d (the packet is Private)",
				path, ret, dp.tpHits(t), want, wantHits)
		}
	}
}
