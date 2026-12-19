// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// These tests run usid_egress under BPF_PROG_RUN against local views built
// with GroupPolicy.PreferLocal, one per case the prefer-local setting must
// handle.

var preferLocalNAT64 = netip.MustParsePrefix("64:ff9b::/96")

// onLocal reports whether usid_egress handed pkt on unencapsulated to this
// node's own shard.
func (dp *datapath) onLocal(t *testing.T, pkt []byte) bool {
	t.Helper()
	ret, _, cb := dp.run(t, pkt)
	return ret == tcActUnspec && cb[0] == cbLocalShard && cb[1] == dpTableID
}

// wantLocal fails unless every tenant in ids goes to the local shard.
func (dp *datapath) wantLocal(t *testing.T, ids []int, dst netip.Addr, port uint16) {
	t.Helper()
	for _, i := range ids {
		if !dp.onLocal(t, udp6(tenant(i), dst, port, 53)) {
			t.Fatalf("tenant %d toward %s: not handed to the local shard", i, dst)
		}
	}
}

// wantRemote fails unless every tenant in ids is encapsulated toward one of
// remotes.
func (dp *datapath) wantRemote(t *testing.T, ids []int, dst netip.Addr, port uint16, remotes ...netip.Addr) {
	t.Helper()
	for _, i := range ids {
		verdict, got, _ := dp.send(t, udp6(tenant(i), dst, port, 53))
		ok := verdict == tcActRedirect
		if ok {
			ok = false
			for _, r := range remotes {
				ok = ok || got == r
			}
		}
		if !ok {
			t.Fatalf("tenant %d toward %s: verdict %d to %s, want a redirect to one of %v", i, dst, verdict, got, remotes)
		}
	}
}

func span(from, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = from + i
	}
	return out
}

func (dp *datapath) registerNAT64(t *testing.T, group uint32) {
	t.Helper()
	route := &net.IPNet{IP: preferLocalNAT64.Addr().AsSlice(), Mask: net.CIDRMask(preferLocalNAT64.Bits(), 128)}
	if err := dp.routes.RegisterGroup(dpTableID, route, group, dpArgument); err != nil {
		t.Fatalf("RegisterGroup(%s): %v", preferLocalNAT64, err)
	}
}

// TestPreferLocalDatapath_LocalAlive checks that every tenant of a VPC with an
// egress_local_shard row goes to the alive local shard, and that a VPC with
// no row still hashes across the remote shards.
func TestPreferLocalDatapath_LocalAlive(t *testing.T) {
	local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b)
	dp := loadDatapath(t)
	dp.withLocalView()
	dp.apply(t, GroupPolicy{PinIdle: time.Hour, PreferLocal: true}, localCandidates(local, a, b))
	dp.putLocalRow(t, dpTableID, local)

	dp.wantLocal(t, span(0, 200), internet, 1)
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatLocal); got != 200 {
		t.Errorf("egress_shard_stats[local] = %d, want 200", got)
	}

	// The same VPC without its row: the base view, exactly as before.
	if err := NewLocalShardTable(dp.objs.EgressLocalShard).Delete(dpTableID); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		want := predict(t, ShardPinKey{TableID: dpTableID, Src: tenant(1000 + i)}, HashSource, a, b)
		if verdict, got, _ := dp.send(t, udp6(tenant(1000+i), internet, 1, 53)); verdict != tcActRedirect || got != want {
			t.Fatalf("tenant %d without a row: verdict %d to %s, want %s", 1000+i, verdict, got, want)
		}
	}
}

// TestPreferLocalDatapath_LocalNotReady checks that removing the VPC's row,
// which the Worker does while the local pair is not ready, sends its tenants,
// those pinned to the local shard included, to the remote shards.
func TestPreferLocalDatapath_LocalNotReady(t *testing.T) {
	local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b)
	dp := loadDatapath(t)
	dp.withLocalView()
	dp.apply(t, GroupPolicy{PinIdle: time.Hour, PreferLocal: true}, localCandidates(local, a, b))
	dp.putLocalRow(t, dpTableID, local)
	dp.wantLocal(t, span(0, 50), internet, 1)

	if err := NewLocalShardTable(dp.objs.EgressLocalShard).Delete(dpTableID); err != nil {
		t.Fatal(err)
	}
	dp.wantRemote(t, span(0, 100), internet, 2, a, b)
}

// TestPreferLocalDatapath_LocalDraining checks the fallback while the local
// shard drains, and what happens to pins when it returns: tenants pinned to
// the local shard stay there while it drains, new tenants hash across the
// remote shards, and once the local shard takes tenants again the remote pins
// stay live while new tenants go to the local shard.
func TestPreferLocalDatapath_LocalDraining(t *testing.T) {
	local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b)
	dp := loadDatapath(t)
	dp.withLocalView()
	policy := GroupPolicy{PinIdle: time.Hour, PreferLocal: true}
	in := localCandidates(local, a, b)
	dp.apply(t, policy, in)
	dp.putLocalRow(t, dpTableID, local)
	dp.wantLocal(t, span(0, 20), internet, 1)

	in[0].Draining = true
	dp.apply(t, policy, in)
	dp.wantLocal(t, span(0, 20), internet, 2) // their pins hold
	dp.wantRemote(t, span(100, 50), internet, 1, a, b)

	in[0].Draining = false
	dp.apply(t, policy, in)
	dp.wantRemote(t, span(100, 50), internet, 2, a, b) // their pins hold
	dp.wantLocal(t, span(200, 50), internet, 1)
}

// TestPreferLocalDatapath_LiveRemotePinWins checks that turning PreferLocal on
// leaves a tenant pinned to a remote shard on that shard while its pin is
// live, and sends every new tenant to the local shard.
func TestPreferLocalDatapath_LiveRemotePinWins(t *testing.T) {
	local, remote := shardSID(0x10), shardSID(0x11)
	reachable(t, remote)
	dp := loadDatapath(t)
	dp.withLocalView()
	in := localCandidates(local, remote)
	dp.apply(t, GroupPolicy{PinIdle: time.Hour}, in)
	dp.putLocalRow(t, dpTableID, local)

	var pinnedRemote []int
	for i := range 100 {
		if !dp.onLocal(t, udp6(tenant(i), internet, 1, 53)) {
			pinnedRemote = append(pinnedRemote, i)
		}
	}
	if len(pinnedRemote) == 0 {
		t.Fatal("no tenant was placed on the remote shard before PreferLocal")
	}

	dp.apply(t, GroupPolicy{PinIdle: time.Hour, PreferLocal: true}, in)
	hits := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatPinHit)
	dp.wantRemote(t, pinnedRemote, internet, 2, remote)
	if got := stat(t, dp.objs.EgressShardStats, prog.EgressShardStatPinHit) - hits; got != uint64(len(pinnedRemote)) {
		t.Errorf("pin_hit rose by %d, want %d", got, len(pinnedRemote))
	}
	dp.wantLocal(t, span(500, 100), internet, 1)
}

// TestPreferLocalDatapath_NAT64Standby checks a NAT64 group whose local member
// is a standby: while the remote primary is alive the standby is held and the
// tenants go to the primary; with the primary down they go to the local shard.
func TestPreferLocalDatapath_NAT64Standby(t *testing.T) {
	local, primary := shardSID(0x10), shardSID(0x11)
	dp := loadDatapath(t)
	dp.withLocalView()
	const nat64Group = NAT66ShardGroup + 1
	dp.registerNAT64(t, nat64Group)
	dp.putLocalRow(t, dpTableID, local)
	policy := GroupPolicy{Class: NAT64Class(preferLocalNAT64), PinIdle: time.Hour, PreferLocal: true}
	in := localCandidates(local, primary)
	in[0].Standby = true
	apply := func() {
		t.Helper()
		if _, err := dp.groups.Apply(nat64Group, policy, in); err != nil {
			t.Fatalf("Apply: %v", err)
		}
	}
	dst := netip.MustParseAddr("64:ff9b::c000:201")

	reachable(t, primary)
	apply()
	dp.wantRemote(t, span(0, 50), dst, 1, primary)

	reachable(t) // the primary is down
	apply()
	dp.wantLocal(t, span(100, 50), dst, 1)
}

// TestPreferLocalDatapath_ClassMismatch checks a local shard that serves NAT66
// but not the NAT64 prefix: NAT66 tenants go to it, and NAT64 tenants hash
// across the remote NAT64 shards, since that group has no local member.
func TestPreferLocalDatapath_ClassMismatch(t *testing.T) {
	local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b)
	dp := loadDatapath(t)
	dp.withLocalView()
	dp.apply(t, GroupPolicy{PinIdle: time.Hour, PreferLocal: true}, localCandidates(local, a))
	const nat64Group = NAT66ShardGroup + 1
	dp.registerNAT64(t, nat64Group)
	nat64Policy := GroupPolicy{Class: NAT64Class(preferLocalNAT64), PinIdle: time.Hour, PreferLocal: true}
	if r, err := dp.groups.Apply(nat64Group, nat64Policy, candidates(nil, a, b)); err != nil || r.LocalView {
		t.Fatalf("Apply(NAT64) = %+v, %v; want no local view", r, err)
	}
	dp.putLocalRow(t, dpTableID, local)

	dp.wantLocal(t, span(0, 50), internet, 1)
	dst := netip.MustParseAddr("64:ff9b::c000:201")
	seen := map[netip.Addr]int{}
	for i := range 100 {
		verdict, got, _ := dp.send(t, udp6(tenant(i), dst, 1, 53))
		if verdict != tcActRedirect || (got != a && got != b) {
			t.Fatalf("NAT64 tenant %d: verdict %d to %s, want a remote NAT64 shard", i, verdict, got)
		}
		seen[got]++
	}
	if len(seen) != 2 {
		t.Errorf("NAT64 tenants spread %v, want both remote shards", seen)
	}
}
