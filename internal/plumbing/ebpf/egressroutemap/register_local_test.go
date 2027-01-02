// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net"
	"testing"
)

// TestRegisterLocalShardWritesTheSweepsEntry checks that a class route toward
// the row's shard becomes the PassThroughLocalNAT entry the ordered sweep
// writes, with no route to the shard, and that the next sweep keeps it.
func TestRegisterLocalShardWritesTheSweepsEntry(t *testing.T) {
	local, remote := shardSID(0x10), shardSID(0x11)
	reachableLocators(t, remote)
	tbl := NewEgressRouteTable(newFakeTable())

	for _, p := range []*net.IPNet{DefaultPrefix, nspNet()} {
		placed, err := tbl.RegisterLocalShard(1, p, tenantSID(local, 0x123), local)
		if err != nil || !placed {
			t.Fatalf("RegisterLocalShard(%s) = %t, %v; want placed", p, placed, err)
		}
		if v := entryAt(t, tbl, 1, p); v != localClassRoute(0x123) {
			t.Errorf("%s = %+v, want a PassThroughLocalNAT entry with Argument 0x123", p, v)
		}
	}

	result, err := tbl.Refresh(nil, shardIPs(local, remote),
		WithLocalShards(map[uint32]LocalShard{1: {ShardSID: local, PairIfindex: 9}}))
	if err != nil {
		t.Fatal(err)
	}
	if result.Refreshed != 0 || entryAt(t, tbl, 1, DefaultPrefix) != localClassRoute(0x123) {
		t.Errorf("sweep result %+v, entry %+v; want the local entry kept", result, entryAt(t, tbl, 1, DefaultPrefix))
	}
}

// TestRegisterLocalShardDeclines checks the routes RegisterLocalShard leaves
// to the caller: a shard on another locator, a prefix no translation class
// serves, and a SID without the Argument a sweep needs to restore it.
func TestRegisterLocalShardDeclines(t *testing.T) {
	local, remote := shardSID(0x10), shardSID(0x11)
	tests := []struct {
		name   string
		prefix *net.IPNet
		sid    net.IP
	}{
		{"another shard", DefaultPrefix, tenantSID(remote, 0x123)},
		{"IPv4 prefix", mustCIDR(t, "198.51.100.0/24"), tenantSID(local, 0x123)},
		{"no Argument", DefaultPrefix, tenantSID(local, 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeTable()
			tbl := NewEgressRouteTable(f)
			placed, err := tbl.RegisterLocalShard(1, tt.prefix, tt.sid, local)
			if err != nil || placed {
				t.Errorf("RegisterLocalShard() = %t, %v; want declined with no error", placed, err)
			}
			if len(f.entries) != 0 {
				t.Errorf("wrote %d entries, want none", len(f.entries))
			}
		})
	}
}
