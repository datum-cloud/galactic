// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachreg

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

const (
	// ownShardSID is this node's shard; nothing routes to it.
	ownShardSID = "2001:db8:ff01:9:e001::"
	// remoteShardSID is another node's shard, reachable over an uplink.
	remoteShardSID = "2001:db8:ff01:a:e001::"
)

// onlyRemoteResolves makes every SID on remoteShardSID's locator resolve and
// every other SID fail, as on a node that blackholes its own shard block, and
// returns how many times the resolver ran.
func onlyRemoteResolves(t *testing.T) *int {
	t.Helper()
	_, remote, err := net.ParseCIDR(remoteShardSID + "/64")
	if err != nil {
		t.Fatal(err)
	}
	calls := new(int)
	restore := egressroutemap.OverrideResolverForTest(func(sid net.IP) (int, net.HardwareAddr, net.HardwareAddr, error) {
		*calls++
		if remote.Contains(sid) {
			return 4, net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}, nil
		}
		return 0, nil, nil, errors.New("no route over an SRv6 uplink")
	})
	t.Cleanup(restore)
	return calls
}

// fakeLocalShards is egress_local_shard by VRF table.
type fakeLocalShards map[uint32]egressroutemap.LocalShard

func (f fakeLocalShards) Get(tableID uint32) (egressroutemap.LocalShard, bool, error) {
	row, ok := f[tableID]
	return row, ok, nil
}

// installOrdered runs ordered-mode ADD for VRF table 7 with Argument 0x21,
// reading the local shard from rows, against a fresh in-memory
// egress_route_table, and returns it.
func installOrdered(
	t *testing.T, rows fakeLocalShards, shardSIDs, nat64 string,
) (*egressroutemap.EgressRouteTable, int, error) {
	t.Helper()
	local, err := localShardSID(rows, 7)
	if err != nil {
		t.Fatal(err)
	}
	table := egressroutemap.NewEgressRouteTable(memTable{})
	n, err := installVRFEgress(nil, table, 7, 0x21, local,
		EgressConfig{ShardSIDs: shardSIDs, NAT64Prefix: nat64}, nil)
	return table, n, err
}

func ownRow() fakeLocalShards {
	return fakeLocalShards{7: {ShardSID: netip.MustParseAddr(ownShardSID), PairIfindex: 9}}
}

// requireLocalEntries fails unless every prefix in table 7 is a
// PassThroughLocalNAT entry.
func requireLocalEntries(t *testing.T, table *egressroutemap.EgressRouteTable, prefixes ...string) {
	t.Helper()
	entries, err := table.Entries(7)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(prefixes) {
		t.Fatalf("table 7 holds %v, want exactly %v", entries, prefixes)
	}
	for _, p := range prefixes {
		e, ok := entries[netip.MustParsePrefix(p)]
		if !ok || !e.PassThrough || e.Owner != egressroutemap.PassThroughLocalNAT {
			t.Errorf("%s = %+v (present %t), want a PassThroughLocalNAT entry", p, e, ok)
		}
	}
}

// TestInstallOrderedEgress_OwnShardOnlyWithRow is the combined node whose
// list holds only its own shard: with the VPC's row, ADD succeeds onto that
// shard although nothing routes to it.
func TestInstallOrderedEgress_OwnShardOnlyWithRow(t *testing.T) {
	onlyRemoteResolves(t)
	table, n, err := installOrdered(t, ownRow(), ownShardSID, testNAT64Prefix)
	if err != nil || n != 2 {
		t.Fatalf("installed %d routes, err %v; want 2 and no error", n, err)
	}
	requireLocalEntries(t, table, defaultPrefix, testNAT64Prefix)
}

// TestInstallOrderedEgress_OwnShardFirstWithRow checks that the node's own
// shard listed first wins over a reachable remote shard listed second, and
// that the remote shard is not resolved.
func TestInstallOrderedEgress_OwnShardFirstWithRow(t *testing.T) {
	calls := onlyRemoteResolves(t)
	table, _, err := installOrdered(t, ownRow(), ownShardSID+","+remoteShardSID, "")
	if err != nil {
		t.Fatal(err)
	}
	requireLocalEntries(t, table, defaultPrefix)
	if *calls != 0 {
		t.Errorf("resolver ran %d times, want 0", *calls)
	}
}

// TestInstallOrderedEgress_OwnShardNotServing checks a VPC without a row, or
// whose row names another shard: its own shard is skipped, ADD falls through
// to the next shard, and fails with the existing error when none is left.
func TestInstallOrderedEgress_OwnShardNotServing(t *testing.T) {
	otherRow := fakeLocalShards{7: {ShardSID: netip.MustParseAddr("2001:db8:ff01:b:e001::")}}
	for name, rows := range map[string]fakeLocalShards{"no row": nil, "row names another shard": otherRow} {
		t.Run(name, func(t *testing.T) {
			onlyRemoteResolves(t)
			table, _, err := installOrdered(t, rows, ownShardSID+","+remoteShardSID, "")
			if err != nil {
				t.Fatal(err)
			}
			sid, ok, err := table.Lookup(7, egressroutemap.DefaultPrefix)
			if err != nil || !ok {
				t.Fatalf("::/0 lookup = %t, %v", ok, err)
			}
			want, err := ShardSIDsForTenant([]net.IP{net.ParseIP(remoteShardSID)}, 0x21)
			if err != nil {
				t.Fatal(err)
			}
			if !sid.Equal(want[0]) {
				t.Errorf("::/0 encapsulates toward %s, want the remote shard %s", sid, want[0])
			}

			_, _, err = installOrdered(t, rows, ownShardSID, "")
			if !errors.Is(err, srv6.ErrNoShardResolvable) {
				t.Errorf("own shard only: err = %v, want %v", err, srv6.ErrNoShardResolvable)
			}
		})
	}
}

// installFirst runs a VPC's first ordered-mode ADD on this node, before any
// egress_local_shard row exists, with ownShard answering for the node.
func installFirst(t *testing.T, shardSIDs string, ownShard OwnShardFn) (*egressroutemap.EgressRouteTable, error) {
	t.Helper()
	table := egressroutemap.NewEgressRouteTable(memTable{})
	return table, installFirstEgress(nil, table, 7, 0x21, netip.Addr{},
		EgressConfig{ShardSIDs: shardSIDs, NAT64Prefix: testNAT64Prefix}, ownShard)
}

func ownShardIs(sid string) OwnShardFn {
	return func() (netip.Addr, error) { return netip.MustParseAddr(sid), nil }
}

// TestInstallFirstEgress_OwnShardOnlyWithoutRow is a VPC's first attachment
// on a node whose list holds only its own shard. The row needs the attachment
// to exist, so ADD must succeed without it, and the sweep must keep the
// routes while the row is missing.
func TestInstallFirstEgress_OwnShardOnlyWithoutRow(t *testing.T) {
	onlyRemoteResolves(t)
	table, err := installFirst(t, ownShardSID, ownShardIs(ownShardSID))
	if err != nil {
		t.Fatalf("first ADD = %v, want success", err)
	}
	requireLocalEntries(t, table, defaultPrefix, testNAT64Prefix)

	if _, err := table.Refresh(nil, []net.IP{net.ParseIP(ownShardSID)},
		egressroutemap.WithLocalShards(map[uint32]egressroutemap.LocalShard{})); err != nil {
		t.Fatal(err)
	}
	requireLocalEntries(t, table, defaultPrefix, testNAT64Prefix)
}

// TestInstallFirstEgress_RemoteShardWins checks that a reachable remote shard
// carries a first attachment, whose own shard is not serving yet, and that
// the node's own shard is not looked up.
func TestInstallFirstEgress_RemoteShardWins(t *testing.T) {
	onlyRemoteResolves(t)
	table, err := installFirst(t, ownShardSID+","+remoteShardSID, func() (netip.Addr, error) {
		t.Error("looked up the node's own shard although a remote one is usable")
		return netip.Addr{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want, err := ShardSIDsForTenant([]net.IP{net.ParseIP(remoteShardSID)}, 0x21)
	if err != nil {
		t.Fatal(err)
	}
	if sid, ok, err := table.Lookup(7, egressroutemap.DefaultPrefix); err != nil || !ok || !sid.Equal(want[0]) {
		t.Errorf("::/0 = %s (present %t, err %v), want the remote shard %s", sid, ok, err, want[0])
	}
}

// TestInstallFirstEgress_StillFails checks that ADD keeps failing with the
// existing error, and writes nothing, when the node's own shard cannot stand
// in for the configured ones.
func TestInstallFirstEgress_StillFails(t *testing.T) {
	const unreachableSID = "2001:db8:ff01:b:e001::"
	errLookup := errors.New("API server unreachable")
	answer := func(err error) OwnShardFn {
		return func() (netip.Addr, error) { return netip.Addr{}, err }
	}
	for name, tc := range map[string]struct {
		shards   string
		ownShard OwnShardFn
		wantErr  error
	}{
		"no lookup":              {shards: ownShardSID},
		"no shard on the node":   {shards: ownShardSID, ownShard: answer(nil)},
		"own shard not in list":  {shards: unreachableSID, ownShard: ownShardIs(ownShardSID)},
		"own shard lookup fails": {shards: ownShardSID, ownShard: answer(errLookup), wantErr: errLookup},
	} {
		t.Run(name, func(t *testing.T) {
			onlyRemoteResolves(t)
			table, err := installFirst(t, tc.shards, tc.ownShard)
			if !errors.Is(err, srv6.ErrNoShardResolvable) {
				t.Errorf("err = %v, want %v", err, srv6.ErrNoShardResolvable)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want it to wrap %v", err, tc.wantErr)
			}
			requireLocalEntries(t, table)
		})
	}
}
