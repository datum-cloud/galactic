// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachreg

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// localStatus is an open group on a cluster whose only EgressShard runs on
// this node, with candidates shards, local of them on this node, none taking
// tenants in the base view and localActive in the local view.
func localStatus(
	class egressroutemap.TranslationClass, candidates, local, localActive int,
) egressroutemap.GroupStatus {
	s := openStatus(class, candidates, 0)
	s.Local, s.LocalActive, s.SoleClusterShard = local, localActive, true
	return s
}

// multiNode is s on a cluster with another EgressShard.
func multiNode(s egressroutemap.GroupStatus) egressroutemap.GroupStatus {
	s.SoleClusterShard = false
	return s
}

// TestInstallVRFEgress_SoleLocalShardNamesTheGroups is a single-node site in
// hashed mode: each class's only candidate is this node's own shard, which
// the base view never makes active. The ADD succeeds, and each route names its
// class's group with the attachment's Argument, so the VPC takes the shard
// through the local view once Galactic Worker writes its row.
func TestInstallVRFEgress_SoleLocalShardNamesTheGroups(t *testing.T) {
	calls := recordGroupAdds(t)
	refuseOrderedRoutes(t)
	groups := &fakeGroups{groups: map[uint32]egressroutemap.GroupStatus{
		0: localStatus(egressroutemap.NAT66Class, 1, 1, 1),
		1: localStatus(testNAT64Class, 1, 1, 1),
	}}
	n, err := installVRFEgress(groups, nil, 7, 0x21, netip.Addr{},
		EgressConfig{ShardSIDs: testShardSID, NAT64Prefix: testNAT64Prefix}, nil)
	if err != nil || n != 2 {
		t.Fatalf("installVRFEgress = %d, %v, want 2 routes", n, err)
	}
	if c := (*calls)[defaultPrefix]; c != (groupCall{0, 0x21}) {
		t.Errorf("::/0 -> %+v, want group 0 argument 0x21", c)
	}
	if c := (*calls)[testNAT64Prefix]; c != (groupCall{1, 0x21}) {
		t.Errorf("%s -> %+v, want group 1 argument 0x21", testNAT64Prefix, c)
	}
}

// TestInstallVRFEgress_LocalShardExceptionIsSoleCandidateOnly checks that a
// group with no active member still fails the ADD, before any route is
// written, unless its only candidate is this node's own shard and that shard
// takes new tenants.
func TestInstallVRFEgress_LocalShardExceptionIsSoleCandidateOnly(t *testing.T) {
	soleLocal := localStatus(egressroutemap.NAT66Class, 1, 1, 1)
	for name, groups := range map[string]map[uint32]egressroutemap.GroupStatus{
		// Multi-node: the local shard and an unreachable remote one.
		"LocalAndUnreachableRemote": {0: localStatus(egressroutemap.NAT66Class, 2, 1, 1)},
		// The operator drains the only shard, or the datapath has no local
		// view: the local view takes no tenant either.
		"SoleLocalDraining": {0: localStatus(egressroutemap.NAT66Class, 1, 1, 0)},
		// Multi-node: the local shard is the one candidate only because the
		// other node's shard is not Ready, so it is not the cluster's only
		// EgressShard.
		"MultiNodeRemoteNotReady": {0: multiNode(localStatus(egressroutemap.NAT66Class, 1, 1, 1))},
		"NAT64MultiNodeRemoteNotReady": {
			0: soleLocal,
			1: multiNode(localStatus(testNAT64Class, 1, 1, 1)),
		},
		// One remote shard, unreachable.
		"SoleRemoteUnreachable": {0: localStatus(egressroutemap.NAT66Class, 1, 0, 0)},
		// NAT66 is served locally but the NAT64 class also has a remote
		// candidate: the whole install fails, ::/0 included.
		"NAT64LocalAndUnreachableRemote": {
			0: soleLocal,
			1: localStatus(testNAT64Class, 2, 1, 1),
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := recordGroupAdds(t)
			_, err := installVRFEgress(&fakeGroups{groups: groups}, nil, 7, 0x21, netip.Addr{},
				EgressConfig{NAT64Prefix: testNAT64Prefix}, nil)
			if !errors.Is(err, srv6.ErrNoShardResolvable) {
				t.Errorf("installVRFEgress = %v, want ErrNoShardResolvable", err)
			}
			if len(*calls) != 0 {
				t.Errorf("group routes written: %v, want none", *calls)
			}
		})
	}
}

// TestFillVRF_SoleLocalShardThroughTheShardGroups runs the same decision
// against a real ShardGroupTable built by Apply, as the installer publishes
// it: the sole local shard names the groups, a draining one fails, and so
// does a local shard beside a remote one that does not resolve.
func TestFillVRF_SoleLocalShardThroughTheShardGroups(t *testing.T) {
	restore := egressroutemap.OverrideResolverForTest(func(net.IP) (int, net.HardwareAddr, net.HardwareAddr, error) {
		return 0, nil, nil, errors.New("no route over an SRv6 uplink")
	})
	t.Cleanup(restore)
	local := net.ParseIP(ownShardSID)
	remote := net.ParseIP(remoteShardSID)
	cases := []struct {
		name       string
		candidates []egressroutemap.ShardCandidate
		multiNode  bool
		want       error
	}{
		{name: "SoleLocal", candidates: []egressroutemap.ShardCandidate{{SID: local, Local: true}}},
		{
			name:       "SoleLocalDraining",
			candidates: []egressroutemap.ShardCandidate{{SID: local, Local: true, Draining: true}},
			want:       srv6.ErrNoShardResolvable,
		},
		{
			name:       "LocalAndUnreachableRemote",
			candidates: []egressroutemap.ShardCandidate{{SID: local, Local: true}, {SID: remote}},
			multiNode:  true,
			want:       srv6.ErrNoShardResolvable,
		},
		{
			// The other node's shard is not Ready, so the installer left it
			// out of the candidates, but the cluster still has two shards.
			name:       "MultiNodeRemoteNotReady",
			candidates: []egressroutemap.ShardCandidate{{SID: local, Local: true}},
			multiNode:  true,
			want:       srv6.ErrNoShardResolvable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := recordGroupAdds(t)
			refuseOrderedRoutes(t)
			groups := egressroutemap.NewShardGroupTable(valueStore{}).WithLocalView(valueStore{})
			for id, class := range []egressroutemap.TranslationClass{egressroutemap.NAT66Class, testNAT64Class} {
				policy := egressroutemap.GroupPolicy{Class: class, PinIdle: time.Hour, SoleClusterShard: !tc.multiNode}
				if _, err := groups.Apply(uint32(id), policy, tc.candidates); err != nil { //nolint:gosec // < 2
					t.Fatal(err)
				}
			}
			m := newMemMaps(true)
			m.ShardGroups = groups
			written, err := m.FillVRF(testAttachment(), EgressConfig{NAT64Prefix: testNAT64Prefix})
			if tc.want != nil {
				if !errors.Is(err, tc.want) || len(*calls) != 0 {
					t.Errorf("FillVRF = %v with group routes %v, want %v and none", err, *calls, tc.want)
				}
				return
			}
			if err != nil || written.ShardEgressRoutes != 2 {
				t.Fatalf("FillVRF = %+v, %v, want 2 shard routes", written.Counts, err)
			}
			if c := (*calls)[defaultPrefix]; c != (groupCall{0, 0x21}) {
				t.Errorf("::/0 -> %+v, want group 0 argument 0x21", c)
			}
			if c := (*calls)[testNAT64Prefix]; c != (groupCall{1, 0x21}) {
				t.Errorf("%s -> %+v, want group 1 argument 0x21", testNAT64Prefix, c)
			}
		})
	}
}
