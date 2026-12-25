// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"net"
	"net/netip"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

// onNode is shard with spec.targetRef naming node.
func onNode(shard bgpv1alpha1.EgressShard, node string) bgpv1alpha1.EgressShard {
	shard.Spec.TargetRef = bgpv1alpha1.TargetRef{Kind: nodeKind, Name: node}
	return shard
}

// TestSoleClusterShard checks that a single-node site is recognized only when
// the cluster lists exactly one EgressShard, of any state, and it targets
// this node.
func TestSoleClusterShard(t *testing.T) {
	here := onNode(dual("here", 0x10), shardNode)
	deleting := onNode(dual("remote", 0x11), "edge-b")
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Unix(1, 0)}
	noSID := onNode(dual("remote", 0x11), "edge-b")
	noSID.Status.ShardSID = ""
	cases := map[string]struct {
		shards []bgpv1alpha1.EgressShard
		want   bool
	}{
		"None":     {},
		"OnlyHere": {shards: []bgpv1alpha1.EgressShard{here}, want: true},
		"OnlyHereNotReady": {shards: []bgpv1alpha1.EgressShard{onNode(shardObject("here", shardSIDFor(0x10),
			"2001:db8:9966::1", "", "", false, false), shardNode)}, want: true},
		"OnlyElsewhere": {shards: []bgpv1alpha1.EgressShard{onNode(dual("remote", 0x11), "edge-b")}},
		"RemoteNotReady": {shards: []bgpv1alpha1.EgressShard{here, onNode(shardObject("remote", shardSIDFor(0x11),
			"2001:db8:9966::2", "", "", true, false), "edge-b")}},
		"RemoteNotProgrammed": {shards: []bgpv1alpha1.EgressShard{here, onNode(shardObject("remote",
			shardSIDFor(0x11), "2001:db8:9966::2", "", "", false, false), "edge-b")}},
		"RemoteDeleting": {shards: []bgpv1alpha1.EgressShard{here, deleting}},
		"RemoteNoSID":    {shards: []bgpv1alpha1.EgressShard{here, noSID}},
		"RemoteCannotTranslate": {shards: []bgpv1alpha1.EgressShard{here, onNode(shardObject("remote",
			shardSIDFor(0x11), "", "", "", true, true), "edge-b")}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := soleClusterShard(tc.shards, shardNode); got != tc.want {
				t.Errorf("soleClusterShard = %v, want %v", got, tc.want)
			}
		})
	}
	if soleClusterShard([]bgpv1alpha1.EgressShard{here}, "") {
		t.Error("with no node name: want no single-node site")
	}
}

// TestSweepHashed_SingleNodeSite checks the sweep's side of a single-node
// site: with the cluster's only EgressShard on this node, every class's group
// records it and reads OnlyLocal, so CNI ADD may name the group. A second
// EgressShard on another node that is not Ready, and so is no candidate, still
// turns it off, as do a draining sole shard and a shard on another node.
func TestSweepHashed_SingleNodeSite(t *testing.T) {
	here := onNode(dual("here", 0x10), shardNode)
	draining := here
	draining.Spec.Drain = true
	notReady := onNode(shardObject("remote", shardSIDFor(0x11), "2001:db8:9966::2", "192.0.2.2",
		testNSP.String(), true, false), "edge-b")
	cases := map[string]struct {
		shards    []bgpv1alpha1.EgressShard
		sole      bool
		onlyLocal bool
	}{
		"SoleShardHere":    {shards: []bgpv1alpha1.EgressShard{here}, sole: true, onlyLocal: true},
		"SoleShardDrained": {shards: []bgpv1alpha1.EgressShard{draining}, sole: true},
		"RemoteNotReady":   {shards: []bgpv1alpha1.EgressShard{here, notReady}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			restore := egressroutemap.OverrideResolverForTest(func(net.IP) (int, net.HardwareAddr, net.HardwareAddr, error) {
				return 0, nil, nil, errInjected
			})
			t.Cleanup(restore)
			f := newFixture(t, testHashed, nil, []netip.Prefix{testNSP})
			f.groups = egressroutemap.NewShardGroupTable(memStore{}).WithLocalView(memStore{})
			f.g.nodeName = shardNode
			f.g.shards = &fakeLister{shards: tc.shards, synced: true}
			if err := f.sweep(t); err != nil {
				t.Fatal(err)
			}
			for _, class := range []egressroutemap.TranslationClass{egressroutemap.NAT66Class, nat64NSP} {
				_, s, found, err := f.groups.FindClass(class)
				if err != nil || !found {
					t.Fatalf("%s: FindClass = %v, %v", class, found, err)
				}
				if s.Candidates != 1 || s.Local != 1 || s.Active != 0 {
					t.Errorf("%s: group %+v, want the local shard as its one candidate, none active", class, s)
				}
				if s.SoleClusterShard != tc.sole || s.OnlyLocal() != tc.onlyLocal {
					t.Errorf("%s: SoleClusterShard %v, OnlyLocal %v; want %v and %v",
						class, s.SoleClusterShard, s.OnlyLocal(), tc.sole, tc.onlyLocal)
				}
			}
		})
	}
}
