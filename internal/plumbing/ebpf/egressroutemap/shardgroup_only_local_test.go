// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// TestStatusOnlyLocal checks GroupStatus.OnlyLocal, which lets CNI ADD name a
// group with no active member on a single-node site: only a group whose one
// candidate is this node's own shard, taking new tenants in the local view.
func TestStatusOnlyLocal(t *testing.T) {
	nat64 := NAT64Class(WellKnownPrefix)
	cases := []struct {
		name      string
		policy    GroupPolicy
		in        func() []ShardCandidate
		reachable bool
		noView    bool
		want      bool
		wantLocal int
		wantView  int
	}{
		{
			name:   "sole local shard",
			policy: GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true},
			in:     func() []ShardCandidate { return localCandidates(shardSID(0x10)) },
			want:   true, wantLocal: 1, wantView: 1,
		},
		{
			name:   "sole local shard preferred",
			policy: GroupPolicy{PinIdle: time.Hour, PreferLocal: true, SoleClusterShard: true},
			in:     func() []ShardCandidate { return localCandidates(shardSID(0x10)) },
			want:   true, wantLocal: 1, wantView: 1,
		},
		{
			name:   "sole local NAT64 shard",
			policy: GroupPolicy{Class: nat64, SoleClusterShard: true},
			in:     func() []ShardCandidate { return localCandidates(shardSID(0x10)) },
			want:   true, wantLocal: 1, wantView: 1,
		},
		{
			name:   "sole local NAT64 standby serves: no primary holds it",
			policy: GroupPolicy{Class: nat64, SoleClusterShard: true},
			in: func() []ShardCandidate {
				in := localCandidates(shardSID(0x10))
				in[0].Standby = true
				return in
			},
			want: true, wantLocal: 1, wantView: 1,
		},
		{
			name:   "sole local shard draining",
			policy: GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true},
			in: func() []ShardCandidate {
				in := localCandidates(shardSID(0x10))
				in[0].Draining = true
				return in
			},
			wantLocal: 1,
		},
		{
			name:   "local and an unreachable remote shard",
			policy: GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true},
			in:     func() []ShardCandidate { return localCandidates(shardSID(0x10), shardSID(0x11)) },
			// The local view counts the local member, but the group has a
			// remote candidate, so it is left to the remote shards.
			wantLocal: 1, wantView: 1,
		},
		{
			name:      "local and a reachable remote shard",
			policy:    GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true},
			in:        func() []ShardCandidate { return localCandidates(shardSID(0x10), shardSID(0x11)) },
			reachable: true,
			wantLocal: 1, wantView: 2,
		},
		{
			// A multi-node site whose other shards are not ready: the local
			// shard is the one candidate, but not the cluster's only shard.
			name:      "sole local candidate of a multi-node cluster",
			policy:    GroupPolicy{PinIdle: time.Hour},
			in:        func() []ShardCandidate { return localCandidates(shardSID(0x10)) },
			wantLocal: 1, wantView: 1,
		},
		{
			name:   "sole remote shard unreachable",
			policy: GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true},
			in:     func() []ShardCandidate { return []ShardCandidate{{SID: net.IP(shardSID(0x11).AsSlice())}} },
		},
		{
			name:   "sole local shard with no local view store",
			policy: GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true},
			in:     func() []ShardCandidate { return localCandidates(shardSID(0x10)) },
			noView: true, wantLocal: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.reachable {
				reachable(t, shardSID(0x11))
			} else {
				reachable(t)
			}
			g := NewShardGroupTable(newFakeGroupStore())
			if !tc.noView {
				g.WithLocalView(newFakeGroupStore())
			}
			applyOK(t, g, tc.policy, tc.in())
			status, err := g.Status(NAT66ShardGroup)
			if err != nil {
				t.Fatal(err)
			}
			if status.Local != tc.wantLocal || status.LocalActive != tc.wantView {
				t.Errorf("Local %d, LocalActive %d; want %d and %d",
					status.Local, status.LocalActive, tc.wantLocal, tc.wantView)
			}
			if got := status.OnlyLocal(); got != tc.want {
				t.Errorf("OnlyLocal() = %v, want %v (status %+v)", got, tc.want, status)
			}
			if tc.want && status.Active != 0 {
				t.Errorf("base view Active %d, want 0: a local member is never active there", status.Active)
			}
		})
	}
}

// TestStatusOnlyLocalFollowsTheLocalView checks that OnlyLocal tracks the
// published views as the shard drains, undrains and leaves the group.
func TestStatusOnlyLocalFollowsTheLocalView(t *testing.T) {
	reachable(t)
	local := shardSID(0x10)
	g := NewShardGroupTable(newFakeGroupStore()).WithLocalView(newFakeGroupStore())
	policy := GroupPolicy{PinIdle: time.Hour, SoleClusterShard: true}

	onlyLocal := func() bool {
		t.Helper()
		status, err := g.Status(NAT66ShardGroup)
		if err != nil {
			t.Fatal(err)
		}
		return status.OnlyLocal()
	}

	applyOK(t, g, policy, localCandidates(local))
	if !onlyLocal() {
		t.Fatal("sole local shard: want OnlyLocal")
	}
	draining := localCandidates(local)
	draining[0].Draining = true
	applyOK(t, g, policy, draining)
	if onlyLocal() {
		t.Fatal("draining sole local shard: want not OnlyLocal")
	}
	applyOK(t, g, policy, localCandidates(local))
	if !onlyLocal() {
		t.Fatal("undrained sole local shard: want OnlyLocal again")
	}
	applyOK(t, g, policy, nil)
	if onlyLocal() {
		t.Fatal("no candidate: want not OnlyLocal")
	}
}

// failingStore is a GroupStore whose reads fail.
type failingStore struct{ *fakeGroupStore }

func (failingStore) Load(uint32) (prog.UsidEgressShardGroupValue, bool, error) {
	return prog.UsidEgressShardGroupValue{}, false, errInjected
}

// TestStatusLocalViewReadFailure checks that a local view that cannot be read
// leaves LocalActive at 0 rather than fail Status, which FindClass and the
// sweeps rely on.
func TestStatusLocalViewReadFailure(t *testing.T) {
	reachable(t)
	view := newFakeGroupStore()
	g := NewShardGroupTable(newFakeGroupStore()).WithLocalView(view)
	applyOK(t, g, GroupPolicy{SoleClusterShard: true}, localCandidates(shardSID(0x10)))
	g.local = failingStore{view}
	status, err := g.Status(NAT66ShardGroup)
	if err != nil {
		t.Fatalf("Status = %v, want no error", err)
	}
	if !status.Present || status.Candidates != 1 || status.LocalActive != 0 || status.OnlyLocal() {
		t.Errorf("status %+v, want the base view with LocalActive 0", status)
	}
	if _, _, found, err := g.FindClass(NAT66Class); err != nil || !found {
		t.Errorf("FindClass = %v, %v, want the group found", found, err)
	}
}

// TestCloseKeepsSoleClusterShard checks that closing a group keeps its
// SoleClusterShard record, so the group a single-node site is retiring
// still reports it.
func TestCloseKeepsSoleClusterShard(t *testing.T) {
	reachable(t)
	g := NewShardGroupTable(newFakeGroupStore()).WithLocalView(newFakeGroupStore())
	applyOK(t, g, GroupPolicy{SoleClusterShard: true}, localCandidates(shardSID(0x10)))
	if ok, err := g.Close(NAT66ShardGroup); err != nil || !ok {
		t.Fatalf("Close = %v, %v", ok, err)
	}
	status, err := g.Status(NAT66ShardGroup)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Closing || !status.SoleClusterShard {
		t.Errorf("status %+v, want closing and still the cluster's only shard", status)
	}
}
