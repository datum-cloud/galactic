// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// maglevSpread counts the Maglev slots each member index holds.
func maglevSpread(v prog.UsidEgressShardGroupValue) map[uint8]int {
	seen := map[uint8]int{}
	for _, s := range v.Maglev {
		seen[s]++
	}
	return seen
}

// TestApplyPreferLocalGivesTheLocalShardEverySlot checks that with
// PreferLocal an active local member holds the whole local view's Maglev
// table, the remote members keep their flags and next hops so their pins stay
// live, and the base view is byte for byte what it is without PreferLocal.
func TestApplyPreferLocalGivesTheLocalShardEverySlot(t *testing.T) {
	local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
	reachable(t, a, b)
	in := localCandidates(local, a, b)

	offBase, offLocal := newFakeGroupStore(), newFakeGroupStore()
	off := NewShardGroupTable(offBase).WithLocalView(offLocal)
	applyOK(t, off, GroupPolicy{PinIdle: time.Hour}, in)

	baseStore, localStore := newFakeGroupStore(), newFakeGroupStore()
	g := NewShardGroupTable(baseStore).WithLocalView(localStore)
	result := applyOK(t, g, GroupPolicy{PinIdle: time.Hour, PreferLocal: true}, in)
	if !result.LocalView {
		t.Fatalf("result %+v, want a local view published", result)
	}

	if published(t, baseStore) != published(t, offBase) {
		t.Error("base view differs with PreferLocal")
	}
	view, offView := published(t, localStore), published(t, offLocal)
	ls := slotOf(t, result, local).Slot
	if seen := maglevSpread(view); len(seen) != 1 || seen[uint8(ls)] != ShardMaglevTableSize { //nolint:gosec // < 32
		t.Errorf("local view Maglev spread %v, want every slot on the local member %d", seen, ls)
	}
	if view.Shards != offView.Shards {
		t.Error("local view members differ with PreferLocal; only the Maglev table may")
	}
	if view.Flags&groupFlagPreferLocal == 0 || offView.Flags&groupFlagPreferLocal != 0 {
		t.Errorf("prefer-local flag: on %#x, off %#x; want set only with PreferLocal", view.Flags, offView.Flags)
	}
	if view.Active != 1 {
		t.Errorf("local view active %d, want 1", view.Active)
	}
}

// TestApplyPreferLocalFallsBackToTheRemoteMembers checks that a local member
// that cannot take new tenants, because it is draining or a held NAT64
// standby, leaves the local view's Maglev table to the remote members alone:
// the table the base view publishes.
func TestApplyPreferLocalFallsBackToTheRemoteMembers(t *testing.T) {
	nat64 := NAT64Class(WellKnownPrefix)
	for _, tc := range []struct {
		name   string
		policy GroupPolicy
		mutate func([]ShardCandidate)
	}{
		{
			name:   "draining",
			policy: GroupPolicy{PinIdle: time.Hour, PreferLocal: true},
			mutate: func(in []ShardCandidate) { in[0].Draining = true },
		},
		{
			name:   "held NAT64 standby",
			policy: GroupPolicy{Class: nat64, PinIdle: time.Hour, PreferLocal: true},
			mutate: func(in []ShardCandidate) { in[0].Standby = true },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, a, b := shardSID(0x10), shardSID(0x11), shardSID(0x12)
			reachable(t, a, b)
			baseStore, localStore := newFakeGroupStore(), newFakeGroupStore()
			g := NewShardGroupTable(baseStore).WithLocalView(localStore)
			in := localCandidates(local, a, b)
			tc.mutate(in)
			result := applyOK(t, g, tc.policy, in)

			base, view := published(t, baseStore), published(t, localStore)
			if view.Maglev != base.Maglev {
				t.Errorf("local view Maglev spread %v, want the base view's %v", maglevSpread(view), maglevSpread(base))
			}
			ls := slotOf(t, result, local).Slot
			if n := maglevSpread(view)[uint8(ls)]; n != 0 { //nolint:gosec // < 32
				t.Errorf("local member %d holds %d Maglev slots, want none", ls, n)
			}
		})
	}
}

// TestApplyPreferLocalActiveLocalPrimaryHoldsARemoteStandby checks a NAT64
// group whose local member is a primary: it takes every slot, and the remote
// standby stays held behind it.
func TestApplyPreferLocalActiveLocalPrimaryHoldsARemoteStandby(t *testing.T) {
	local, standby := shardSID(0x10), shardSID(0x11)
	reachable(t, standby)
	baseStore, localStore := newFakeGroupStore(), newFakeGroupStore()
	g := NewShardGroupTable(baseStore).WithLocalView(localStore)
	in := localCandidates(local, standby)
	in[1].Standby = true
	result := applyOK(t, g, GroupPolicy{Class: NAT64Class(WellKnownPrefix), PreferLocal: true}, in)

	view := published(t, localStore)
	ls, ss := slotOf(t, result, local).Slot, slotOf(t, result, standby).Slot
	if seen := maglevSpread(view); len(seen) != 1 || seen[uint8(ls)] != ShardMaglevTableSize { //nolint:gosec // < 32
		t.Errorf("local view Maglev spread %v, want every slot on the local primary %d", seen, ls)
	}
	if f := view.Shards[ss].Flags; f&shardFlagHeld == 0 {
		t.Errorf("remote standby flags %#x, want held", f)
	}
}

// TestCloseKeepsPreferLocal checks that Close, which rebuilds the group from
// its published snapshot, keeps the local member on every slot.
func TestCloseKeepsPreferLocal(t *testing.T) {
	local, remote := shardSID(0x10), shardSID(0x11)
	reachable(t, remote)
	baseStore, localStore := newFakeGroupStore(), newFakeGroupStore()
	g := NewShardGroupTable(baseStore).WithLocalView(localStore)
	result := applyOK(t, g, GroupPolicy{PinIdle: time.Hour, PreferLocal: true}, localCandidates(local, remote))

	if _, err := g.Close(NAT66ShardGroup); err != nil {
		t.Fatal(err)
	}
	view := published(t, localStore)
	if view.Flags&groupFlagClosing == 0 || view.Flags&groupFlagPreferLocal == 0 {
		t.Errorf("local view after Close flags %#x, want closing and prefer-local", view.Flags)
	}
	ls := slotOf(t, result, local).Slot
	if seen := maglevSpread(view); len(seen) != 1 || seen[uint8(ls)] != ShardMaglevTableSize { //nolint:gosec // < 32
		t.Errorf("local view Maglev spread after Close %v, want every slot on the local member", seen)
	}
}

// TestApplyPreferLocalWithoutALocalCandidate checks that PreferLocal changes
// nothing for a group with no local member: no local view is published.
func TestApplyPreferLocalWithoutALocalCandidate(t *testing.T) {
	a := shardSID(0x11)
	reachable(t, a)
	baseStore, localStore := newFakeGroupStore(), newFakeGroupStore()
	g := NewShardGroupTable(baseStore).WithLocalView(localStore)
	result := applyOK(t, g, GroupPolicy{PreferLocal: true}, candidates(nil, a))
	if result.LocalView {
		t.Errorf("result %+v, want no local view", result)
	}
	if _, ok, _ := localStore.Load(NAT66ShardGroup); ok {
		t.Error("a local view was published with no local candidate")
	}
}

// TestApplyPreferLocalSharesTheSlotsAmongLocalMembers checks that with two
// active local members both hold Maglev slots and no remote member does.
func TestApplyPreferLocalSharesTheSlotsAmongLocalMembers(t *testing.T) {
	l1, l2, remote := shardSID(0x10), shardSID(0x13), shardSID(0x11)
	reachable(t, remote)
	baseStore, localStore := newFakeGroupStore(), newFakeGroupStore()
	g := NewShardGroupTable(baseStore).WithLocalView(localStore)
	in := localCandidates(l1, remote)
	in = append(in, localCandidates(l2)...)
	result := applyOK(t, g, GroupPolicy{PreferLocal: true}, in)

	seen := maglevSpread(published(t, localStore))
	s1, s2 := uint8(slotOf(t, result, l1).Slot), uint8(slotOf(t, result, l2).Slot) //nolint:gosec // < 32
	if len(seen) != 2 || seen[s1] == 0 || seen[s2] == 0 {
		t.Errorf("local view Maglev spread %v, want both local members %d and %d and nothing else", seen, s1, s2)
	}
}
