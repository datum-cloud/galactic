// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// hopAnswer is what the scripted resolver answers for one shard.
type hopAnswer struct {
	link int
	dmac net.HardwareAddr
	err  error
}

var (
	graceMAC    = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	graceNewMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}
	graceSMAC   = net.HardwareAddr{0x02, 0, 0, 0, 0, 0xee}
)

// graceLink is the uplink every resolved answer leaves through.
const graceLink = 3

func resolvedOn(dmac net.HardwareAddr) hopAnswer { return hopAnswer{link: graceLink, dmac: dmac} }

// neighborFails is resolveLinkAndL2's answer when the route leaves through
// link but the neighbor entry does not resolve.
func neighborFails(link int) hopAnswer {
	return hopAnswer{link: link, err: fmt.Errorf("%w for fe80::1 on link %d after soliciting it",
		ErrNeighborUnresolved, link)}
}

// routeFails is resolveLinkAndL2's answer when the SID's route is gone.
func routeFails() hopAnswer { return hopAnswer{err: errors.New("no route to the SID")} }

// graceFixture drives Apply against a fake store with a scripted resolver and
// a NeighborGrace on a fake clock.
type graceFixture struct {
	t       *testing.T
	store   *fakeGroupStore
	groups  *ShardGroupTable
	grace   *NeighborGrace
	now     time.Time
	answers map[netip.Addr]hopAnswer
}

func newGraceFixture(t *testing.T) *graceFixture {
	f := &graceFixture{
		t: t, store: newFakeGroupStore(), now: time.Unix(1_700_000_000, 0),
		answers: map[netip.Addr]hopAnswer{},
	}
	f.grace = NewNeighborGrace()
	f.grace.now = func() time.Time { return f.now }
	f.groups = NewShardGroupTable(f.store)
	f.groups.UseNeighborGrace(f.grace)
	prev := resolveLinkAndL2Fn
	resolveLinkAndL2Fn = func(sid net.IP, _ defaultRoutePolicy) (int, net.HardwareAddr, net.HardwareAddr, error) {
		addr, _ := netip.AddrFromSlice(sid)
		a, ok := f.answers[addr.Unmap()]
		if !ok {
			t.Fatalf("unexpected resolve of %s", sid)
		}
		if a.err != nil {
			return a.link, nil, graceSMAC, a.err
		}
		return a.link, a.dmac, graceSMAC, nil
	}
	t.Cleanup(func() { resolveLinkAndL2Fn = prev })
	return f
}

func (f *graceFixture) apply(sids ...netip.Addr) GroupResult {
	f.t.Helper()
	return applyOK(f.t, f.groups, GroupPolicy{}, candidates(nil, sids...))
}

// TestApplyKeepsShardWhoseNeighborStopsResolving checks that a shard that was
// alive stays alive, on the next hop already published, while only its
// neighbor entry fails to resolve, and that the next hop it resolves to
// afterwards replaces the old one.
func TestApplyKeepsShardWhoseNeighborStopsResolving(t *testing.T) {
	f := newGraceFixture(t)
	a := shardSID(0x10)
	f.answers[a] = resolvedOn(graceMAC)
	if r := f.apply(a); r.Active() != 1 {
		t.Fatalf("first Apply active = %d, want 1", r.Active())
	}
	before := published(t, f.store)

	f.answers[a] = neighborFails(3)
	start := f.now
	for _, after := range []time.Duration{0, time.Second, ShardNeighborGrace - time.Millisecond} {
		f.now = start.Add(after)
		r := f.apply(a)
		s := slotOf(t, r, a)
		if r.Active() != 1 || !s.Alive || !s.Stale || !errors.Is(s.Err, ErrNeighborUnresolved) {
			t.Fatalf("Apply %v into the failure: active %d, state %+v; want the shard alive and stale", after,
				r.Active(), s)
		}
		if got := published(t, f.store); got != before {
			t.Fatalf("Apply %v into the failure changed the published group", after)
		}
	}

	f.answers[a] = resolvedOn(graceNewMAC)
	r := f.apply(a)
	if s := slotOf(t, r, a); !s.Alive || s.Stale || s.Err != nil {
		t.Fatalf("state after the neighbor resolved %+v, want alive and not stale", s)
	}
	member := published(t, f.store).Shards[slotOf(t, r, a).Slot]
	if got := net.HardwareAddr(member.Dmac[:]); got.String() != graceNewMAC.String() {
		t.Errorf("published dmac %s, want the newly resolved %s", got, graceNewMAC)
	}
}

// TestApplyDropsShardOnceNeighborGraceRunsOut checks that a next hop that
// stops answering takes its shard out of the group after ShardNeighborGrace,
// and that the grace starts afresh after the neighbor resolves again.
func TestApplyDropsShardOnceNeighborGraceRunsOut(t *testing.T) {
	f := newGraceFixture(t)
	a := shardSID(0x10)
	f.answers[a] = resolvedOn(graceMAC)
	f.apply(a)

	f.answers[a] = neighborFails(3)
	f.apply(a)
	f.now = f.now.Add(ShardNeighborGrace)
	r := f.apply(a)
	if s := slotOf(t, r, a); r.Active() != 0 || s.Alive || s.Stale || s.Err == nil {
		t.Fatalf("after the grace: active %d, state %+v; want the shard gone with its error", r.Active(), s)
	}
	if v := published(t, f.store); v.Active != 0 {
		t.Fatalf("published active = %d, want 0", v.Active)
	}
	f.now = f.now.Add(time.Second)
	if r := f.apply(a); r.Active() != 0 {
		t.Fatalf("a shard that already left came back on a stale next hop: active %d", r.Active())
	}

	f.answers[a] = resolvedOn(graceMAC)
	f.apply(a)
	f.answers[a] = neighborFails(3)
	if r := f.apply(a); r.Active() != 1 || !slotOf(t, r, a).Stale {
		t.Fatalf("a new failure after recovery: active %d, want the grace to start again", r.Active())
	}
}

// TestApplyNeighborGraceDoesNotCoverOtherFailures checks the cases the grace
// does not apply to: a route that is gone, a route that moved to another
// link, a shard that was not alive before, and a table without a
// NeighborGrace.
func TestApplyNeighborGraceDoesNotCoverOtherFailures(t *testing.T) {
	tests := []struct {
		name    string
		before  hopAnswer
		after   hopAnswer
		noGrace bool
	}{
		{name: "route withdrawn", before: resolvedOn(graceMAC), after: routeFails()},
		{name: "route moved to another link", before: resolvedOn(graceMAC), after: neighborFails(4)},
		{name: "never alive", before: neighborFails(3), after: neighborFails(3)},
		{name: "no grace in use", before: resolvedOn(graceMAC), after: neighborFails(3), noGrace: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newGraceFixture(t)
			if tt.noGrace {
				f.groups.UseNeighborGrace(nil)
			}
			a, b := shardSID(0x10), shardSID(0x11)
			f.answers[a], f.answers[b] = tt.before, resolvedOn(graceNewMAC)
			f.apply(a, b)

			f.answers[a] = tt.after
			r := f.apply(a, b)
			if s := slotOf(t, r, a); s.Alive || s.Stale || s.Err == nil {
				t.Errorf("state %+v, want not alive, not stale, with its error", s)
			}
			if r.Active() != 1 {
				t.Errorf("active = %d, want only the other shard", r.Active())
			}
		})
	}
}

// TestApplyStaleNAT64PrimaryKeepsStandbyHeld checks that a NAT64 primary
// serving on its last published next hop still counts as alive, so the
// standby stays held instead of taking the class over.
func TestApplyStaleNAT64PrimaryKeepsStandbyHeld(t *testing.T) {
	f := newGraceFixture(t)
	primary, standby := shardSID(0x10), shardSID(0x11)
	f.answers[primary], f.answers[standby] = resolvedOn(graceMAC), resolvedOn(graceNewMAC)
	policy := GroupPolicy{Class: NAT64Class(WellKnownPrefix)}
	in := []ShardCandidate{{SID: net.IP(primary.AsSlice())}, {SID: net.IP(standby.AsSlice()), Standby: true}}
	applyOK(t, f.groups, policy, in)

	f.answers[primary] = neighborFails(3)
	r := applyOK(t, f.groups, policy, in)
	if s := slotOf(t, r, primary); !s.Alive || !s.Stale {
		t.Errorf("primary %+v, want alive and stale", s)
	}
	if s := slotOf(t, r, standby); !s.Held {
		t.Errorf("standby %+v, want held while the primary serves", s)
	}
}
