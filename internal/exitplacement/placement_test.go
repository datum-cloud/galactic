// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func newClock() *fakeClock { return &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)} }

func shards(names ...string) []Shard {
	out := make([]Shard, 0, len(names))
	for _, n := range names {
		out = append(out, Shard{Name: n, Alive: true})
	}
	return out
}

func setShard(list []Shard, name string, f func(*Shard)) []Shard {
	out := append([]Shard(nil), list...)
	for i := range out {
		if out[i].Name == name {
			f(&out[i])
		}
	}
	return out
}

func attach(vpc string, table uint32, block string) Attachment {
	return Attachment{VPC: vpc, TableID: table, Block: netip.MustParsePrefix(block)}
}

func rule(ns, att string) Rule {
	return Rule{Workload: Workload{Namespace: ns, Attachment: att}, VPC: "vpc-a"}
}

func newPlacer(t *testing.T, c *fakeClock) *Placer {
	t.Helper()
	p, err := NewPlacer(c, DefaultDrainLimit)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func only(t *testing.T, plan Plan) Placement {
	t.Helper()
	if len(plan.Placements) != 1 {
		t.Fatalf("placements = %d, want 1", len(plan.Placements))
	}
	return plan.Placements[0]
}

func TestRankIsIndependentOfInputOrderAndHealth(t *testing.T) {
	w := Workload{Namespace: "ns", Attachment: "nic-1"}
	a := Rank(w, shards("s1", "s2", "s3"))
	b := Rank(w, setShard(shards("s3", "s1", "s2"), "s1", func(s *Shard) { s.Alive = false; s.Draining = true }))
	for i := range a {
		if a[i].Name != b[i].Name {
			t.Fatalf("rank differs at %d: %s vs %s", i, a[i].Name, b[i].Name)
		}
	}
}

func TestOneWorkloadOneShardAndNoEntryWithoutRule(t *testing.T) {
	p := newPlacer(t, newClock())
	atts := map[Workload]Attachment{
		{Namespace: "ns", Attachment: "nic-1"}: attach("vpc-a", 7, "fd00:1:2:3::/96"),
		{Namespace: "ns", Attachment: "other"}: attach("vpc-a", 7, "fd00:1:2:4::/96"),
	}
	plan := p.Plan([]Rule{rule("ns", "nic-1")}, shards("s1", "s2", "s3"), atts)
	pl := only(t, plan)
	if pl.State != StatePinned || pl.Active == "" || pl.Standby == "" || pl.Active == pl.Standby {
		t.Fatalf("placement = %+v", pl)
	}
	if len(plan.Entries) != 1 {
		t.Fatalf("entries = %v, want exactly the ruled workload's", plan.Entries)
	}
	key := Key{TableID: 7, Block: netip.MustParsePrefix("fd00:1:2:3::/96")}
	if plan.Entries[key] != pl.Active {
		t.Fatalf("entry for %v = %q, want %q", key, plan.Entries[key], pl.Active)
	}
}

func TestWorkloadsCanHaveDifferentActiveShards(t *testing.T) {
	p := newPlacer(t, newClock())
	rules := make([]Rule, 0, 32)
	atts := map[Workload]Attachment{}
	for i := range 32 {
		r := rule("ns", fmt.Sprintf("nic-%d", i))
		rules = append(rules, r)
		atts[r.Workload] = attach("vpc-a", 7, fmt.Sprintf("fd00:1:2:%x::/96", i+1))
	}
	plan := p.Plan(rules, shards("s1", "s2", "s3"), atts)
	seen := map[string]bool{}
	for _, pl := range plan.Placements {
		seen[pl.Active] = true
	}
	if len(seen) < 2 {
		t.Fatalf("32 workloads all landed on %v; want them spread", seen)
	}
}

func TestFailoverToStandbyWhenActiveUnhealthy(t *testing.T) {
	p := newPlacer(t, newClock())
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	first := only(t, p.Plan([]Rule{rule("ns", "nic")}, list, atts))

	down := setShard(list, first.Active, func(s *Shard) { s.Alive = false })
	moved := only(t, p.Plan([]Rule{rule("ns", "nic")}, down, atts))
	if moved.Active != first.Standby || moved.State != StateFailover {
		t.Fatalf("after failure got %+v, want active %s in failover", moved, first.Standby)
	}
	if moved.Standby == "" || moved.Standby == moved.Active || moved.Standby == first.Active {
		t.Fatalf("standby after failover = %q", moved.Standby)
	}
}

func TestNoUsableShardIsAGapWithNoEntry(t *testing.T) {
	p := newPlacer(t, newClock())
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2")
	for i := range list {
		list[i].Alive = false
	}
	plan := p.Plan([]Rule{rule("ns", "nic")}, list, atts)
	if pl := only(t, plan); pl.State != StateGap || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestPlannedDrainHonorsDeadlineWithFakeClock(t *testing.T) {
	clock := newClock()
	p := newPlacer(t, clock)
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	first := only(t, p.Plan([]Rule{rule("ns", "nic")}, list, atts))

	draining := setShard(list, first.Active, func(s *Shard) { s.Draining = true })
	start := clock.now
	plan := p.Plan([]Rule{rule("ns", "nic")}, draining, atts)
	held := only(t, plan)
	if held.Active != first.Active || held.State != StateDraining {
		t.Fatalf("at drain start got %+v, want held on %s", held, first.Active)
	}
	if want := start.Add(DefaultDrainLimit); !plan.Recheck.Equal(want) {
		t.Fatalf("recheck = %v, want %v", plan.Recheck, want)
	}

	clock.Advance(DefaultDrainLimit - time.Second)
	if got := only(t, p.Plan([]Rule{rule("ns", "nic")}, draining, atts)); got.Active != first.Active {
		t.Fatalf("1s before the deadline got %+v, want still on %s", got, first.Active)
	}

	clock.Advance(time.Second)
	moved := only(t, p.Plan([]Rule{rule("ns", "nic")}, draining, atts))
	if moved.Active != first.Standby || moved.State != StateFailover {
		t.Fatalf("at the deadline got %+v, want standby %s", moved, first.Standby)
	}
}

func TestDrainingShardTakesNoNewWorkload(t *testing.T) {
	p := newPlacer(t, newClock())
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	ranked := Rank(rule("ns", "nic").Workload, list)
	list = setShard(list, ranked[0].Name, func(s *Shard) { s.Draining = true })
	pl := only(t, p.Plan([]Rule{rule("ns", "nic")}, list, atts))
	if pl.Active != ranked[1].Name {
		t.Fatalf("new workload placed on %s, want %s", pl.Active, ranked[1].Name)
	}
}

func TestReplacementKeepsShardAndMovesKey(t *testing.T) {
	p := newPlacer(t, newClock())
	r := rule("ns", "nic")
	list := shards("s1", "s2", "s3")
	before := p.Plan([]Rule{r}, list, map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:1::/96")})
	after := p.Plan([]Rule{r}, list, map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:2::/96")})
	if only(t, before).Active != only(t, after).Active {
		t.Fatalf("shard changed on replacement: %v -> %v", before.Placements, after.Placements)
	}
	if len(after.Entries) != 1 {
		t.Fatalf("entries after replacement = %v, want only the new block", after.Entries)
	}
	if _, ok := after.Entries[Key{TableID: 7, Block: netip.MustParsePrefix("fd00:2::/96")}]; !ok {
		t.Fatalf("new block has no entry: %v", after.Entries)
	}
}

func TestMissingAttachmentIsHeldForTheGraceThenDropped(t *testing.T) {
	clock := newClock()
	p := newPlacer(t, clock)
	r := rule("ns", "nic")
	list := shards("s1", "s2", "s3")
	oldKey := Key{TableID: 7, Block: netip.MustParsePrefix("fd00:1::/96")}
	first := only(t, p.Plan([]Rule{r}, list, map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:1::/96")}))

	gone := map[Workload]Attachment{}
	start := clock.now
	plan := p.Plan([]Rule{r}, list, gone)
	held := only(t, plan)
	if held.State != StateHeld || held.Active != first.Active || plan.Entries[oldKey] != first.Active {
		t.Fatalf("missing attachment: %+v entries %v", held, plan.Entries)
	}
	if want := start.Add(AttachmentMissingGrace); !plan.Recheck.Equal(want) {
		t.Fatalf("recheck = %v, want %v", plan.Recheck, want)
	}

	clock.Advance(AttachmentMissingGrace - time.Second)
	if got := only(t, p.Plan([]Rule{r}, list, gone)); got.State != StateHeld {
		t.Fatalf("1s before the grace ends got %+v", got)
	}

	// Recreated inside the window under a new block: same shard, no gap.
	back := p.Plan([]Rule{r}, list, map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:2::/96")})
	if got := only(t, back); got.State != StatePinned || got.Active != first.Active {
		t.Fatalf("after recreation got %+v", got)
	}

	// A second disappearance that outlasts the grace is dropped.
	p.Plan([]Rule{r}, list, gone)
	clock.Advance(AttachmentMissingGrace)
	expired := p.Plan([]Rule{r}, list, gone)
	if got := only(t, expired); got.State != StateUnresolved || len(expired.Entries) != 0 {
		t.Fatalf("after the grace got %+v entries %v", got, expired.Entries)
	}
}

func TestAttachmentInAnotherVPCIsRefused(t *testing.T) {
	p := newPlacer(t, newClock())
	r := rule("ns", "nic")
	plan := p.Plan([]Rule{r}, shards("s1"), map[Workload]Attachment{r.Workload: attach("vpc-b", 7, "fd00::/96")})
	if got := only(t, plan); got.State != StateOutsideVPC || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestOverlappingBlocksInTwoVPCsKeepSeparateKeys(t *testing.T) {
	p := newPlacer(t, newClock())
	r1, r2 := rule("ns1", "nic"), rule("ns2", "nic")
	atts := map[Workload]Attachment{
		r1.Workload: attach("vpc-a", 7, "fd00::/96"),
		r2.Workload: attach("vpc-a", 8, "fd00::/96"),
	}
	plan := p.Plan([]Rule{r1, r2}, shards("s1", "s2", "s3"), atts)
	if len(plan.Entries) != 2 {
		t.Fatalf("entries = %v, want one per VRF", plan.Entries)
	}
}

func TestRuleRemovalDropsTheWorkload(t *testing.T) {
	p := newPlacer(t, newClock())
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	p.Plan([]Rule{r}, shards("s1", "s2"), atts)
	if plan := p.Plan(nil, shards("s1", "s2"), atts); len(plan.Entries) != 0 || len(plan.Placements) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestDrainLimitValidation(t *testing.T) {
	for _, d := range []time.Duration{0, time.Second - 1, MaxDrainLimit + 1} {
		if _, err := NewPlacer(nil, d); err == nil {
			t.Errorf("NewPlacer accepted a drain limit of %s", d)
		}
	}
	if _, err := NewPlacer(nil, MaxDrainLimit); err != nil {
		t.Errorf("NewPlacer refused the maximum: %v", err)
	}
}

// TestShardOnThePlacingNodeIsRankedButNeverActive pins the known mismatch the
// package documentation states: the node ranks a shard that runs on it, but
// never picks it, so a consumer that takes the first-ranked shard disagrees with
// the node for that workload.
func TestShardOnThePlacingNodeIsRankedButNeverActive(t *testing.T) {
	p := newPlacer(t, newClock())
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	ranked := Rank(r.Workload, list)
	local := ranked[0].Name
	// The caller marks a shard that runs on the placing node as not Alive.
	list = setShard(list, local, func(s *Shard) { s.Alive = false })

	pl := only(t, p.Plan([]Rule{r}, list, atts))
	if pl.Active != ranked[1].Name || pl.State != StateFailover {
		t.Fatalf("placement = %+v, want the second-ranked shard %s in failover", pl, ranked[1].Name)
	}
	if pl.Active == local || pl.Standby == local {
		t.Fatalf("placement %+v uses the local shard %s", pl, local)
	}
	// The ranking itself is unchanged by the local shard, which is what a
	// consumer ranking the same set sees as the first choice.
	if got := Rank(r.Workload, list)[0].Name; got != local {
		t.Fatalf("first-ranked shard = %s, want the local shard %s", got, local)
	}
}
