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
	return Rule{
		Workload: Workload{Namespace: ns, Attachment: att}, VPC: "vpc-a",
		Holders: holders("s1", "s2", "s3", "s4", "only"),
	}
}

func holders(names ...string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, n := range names {
		out[n] = struct{}{}
	}
	return out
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

// A shard leaves the candidate set when its published status says so, as when
// it is no longer Ready or is being deleted. The workload then moves to the
// standby, the next ranked candidate, which the advertisement sees too.
func TestFailoverToStandbyWhenTheActiveShardLeavesTheCandidateSet(t *testing.T) {
	p := newPlacer(t, newClock())
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	first := only(t, p.Plan([]Rule{rule("ns", "nic")}, list, atts))

	var rest []Shard
	for _, s := range list {
		if s.Name != first.Active {
			rest = append(rest, s)
		}
	}
	moved := only(t, p.Plan([]Rule{rule("ns", "nic")}, rest, atts))
	if moved.Active != first.Standby || moved.State != StatePinned {
		t.Fatalf("after the active shard left got %+v, want active %s", moved, first.Standby)
	}
	if moved.Standby == "" || moved.Standby == moved.Active || moved.Standby == first.Active {
		t.Fatalf("standby after failover = %q", moved.Standby)
	}
}

func TestNoCandidateIsAGapWithNoEntry(t *testing.T) {
	p := newPlacer(t, newClock())
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	plan := p.Plan([]Rule{rule("ns", "nic")}, nil, atts)
	if pl := only(t, plan); pl.State != StateGap || pl.Blocked != "" || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

// This node cannot reach the first ranked shard, whose node may be dead while
// its status still says Ready. The advertisement of the dead shard is withdrawn
// and the next ranked shard's remains, so the node takes the next ranked shard
// it can reach. A gap is reported only when it can reach none.
func TestFailoverToTheSecondRankedShardWhenTheFirstIsUnreachable(t *testing.T) {
	p := newPlacer(t, newClock())
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	ranked := Rank(r.Workload, list)
	list = setShard(list, ranked[0].Name, func(s *Shard) { s.Alive = false })

	plan := p.Plan([]Rule{r}, list, atts)
	pl := only(t, plan)
	if pl.State != StateFailover || pl.Active != ranked[1].Name || pl.Standby != ranked[2].Name ||
		len(plan.Entries) != 1 {
		t.Fatalf("placement = %+v, want failover to %s", pl, ranked[1].Name)
	}

	// The second is lost as well: the third.
	list = setShard(list, ranked[1].Name, func(s *Shard) { s.Alive = false })
	if pl := only(t, p.Plan([]Rule{r}, list, atts)); pl.State != StateFailover || pl.Active != ranked[2].Name {
		t.Fatalf("two unreachable got %+v, want %s", pl, ranked[2].Name)
	}

	// Nothing reachable: a gap, with no entry, blocked on the head of the order.
	list = setShard(list, ranked[2].Name, func(s *Shard) { s.Alive = false })
	plan = p.Plan([]Rule{r}, list, atts)
	if pl := only(t, plan); pl.State != StateGap || pl.Active != "" || pl.Blocked != ranked[0].Name ||
		len(plan.Entries) != 0 {
		t.Fatalf("no shard reachable got %+v, want a gap blocked on %s", pl, ranked[0].Name)
	}

	// Reachable again: back on the first ranked shard.
	list = setShard(list, ranked[0].Name, func(s *Shard) { s.Alive = true })
	if got := only(t, p.Plan([]Rule{r}, list, atts)); got.Active != ranked[0].Name || got.State != StatePinned {
		t.Fatalf("after recovery got %+v", got)
	}
}

// A NAT64 standby is ordered after every shard that is not a standby, however
// it ranks, and is used only when none of those is usable, as ordinary
// placement does. A site with one primary and one standby has a takeover when
// the primary is lost or draining past its limit.
func TestNAT64StandbyIsUsedOnlyWhenNoOtherShardIs(t *testing.T) {
	clock := newClock()
	p := newPlacer(t, clock)
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	// Find a pair where the standby outranks the primary, so the order, not the
	// rank, puts it last.
	var primary, standby string
	for _, a := range []string{"s1", "s2", "s3", "s4"} {
		for _, b := range []string{"s1", "s2", "s3", "s4"} {
			if a != b && Rank(r.Workload, shards(a, b))[0].Name == b {
				primary, standby = a, b
			}
		}
	}
	list := []Shard{{Name: primary, Alive: true}, {Name: standby, Alive: true, Standby: true}}

	if pl := only(t, p.Plan([]Rule{r}, list, atts)); pl.Active != primary || pl.Standby != standby {
		t.Fatalf("both usable got %+v, want the primary %s though %s ranks higher", pl, primary, standby)
	}

	lost := setShard(list, primary, func(s *Shard) { s.Alive = false })
	if pl := only(t, p.Plan([]Rule{r}, lost, atts)); pl.Active != standby || pl.State != StateFailover {
		t.Fatalf("primary lost got %+v, want the standby %s", pl, standby)
	}

	if pl := only(t, p.Plan([]Rule{r}, list, atts)); pl.Active != primary {
		t.Fatalf("primary back got %+v, want %s", pl, primary)
	}

	draining := setShard(list, primary, func(s *Shard) { s.Draining = true })
	if pl := only(t, p.Plan([]Rule{r}, draining, atts)); pl.Active != primary || pl.State != StateDraining {
		t.Fatalf("primary draining got %+v, want it held until the limit", pl)
	}
	clock.Advance(DefaultDrainLimit)
	if pl := only(t, p.Plan([]Rule{r}, draining, atts)); pl.Active != standby {
		t.Fatalf("primary past its drain limit got %+v, want the standby %s", pl, standby)
	}

	// A standby that is the only shard is used.
	if pl := only(t, newPlacer(t, newClock()).Plan([]Rule{r}, list[1:], atts)); pl.Active != standby {
		t.Fatalf("only the standby got %+v", pl)
	}
}

// A shard on the placing node is usable for a workload exactly when its VRF has
// a ready path into the shard.
func TestLocalShardIsUsableOnlyWhenTheLocalPathIsReady(t *testing.T) {
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	local := Rank(r.Workload, list)[0].Name
	// The other shards cannot be reached, so the local one is the only choice
	// and its usability alone decides between a placement and a gap.
	for _, s := range list {
		list = setShard(list, s.Name, func(s *Shard) { s.Alive = false })
	}
	list = setShard(list, local, func(s *Shard) { s.Local = true })

	notReady := newPlacer(t, newClock())
	notReady.LocalReady = func(uint32, string) bool { return false }
	if pl := only(t, notReady.Plan([]Rule{r}, list, atts)); pl.State != StateGap || pl.Blocked != local {
		t.Fatalf("local path not ready: %+v, want a gap blocked on %s", pl, local)
	}

	unset := newPlacer(t, newClock())
	if pl := only(t, unset.Plan([]Rule{r}, list, atts)); pl.State != StateGap {
		t.Fatalf("no LocalReady: %+v, want a gap", pl)
	}

	otherTable := newPlacer(t, newClock())
	otherTable.LocalReady = func(table uint32, shard string) bool { return table == 8 && shard == local }
	if pl := only(t, otherTable.Plan([]Rule{r}, list, atts)); pl.State != StateGap {
		t.Fatalf("path ready for another VRF: %+v, want a gap", pl)
	}

	ready := newPlacer(t, newClock())
	var asked []uint32
	ready.LocalReady = func(table uint32, shard string) bool {
		asked = append(asked, table)
		return table == 7 && shard == local
	}
	pl := only(t, ready.Plan([]Rule{r}, list, atts))
	if pl.State != StatePinned || pl.Active != local || len(asked) == 0 {
		t.Fatalf("local path ready: %+v, want active %s", pl, local)
	}
}

// A site whose only shard is local reports no gap once the local path is ready.
func TestASiteWhoseOnlyShardIsLocalIsNotAGap(t *testing.T) {
	p := newPlacer(t, newClock())
	p.LocalReady = func(uint32, string) bool { return true }
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	plan := p.Plan([]Rule{r}, []Shard{{Name: "only", Local: true}}, atts)
	if pl := only(t, plan); pl.State != StatePinned || pl.Active != "only" || len(plan.Entries) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
}

// The hold on a draining shard is measured from the drain start the shard
// publishes, not from anything the placing node remembers, so it covers every
// workload: one whose rule is added during the drain, one placed by a Placer
// started after a galactic-cni restart, and the workload that was already on
// the shard. All of them stay until the same deadline and move together.
func TestDrainHoldUsesThePublishedStartForEveryWorkload(t *testing.T) {
	clock := newClock()
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	head := Rank(r.Workload, list)
	started := clock.now.Add(-2 * time.Minute)
	draining := setShard(list, head[0].Name, func(s *Shard) { s.Draining, s.DrainStart = true, started })
	deadline := started.Add(DefaultDrainLimit)

	// A rule added during the drain: no placement before, and the Placer has
	// never seen the shard in any other state.
	added := newPlacer(t, clock)
	plan := added.Plan([]Rule{r}, draining, atts)
	if pl := only(t, plan); pl.Active != head[0].Name || pl.State != StateDraining {
		t.Fatalf("rule added mid-drain got %+v, want held on %s", pl, head[0].Name)
	}
	if !plan.Recheck.Equal(deadline) {
		t.Fatalf("recheck = %v, want the published deadline %v", plan.Recheck, deadline)
	}

	// A restarted Placer is the same.
	restarted := newPlacer(t, clock)
	if pl := only(t, restarted.Plan([]Rule{r}, draining, atts)); pl.Active != head[0].Name {
		t.Fatalf("after a restart got %+v, want held on %s", pl, head[0].Name)
	}

	// One second before the deadline: still held. At it: all move to the
	// standby together.
	clock.Advance(deadline.Add(-time.Second).Sub(clock.now))
	for name, p := range map[string]*Placer{"added": added, "restarted": restarted} {
		if pl := only(t, p.Plan([]Rule{r}, draining, atts)); pl.Active != head[0].Name {
			t.Fatalf("%s, 1s before the deadline: got %+v, want still on %s", name, pl, head[0].Name)
		}
	}
	clock.Advance(time.Second)
	for name, p := range map[string]*Placer{"added": added, "restarted": restarted} {
		pl := only(t, p.Plan([]Rule{r}, draining, atts))
		if pl.Active != head[1].Name || pl.State != StateFailover {
			t.Fatalf("%s, at the deadline: got %+v, want the standby %s", name, pl, head[1].Name)
		}
	}
}

// A shard whose status carries no drain start falls back to the time this node
// first saw the drain.
func TestDrainWithNoPublishedStartCountsFromFirstSight(t *testing.T) {
	clock := newClock()
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	head := Rank(r.Workload, list)
	draining := setShard(list, head[0].Name, func(s *Shard) { s.Draining = true })
	p := newPlacer(t, clock)
	if pl := only(t, p.Plan([]Rule{r}, draining, atts)); pl.Active != head[0].Name {
		t.Fatalf("got %+v, want held on %s", pl, head[0].Name)
	}
	clock.Advance(DefaultDrainLimit)
	if pl := only(t, p.Plan([]Rule{r}, draining, atts)); pl.Active != head[1].Name {
		t.Fatalf("at the limit got %+v, want %s", pl, head[1].Name)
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

// A drain that started longer ago than the limit holds nothing: a workload
// first placed now goes to the next shard.
func TestDrainPastItsLimitTakesNoNewWorkload(t *testing.T) {
	clock := newClock()
	p := newPlacer(t, clock)
	atts := map[Workload]Attachment{rule("ns", "nic").Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	ranked := Rank(rule("ns", "nic").Workload, list)
	old := clock.now.Add(-DefaultDrainLimit)
	list = setShard(list, ranked[0].Name, func(s *Shard) { s.Draining, s.DrainStart = true, old })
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
