// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"net/netip"
	"testing"
	"time"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func newClock() *fakeClock { return &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)} }

// local is the node's own shard, the only kind placement is given.
func local(names ...string) []Shard {
	out := make([]Shard, 0, len(names))
	for _, n := range names {
		out = append(out, Shard{Name: n, Local: true})
	}
	return out
}

func attach(vpc string, table uint32, block string) Attachment {
	return Attachment{VPC: vpc, TableID: table, Block: netip.MustParsePrefix(block)}
}

func rule(ns, att string) Rule {
	return Rule{
		Workload: Workload{Namespace: ns, Attachment: att}, VPC: "vpc-a",
		Holders: holders("s1", "s2", "only"),
	}
}

func holders(names ...string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, n := range names {
		out[n] = struct{}{}
	}
	return out
}

func newPlacer(c *fakeClock) *Placer {
	p := NewPlacer(c)
	p.LocalReady = func(uint32, string) bool { return true }
	return p
}

func only(t *testing.T, plan Plan) Placement {
	t.Helper()
	if len(plan.Placements) != 1 {
		t.Fatalf("placements = %d, want 1", len(plan.Placements))
	}
	return plan.Placements[0]
}

// A workload on a node with a local shard that holds its rule gets one entry,
// on that shard, and a workload without a rule gets none.
func TestWorkloadIsPlacedOnTheLocalShardOnly(t *testing.T) {
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	key := Key{TableID: 7, Block: netip.MustParsePrefix("fd00::/96")}
	plan := p.Plan([]Rule{r}, local("s1"), map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")})
	pl := only(t, plan)
	if pl.State != StatePinned || pl.Active != "s1" || len(plan.Entries) != 1 || plan.Entries[key] != "s1" {
		t.Fatalf("plan = %+v", plan)
	}
	if plan := p.Plan(nil, local("s1"), nil); len(plan.Entries) != 0 || len(plan.Placements) != 0 {
		t.Fatalf("no rule: plan = %+v", plan)
	}
}

// A shard that is not marked local is never a candidate, however it is passed.
func TestAShardThatIsNotLocalIsNeverUsed(t *testing.T) {
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	plan := p.Plan([]Rule{r}, []Shard{{Name: "s1"}}, map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")})
	if pl := only(t, plan); pl.State != StateGap || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v, want a gap with no entry", plan)
	}
}

// A local shard that does not hold the rule is a gap, and names the shard.
func TestLocalShardThatDoesNotHoldTheRuleIsAGap(t *testing.T) {
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	r.Holders = nil
	plan := p.Plan([]Rule{r}, local("s1"), map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")})
	if pl := only(t, plan); pl.State != StateGap || pl.Blocked != "s1" || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestNoLocalCandidateIsAGapWithNoEntry(t *testing.T) {
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	plan := p.Plan([]Rule{r}, nil, map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")})
	if pl := only(t, plan); pl.State != StateGap || pl.Blocked != "" || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestLocalShardIsUsableOnlyWhenTheLocalPathIsReady(t *testing.T) {
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := local("s1")

	notReady := newPlacer(newClock())
	notReady.LocalReady = func(uint32, string) bool { return false }
	if pl := only(t, notReady.Plan([]Rule{r}, list, atts)); pl.State != StateGap || pl.Blocked != "s1" {
		t.Fatalf("local path not ready: %+v, want a gap blocked on s1", pl)
	}

	unset := newPlacer(newClock())
	unset.LocalReady = nil
	if pl := only(t, unset.Plan([]Rule{r}, list, atts)); pl.State != StateGap {
		t.Fatalf("no LocalReady: %+v, want a gap", pl)
	}

	otherTable := newPlacer(newClock())
	otherTable.LocalReady = func(table uint32, shard string) bool { return table == 8 && shard == "s1" }
	if pl := only(t, otherTable.Plan([]Rule{r}, list, atts)); pl.State != StateGap {
		t.Fatalf("path ready for another VRF: %+v, want a gap", pl)
	}

	ready := newPlacer(newClock())
	var asked []uint32
	ready.LocalReady = func(table uint32, shard string) bool {
		asked = append(asked, table)
		return table == 7 && shard == "s1"
	}
	if pl := only(t, ready.Plan([]Rule{r}, list, atts)); pl.State != StatePinned || pl.Active != "s1" || len(asked) == 0 {
		t.Fatalf("local path ready: %+v, want active s1", pl)
	}
}

// NotApplicable replaces placement for every attached workload: no entry, and
// the reason is carried. A workload that is not attached still reports
// unresolved, and one in another VPC outside_vpc.
func TestNotApplicableGivesNoEntryAndCarriesTheReason(t *testing.T) {
	p := newPlacer(newClock())
	p.NotApplicable = "no NAT shard runs on this node"
	r := rule("ns", "nic")
	missing := rule("ns", "gone")
	other := rule("ns", "other")
	atts := map[Workload]Attachment{
		r.Workload:     attach("vpc-a", 7, "fd00::/96"),
		other.Workload: attach("vpc-b", 8, "fd00:1::/96"),
	}
	plan := p.Plan([]Rule{r, missing, other}, local("s1"), atts)
	if len(plan.Entries) != 0 || len(plan.Placements) != 3 {
		t.Fatalf("plan = %+v", plan)
	}
	want := map[string]State{"nic": StateNotApplicable, "gone": StateUnresolved, "other": StateOutsideVPC}
	for _, pl := range plan.Placements {
		if pl.State != want[pl.Workload.Attachment] {
			t.Errorf("%s: state %s, want %s", pl.Workload, pl.State, want[pl.Workload.Attachment])
		}
		if pl.State == StateNotApplicable && pl.Reason != p.NotApplicable {
			t.Errorf("%s: reason %q, want %q", pl.Workload, pl.Reason, p.NotApplicable)
		}
	}

	// Clearing the reason places the workload again.
	p.NotApplicable = ""
	if pl := only(t, p.Plan([]Rule{r}, local("s1"), atts)); pl.State != StatePinned {
		t.Fatalf("after clearing: %+v", pl)
	}
}

func TestReplacementKeepsShardAndMovesKey(t *testing.T) {
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	list := local("s1")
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
	p := newPlacer(clock)
	r := rule("ns", "nic")
	list := local("s1")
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
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	plan := p.Plan([]Rule{r}, local("s1"), map[Workload]Attachment{r.Workload: attach("vpc-b", 7, "fd00::/96")})
	if got := only(t, plan); got.State != StateOutsideVPC || len(plan.Entries) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestOverlappingBlocksInTwoVPCsKeepSeparateKeys(t *testing.T) {
	p := newPlacer(newClock())
	r1, r2 := rule("ns1", "nic"), rule("ns2", "nic")
	atts := map[Workload]Attachment{
		r1.Workload: attach("vpc-a", 7, "fd00::/96"),
		r2.Workload: attach("vpc-a", 8, "fd00::/96"),
	}
	plan := p.Plan([]Rule{r1, r2}, local("s1"), atts)
	if len(plan.Entries) != 2 {
		t.Fatalf("entries = %v, want one per VRF", plan.Entries)
	}
}

func TestRuleRemovalDropsTheWorkload(t *testing.T) {
	p := newPlacer(newClock())
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	p.Plan([]Rule{r}, local("s1"), atts)
	if plan := p.Plan(nil, local("s1"), atts); len(plan.Entries) != 0 || len(plan.Placements) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestDrainLimitValidation(t *testing.T) {
	for _, d := range []time.Duration{0, time.Second - 1, MaxDrainLimit + 1} {
		if err := ValidateDrainLimit(d); err == nil {
			t.Errorf("ValidateDrainLimit accepted %s", d)
		}
	}
	if err := ValidateDrainLimit(MaxDrainLimit); err != nil {
		t.Errorf("ValidateDrainLimit refused the maximum: %v", err)
	}
}

// Two shards on one node are placed the same whatever order the caller lists
// them in, so a workload does not move between passes.
func TestTwoLocalShardsArePickedInNameOrderWhateverTheListOrder(t *testing.T) {
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	for _, order := range [][]string{{"s1", "s2"}, {"s2", "s1"}} {
		p := newPlacer(&fakeClock{})
		if pl := only(t, p.Plan([]Rule{r}, local(order...), atts)); pl.Active != "s1" {
			t.Fatalf("listed %v: active = %q, want s1", order, pl.Active)
		}
	}
	// The pick is the first in name order that is usable, not the first listed.
	p := newPlacer(&fakeClock{})
	p.LocalReady = func(_ uint32, shard string) bool { return shard == "s2" }
	if pl := only(t, p.Plan([]Rule{r}, local("s2", "s1"), atts)); pl.Active != "s2" {
		t.Fatalf("only s2 ready: active = %q, want s2", pl.Active)
	}
}
