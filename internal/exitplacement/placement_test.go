// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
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

// planActive plans the one rule and returns the placement.
func planActive(t *testing.T, p *Placer, r Rule, list []Shard, atts map[Workload]Attachment) Placement {
	t.Helper()
	return only(t, p.Plan([]Rule{r}, list, atts))
}

// recovered returns list with the named shard published as a candidate again
// since the given instant.
func recovered(list []Shard, name string, since time.Time) []Shard {
	return setShard(list, name, func(s *Shard) { s.CandidateSince = since })
}

// without returns list less the named shard, as a shard that is no longer a
// candidate is dropped before ranking.
func without(list []Shard, name string) []Shard {
	out := make([]Shard, 0, len(list))
	for _, s := range list {
		if s.Name != name {
			out = append(out, s)
		}
	}
	return out
}

// A workload that moved off the first-ranked shard stays where it is for the
// hold after that shard becomes a candidate again, then returns. A Placer that
// has no memory of the workload, a restart, and the advertisement answer the
// same, because the hold is read from the published time alone.
func TestFailbackWaitsForTheHoldThenReturns(t *testing.T) {
	clock := newClock()
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	head := Rank(r.Workload, list)
	first, second := head[0].Name, head[1].Name

	placer := newPlacer(t, clock)
	if pl := planActive(t, placer, r, without(list, first), atts); pl.Active != second {
		t.Fatalf("with %s down got %+v, want %s", first, pl, second)
	}

	back := recovered(list, first, clock.now)
	restarted := newPlacer(t, clock)
	advisor := newAdvisor(t, clock)
	deadline := clock.now.Add(DefaultDrainLimit)
	check := func(when string, want string) {
		t.Helper()
		for name, p := range map[string]*Placer{"running": placer, "new": restarted} {
			if pl := planActive(t, p, r, back, atts); pl.Active != want {
				t.Fatalf("%s, %s: got %+v, want %s", name, when, pl, want)
			}
		}
		advice, _ := advise(t, advisor, back)
		if at(advice, 0) != want {
			t.Fatalf("advertisement, %s: first %s, want %s", when, at(advice, 0), want)
		}
	}
	check("just recovered", second)
	if plan := placer.Plan([]Rule{r}, back, atts); !plan.Recheck.Equal(deadline) {
		t.Fatalf("recheck = %v, want the end of the hold %v", plan.Recheck, deadline)
	}
	clock.Advance(deadline.Add(-time.Second).Sub(clock.now))
	check("1s before the hold ends", second)
	clock.Advance(time.Second)
	check("at the end of the hold", first)
}

// A shard that goes down and comes back inside the hold moves the workload
// once, when it first goes down. Each recovery publishes a later time, so the
// hold starts over, and the workload does not return until a hold has passed
// since the last one. A held shard that is lost is left at once.
func TestShardFlappingInsideTheHoldMovesTheWorkloadOnce(t *testing.T) {
	clock := newClock()
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	head := Rank(r.Workload, list)
	first, second := head[0].Name, head[1].Name
	placer := newPlacer(t, clock)

	var moves []string
	observe := func(shardList []Shard) string {
		t.Helper()
		got := planActive(t, placer, r, shardList, atts).Active
		if len(moves) == 0 || moves[len(moves)-1] != got {
			moves = append(moves, got)
		}
		return got
	}
	observe(list)
	for flap := range 3 {
		if got := observe(without(list, first)); got != second {
			t.Fatalf("flap %d, down: got %s, want %s", flap, got, second)
		}
		clock.Advance(20 * time.Second)
		if got := observe(recovered(list, first, clock.now)); got != second {
			t.Fatalf("flap %d, back: got %s, want to stay on %s", flap, got, second)
		}
		clock.Advance(20 * time.Second)
	}
	if want := []string{first, second}; !slices.Equal(moves, want) {
		t.Fatalf("placements over three flaps = %v, want one move %v", moves, want)
	}

	// More than a hold would have passed since the first flap by now, but the
	// last recovery is what the shard publishes, so the workload waits for it.
	last := recovered(list, first, clock.now.Add(-20*time.Second))
	clock.Advance(DefaultDrainLimit - 30*time.Second)
	if got := observe(last); got != second {
		t.Fatalf("before the last hold ends: got %s, want %s", got, second)
	}
	clock.Advance(10 * time.Second)
	if got := observe(last); got != first {
		t.Fatalf("after the last hold ends: got %s, want %s", got, first)
	}
	if want := []string{first, second, first}; !slices.Equal(moves, want) {
		t.Fatalf("placements = %v, want %v", moves, want)
	}

	// The hold is never a reason to stay on a lost shard: with the first
	// recovering and the second gone, the workload leaves the second at once,
	// for the settled third shard.
	fresh := recovered(list, first, clock.now)
	if got := planActive(t, placer, r, without(fresh, second), atts).Active; got != head[2].Name {
		t.Fatalf("shard lost while another recovers: got %s, want %s", got, head[2].Name)
	}
}

// Two shards that each lose an uplink a minute apart move the workload twice,
// as without a hold. The recovering shards queue by recovery time, so the
// workload does not return to the first-ranked one while the second one's hold
// ends earlier, which would move it four times.
func TestTwoShardsFlappingAMinuteApartMoveTheWorkloadTwice(t *testing.T) {
	clock := newClock()
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2")
	head := Rank(r.Workload, list)
	first, second := head[0].Name, head[1].Name
	placer := newPlacer(t, clock)
	advisor := newAdvisor(t, clock)

	var moves []string
	observe := func(shardList []Shard, want string) {
		t.Helper()
		got := planActive(t, placer, r, shardList, atts).Active
		if advice, _ := advise(t, advisor, shardList); at(advice, 0) != got {
			t.Fatalf("advertisement prefers %s, node uses %s", at(advice, 0), got)
		}
		if got != want {
			t.Fatalf("at +%s: got %s, want %s", clock.now.Sub(newClock().now), got, want)
		}
		if len(moves) == 0 || moves[len(moves)-1] != got {
			moves = append(moves, got)
		}
	}
	start := clock.now
	observe(list, first)

	// The second shard loses its uplink and recovers, the workload stays.
	clock.Advance(10 * time.Second)
	secondBack := start.Add(10 * time.Second)
	withSecondBack := recovered(list, second, secondBack)
	observe(withSecondBack, first)

	// A minute after it first went down the first shard loses its uplink, and
	// the workload moves to the second.
	clock.Advance(50 * time.Second)
	observe(without(withSecondBack, first), second)

	// The first shard recovers. Both are recovering and the second recovered
	// first, so the workload stays.
	clock.Advance(time.Minute)
	firstBack := clock.now
	both := recovered(withSecondBack, first, firstBack)
	observe(both, second)

	// The second shard's hold ends first and it is settled; the first one is
	// still held back.
	clock.Advance(secondBack.Add(DefaultDrainLimit).Sub(clock.now))
	observe(both, second)

	// The first shard's hold ends and the workload returns.
	clock.Advance(firstBack.Add(DefaultDrainLimit).Sub(clock.now) - time.Second)
	observe(both, second)
	clock.Advance(time.Second)
	observe(both, first)

	if want := []string{first, second, first}; !slices.Equal(moves, want) {
		t.Fatalf("placements = %v, want two moves %v", moves, want)
	}
}

// A shard whose host restarts keeps its old Ready and Programmed times and
// publishes a new status.activeSince. The workload that moved off it while it
// was down stays put until the hold has passed, on a node and in the
// advertisement.
func TestFailbackAfterAShardRestartWithUnchangedReadyTimeWaitsForTheHold(t *testing.T) {
	clock := newClock()
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00::/96")}
	list := shards("s1", "s2", "s3")
	head := Rank(r.Workload, list)
	first, second := head[0].Name, head[1].Name

	placer := newPlacer(t, clock)
	if pl := planActive(t, placer, r, without(list, first), atts); pl.Active != second {
		t.Fatalf("with %s down got %+v, want %s", first, pl, second)
	}

	// The shard's status as the reader sees it: ready for an hour, then a
	// restart that changes no condition.
	status := &bgpv1alpha1.EgressShard{}
	ready := metav1.NewTime(clock.now.Add(-time.Hour))
	for _, c := range []string{bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady} {
		meta.SetStatusCondition(&status.Status.Conditions, metav1.Condition{
			Type: c, Status: metav1.ConditionTrue, Reason: "T", LastTransitionTime: ready,
		})
	}
	restart := metav1.NewTime(clock.now)
	status.Status.ActiveSince = &restart
	back := recovered(list, first, PublishedSince(status))

	advisor := newAdvisor(t, clock)
	check := func(when, want string) {
		t.Helper()
		if pl := planActive(t, placer, r, back, atts); pl.Active != want {
			t.Fatalf("node, %s: got %+v, want %s", when, pl, want)
		}
		advice, _ := advise(t, advisor, back)
		if at(advice, 0) != want {
			t.Fatalf("advertisement, %s: first %s, want %s", when, at(advice, 0), want)
		}
	}
	check("just restarted", second)
	deadline := clock.now.Add(DefaultDrainLimit)
	clock.Advance(deadline.Add(-time.Second).Sub(clock.now))
	check("1s before the hold ends", second)
	clock.Advance(time.Second)
	check("at the end of the hold", first)
}

// Every shard reconnects after one API server outage and publishes a new
// recovery time within seconds of the others. No workload moves: with no
// settled shard to prefer, the order stays the rank order, and it stays that
// way when the first hold ends. Shards that recover a minute apart still queue.
func TestSharedRecoveryOfEveryShardMovesNoWorkload(t *testing.T) {
	now := newClock().now
	list := shards("a", "b", "c")
	hold := DefaultDrainLimit
	together := setShard(list, "a", func(s *Shard) { s.CandidateSince = now })
	together = setShard(together, "b", func(s *Shard) { s.CandidateSince = now.Add(4 * time.Second) })
	together = setShard(together, "c", func(s *Shard) { s.CandidateSince = now.Add(9 * time.Second) })
	apart := setShard(list, "a", func(s *Shard) { s.CandidateSince = now })
	apart = setShard(apart, "b", func(s *Shard) { s.CandidateSince = now.Add(time.Minute) })
	apart = setShard(apart, "c", func(s *Shard) { s.CandidateSince = now.Add(2 * time.Minute) })

	queued := 0
	for i := 0; i < 300; i++ {
		w := rule("ns", fmt.Sprintf("nic-%d", i)).Workload
		want := Rank(w, list)
		for _, at := range []time.Time{now.Add(10 * time.Second), now.Add(hold + 5*time.Second), now.Add(hold + 15*time.Second)} {
			got, _ := order(w, together, at, hold)
			for n := range want {
				if got[n].Name != want[n].Name {
					t.Fatalf("workload %d at %v: order %s, want rank order %s", i, at.Sub(now), shardNames(got), shardNames(want))
				}
			}
		}
		if _, settledAt := order(w, together, now.Add(10*time.Second), hold); !settledAt.Equal(now.Add(9 * time.Second).Add(hold)) {
			t.Fatalf("settledAt = %v, want the end of the last hold", settledAt)
		}
		if got, _ := order(w, apart, now.Add(10*time.Second), hold); got[0].Name != "a" || got[1].Name != "b" || got[2].Name != "c" {
			queued++
		}
	}
	if queued != 0 {
		t.Fatalf("%d workloads left the recovery queue order for shards a minute apart", queued)
	}
}

func shardNames(list []Shard) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = s.Name
	}
	return fmt.Sprint(out)
}
