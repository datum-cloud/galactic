// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"slices"
	"testing"
	"time"
)

func newAdvisor(t *testing.T, c *fakeClock) *Advisor {
	t.Helper()
	a, err := NewAdvisor(c, DefaultDrainLimit)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func advise(t *testing.T, a *Advisor, list []Shard) (Advice, time.Time) {
	t.Helper()
	w := Workload{Namespace: "ns", Attachment: "nic"}
	got, recheck := a.Advise([]Request{{Workload: w, Candidates: list}}, list)
	if len(got) != 1 {
		t.Fatalf("advice = %d, want 1", len(got))
	}
	return got[0], recheck
}

// at is the advertiser at a rung of the advice, or "" when there is none.
func at(a Advice, rung int) string {
	if rung < len(a.Ranked) {
		return a.Ranked[rung]
	}
	return ""
}

func names(t *testing.T) []string {
	t.Helper()
	ranked := Rank(Workload{Namespace: "ns", Attachment: "nic"}, shards("s1", "s2", "s3", "s4"))
	out := make([]string, 0, len(ranked))
	for _, s := range ranked {
		out = append(out, s.Name)
	}
	return out
}

func TestAdvisorNamesTheFirstAndTheNextOfTheOrder(t *testing.T) {
	order := names(t)
	got, recheck := advise(t, newAdvisor(t, newClock()), shards("s1", "s2", "s3", "s4"))
	if !slices.Equal(got.Ranked, order) || !recheck.IsZero() {
		t.Fatalf("advice = %+v recheck %v, want %v", got, recheck, order)
	}
	one, _ := advise(t, newAdvisor(t, newClock()), shards(order[2]))
	if !slices.Equal(one.Ranked, []string{order[2]}) {
		t.Fatalf("a single candidate: %+v", one)
	}
	none, _ := advise(t, newAdvisor(t, newClock()), nil)
	if len(none.Ranked) != 0 {
		t.Fatalf("no candidate: %+v", none)
	}
}

// Every remaining candidate advertises, each below the one before, up to the
// rungs of the ladder, so a second loss still leaves a route to a live shard.
func TestAdvisorGivesEveryRemainingCandidateAStrictlyLowerRungUpToTheLadder(t *testing.T) {
	for i := 1; i < len(PreferenceLadder); i++ {
		if PreferenceLadder[i] >= PreferenceLadder[i-1] {
			t.Fatalf("ladder %v is not strictly descending", PreferenceLadder)
		}
	}
	many := []string{"a", "b", "c", "d", "e", "f", "g"}
	got, _ := advise(t, newAdvisor(t, newClock()), shards(many...))
	if len(got.Ranked) != len(PreferenceLadder) {
		t.Fatalf("advertisers = %v, want %d, the rungs of the ladder", got.Ranked, len(PreferenceLadder))
	}
	if rung, ok := got.Rung(got.Ranked[2]); !ok || rung != 2 {
		t.Fatalf("rung of the third = %d %v", rung, ok)
	}
	if _, ok := got.Rung("not-ranked"); ok {
		t.Fatal("a shard outside the advice has a rung")
	}
	few, _ := advise(t, newAdvisor(t, newClock()), shards("a", "b", "c"))
	if len(few.Ranked) != 3 {
		t.Fatalf("three candidates advertise %v", few.Ranked)
	}
}

func TestAdvisorHoldsADrainingShardPreferredUntilItsPublishedDeadline(t *testing.T) {
	order := names(t)
	c := newClock()
	a := newAdvisor(t, c)
	start := c.now.Add(-time.Minute)
	list := setShard(shards("s1", "s2", "s3", "s4"), order[0], func(s *Shard) {
		s.Draining, s.DrainStart = true, start
	})
	got, recheck := advise(t, a, list)
	// The draining shard is preferred; the next shard that is not draining is the
	// alternate, which is where the workload goes at the deadline.
	if at(got, 0) != order[0] || at(got, 1) != order[1] || !recheck.Equal(start.Add(DefaultDrainLimit)) {
		t.Fatalf("during the drain: %+v recheck %v", got, recheck)
	}
	c.Advance(DefaultDrainLimit - time.Minute)
	got, _ = advise(t, a, list)
	if at(got, 0) != order[1] || at(got, 1) != order[2] {
		t.Fatalf("after the deadline: %+v, want %s then %s", got, order[1], order[2])
	}
	if _, ok := got.Rung(order[0]); ok {
		t.Fatal("a draining shard past its hold still advertises")
	}
}

// The hold a shard publishes in its status is the one both readers measure, so
// a node and the advertisement cannot disagree because one was configured
// differently.
func TestAdvisorUsesTheDrainHoldTheShardPublishes(t *testing.T) {
	order := names(t)
	c := newClock()
	start := c.now.Add(-2 * time.Minute)
	list := setShard(shards("s1", "s2", "s3", "s4"), order[0], func(s *Shard) {
		s.Draining, s.DrainStart, s.DrainHold = true, start, time.Minute
	})
	// Its own default would hold the shard for five minutes; the published one
	// ran out a minute ago.
	got, _ := advise(t, newAdvisor(t, c), list)
	if at(got, 0) != order[1] {
		t.Fatalf("a hold of one minute already ran out: %+v", got)
	}
	longer := setShard(list, order[0], func(s *Shard) { s.DrainHold = 10 * time.Minute })
	got, recheck := advise(t, newAdvisor(t, c), longer)
	if at(got, 0) != order[0] || !recheck.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("a published hold of ten minutes: %+v recheck %v", got, recheck)
	}
	// The placement a node makes reads the same field.
	r := rule("ns", "nic")
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:1::/96")}
	pl := only(t, newPlacer(t, c).Plan([]Rule{r}, list, atts))
	if pl.Active != order[1] {
		t.Fatalf("the node's placement ignored the published hold: %+v", pl)
	}
}

// The deadline is the shard's published start, so an advisor that starts
// during a drain, as after a restart, agrees with one that watched it begin.
func TestAdvisorReadsThePublishedDrainStartNotItsOwnMemory(t *testing.T) {
	order := names(t)
	c := newClock()
	start := c.now.Add(-DefaultDrainLimit + time.Second)
	list := setShard(shards("s1", "s2", "s3", "s4"), order[0], func(s *Shard) {
		s.Draining, s.DrainStart = true, start
	})
	restarted := newAdvisor(t, c)
	if got, _ := advise(t, restarted, list); at(got, 0) != order[0] {
		t.Fatalf("inside the limit: %+v", got)
	}
	c.Advance(2 * time.Second)
	if got, _ := advise(t, restarted, list); at(got, 0) != order[1] {
		t.Fatalf("past the limit a freshly started advisor still prefers %s", at(got, 0))
	}
}

// A status with no published drain start falls back to when the advisor first
// saw the drain, as a node does.
func TestAdvisorFallsBackToTheFirstSightingWithoutAPublishedStart(t *testing.T) {
	order := names(t)
	c := newClock()
	a := newAdvisor(t, c)
	list := setShard(shards("s1", "s2", "s3", "s4"), order[0], func(s *Shard) { s.Draining = true })
	if got, _ := advise(t, a, list); at(got, 0) != order[0] {
		t.Fatalf("at the start: %+v", got)
	}
	c.Advance(DefaultDrainLimit)
	if got, _ := advise(t, a, list); at(got, 0) != order[1] {
		t.Fatalf("after the limit: %+v", got)
	}
}

func TestAdvisorOrdersANAT64StandbyLast(t *testing.T) {
	order := names(t)
	list := setShard(shards("s1", "s2", "s3", "s4"), order[0], func(s *Shard) { s.Standby = true })
	got, _ := advise(t, newAdvisor(t, newClock()), list)
	if at(got, 0) != order[1] || at(got, 1) != order[2] || at(got, 3) != order[0] {
		t.Fatalf("advice = %+v, want %s then %s, the standby last", got, order[1], order[2])
	}
	only := []Shard{{Name: "a", Standby: true}, {Name: "b", Standby: true}}
	if got, _ := advise(t, newAdvisor(t, newClock()), only); at(got, 0) == "" {
		t.Fatalf("standbys alone must still serve: %+v", got)
	}
}

// The advertisement and a node that can reach every shard choose the same
// active shard and standby in every state the drain and the standby flag
// produce.
func TestAdvisorAgreesWithAPlacerThatCanReachEveryShard(t *testing.T) {
	order := names(t)
	c := newClock()
	cases := map[string]func([]Shard) []Shard{
		"plain": func(l []Shard) []Shard { return l },
		"first draining": func(l []Shard) []Shard {
			return setShard(l, order[0], func(s *Shard) { s.Draining, s.DrainStart = true, c.now.Add(-time.Minute) })
		},
		"first drained out": func(l []Shard) []Shard {
			return setShard(l, order[0], func(s *Shard) { s.Draining, s.DrainStart = true, c.now.Add(-time.Hour) })
		},
		"first and second draining": func(l []Shard) []Shard {
			l = setShard(l, order[0], func(s *Shard) { s.Draining, s.DrainStart = true, c.now.Add(-time.Minute) })
			return setShard(l, order[1], func(s *Shard) { s.Draining, s.DrainStart = true, c.now.Add(-time.Minute) })
		},
		"first standby": func(l []Shard) []Shard {
			return setShard(l, order[0], func(s *Shard) { s.Standby = true })
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			list := mutate(shards("s1", "s2", "s3", "s4"))
			r := rule("ns", "nic")
			atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:1::/96")}
			pl := only(t, newPlacer(t, c).Plan([]Rule{r}, list, atts))
			got, _ := advise(t, newAdvisor(t, c), list)
			if at(got, 0) != pl.Active || at(got, 1) != pl.Standby {
				t.Fatalf("advertisement %+v, node active %s standby %s", got, pl.Active, pl.Standby)
			}
		})
	}
}

func TestPlanIgnoresAShardThatDoesNotHoldTheRule(t *testing.T) {
	order := names(t)
	r := rule("ns", "nic")
	r.Holders = holders(order[1], order[2])
	atts := map[Workload]Attachment{r.Workload: attach("vpc-a", 7, "fd00:1::/96")}
	pl := only(t, newPlacer(t, newClock()).Plan([]Rule{r}, shards("s1", "s2", "s3", "s4"), atts))
	if pl.Active != order[1] || pl.Standby != order[2] {
		t.Fatalf("placement %+v, want %s then %s, the first ranked shard not holding the rule", pl, order[1], order[2])
	}
	r.Holders = nil
	pl = only(t, newPlacer(t, newClock()).Plan([]Rule{r}, shards("s1", "s2", "s3", "s4"), atts))
	if pl.State != StateGap || pl.Active != "" {
		t.Fatalf("placement %+v, want a gap while no shard holds the rule", pl)
	}
}

// The MED of a rung orders the shards the way its local preference does, for
// every pair of rungs, so a router that compares MED instead of local
// preference chooses the same shard.
func TestMEDLadderOrdersEveryRungLikeThePreferenceLadder(t *testing.T) {
	if len(MEDLadder) != len(PreferenceLadder) {
		t.Fatalf("MED ladder has %d rungs, preference ladder %d", len(MEDLadder), len(PreferenceLadder))
	}
	for i := range PreferenceLadder {
		for j := i + 1; j < len(PreferenceLadder); j++ {
			if PreferenceLadder[i] <= PreferenceLadder[j] {
				t.Fatalf("preference of rung %d is not above rung %d", i, j)
			}
			if MEDLadder[i] >= MEDLadder[j] {
				t.Errorf("MED %d of rung %d is not below %d of rung %d, so rank %d would not win",
					MEDLadder[i], i, MEDLadder[j], j, i)
			}
		}
		if MEDLadder[i] < 0 {
			t.Errorf("MED of rung %d is negative", i)
		}
	}
}

func TestShardRetiredByIsDrainingPastItsHold(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limit := 5 * time.Minute
	draining := Shard{Draining: true, DrainStart: start}
	published := Shard{Draining: true, DrainStart: start, DrainHold: time.Minute}
	for _, tc := range []struct {
		name    string
		shard   Shard
		now     time.Time
		retired bool
		at      time.Time
	}{
		{"not draining", Shard{DrainStart: start}, start.Add(time.Hour), false, time.Time{}},
		{"drain start not published", Shard{Draining: true}, start.Add(time.Hour), false, time.Time{}},
		{"inside the fallback hold", draining, start.Add(limit - time.Second), false, start.Add(limit)},
		{"at the fallback hold", draining, start.Add(limit), true, start.Add(limit)},
		{"published hold wins", published, start.Add(time.Minute), true, start.Add(time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			retired, at := tc.shard.RetiredBy(tc.now, limit)
			if retired != tc.retired || !at.Equal(tc.at) {
				t.Errorf("RetiredBy = %v, %v; want %v, %v", retired, at, tc.retired, tc.at)
			}
		})
	}
}
