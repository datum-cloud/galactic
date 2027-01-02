// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	v6Allow = "2001:db8:1::/64"
	baseA   = "2001:db8:1::/96"
	baseB   = "2001:db8:1:0:1::/96"
	baseC   = "2001:db8:1:0:2::/96"
)

func withBases(b ...string) ruleOpt {
	return func(r *bgpv1alpha1.EgressExitRule) {
		r.Spec.IPv6Bases = nil
		for _, x := range b {
			r.Spec.IPv6Bases = append(r.Spec.IPv6Bases, bgpv1alpha1.EgressExitIPv6Base(x))
		}
	}
}

func prefixesOf(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s))
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// onlyRule returns the one rule the fake table holds.
func (f *fakeTable) onlyRule(t *testing.T) Rule {
	t.Helper()
	if len(f.rules) != 1 {
		t.Fatalf("table holds %d rules, want 1", len(f.rules))
	}
	for _, r := range f.rules {
		return r
	}
	return Rule{}
}

// setSpecBases replaces the rule's bases and moves it to generation 2.
func setSpecBases(t *testing.T, e *env, b ...string) {
	t.Helper()
	r := e.rule("r1")
	withBases(b...)(r)
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

func TestOrderedIPv6BasesAreWrittenAndChangeTheFingerprint(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6(v6Allow), withBases(baseB, baseA)))...)
	e.sync()

	// The spec's order is kept, not sorted: the first allowed base wins.
	if got, want := e.table.onlyRule(t).IPv6Bases, prefixesOf(baseB, baseA); !slices.Equal(got, want) {
		t.Fatalf("bases = %v, want %v", got, want)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.IPv6Entries != 1 {
		t.Fatalf("entry = %+v", ent)
	}

	// Editing a base writes the rule again, in one Put that never takes an
	// exit entry away: no prefix drains or is removed, so there is no gap.
	puts, removes := e.table.puts, e.table.removes
	setSpecBases(t, e, baseB, baseC)
	e.sync()
	if e.table.puts != puts+1 {
		t.Fatalf("editing a base made %d writes, want 1", e.table.puts-puts)
	}
	if got, want := e.table.onlyRule(t).IPv6Bases, prefixesOf(baseB, baseC); !slices.Equal(got, want) {
		t.Fatalf("bases after the edit = %v, want %v", got, want)
	}
	if e.table.removes != removes || len(e.table.draining()) != 0 {
		t.Errorf("the edit removed entries: removes=%d draining=%v", e.table.removes-removes, e.table.draining())
	}
	if live := e.table.live(); len(live) != 2 || !live[testPrefix] || !live[v6Allow] {
		t.Errorf("live = %v, want both allow-lists held throughout", live)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.ObservedGeneration != 2 || ent.Reason != ReasonApplied {
		t.Errorf("entry after the edit = %+v", ent)
	}

	// The same spec again writes nothing.
	puts = e.table.puts
	e.sync()
	if e.table.puts != puts {
		t.Errorf("an unchanged rule was written again")
	}
}

func TestReorderingBasesReplacesThem(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6(v6Allow), withBases(baseA, baseB)))...)
	e.sync()
	puts := e.table.puts
	setSpecBases(t, e, baseB, baseA)
	e.sync()
	if e.table.puts != puts+1 {
		t.Fatalf("a reorder made %d writes, want 1", e.table.puts-puts)
	}
	if got, want := e.table.onlyRule(t).IPv6Bases, prefixesOf(baseB, baseA); !slices.Equal(got, want) {
		t.Fatalf("bases after the reorder = %v, want %v", got, want)
	}
}

func TestSixteenBasesAreWrittenInOrder(t *testing.T) {
	bases := make([]string, 0, 16)
	for i := range 16 {
		bases = append(bases, fmt.Sprintf("2001:db8:1:0:%x::/96", 16-i))
	}
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6(v6Allow), withBases(bases...)))...)
	e.sync()
	if got, want := e.table.onlyRule(t).IPv6Bases, prefixesOf(bases...); !slices.Equal(got, want) {
		t.Fatalf("bases = %v, want %v", got, want)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Fatalf("entry = %+v", ent)
	}
}

func TestTwoSelectedShardsEndWithTheSameIPv6Bases(t *testing.T) {
	objs := append(baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6(v6Allow), withBases(baseB, baseA))),
		newShardObj("shard-b", "a"))
	e := newEnv(t, objs...)
	e.sync()

	tableB := newFakeTable(e.clock)
	ctlB := New(Options{Client: e.c, Table: tableB, Shards: &fakeShards{shard: shardFor("shard-b", "a"), ok: true},
		Recorder: e.rec, Drain: time.Minute, Grace: time.Minute, Now: e.clock.Now})
	if _, err := ctlB.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, b := e.table.onlyRule(t).IPv6Bases, tableB.onlyRule(t).IPv6Bases
	if !slices.Equal(a, b) || !slices.Equal(a, prefixesOf(baseB, baseA)) {
		t.Fatalf("shard-a bases = %v, shard-b bases = %v", a, b)
	}

	// An edit reaches both shards in the same order.
	setSpecBases(t, e, baseA, baseC)
	e.sync()
	if _, err := ctlB.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, b = e.table.onlyRule(t).IPv6Bases, tableB.onlyRule(t).IPv6Bases
	if !slices.Equal(a, b) || !slices.Equal(a, prefixesOf(baseA, baseC)) {
		t.Fatalf("after the edit shard-a bases = %v, shard-b bases = %v", a, b)
	}
}

func TestARuleWithNoBasesIsAppliedAsBefore(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	if got := e.table.onlyRule(t).IPv6Bases; len(got) != 0 {
		t.Fatalf("bases = %v, want none", got)
	}
	if live := e.table.live(); len(live) != 2 {
		t.Fatalf("live = %v", live)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.IPv4Entries != 2 || ent.IPv6Entries != 0 {
		t.Fatalf("entry = %+v", ent)
	}
	puts := e.table.puts
	e.sync()
	if e.table.puts != puts {
		t.Errorf("an unchanged rule was written again")
	}
}

func TestRefusedBaseEditKeepsTheHeldBasesAndRetries(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6(v6Allow), withBases(baseA)))...)
	e.sync()

	e.table.failPut = errors.New("write failed")
	setSpecBases(t, e, baseB)
	res := e.sync()
	if !res.Retry {
		t.Fatalf("a refused write must be retried: %+v", res)
	}
	if got := e.table.onlyRule(t).IPv6Bases; !slices.Equal(got, prefixesOf(baseA)) {
		t.Fatalf("a refused write changed the held bases: %v", got)
	}
	if ent, _ := e.shardEntry("r1"); ent.Applied {
		t.Fatalf("entry = %+v, want not applied", ent)
	}

	e.table.failPut = nil
	e.sync()
	if got := e.table.onlyRule(t).IPv6Bases; !slices.Equal(got, prefixesOf(baseB)) {
		t.Fatalf("bases after the retry = %v", got)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.ObservedGeneration != 2 {
		t.Fatalf("entry after the retry = %+v", ent)
	}
}

// While the workload is not resolved the held bases stay with the held
// allow-list, and go with its last IPv6 prefix, which the table requires.
func TestHeldBasesFollowTheHeldIPv6Prefixes(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6(v6Allow), withBases(baseA)))...)
	e.sync()
	if err := e.c.Delete(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}

	// A base edit waits for the workload, like a new prefix does.
	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix, otherPrefix}
	r.Spec.IPv6Bases = []bgpv1alpha1.EgressExitIPv6Base{baseB}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if got := e.table.onlyRule(t).IPv6Bases; !slices.Equal(got, prefixesOf(baseA)) {
		t.Fatalf("held bases = %v, want the previous ones", got)
	}

	// Removing the last IPv6 prefix drains it and clears the bases with it.
	r = e.rule("r1")
	r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = nil, nil
	r.Generation = 3
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if got := e.table.onlyRule(t).IPv6Bases; len(got) != 0 {
		t.Fatalf("bases after the last IPv6 prefix left = %v, want none", got)
	}
	if !e.table.draining()[v6Allow] {
		t.Errorf("the removed IPv6 prefix is not draining: %v", e.table.draining())
	}
}

func TestDesiredBasesKeepSpecOrder(t *testing.T) {
	r := newRule("r1", 0, withBases(baseC, baseA, baseB))
	if got, want := desiredBases(r), prefixesOf(baseC, baseA, baseB); !slices.Equal(got, want) {
		t.Fatalf("desiredBases = %v, want %v", got, want)
	}
	if got := desiredBases(newRule("r2", 0)); len(got) != 0 {
		t.Fatalf("a rule without bases = %v", got)
	}
	if fingerprint(nil, nil, nil, prefixesOf(baseA, baseB)) == fingerprint(nil, nil, nil, prefixesOf(baseB, baseA)) {
		t.Errorf("the fingerprint ignores the order of the bases")
	}
	if fingerprint(nil, nil, nil, prefixesOf(baseA)) == fingerprint(nil, nil, nil, nil) {
		t.Errorf("the fingerprint ignores the bases")
	}
}
