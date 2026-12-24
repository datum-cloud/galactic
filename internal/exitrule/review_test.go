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
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
)

const (
	otherPrefix = "198.51.100.0/24"
	thirdPrefix = "203.0.113.0/24"
)

func (e *env) replaceAdvertisement(eligible string) {
	e.t.Helper()
	ctx := context.Background()
	old := newAdv(block1, eligTrue)
	if err := e.c.Delete(ctx, old); err != nil {
		e.t.Fatal(err)
	}
	if err := e.c.Create(ctx, newAdv(block1, eligible)); err != nil {
		e.t.Fatal(err)
	}
}

// A recreated attachment's advertisement has no source-check annotation until
// galactic-cni adds it. A rule that holds entries keeps them for the grace
// period, and only the grace expiring, or an explicit "not eligible", removes
// them.
func TestRecreatedAdvertisementWithoutTheAnnotationKeepsEntriesForTheGrace(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	e.replaceAdvertisement("")
	e.clock.Add(30 * time.Second)
	res := e.sync()
	if e.table.removes != 0 || len(e.table.live()) != 1 {
		t.Fatalf("entries went while the advertisement was not examined: removes=%d live=%v",
			e.table.removes, e.table.live())
	}
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonRebindGrace || !strings.Contains(ent.Message, "not been examined") {
		t.Fatalf("entry during grace = %+v", ent)
	}
	if res.Next.IsZero() {
		t.Errorf("no wake-up was asked for at the grace deadline")
	}

	// galactic-cni annotates it: the rule is applied again and the grace resets.
	e.replaceAdvertisement(eligTrue)
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.Reason != ReasonApplied {
		t.Fatalf("entry after the annotation = %+v", ent)
	}

	// Never annotated: the grace ends and the entries go.
	e.replaceAdvertisement("")
	e.sync()
	e.clock.Add(3 * time.Minute)
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Fatalf("entries after the grace: %v", e.table.prefixes)
	}
	if ent, _ := e.shardEntry("r1"); ent.Applied || ent.Reason != ReasonSourceCheck {
		t.Errorf("entry after the grace = %+v", ent)
	}
}

func TestExplicitNotEligibleIsRefusedAtOnceDespiteEntries(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	e.replaceAdvertisement(eligFalse)
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Fatalf("entries stayed for a workload the check cannot cover: %v", e.table.prefixes)
	}
	if ent, _ := e.shardEntry("r1"); ent.Applied || ent.Reason != ReasonSourceCheck {
		t.Errorf("entry = %+v", ent)
	}
}

func editPrefixes(t *testing.T, e *env, name string, prefixes ...string) {
	t.Helper()
	r := e.rule(name)
	r.Spec.IPv4Prefixes = nil
	for _, p := range prefixes {
		r.Spec.IPv4Prefixes = append(r.Spec.IPv4Prefixes, bgpv1alpha1.EgressExitIPv4CIDR(p))
	}
	r.Generation++
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

// The table stamps a released prefix's drain deadline while Put runs, so the
// loop's deadline is read after Put returns and the first wake-up reaps it.
func TestDrainDeadlineIsReadAfterPutReturns(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	e.table.skew = 20 * time.Millisecond
	editPrefixes(t, e, "r1", testPrefix)
	res := e.sync()
	if len(e.table.draining()) != 1 {
		t.Fatalf("draining = %v", e.table.draining())
	}
	if res.Next.IsZero() {
		t.Fatal("no wake-up for the drain deadline")
	}
	e.clock.Add(res.Next.Sub(e.clock.Now()))
	e.sync()
	if len(e.table.draining()) != 0 {
		t.Errorf("the first wake-up at the deadline did not reap: %v", e.table.draining())
	}
}

// A reap that finds nothing, because the table's deadline is later, is tried
// again shortly and not left for the next event.
func TestReapThatFindsNothingIsRearmed(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	editPrefixes(t, e, "r1", testPrefix)
	res := e.sync()
	e.clock.Add(res.Next.Sub(e.clock.Now()))
	e.table.reapSkip = 1
	res = e.sync()
	if len(e.table.draining()) != 1 {
		t.Fatalf("setup: the skipped reap reaped %v", e.table.draining())
	}
	if res.Next.IsZero() || res.Next.Sub(e.clock.Now()) > 2*reapRetryAfter {
		t.Fatalf("the reap was not re-armed: next=%v now=%v", res.Next, e.clock.Now())
	}
	e.clock.Add(res.Next.Sub(e.clock.Now()))
	res = e.sync()
	if len(e.table.draining()) != 0 {
		t.Errorf("the retry did not reap: %v", e.table.draining())
	}
	if !res.Next.IsZero() {
		t.Errorf("a wake-up is still pending: %v", res.Next)
	}
}

// Every status write is a server-side apply of this shard's entry only, under
// a manager named for the shard, so two shards never conflict.
func TestStatusIsAppliedPerShardWithOnlyItsOwnEntry(t *testing.T) {
	objs := append(baseObjs(eligTrue, newRule("r1", 0)), newShardObj("shard-b", "a"))
	e := newEnv(t, objs...)
	e.sync()
	ctlB := New(Options{Client: e.c, Table: newFakeTable(e.clock), Recorder: e.rec, Drain: time.Minute,
		Grace: time.Minute, Now: e.clock.Now, Shards: &fakeShards{shard: shardFor("shard-b", "a"), ok: true}})
	if _, err := ctlB.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	owners := map[string]bool{}
	for _, call := range e.applies.calls {
		owners[call.owner] = true
		if !call.force {
			t.Errorf("apply by %s does not force ownership of the shared conditions", call.owner)
		}
		shards, _ := call.status["shards"].([]any)
		if len(shards) > 1 {
			t.Errorf("apply by %s carries %d shard entries", call.owner, len(shards))
		}
		for _, s := range shards {
			name := s.(map[string]any)["name"]
			if want := strings.TrimPrefix(call.owner, "galactic-nat-exit-"); name != want {
				t.Errorf("apply by %s carries the entry of %v", call.owner, name)
			}
		}
	}
	if !owners["galactic-nat-exit-shard-a"] || !owners["galactic-nat-exit-shard-b"] || len(owners) != 2 {
		t.Errorf("field managers = %v", owners)
	}
	if got := len(e.rule("r1").Status.Shards); got != 2 {
		t.Errorf("status shards = %d, want both", got)
	}

	// A shard that stops selecting the rule removes only its own entry.
	var sh bgpv1alpha1.EgressShard
	key := client.ObjectKey{Namespace: testSysNS, Name: "shard-b"}
	if err := e.c.Get(context.Background(), key, &sh); err != nil {
		t.Fatal(err)
	}
	sh.Labels = map[string]string{poolLabel: "z"}
	if err := e.c.Update(context.Background(), &sh); err != nil {
		t.Fatal(err)
	}
	ctlB.opt.Shards = &fakeShards{shard: shardFor("shard-b", "z"), ok: true}
	if _, err := ctlB.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := e.rule("r1").Status.Shards
	if len(got) != 1 || got[0].Name != shardA {
		t.Errorf("status shards after shard-b left = %+v", got)
	}
}

// Any live shard removes the entries of shards that no longer exist, and
// leaves the entries of shards that do.
func TestEntriesOfShardsThatNoLongerExistArePruned(t *testing.T) {
	objs := append(baseObjs(eligTrue, newRule("r1", 0)), newShardObj("shard-b", "b"))
	e := newEnv(t, objs...)
	r := e.rule("r1")
	r.Status.Shards = []bgpv1alpha1.EgressExitRuleShardStatus{
		{Name: "shard-b", Applied: true, ObservedGeneration: 1, Reason: ReasonApplied},
		{Name: "shard-gone", Applied: true, ObservedGeneration: 1, Reason: ReasonApplied},
		{Name: "shard-zz", Applied: false, Reason: ReasonConflicting},
	}
	if err := e.c.Status().Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	shards := e.rule("r1").Status.Shards
	names := make([]string, 0, len(shards))
	for _, s := range shards {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	if fmt.Sprint(names) != "[shard-a shard-b]" {
		t.Errorf("status shards = %v, want [shard-a shard-b]", names)
	}
}

// An older rule edited to take an address a newer rule holds applies in the
// same pass: the newer rule's removal runs before the older rule's write.
func TestDropsRunBeforePutsSoAnEditedOlderRuleTakesAddressesInOnePass(t *testing.T) {
	older := newRule("older", 0, withV4(testPrefix))
	newer := newRule("newer", time.Minute, withV4(otherPrefix))
	e := newEnv(t, baseObjs(eligTrue, older, newer)...)
	e.sync()
	editPrefixes(t, e, "older", testPrefix, otherPrefix)
	e.sync()
	if ent, _ := e.shardEntry("older"); !ent.Applied || ent.Reason != ReasonApplied {
		t.Fatalf("older = %+v", ent)
	}
	if live := e.table.live(); len(live) != 2 {
		t.Errorf("live = %v", live)
	}
	if ent, _ := e.shardEntry("newer"); ent.Applied || ent.Reason != ReasonConflicting {
		t.Errorf("newer = %+v", ent)
	}
}

// When two rules were created in the same instant, the namespace and name
// decide which wins, the same on every shard.
func TestCreationTimeTieBreaksOnNamespaceAndName(t *testing.T) {
	for _, tc := range []struct {
		name          string
		a, b          [2]string
		winner, loser string
	}{
		{"name", [2]string{testNS, "b"}, [2]string{testNS, "a"}, "projects/a", "projects/b"},
		{"namespace", [2]string{testNS, "a"}, [2]string{"aaa", "z"}, "aaa/z", "projects/a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ra := newRule(tc.a[1], 0, withV4(testPrefix))
			ra.Namespace = tc.a[0]
			rb := newRule(tc.b[1], 0, withV4(testPrefix))
			rb.Namespace = tc.b[0]
			e := newEnv(t, baseObjs(eligTrue, ra, rb)...)
			e.sync()
			entry := func(id string) bgpv1alpha1.EgressExitRuleShardStatus {
				ns, name, _ := strings.Cut(id, "/")
				var r bgpv1alpha1.EgressExitRule
				if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &r); err != nil {
					t.Fatal(err)
				}
				for _, s := range r.Status.Shards {
					if s.Name == shardA {
						return s
					}
				}
				return bgpv1alpha1.EgressExitRuleShardStatus{}
			}
			if w := entry(tc.winner); !w.Applied {
				t.Errorf("%s = %+v, want applied", tc.winner, w)
			}
			if l := entry(tc.loser); l.Applied || l.Reason != ReasonConflicting {
				t.Errorf("%s = %+v, want conflicting", tc.loser, l)
			}
		})
	}
}

// A restart over maps that hold a rule's live, suspended and draining entries
// adopts them under the rule's identifier and keeps the draining one draining.
func TestAdoptionKeepsDrainingAndSuspendedHeldEntries(t *testing.T) {
	r := newRule("r1", 0, withV4(testPrefix))
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{"192.0.2.128/25"}
	e := newEnv(t, baseObjs(eligTrue, r)...)
	e.table.prefixes[netip.MustParsePrefix(testPrefix)] = fakePrefix{id: 42}
	e.table.prefixes[netip.MustParsePrefix("192.0.2.128/25")] = fakePrefix{id: 42, suspended: true}
	e.table.prefixes[netip.MustParsePrefix(otherPrefix)] = fakePrefix{
		id: 42, draining: true, deadline: e.clock.Now().Add(time.Minute)}
	e.table.prefixes[netip.MustParsePrefix("203.0.113.0/24")] = fakePrefix{
		id: 44, draining: true, deadline: e.clock.Now().Add(time.Minute)}
	e.sync()
	if len(e.table.removed) != 1 || e.table.removed[0] != 44 {
		t.Fatalf("removed = %v, want only the orphan 44", e.table.removed)
	}
	if _, ok := e.table.rules[42]; !ok || len(e.table.rules) != 1 {
		t.Fatalf("rules = %v, want the held rule 42 adopted", e.table.rules)
	}
	if !e.table.live()[testPrefix] || !e.table.suspended()["192.0.2.128/25"] || !e.table.draining()[otherPrefix] {
		t.Errorf("live=%v suspended=%v draining=%v", e.table.live(), e.table.suspended(), e.table.draining())
	}
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.SuspendedEntries != 1 {
		t.Errorf("entry = %+v", ent)
	}
}

// A Put the table refuses for an adopted rule keeps the rule's identifier, so
// no other rule is given it, and the held entries stay until the rule applies.
func TestPutRefusedMidAdoptionKeepsTheIdentifier(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0), newRule("r2", time.Minute, withV4(otherPrefix)))...)
	e.table.prefixes[netip.MustParsePrefix(testPrefix)] = fakePrefix{id: 42}
	e.table.failPut = fmt.Errorf("natmap: prefix covers the node: %w", natmap.ErrExitReserved)
	res, err := e.ctl.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Retry {
		t.Errorf("a refused Put did not ask for a retry")
	}
	if ent, _ := e.shardEntry("r1"); ent.Applied || ent.Reason != ReasonCoversNodeAddress {
		t.Errorf("r1 = %+v", ent)
	}
	if !e.table.live()[testPrefix] {
		t.Errorf("the held entries went while the rule was refused: %v", e.table.prefixes)
	}
	e.table.failPut = nil
	e.sync()
	ids := map[uint32]bool{}
	for id := range e.table.rules {
		ids[id] = true
	}
	if len(ids) != 2 || !ids[42] {
		t.Errorf("rule identifiers = %v, want 42 kept and a second one", ids)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Errorf("r1 after the retry = %+v", ent)
	}
}

// One warning event per rule and refusal reason, not one per retry.
func TestEachTableRefusalReasonIsEventedOnce(t *testing.T) {
	for _, tc := range []struct {
		reason string
		err    error
	}{
		{ReasonBudgetExceeded, natmap.ErrExitBudgetSum},
		{ReasonAddressInUse, natmap.ErrExitConflict},
		{ReasonWriteFailed, errors.New("map is full")},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
			e.table.failPut = tc.err
			for range 3 {
				e.sync()
			}
			var n int
			for _, ev := range e.events() {
				if strings.Contains(ev, "Warning "+tc.reason) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%d warning events for %s, want 1", n, tc.reason)
			}
		})
	}
}

// A pass that keeps failing is retried on the backoff, and cancelling Run
// stops the retries.
func TestFailedPassesAreRetriedUntilRunStops(t *testing.T) {
	oldD, oldR, oldM := Debounce, RetryInitial, RetryMax
	Debounce, RetryInitial, RetryMax = time.Millisecond, 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { Debounce, RetryInitial, RetryMax = oldD, oldR, oldM })
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.table.failPut = errors.New("map is full")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.ctl.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for e.table.putCalls() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if e.table.putCalls() < 3 {
		t.Fatal("the failed pass was not retried")
	}
	cancel()
	<-done
}
