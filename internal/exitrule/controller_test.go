// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
)

const block1 = "fd00:aa:1::/96"

func baseObjs(eligible string, rules ...client.Object) []client.Object {
	return append([]client.Object{
		newAttachment(testAtt, testVPC), newAdv(block1, eligible), newRouter(),
	}, rules...)
}

func condOf(t *testing.T, r *bgpv1alpha1.EgressExitRule, typ string) metav1.Condition {
	t.Helper()
	c := meta.FindStatusCondition(r.Status.Conditions, typ)
	if c == nil {
		t.Fatalf("condition %s is missing: %+v", typ, r.Status.Conditions)
	}
	return *c
}

func TestCreateProgramsEntriesAndReportsApplied(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix)))...)
	res := e.sync()
	if !res.Synced || res.Retry {
		t.Fatalf("result = %+v", res)
	}
	if got := e.table.live(); len(got) != 1 || !got[testPrefix] {
		t.Fatalf("live prefixes = %v", got)
	}
	// One entry per block for the shard's tenant argument and one for the VPC's,
	// both with the same encap source.
	var rule Rule
	for _, r := range e.table.rules {
		rule = r
	}
	if len(rule.Blocks) != 2 || rule.Blocks[0].EncapSrc != rule.Blocks[1].EncapSrc ||
		rule.Blocks[0].TenantArg != shardArg || rule.Blocks[1].TenantArg != uint16(vpcArgument) ||
		rule.Blocks[0].Block != netip.MustParsePrefix(block1) {
		t.Fatalf("blocks = %+v", rule.Blocks)
	}
	ent, ok := e.shardEntry("r1")
	if !ok || !ent.Applied || ent.ObservedGeneration != 1 || ent.IPv4Entries != 1 || ent.Reason != ReasonApplied {
		t.Fatalf("shard entry = %+v, %v", ent, ok)
	}
	r := e.rule("r1")
	if c := condOf(t, r, bgpv1alpha1.EgressExitRuleConditionApplied); c.Status != metav1.ConditionTrue {
		t.Errorf("Applied = %+v", c)
	}
	if r.Status.Resolved == nil || r.Status.Resolved.Block != block1 || r.Status.Resolved.VPC != testVPCID {
		t.Errorf("resolved = %+v", r.Status.Resolved)
	}
	if c := condOf(t, r, bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced); c.Status != metav1.ConditionTrue {
		t.Errorf("SourceCheckEnforced = %+v", c)
	}
	// A second pass with nothing changed writes nothing to the table.
	puts := e.table.puts
	e.sync()
	if e.table.puts != puts {
		t.Errorf("an unchanged rule was written again")
	}
}

func TestWorkloadReplacementRebindsWithoutAGap(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	before := len(e.table.live())

	// The attachment is deleted and recreated under the same name with a new block.
	ctx := context.Background()
	if err := e.c.Delete(ctx, newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(30 * time.Second)
	res := e.sync()
	if e.table.removes != 0 || len(e.table.live()) != before {
		t.Fatalf("entries were removed while the attachment was missing: removes=%d live=%v", e.table.removes, e.table.live())
	}
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonRebindGrace || !strings.Contains(ent.Message, "keeping the previous entries") {
		t.Fatalf("entry during grace = %+v", ent)
	}
	wr := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionWorkloadResolved)
	if wr.Reason != bgpv1alpha1.EgressExitRuleReasonAttachmentNotFound {
		t.Errorf("WorkloadResolved = %+v", wr)
	}
	if res.Next.IsZero() {
		t.Errorf("no wake-up was asked for at the grace deadline")
	}

	if err := e.c.Create(ctx, newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}
	var adv bgpv1alpha1.BGPAdvertisement
	key := client.ObjectKeyFromObject(newAdv(block1, eligTrue))
	if err := e.c.Get(ctx, key, &adv); err != nil {
		t.Fatal(err)
	}
	adv.Spec.Prefixes = []bgpv1alpha1.Prefix{"fd00:bb:2::/96"}
	if err := e.c.Update(ctx, &adv); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if e.table.removes != 0 {
		t.Errorf("the rebind removed the rule")
	}
	for _, r := range e.table.rules {
		if r.Blocks[0].Block != netip.MustParsePrefix("fd00:bb:2::/96") {
			t.Errorf("the rule still holds the old block: %+v", r.Blocks)
		}
		if len(r.Prefixes) != 1 || r.Prefixes[0] != netip.MustParsePrefix(testPrefix) {
			t.Errorf("exit addresses changed: %v", r.Prefixes)
		}
	}
	if got := e.table.live(); len(got) != 1 || !got[testPrefix] {
		t.Errorf("live = %v", got)
	}
	ent, _ = e.shardEntry("r1")
	if ent.Reason != ReasonApplied {
		t.Errorf("entry after rebind = %+v", ent)
	}
}

func TestGraceExpiresAndEntriesGo(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	if err := e.c.Delete(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}
	e.sync()
	e.clock.Add(3 * time.Minute)
	e.sync()
	if len(e.table.prefixes) != 0 || e.table.removes != 1 {
		t.Fatalf("entries after the grace: %v removes=%d", e.table.prefixes, e.table.removes)
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonUnresolved {
		t.Errorf("entry = %+v", ent)
	}
}

func TestEditingPrefixReplacesWithoutGapAndRemovalDrainsThenDeletes(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()

	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix, thirdPrefix}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if live := e.table.live(); !live[testPrefix] || !live[thirdPrefix] || len(live) != 2 {
		t.Fatalf("live = %v", live)
	}
	if d := e.table.draining(); !d[otherPrefix] {
		t.Fatalf("removed prefix is not draining: %v", d)
	}
	evs := strings.Join(e.events(), "\n")
	for _, want := range []string{
		"ExitAddressApplied tenant=tenant-a rule=projects/r1 prefixes=203.0.113.0/24",
		"ExitAddressDraining tenant=tenant-a rule=projects/r1 prefixes=198.51.100.0/24",
	} {
		if !strings.Contains(evs, want) {
			t.Errorf("missing event %q in\n%s", want, evs)
		}
	}

	// Still draining before the deadline, gone after it.
	e.clock.Add(4 * time.Minute)
	e.sync()
	if !e.table.draining()[otherPrefix] {
		t.Fatalf("the drain ended early")
	}
	e.clock.Add(2 * time.Minute)
	res := e.sync()
	if _, ok := e.table.prefixes[netip.MustParsePrefix(otherPrefix)]; ok {
		t.Fatalf("the drained prefix was not deleted at the deadline")
	}
	if !res.Next.IsZero() {
		t.Errorf("a deadline is still pending: %v", res.Next)
	}
}

func TestSuspendingAPrefixCutsItOffAtOnce(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	r := e.rule("r1")
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{otherPrefix}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if !e.table.suspended()[otherPrefix] || len(e.table.draining()) != 0 {
		t.Fatalf("suspended=%v draining=%v; want the prefix flagged with no drain", e.table.suspended(), e.table.draining())
	}
	if live := e.table.live(); !live[testPrefix] || len(live) != 1 {
		t.Errorf("the rest of the allow-list stopped working: %v", live)
	}
	ent, _ := e.shardEntry("r1")
	if ent.SuspendedEntries != 1 || !ent.Applied || ent.ObservedGeneration != 2 {
		t.Errorf("entry = %+v", ent)
	}
	if evs := strings.Join(e.events(), "\n"); !strings.Contains(evs,
		"ExitAddressSuspended tenant=tenant-a rule=projects/r1 prefixes=198.51.100.0/24") {
		t.Errorf("no suspension event in\n%s", evs)
	}
}

func TestSuspendingAHostInsideASubnetWritesANestedFlaggedEntry(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix)))...)
	e.sync()
	r := e.rule("r1")
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{"192.0.2.5/32"}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if live := e.table.live(); len(live) != 1 || !live[testPrefix] {
		t.Fatalf("the covering subnet is not live: %v", live)
	}
	if s := e.table.suspended(); len(s) != 1 || !s["192.0.2.5/32"] {
		t.Fatalf("suspended = %v", s)
	}
	for _, rule := range e.table.rules {
		if len(rule.Suspended) != 1 || len(rule.Prefixes) != 1 {
			t.Errorf("rule = %+v", rule)
		}
	}
}

func TestSuspendingEveryPrefixKeepsTheRuleAppliedAndFlagged(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	r := e.rule("r1")
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{testPrefix}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if s := e.table.suspended(); len(s) != 1 || !s[testPrefix] || len(e.table.live()) != 0 || e.table.removes != 0 {
		t.Fatalf("suspended=%v live=%v removes=%d", e.table.suspended(), e.table.live(), e.table.removes)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.Reason != ReasonApplied {
		t.Errorf("entry = %+v", ent)
	}
	// Lifting the suspension makes the prefix live again.
	r = e.rule("r1")
	r.Spec.SuspendedPrefixes = nil
	r.Generation = 3
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if live := e.table.live(); len(live) != 1 || !live[testPrefix] {
		t.Fatalf("live after lifting = %v", live)
	}
}

func TestSourceCheckMustBeEnforced(t *testing.T) {
	for _, tc := range []struct{ name, eligible, want string }{
		{"ineligible", eligFalse, "self_managed_addresses"},
		{"not examined", "", "not been examined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, baseObjs(tc.eligible, newRule("r1", 0))...)
			e.sync()
			if len(e.table.prefixes) != 0 {
				t.Fatalf("a rule whose workload is not checked was programmed: %v", e.table.prefixes)
			}
			ent, _ := e.shardEntry("r1")
			if ent.Applied || ent.Reason != ReasonSourceCheck || !strings.Contains(ent.Message, tc.want) {
				t.Errorf("entry = %+v", ent)
			}
			sc := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced)
			if sc.Status != metav1.ConditionFalse {
				t.Errorf("SourceCheckEnforced = %+v", sc)
			}
			// Once the attachment reports itself eligible the rule applies.
			var adv bgpv1alpha1.BGPAdvertisement
			key := client.ObjectKeyFromObject(newAdv(block1, eligTrue))
			if err := e.c.Get(context.Background(), key, &adv); err != nil {
				t.Fatal(err)
			}
			adv.Annotations = map[string]string{
				crdnames.AnnotationSourceCheckEligible: crdnames.AnnotationSourceCheckEnforcedValue,
			}
			if err := e.c.Update(context.Background(), &adv); err != nil {
				t.Fatal(err)
			}
			e.sync()
			if ent, _ := e.shardEntry("r1"); !ent.Applied {
				t.Errorf("entry after eligibility = %+v", ent)
			}
		})
	}
}

func TestAttachmentOutsideItsVPCIsNotApplied(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withWorkload("other-vpc", testAtt)))...)
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Fatalf("programmed: %v", e.table.prefixes)
	}
	r := e.rule("r1")
	if c := condOf(t, r, bgpv1alpha1.EgressExitRuleConditionAttachmentInVPC); c.Status != metav1.ConditionFalse ||
		c.Reason != bgpv1alpha1.EgressExitRuleReasonOutsideVPC {
		t.Errorf("AttachmentInVPC = %+v", c)
	}
	if ent, _ := e.shardEntry("r1"); ent.Applied || ent.Reason != ReasonOutsideVPC {
		t.Errorf("entry = %+v", ent)
	}
}

func TestOverlappingRulesOlderWinsAcrossVPCs(t *testing.T) {
	older := newRule("older", 0, withV4(testPrefix))
	newer := newRule("newer", time.Minute, withV4("192.0.2.128/25"), withWorkload("vpc-b", "nic-2"))
	att2 := newAttachment("nic-2", "vpc-b")
	att2.Status.VPCAttachment = "9attid"
	adv2 := newAdv("fd00:cc:3::/96", eligTrue)
	adv2.Name = strings.Replace(adv2.Name, adv2.Name, advName("9attid"), 1)
	e := newEnv(t, append(baseObjs(eligTrue, older, newer), att2, adv2)...)
	e.sync()
	if live := e.table.live(); len(live) != 1 || !live[testPrefix] {
		t.Fatalf("live = %v", live)
	}
	if ent, _ := e.shardEntry("older"); !ent.Applied {
		t.Errorf("older = %+v", ent)
	}
	ent, _ := e.shardEntry("newer")
	if ent.Applied || ent.Reason != ReasonConflicting {
		t.Errorf("newer = %+v", ent)
	}
	if c := condOf(t, e.rule("newer"), bgpv1alpha1.EgressExitRuleConditionConflicting); c.Status != metav1.ConditionTrue {
		t.Errorf("Conflicting = %+v", c)
	}
	if c := condOf(t, e.rule("older"), bgpv1alpha1.EgressExitRuleConditionConflicting); c.Status != metav1.ConditionFalse {
		t.Errorf("older Conflicting = %+v", c)
	}
	// Deleting the older rule lets the newer one program.
	if err := e.c.Delete(context.Background(), e.rule("older")); err != nil {
		t.Fatal(err)
	}
	e.sync()
	ent2, _ := e.shardEntry("newer")
	t.Logf("newer entry: %+v", ent2)
	if live := e.table.live(); len(live) != 1 || !live["192.0.2.128/25"] {
		t.Fatalf("live after the older rule went = %v", live)
	}
}

func TestOverlappingIPv6ListsConflict(t *testing.T) {
	a := newRule("a", 0, withV4(testPrefix), withV6("2001:db8:1::/64"))
	b := newRule("b", time.Minute, withV4(otherPrefix), withV6("2001:db8:1::/112"))
	got := findConflicts([]*bgpv1alpha1.EgressExitRule{a, b})
	if len(got) != 1 || got[keyOf(b)] == "" {
		t.Fatalf("conflicts = %v", got)
	}
}

func TestTwoSelectedShardsEndWithIdenticalEntries(t *testing.T) {
	objs := append(baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, "198.51.100.0/25"))),
		newShardObj("shard-b", "a"), newShardObj("shard-c", "c"))
	e := newEnv(t, objs...)
	e.sync()

	tableB := newFakeTable(e.clock)
	ctlB := New(Options{Client: e.c, Table: tableB, Shards: &fakeShards{shard: shardFor("shard-b", "a"), ok: true},
		Recorder: e.rec, Drain: time.Minute, Grace: time.Minute, Now: e.clock.Now})
	tableC := newFakeTable(e.clock)
	ctlC := New(Options{Client: e.c, Table: tableC, Shards: &fakeShards{shard: shardFor("shard-c", "c"), ok: true},
		Recorder: e.rec, Drain: time.Minute, Grace: time.Minute, Now: e.clock.Now})
	for _, c := range []*Controller{ctlB, ctlC} {
		if _, err := c.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	liveA, liveB := e.table.live(), tableB.live()
	if len(liveA) != 2 || len(liveB) != 2 {
		t.Fatalf("a=%v b=%v", liveA, liveB)
	}
	for p := range liveA {
		if !liveB[p] {
			t.Errorf("shard-b lacks %s", p)
		}
	}
	var ra, rb Rule
	for _, r := range e.table.rules {
		ra = r
	}
	for _, r := range tableB.rules {
		rb = r
	}
	if len(ra.Blocks) != len(rb.Blocks) || ra.Blocks[0] != rb.Blocks[0] || ra.Blocks[1] != rb.Blocks[1] {
		t.Errorf("blocks differ: %+v vs %+v", ra.Blocks, rb.Blocks)
	}
	if len(tableC.prefixes) != 0 || len(tableC.rules) != 0 {
		t.Errorf("the shard that is not selected holds entries: %v", tableC.prefixes)
	}
	r := e.rule("r1")
	if len(r.Status.Shards) != 2 {
		t.Fatalf("status shards = %+v", r.Status.Shards)
	}
	if c := condOf(t, r, bgpv1alpha1.EgressExitRuleConditionApplied); c.Status != metav1.ConditionTrue {
		t.Errorf("Applied = %+v", c)
	}
}

func TestRulesSyncedIsFalseUntilTheFirstPassAndReadyIsUntouched(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	// The shard has no programmed identity yet.
	e.src.shard.Programmed = false
	var sh bgpv1alpha1.EgressShard
	key := client.ObjectKey{Namespace: testSysNS, Name: shardA}
	if err := e.c.Get(context.Background(), key, &sh); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&sh.Status.Conditions,
		metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "DatapathAttached"})
	if err := e.c.Status().Update(context.Background(), &sh); err != nil {
		t.Fatal(err)
	}
	if res := e.sync(); res.Synced {
		t.Fatalf("synced before the shard is programmed")
	}
	if err := e.c.Get(context.Background(), key, &sh); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(sh.Status.Conditions, bgpv1alpha1.ConditionTypeRulesSynced)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != bgpv1alpha1.RulesSyncedReasonSyncing {
		t.Fatalf("RulesSynced before the first sync = %+v", c)
	}
	if ready := meta.FindStatusCondition(sh.Status.Conditions, "Ready"); ready == nil ||
		ready.Status != metav1.ConditionTrue {
		t.Fatalf("Ready was changed: %+v", ready)
	}

	e.src.shard.Programmed = true
	if res := e.sync(); !res.Synced {
		t.Fatalf("not synced")
	}
	if err := e.c.Get(context.Background(), key, &sh); err != nil {
		t.Fatal(err)
	}
	c = meta.FindStatusCondition(sh.Status.Conditions, bgpv1alpha1.ConditionTypeRulesSynced)
	if c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("RulesSynced after the first sync = %+v", c)
	}
	if ready := meta.FindStatusCondition(sh.Status.Conditions, "Ready"); ready == nil ||
		ready.Status != metav1.ConditionTrue {
		t.Fatalf("Ready was changed: %+v", ready)
	}
}

func TestFailedWriteReportsNotAppliedAndRetries(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.table.failPut = errors.New("map is full")
	res := e.sync()
	if !res.Retry {
		t.Fatalf("a failed write did not ask for a retry: %+v", res)
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonWriteFailed || !strings.Contains(ent.Message, "map is full") {
		t.Fatalf("entry = %+v", ent)
	}
	if c := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionApplied); c.Status != metav1.ConditionFalse {
		t.Errorf("Applied = %+v", c)
	}
	e.table.failPut = nil
	res = e.sync()
	if res.Retry {
		t.Fatalf("still retrying: %+v", res)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Errorf("entry after the retry = %+v", ent)
	}
}

func TestBudgetRefusalIsReported(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.table.failPut = natmap.ErrExitBudgetSum
	e.sync()
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonBudgetExceeded {
		t.Fatalf("entry = %+v", ent)
	}
}

func TestShardThatCannotServeAFamilyRefusesTheRule(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix), withV6("2001:db8:1::/64")))...)
	e.src.shard.ServesIPv6 = false
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Fatalf("programmed: %v", e.table.prefixes)
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonFamilyNotServed || !strings.Contains(ent.Message, "IPv6") {
		t.Fatalf("entry = %+v", ent)
	}
	c := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionPlacementPinned)
	if c.Status != metav1.ConditionFalse || strings.Contains(c.Message, "shard-b") {
		t.Errorf("PlacementPinned = %+v", c)
	}
	// A rule that uses only the served family is unaffected.
	e2 := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e2.src.shard.ServesIPv6 = false
	e2.sync()
	if len(e2.table.live()) != 1 {
		t.Errorf("an IPv4 rule was refused on a shard that serves IPv4")
	}
}

func TestDeletedRuleIsRemovedAndNotSelectedShardDrops(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	// The rule stops selecting this shard.
	r := e.rule("r1")
	r.Spec.ShardSelector = metav1.LabelSelector{MatchLabels: map[string]string{poolLabel: "z"}}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Fatalf("entries remain: %v", e.table.prefixes)
	}
	if _, ok := e.shardEntry("r1"); ok {
		t.Errorf("the shard still reports on a rule it does not select")
	}
	// Select it again, then delete the rule.
	r = e.rule("r1")
	r.Spec.ShardSelector = metav1.LabelSelector{MatchLabels: map[string]string{poolLabel: "a"}}
	r.Generation = 3
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.table.live()) != 1 {
		t.Fatalf("not reprogrammed")
	}
	if err := e.c.Delete(context.Background(), e.rule("r1")); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.table.prefixes) != 0 || len(e.table.rules) != 0 {
		t.Fatalf("a deleted rule left entries: %v", e.table.prefixes)
	}
}

func TestRestartAdoptsHeldRulesAndRemovesOrphans(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.table.prefixes[netip.MustParsePrefix(testPrefix)] = fakePrefix{id: 42}
	e.table.prefixes[netip.MustParsePrefix(thirdPrefix)] = fakePrefix{id: 43}
	e.sync()
	if e.table.removed == nil || len(e.table.removed) != 1 || e.table.removed[0] != 43 {
		t.Fatalf("orphan removal = %v", e.table.removed)
	}
	if _, ok := e.table.rules[42]; !ok {
		t.Fatalf("the held rule was not adopted under its identifier: %v", e.table.rules)
	}
	if e.table.removes != 1 {
		t.Errorf("the adopted rule was removed")
	}
}

func TestEventsCarryTenantRuleAndPrefix(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix)))...)
	e.sync()
	evs := e.events()
	if len(evs) != 1 || evs[0] != "Normal ExitAddressApplied tenant=tenant-a rule=projects/r1 prefixes=192.0.2.0/24" {
		t.Fatalf("events = %q", evs)
	}
	if err := e.c.Delete(context.Background(), e.rule("r1")); err != nil {
		t.Fatal(err)
	}
	e.sync()
	evs = e.events()
	const removed = "ExitAddressRemoved tenant=tenant-a rule=projects/r1 prefixes=192.0.2.0/24"
	if len(evs) != 1 || !strings.Contains(evs[0], removed) {
		t.Fatalf("removal events = %q", evs)
	}
}

func TestRunProgramsOnKickAndStops(t *testing.T) {
	oldD := Debounce
	Debounce = time.Millisecond
	t.Cleanup(func() { Debounce = oldD })
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.ctl.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if ent, ok := e.shardEntry("r1"); ok && ent.Applied {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run never applied the rule")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

// A prefix that covers an address of the node is refused by the table. The rule
// is reported as not applied with its own reason, a warning is evented once and
// not on every retry, and the rule applies once the prefix no longer covers it.
func TestPrefixCoveringANodeAddressIsRefusedAndEventedOnce(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.table.failPut = fmt.Errorf("natmap: exit rule 1: prefix %s contains the shard's own address: %w",
		testPrefix, natmap.ErrExitReserved)
	e.sync()
	e.sync()
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonCoversNodeAddress {
		t.Fatalf("entry = %+v, want not applied with %s", ent, ReasonCoversNodeAddress)
	}
	if len(e.table.live()) != 0 {
		t.Errorf("a refused rule wrote entries: %v", e.table.prefixes)
	}
	var warnings int
	evs := e.events()
	for _, ev := range evs {
		if strings.Contains(ev, "Warning "+ReasonCoversNodeAddress) {
			warnings++
		}
	}
	if warnings != 1 {
		t.Errorf("%d warning events, want 1: %v", warnings, evs)
	}

	e.table.failPut = nil
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.Reason != ReasonApplied {
		t.Errorf("after the table accepts the rule: entry = %+v", ent)
	}
}

// A shard whose node routes a class the shard does not translate holds the
// rule's entries but cannot take the workload, so the rule must not read as
// pinned.
func TestShardWithAClassGapReportsPlacementNotPinned(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.src.shard.ClassGap = "the node routes NAT64 prefix 2001:db8:a:4000::/96, which the shard does not translate"
	e.sync()
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonPlacementGap || !strings.Contains(ent.Message, "2001:db8:a:4000::/96") {
		t.Fatalf("entry = %+v, want applied with reason %s naming the prefix", ent, ReasonPlacementGap)
	}
	c := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionPlacementPinned)
	if c.Status != metav1.ConditionFalse || c.Reason != ReasonPlacementGap {
		t.Fatalf("PlacementPinned = %+v, want False with reason %s", c, ReasonPlacementGap)
	}

	// The same rule on a shard without the gap reads pinned.
	e2 := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e2.sync()
	if c := condOf(t, e2.rule("r1"), bgpv1alpha1.EgressExitRuleConditionPlacementPinned); c.Status != metav1.ConditionTrue {
		t.Fatalf("PlacementPinned without a gap = %+v, want True", c)
	}
}
