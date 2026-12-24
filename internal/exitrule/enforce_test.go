// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
)

const peerAttID = "9attid"

// peerObjs is a second attachment of the same VPC on the same node, with an
// advertisement in the given state.
func peerObjs(eligible string) []client.Object {
	att := newAttachment("nic-2", testVPC)
	att.Status.VPCAttachment = peerAttID
	adv := newAdv("fd00:aa:2::/96", eligible)
	adv.Name = advName(peerAttID)
	return []client.Object{att, adv}
}

func warnings(evs []string, reason string) int {
	var n int
	for _, ev := range evs {
		if strings.Contains(ev, "Warning "+reason) {
			n++
		}
	}
	return n
}

// Eligible says the check could cover the attachment. A rule needs the check
// enforced, so an eligible advertisement that is not marked enforced is refused
// at once, with no grace for entries the rule holds.
func TestEligibleButNotEnforcedIsRefusedAtOnce(t *testing.T) {
	e := newEnv(t, baseObjs(eligOnly, newRule("r1", 0))...)
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Fatalf("a rule whose workload is only eligible was programmed: %v", e.table.prefixes)
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonSourceCheck || !strings.Contains(ent.Message, "not enforced") {
		t.Fatalf("entry = %+v", ent)
	}
	sc := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced)
	if sc.Status != metav1.ConditionFalse {
		t.Errorf("SourceCheckEnforced = %+v", sc)
	}
	if n := warnings(e.events(), ReasonSourceCheck); n != 1 {
		t.Errorf("%d warning events for the refusal, want 1", n)
	}

	// Enforcement is published: the rule applies. It is withdrawn: the entries go
	// at once.
	e.replaceAdvertisement(eligTrue)
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Fatalf("entry once enforced = %+v", ent)
	}
	e.replaceAdvertisement(eligOnly)
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Errorf("entries stayed after the enforcement was withdrawn: %v", e.table.prefixes)
	}
}

// The exit block is keyed by the node and the VPC, so a rule is refused while
// any attachment of the VPC on the node is not enforced.
func TestRuleIsRefusedWhileAnAttachmentOfTheVPCOnTheNodeIsNotEnforced(t *testing.T) {
	for _, tc := range []struct {
		name  string
		peers []client.Object
		want  bool
	}{
		{"enforced peer", peerObjs(eligTrue), true},
		{"eligible-only peer", peerObjs(eligOnly), false},
		// A self-managed guest attached here has an advertisement, and is not
		// enforced.
		{"ineligible peer", peerObjs(eligFalse), false},
		{"unexamined peer", peerObjs(""), false},
		// An attachment with no advertisement on this node is not on the node
		// yet: pending, stopped, or placed elsewhere. It does not affect the rule.
		{"pending peer without an advertisement", peerObjs(eligOnly)[:1], true},
		{"peer with no status yet", func() []client.Object {
			o := peerObjs(eligOnly)[:1]
			o[0].(*cloudv1alpha1.VPCAttachment).Status = cloudv1alpha1.VPCAttachmentStatus{}
			return o
		}(), true},
		{"peer placed on another node", func() []client.Object {
			o := peerObjs(eligOnly)
			o[0].(*cloudv1alpha1.VPCAttachment).Status.Node = "node-2"
			o[1].(*bgpv1alpha1.BGPAdvertisement).Spec.RouterRef.Name = "router-2"
			return o
		}(), true},
		{"peer in another VPC", func() []client.Object {
			o := peerObjs(eligOnly)
			vrf := vpcArgument + 1
			o[1].(*bgpv1alpha1.BGPAdvertisement).Spec.VRFID = &vrf
			return o
		}(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, append(baseObjs(eligTrue, newRule("r1", 0)), tc.peers...)...)
			e.sync()
			ent, _ := e.shardEntry("r1")
			if ent.Applied != tc.want {
				t.Fatalf("entry = %+v, want applied=%v", ent, tc.want)
			}
			if tc.want {
				return
			}
			if ent.Reason != ReasonSourceCheck || !strings.Contains(ent.Message, advName(peerAttID)) {
				t.Errorf("entry = %+v, want %s naming the peer", ent, ReasonSourceCheck)
			}
			if len(e.table.prefixes) != 0 {
				t.Errorf("programmed with an unchecked peer: %v", e.table.prefixes)
			}
			if n := warnings(e.events(), ReasonSourceCheck); n != 1 {
				t.Errorf("%d warning events, want 1", n)
			}
		})
	}
}

func TestRuleAppliesOncePeersAreEnforcedAndStopsWhenOneIsNot(t *testing.T) {
	e := newEnv(t, append(baseObjs(eligTrue, newRule("r1", 0)), peerObjs(eligOnly)...)...)
	e.sync()
	if ent, _ := e.shardEntry("r1"); ent.Applied {
		t.Fatalf("applied with an unchecked peer: %+v", ent)
	}
	var adv bgpv1alpha1.BGPAdvertisement
	key := client.ObjectKey{Namespace: testSysNS, Name: advName(peerAttID)}
	if err := e.c.Get(context.Background(), key, &adv); err != nil {
		t.Fatal(err)
	}
	adv.Annotations[crdnames.AnnotationSourceCheckEligible] = crdnames.AnnotationSourceCheckEnforcedValue
	if err := e.c.Update(context.Background(), &adv); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Fatalf("entry once the peer is enforced = %+v", ent)
	}
	adv.Annotations[crdnames.AnnotationSourceCheckEligible] = crdnames.AnnotationSourceCheckEligibleValue
	if err := e.c.Update(context.Background(), &adv); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.table.prefixes) != 0 {
		t.Errorf("entries stayed after a peer lost its enforcement: %v", e.table.prefixes)
	}
}

// While the workload is not resolved, a spec change that tightens the held
// entries is applied: a removed prefix drains and a suspended one is flagged.
func TestSpecRemovalsAndSuspensionsApplyDuringTheRebindGrace(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	if err := e.c.Delete(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}
	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix, thirdPrefix}
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{"192.0.2.128/25"}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if !e.table.live()[testPrefix] || e.table.live()[thirdPrefix] {
		t.Errorf("live = %v: the kept prefix must stay and the new one wait for the workload", e.table.live())
	}
	if !e.table.draining()[otherPrefix] {
		t.Errorf("the removed prefix is not draining: %v", e.table.draining())
	}
	if !e.table.suspended()["192.0.2.128/25"] {
		t.Errorf("the suspended prefix is not flagged: %v", e.table.suspended())
	}
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonRebindGrace || ent.SuspendedEntries != 1 ||
		!strings.Contains(ent.Message, "removals and suspensions") {
		t.Errorf("entry = %+v", ent)
	}

	// The workload returns: the rule is written in full, including the new prefix.
	if err := e.c.Create(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if !e.table.live()[thirdPrefix] {
		t.Errorf("the new prefix was not written once the workload resolved: %v", e.table.live())
	}
	if ent, _ := e.shardEntry("r1"); ent.Reason != ReasonApplied || ent.ObservedGeneration != 2 {
		t.Errorf("entry after the rebind = %+v", ent)
	}
}

// A write the table refuses, for the budget or a node address, still lets a
// suspension of the same generation through, on the entries the table holds.
func TestRefusedUpdateStillAppliesASuspension(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	r := e.rule("r1")
	const added = thirdPrefix
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix, otherPrefix, added}
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{"198.51.100.128/25"}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.table.refusePrefix = netip.MustParsePrefix(added)
	res := e.sync()
	if !res.Retry {
		t.Error("a refused update did not ask for a retry")
	}
	if !e.table.suspended()["198.51.100.128/25"] {
		t.Fatalf("the suspension was held back by the refused update: %v", e.table.suspended())
	}
	if live := e.table.live(); !live[testPrefix] || !live[otherPrefix] || live[added] {
		t.Errorf("live = %v, want the previous entries kept and the refused one absent", live)
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonBudgetExceeded || ent.SuspendedEntries != 1 ||
		!strings.Contains(ent.Message, "removals and suspensions were applied") {
		t.Errorf("entry = %+v", ent)
	}

	// Once the table takes the update, the rule applies in full.
	e.table.refusePrefix = netip.Prefix{}
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.ObservedGeneration != 2 {
		t.Errorf("entry after the retry = %+v", ent)
	}
}

// client-go folds events of one object, reason and action into one series and
// keeps only the first note, so a change records all its prefixes in one event.
func TestOneEventListsEveryPrefixOfAChange(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix, thirdPrefix)))...)
	e.sync()
	var applied []string
	for _, ev := range e.events() {
		if strings.Contains(ev, EventAddressApplied) {
			applied = append(applied, ev)
		}
	}
	const want = "prefixes=192.0.2.0/24,198.51.100.0/24,203.0.113.0/24"
	if len(applied) != 1 || !strings.Contains(applied[0], want) {
		t.Fatalf("applied events = %q, want one carrying %s", applied, want)
	}

	// Twenty prefixes fit one note, so every one is listed.
	many := make([]string, 0, 20)
	for i := range 20 {
		many = append(many, fmt.Sprintf("10.0.%d.0/24", i))
	}
	e2 := newEnv(t, baseObjs(eligTrue, newRule("r2", 0, withV4(many...)))...)
	e2.sync()
	var got []string
	for _, ev := range e2.events() {
		if strings.Contains(ev, EventAddressApplied) {
			got = append(got, ev)
		}
	}
	if len(got) != 1 || strings.Count(got[0], "10.0.") != 20 || strings.Contains(got[0], "more") {
		t.Errorf("events for 20 prefixes = %q, want all 20 listed", got)
	}
}

// Applied is true only when every shard that selects the rule has reported.
func TestAppliedWaitsForEveryShardThatSelectsTheRule(t *testing.T) {
	objs := append(baseObjs(eligTrue, newRule("r1", 0)), newShardObj("shard-b", "a"))
	e := newEnv(t, objs...)
	e.sync()
	c := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionApplied)
	if c.Status != metav1.ConditionFalse || c.Reason != "ShardPending" || !strings.Contains(c.Message, "shard-b") {
		t.Fatalf("Applied with shard-b silent = %+v", c)
	}
	ctlB := New(Options{Client: e.c, Table: newFakeTable(e.clock), Recorder: e.rec, Drain: time.Minute,
		Grace: time.Minute, Now: e.clock.Now, Shards: &fakeShards{shard: shardFor("shard-b", "a"), ok: true}})
	if _, err := ctlB.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := condOf(t, e.rule("r1"), bgpv1alpha1.EgressExitRuleConditionApplied); c.Status != metav1.ConditionTrue {
		t.Errorf("Applied after both shards reported = %+v", c)
	}
}

// A pass that could not resolve the workload still sends what the shard owns,
// so the server does not drop the resolved workload or the conditions.
func TestFailedPassKeepsWhatTheShardOwns(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	e.sync()
	before := e.rule("r1")
	if before.Status.Resolved == nil {
		t.Fatal("setup: the rule has no resolved workload")
	}
	live := map[string]bool{shardA: true}
	err := e.ctl.writeStatus(context.Background(), before, shardFor(shardA, "a"), live, []string{shardA},
		outcome{selected: true, reason: ReasonWriteFailed, message: "transient"})
	if err != nil {
		t.Fatal(err)
	}
	after := e.rule("r1")
	if after.Status.Resolved == nil || *after.Status.Resolved != *before.Status.Resolved {
		t.Errorf("resolved = %+v, want %+v", after.Status.Resolved, before.Status.Resolved)
	}
	for _, typ := range []string{
		bgpv1alpha1.EgressExitRuleConditionWorkloadResolved, bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
		bgpv1alpha1.EgressExitRuleConditionConflicting,
	} {
		condOf(t, after, typ)
	}
	if ent, _ := e.shardEntry("r1"); ent.Reason != ReasonWriteFailed {
		t.Errorf("entry = %+v", ent)
	}
}

// A suspension that takes a rule past its entry limit is refused with the rest
// of the update, but it still reaches the entries the table holds.
func TestOverLimitUpdateStillAppliesASuspension(t *testing.T) {
	base := netip.MustParseAddr("100.64.0.0")
	prefixes := make([]string, 0, natmap.ExitMaxPrefixes)
	for a, i := base, 0; i < natmap.ExitMaxPrefixes; a, i = a.Next(), i+1 {
		prefixes = append(prefixes, netip.PrefixFrom(a, 32).String())
	}
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(prefixes...)))...)
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Fatalf("the rule at the limit did not apply: %+v", ent)
	}

	// A /31 beside the allowed /32s is a further entry, one past the limit.
	const cut = "100.64.64.0/31"
	r := e.rule("r1")
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{cut}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if !e.table.suspended()[cut] {
		t.Fatalf("the suspension was held back by the over-limit refusal: %v", e.table.suspended())
	}
	if n := len(e.table.live()); n != natmap.ExitMaxPrefixes {
		t.Errorf("%d live entries, want the %d held", n, natmap.ExitMaxPrefixes)
	}
	// The note stays on later passes, when there is nothing left to write.
	for pass := 1; pass <= 2; pass++ {
		ent, _ := e.shardEntry("r1")
		if ent.Applied || ent.Reason != ReasonTooManyEntries || ent.SuspendedEntries != 1 ||
			!strings.Contains(ent.Message, "refused as a whole") ||
			!strings.Contains(ent.Message, "removals and suspensions were applied") {
			t.Errorf("pass %d: entry = %+v", pass, ent)
		}
		e.sync()
	}
}
