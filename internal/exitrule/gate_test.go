// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// setGate flips the gate the way an operator does, on the EgressShard spec, and
// as the shard source reads it.
func (e *adEnv) setGate(off bool) {
	e.t.Helper()
	e.editShard(e.self, func(s *bgpv1alpha1.EgressShard) { s.Spec.DisableDedicatedEgress = off })
	e.src.shard.DedicatedDisabled = off
}

func (e *adEnv) gateCondition() *metav1.Condition {
	e.t.Helper()
	var s bgpv1alpha1.EgressShard
	if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: testSysNS, Name: e.self}, &s); err != nil {
		e.t.Fatal(err)
	}
	return meta.FindStatusCondition(s.Status.Conditions, bgpv1alpha1.ConditionTypeDedicatedEgress)
}

// Gate off: the entries are cleared, the shard leaves the rule's holders, its
// advertisements are withdrawn in the same pass, and the state is reported. The
// lease renewal does not bring them back.
func TestGateOffClearsEntriesReleasesHoldAndWithdraws(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes, nil)
	if len(e.table.live()) != 3 {
		t.Fatalf("live before the gate = %v", e.table.live())
	}
	if c := e.gateCondition(); c == nil || c.Status != metav1.ConditionTrue ||
		c.Reason != bgpv1alpha1.DedicatedEgressReasonEnabled {
		t.Fatalf("DedicatedEgress with the gate on = %+v", c)
	}
	if got := testutil.ToFloat64(dedicatedEnabled); got != 1 {
		t.Fatalf("metric with the gate on = %v", got)
	}

	e.setGate(true)
	e.sync()

	if got := e.table.live(); len(got) != 0 {
		t.Errorf("entries after the gate went off = %v", got)
	}
	if _, held := e.shardEntry("r1"); held {
		t.Error("the shard still reports the rule, so nodes still count it a holder")
	}
	wantCall(t, e.sink.last(t), nil, nil)
	if c := e.gateCondition(); c == nil || c.Status != metav1.ConditionFalse ||
		c.Reason != bgpv1alpha1.DedicatedEgressReasonDisabledByGate {
		t.Errorf("DedicatedEgress with the gate off = %+v", c)
	}
	if got := testutil.ToFloat64(dedicatedEnabled); got != 0 {
		t.Errorf("metric with the gate off = %v", got)
	}

	// Neither the next pass nor a lease renewal after a failed read advertises
	// anything again.
	calls := len(e.sink.calls)
	e.clock.Add(LeaseRenew)
	e.sync()
	e.ctl.renewAdvertisements(context.Background())
	wantCall(t, e.sink.last(t), nil, nil)
	for _, call := range e.sink.calls[calls:] {
		wantCall(t, call, nil, nil)
	}
}

// Gate back on: the entries, the status and the advertisements return with no
// restart, from a new pass of the same loop.
func TestGateOnRestoresEntriesAndAdvertisements(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.settle()
	e.setGate(true)
	e.sync()
	e.setGate(false)
	wantCall(t, e.settle(), allPrefixes, nil)

	if got := e.table.live(); len(got) != 3 {
		t.Errorf("entries after the gate came back = %v", got)
	}
	if ent, held := e.shardEntry("r1"); !held || !ent.Applied {
		t.Errorf("shard entry after the gate came back = %+v, %v", ent, held)
	}
	if c := e.gateCondition(); c == nil || c.Status != metav1.ConditionTrue {
		t.Errorf("DedicatedEgress after the gate came back = %+v", c)
	}
	if got := testutil.ToFloat64(dedicatedEnabled); got != 1 {
		t.Errorf("metric after the gate came back = %v", got)
	}
}

// A rule does not wait on a shard with the gate off to report it Applied.
func TestSelectingShardsLeavesOutAShardWithTheGateOff(t *testing.T) {
	r := allPrefixRule()
	off, on := newShardObj("off", "a"), newShardObj("on", "a")
	off.Spec.DisableDedicatedEgress = true
	list := []bgpv1alpha1.EgressShard{*off, *on}

	if got := selectingShards(r, shardFor("self", "a"), list, ""); len(got) != 2 || got[0] != "on" || got[1] != "self" {
		t.Errorf("selecting shards = %v", got)
	}
	gated := shardFor("self", "a")
	gated.DedicatedDisabled = true
	if got := selectingShards(r, gated, list, ""); len(got) != 1 || got[0] != "on" {
		t.Errorf("selecting shards with this one gated = %v", got)
	}
}

// When every shard that selects a rule has the gate off, the rule keeps an
// Applied condition that says so, and it is replaced by the shards' own once one
// of them serves the rule again.
func TestARuleWithEveryShardGatedReadsAsTurnedOff(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.settle()
	e.setGate(true)
	e.sync()

	c := meta.FindStatusCondition(e.rule("r1").Status.Conditions, bgpv1alpha1.EgressExitRuleConditionApplied)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != bgpv1alpha1.DedicatedEgressReasonDisabledByGate {
		t.Fatalf("Applied with every shard gated = %+v", c)
	}
	if _, held := e.shardEntry("r1"); held {
		t.Error("the gated shard still reports an entry on the rule")
	}

	// One shard serving it again takes the condition back to its own reading.
	e.setGate(false)
	e.settle()
	c = meta.FindStatusCondition(e.rule("r1").Status.Conditions, bgpv1alpha1.EgressExitRuleConditionApplied)
	if c == nil || c.Reason == bgpv1alpha1.DedicatedEgressReasonDisabledByGate {
		t.Errorf("Applied after the gate cleared = %+v", c)
	}
}

// A rule a serving shard still holds is not reported as turned off.
func TestARuleWithAServingShardIsNotReportedTurnedOff(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	// A second shard on the workload's node that serves it.
	if err := e.c.Create(context.Background(), published("shard-b", "a")); err != nil {
		t.Fatal(err)
	}
	e.settle()
	e.setGate(true)
	e.sync()
	c := meta.FindStatusCondition(e.rule("r1").Status.Conditions, bgpv1alpha1.EgressExitRuleConditionApplied)
	if c != nil && c.Reason == bgpv1alpha1.DedicatedEgressReasonDisabledByGate {
		t.Errorf("Applied = %+v with another shard still serving", c)
	}
}

// Once the workload is on a node, only the shards on that node serve its rule.
func TestSelectingShardsKeepsOnlyTheShardsOnTheWorkloadsNode(t *testing.T) {
	r := allPrefixRule()
	local, remote := newShardObj("local", "a"), newShardObj("remote", "a")
	remote.Spec.TargetRef.Name = "node-2"
	list := []bgpv1alpha1.EgressShard{*local, *remote}

	if got := selectingShards(r, shardFor("self", "a"), list, testNode); len(got) != 2 || got[0] != "local" || got[1] != "self" {
		t.Errorf("selecting shards on the workload's node = %v", got)
	}
	elsewhere := shardFor("self", "a")
	elsewhere.Node = "node-2"
	if got := selectingShards(r, elsewhere, list, testNode); len(got) != 1 || got[0] != "local" {
		t.Errorf("selecting shards with this one on another node = %v", got)
	}
	if noLocalShard(r, elsewhere, list, testNode) {
		t.Error("a shard on the workload's node exists, yet the rule has no local shard")
	}
	if !noLocalShard(r, elsewhere, list[1:], testNode) {
		t.Error("no shard on the workload's node, yet the rule has a local shard")
	}
}
