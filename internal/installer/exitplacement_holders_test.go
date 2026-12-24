// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// A shard that has not loaded the rule, or refused it, holds no entries for
// it, so a workload on it would leave from the shared address. It is not a
// candidate for that rule.
func TestExitPlacementSkipsAShardThatDoesNotHoldTheRule(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	head := shards[firstRanked(shards)].Name
	rules := h.inputs.snap.Rules
	for i := range rules[0].Status.Shards {
		if rules[0].Status.Shards[i].Name == head {
			rules[0].Status.Shards[i].Applied = false
			rules[0].Status.Shards[i].Reason = "WriteFailed"
		}
	}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got == "" || got == first {
		t.Fatalf("placed on %q though the first ranked shard %s did not apply the rule", got, head)
	}

	// A shard the rule's selector does not match has no entry at all.
	rules[0].Status.Shards = nil
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 0 {
		t.Fatalf("rows = %v, want none while no shard holds the rule", h.table.desired)
	}
}

// A shard whose update of a working rule the table refused keeps serving the
// entries it holds and reports them, though the rule is not applied. It stays a
// holder, so a workload does not leave it over one refused prefix.
func TestExitPlacementKeepsAShardThatStillHoldsEntriesOfARefusedRule(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	head := shards[firstRanked(shards)].Name
	rules := h.inputs.snap.Rules
	for i := range rules[0].Status.Shards {
		if rules[0].Status.Shards[i].Name == head {
			rules[0].Status.Shards[i].Applied = false
			rules[0].Status.Shards[i].Reason = "BudgetExceeded"
			rules[0].Status.Shards[i].IPv4Entries = 3
		}
	}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != first {
		t.Fatalf("placed on %q, want %q: shard %s still serves three entries of the rule", got, first, head)
	}
}

// RulesSynced is False for the first pass after a restart and after a failed
// list. A shard whose entry says it holds the rule stays a candidate through it,
// so a rollout does not move every dedicated workload off the shard and back.
func TestExitPlacementKeepsAShardWhoseRulesAreNotSynced(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	idx := firstRanked(shards)
	meta.SetStatusCondition(&shards[idx].Status.Conditions, metav1.Condition{
		Type: bgpv1alpha1.ConditionTypeRulesSynced, Status: metav1.ConditionFalse, Reason: "Syncing",
	})
	h.inputs.snap.Shards = shards
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != first {
		t.Fatalf("placed on %q, want %q: shard %s is only re-syncing its rules", got, first, shards[idx].Name)
	}
}

// The drain hold the shard publishes decides how long the node keeps a workload
// on it while it drains, not the node's own setting.
func TestExitPlacementUsesTheDrainHoldTheShardPublishes(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	idx := firstRanked(shards)
	shards[idx].Spec.Drain = true
	started := metav1.NewTime(time.Now().Add(-2 * time.Minute))
	shards[idx].Status.DrainStartTime = &started
	h.inputs.snap.Shards = shards
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != first {
		t.Fatalf("placed on %q, want %q: two minutes into a drain the node's own limit still holds it", got, first)
	}

	shards[idx].Status.DrainHold = &metav1.Duration{Duration: time.Minute}
	h.inputs.snap.Shards = shards
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got == "" || got == first {
		t.Fatalf("placed on %q though the shard published a hold of one minute that ran out", got)
	}
}
