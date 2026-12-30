// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
)

// wantNotApplicable fails unless the rule reads False with reason on both the
// Applied and the PlacementPinned condition.
func wantNotApplicable(t *testing.T, r *bgpv1alpha1.EgressExitRule, reason string) {
	t.Helper()
	for _, typ := range []string{
		bgpv1alpha1.EgressExitRuleConditionApplied, bgpv1alpha1.EgressExitRuleConditionPlacementPinned,
	} {
		cd := meta.FindStatusCondition(r.Status.Conditions, typ)
		if cd == nil || cd.Status != metav1.ConditionFalse || cd.Reason != reason {
			t.Fatalf("%s = %+v, want False with reason %s", typ, cd, reason)
		}
	}
}

func hasReason(r *bgpv1alpha1.EgressExitRule, reason string) bool {
	for _, c := range r.Status.Conditions {
		if c.Reason == reason {
			return true
		}
	}
	return false
}

// A shard on a hashed-mode node holds no dedicated rule: the node places no
// ruled workload on it. It programs nothing, advertises nothing and says why on
// the rule of the workload on its node.
func TestAShardOnAHashedModeNodeHoldsNoRule(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.ctl.opt.NodeEgressMode = config.EgressModeHashed
	wantCall(t, e.settle(), nil)
	if len(e.table.live()) != 0 {
		t.Fatalf("the table holds %v on a hashed-mode node", e.table.live())
	}
	r := e.rule("r1")
	wantNotApplicable(t, r, ReasonHashedEgressMode)
	if len(r.Status.Shards) != 0 {
		t.Fatalf("the shard reported an entry %+v, want none: it is not a holder", r.Status.Shards)
	}
}

// The same shard in ordered mode applies the rule and advertises it.
func TestTheSameShardInOrderedModeAppliesTheRule(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.ctl.opt.NodeEgressMode = config.EgressModeOrdered
	wantCall(t, e.settle(), allPrefixes)
	e.assertApplied(true)
	if hasReason(e.rule("r1"), ReasonHashedEgressMode) {
		t.Fatal("an ordered-mode shard reports HashedEgressMode")
	}
}

// A shard that applied a rule gives it up when its node switches to hashed mode,
// and takes it back when the node switches back.
func TestAShardDropsAndRegainsTheRuleWhenTheNodeModeFlips(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	e.ctl.opt.NodeEgressMode = config.EgressModeHashed
	wantCall(t, e.settle(), nil)
	if len(e.table.live()) != 0 {
		t.Fatalf("the table holds %v after the switch to hashed", e.table.live())
	}
	wantNotApplicable(t, e.rule("r1"), ReasonHashedEgressMode)

	e.ctl.opt.NodeEgressMode = config.EgressModeOrdered
	wantCall(t, e.settle(), allPrefixes)
	e.assertApplied(true)
	if hasReason(e.rule("r1"), ReasonHashedEgressMode) {
		t.Fatal("a condition still reads HashedEgressMode after the switch back")
	}
}

// The HashedEgressMode conditions a shard wrote are released once the workload
// is no longer on its node: the shard holds no entry for the rule, so the
// release is its job.
func TestTheHashedModeConditionsAreReleasedWhenTheWorkloadMoves(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.ctl.opt.NodeEgressMode = config.EgressModeHashed
	e.settle()
	wantNotApplicable(t, e.rule("r1"), ReasonHashedEgressMode)

	// The workload's attachment is now on another node. Its advertisement there
	// does not exist yet, so the workload no longer resolves on this one.
	var atts cloudv1alpha1.VPCAttachmentList
	if err := e.c.List(context.Background(), &atts); err != nil || len(atts.Items) != 1 {
		t.Fatalf("attachments = %d, err = %v, want one", len(atts.Items), err)
	}
	att := &atts.Items[0]
	att.Status.Node = otherNode
	if err := e.c.Update(context.Background(), att); err != nil {
		t.Fatal(err)
	}
	e.settle()
	if hasReason(e.rule("r1"), ReasonHashedEgressMode) {
		t.Fatal("a condition still reads HashedEgressMode after the workload left the node")
	}
}
