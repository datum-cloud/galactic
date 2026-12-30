// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// ReasonDedicatedEgressOff is the reason a gated shard gives for a rule it does
// not hold: the shard's dedicated egress gate is off.
const ReasonDedicatedEgressOff = "DedicatedEgressDisabled"

// dedicatedEnabled is 1 while the shard's dedicated egress gate is on and 0
// while it is off (spec.disableDedicatedEgress).
var dedicatedEnabled = metrics.NewGauge(prometheus.GaugeOpts{
	Name: "galactic_nat_dedicated_egress_enabled",
	Help: "Whether dedicated egress addresses are enabled on this shard (1) or the gate is off (0).",
})

// The gate is the shard's spec.disableDedicatedEgress, read with the rest of
// the shard (Shard.DedicatedDisabled) and so changed at runtime by the same
// EgressShard event that wakes every pass. While it is off a pass
//
//   - withdraws the shard's exit advertisements first, by deleting them, so the
//     routes go at once and not when their lease runs out;
//   - removes every rule's entries at once, like a rule the shard no longer
//     selects. The table's drain does not apply: it cannot drain a rule to
//     nothing, and the workload's blocks go at once under any drain, so the
//     flows change source address immediately and a drain would only claim
//     replies to sessions their peers reset;
//   - releases the shard's entry in every rule's status, which takes it out of
//     the rule's holders, so nodes release their pins to it; and
//   - reports the state in the shard's DedicatedEgress condition and in
//     dedicatedEnabled.
//
// A pass with the gate on writes the entries again and the advertisements
// follow.

// withdrawGated deletes the shard's exit advertisements and forgets the desired
// set the lease renewal would otherwise repeat after a failed pass.
func (c *Controller) withdrawGated(ctx context.Context, shard Shard) error {
	c.advertised, c.lastRanks = true, nil
	if c.opt.Advertiser == nil {
		return nil
	}
	if err := c.opt.Advertiser.Apply(ctx, shard, nil); err != nil {
		return fmt.Errorf("withdraw exit prefixes of the gated shard: %w", err)
	}
	return nil
}

// reportGate records the gate in the metric and in the shard's DedicatedEgress
// condition. It writes the condition only when it changes.
func (c *Controller) reportGate(ctx context.Context, shard Shard) {
	status, reason, msg := metav1.ConditionTrue, bgpv1alpha1.DedicatedEgressReasonEnabled,
		"the shard serves the dedicated egress rules that select it"
	dedicatedEnabled.Set(1)
	if shard.DedicatedDisabled {
		status, reason = metav1.ConditionFalse, bgpv1alpha1.DedicatedEgressReasonDisabledByGate
		msg = "spec.disableDedicatedEgress is set: the shard holds no dedicated entry, advertises no exit " +
			"prefix and is no candidate for a ruled workload"
		dedicatedEnabled.Set(0)
	}
	_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur bgpv1alpha1.EgressShard
		key := types.NamespacedName{Namespace: shard.Namespace, Name: shard.Name}
		if err := c.opt.Client.Get(ctx, key, &cur); err != nil {
			return client404(err)
		}
		next := cur.DeepCopy()
		meta.SetStatusCondition(&next.Status.Conditions, metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeDedicatedEgress, Status: status, Reason: reason, Message: msg,
			ObservedGeneration: cur.Generation,
		})
		if equality.Semantic.DeepEqual(next.Status, cur.Status) {
			return nil
		}
		return c.opt.Client.Status().Update(ctx, next)
	})
}

// allSelectingGated reports whether this shard, which has the gate off, is
// selected by the rule and so is every other shard the rule selects. Such a
// rule is served nowhere, and a gated shard says so on it: with no shard
// sending conditions the rule would read as never evaluated. When the
// workload's node is known only the shards on that node count, since no other
// shard can serve the rule.
func allSelectingGated(
	r *bgpv1alpha1.EgressExitRule, own Shard, shards []bgpv1alpha1.EgressShard, node string,
) bool {
	if !own.DedicatedDisabled || !selects(r, own) || (node != "" && own.Node != node) {
		return false
	}
	sel, err := metav1.LabelSelectorAsSelector(&r.Spec.ShardSelector)
	if err != nil {
		return false
	}
	for i := range shards {
		if node != "" && shards[i].Spec.TargetRef.Name != node {
			continue
		}
		if shards[i].Name != own.Name && !shards[i].Spec.DisableDedicatedEgress &&
			sel.Matches(labels.Set(shards[i].Labels)) {
			return false
		}
	}
	return true
}

// gateCondition is the Applied condition of a rule every selecting shard has
// gated, False with the reason the shard's own condition uses.
func gateCondition() metav1.Condition {
	return cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse,
		bgpv1alpha1.DedicatedEgressReasonDisabledByGate,
		"dedicated egress is turned off by spec.disableDedicatedEgress on every shard that selects the rule")
}
