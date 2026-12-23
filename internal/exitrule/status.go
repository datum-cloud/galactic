// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// writeStatus records this shard's view of a rule on the rule: its own entry
// in status.shards, the conditions this shard derived from the workload, and
// the Applied and PlacementPinned conditions derived from every shard's entry.
// A shard that no longer selects the rule removes its entry. The write retries
// on a resource-version conflict, since every selected shard writes the same
// object.
func (c *Controller) writeStatus(ctx context.Context, r *bgpv1alpha1.EgressExitRule, shard Shard, out outcome) error {
	key := keyOf(r)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur bgpv1alpha1.EgressExitRule
		if err := c.opt.Client.Get(ctx, key, &cur); err != nil {
			return client404(err)
		}
		next := cur.Status.DeepCopy()
		i := slices.IndexFunc(next.Shards, func(s bgpv1alpha1.EgressExitRuleShardStatus) bool {
			return s.Name == shard.Name
		})
		if !out.selected {
			if i < 0 {
				return nil
			}
			next.Shards = slices.Delete(next.Shards, i, i+1)
		} else {
			entry := bgpv1alpha1.EgressExitRuleShardStatus{
				Name: shard.Name, Applied: out.applied, ObservedGeneration: out.generation,
				IPv4Entries: out.v4, IPv6Entries: out.v6, SuspendedEntries: out.suspended,
				Reason: out.reason, Message: truncate(out.message, 1024),
			}
			if i < 0 {
				next.Shards = append(next.Shards, entry)
			} else {
				next.Shards[i] = entry
			}
			next.ObservedGeneration = cur.Generation
			if out.resolved != nil {
				next.Resolved = out.resolved
			}
			for _, cd := range out.conds {
				cd.ObservedGeneration = cur.Generation
				meta.SetStatusCondition(&next.Conditions, cd)
			}
		}
		slices.SortFunc(next.Shards, func(a, b bgpv1alpha1.EgressExitRuleShardStatus) int {
			return strings.Compare(a.Name, b.Name)
		})
		for _, cd := range derived(next.Shards, cur.Generation) {
			meta.SetStatusCondition(&next.Conditions, cd)
		}
		if len(next.Shards) == 0 {
			meta.RemoveStatusCondition(&next.Conditions, bgpv1alpha1.EgressExitRuleConditionApplied)
			meta.RemoveStatusCondition(&next.Conditions, bgpv1alpha1.EgressExitRuleConditionPlacementPinned)
		}
		if equality.Semantic.DeepEqual(*next, cur.Status) {
			return nil
		}
		cur.Status = *next
		return c.opt.Client.Status().Update(ctx, &cur)
	})
	if err != nil {
		return fmt.Errorf("write status of rule %s: %w", key, err)
	}
	return nil
}

func client404(err error) error {
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// derived returns the conditions computed from every reporting shard's entry:
// Applied is true when each of them applied the current generation, and
// PlacementPinned is false when a shard that selects the rule cannot serve an
// address family the rule uses. The latter is the shard's own view: a node
// that ranks such a shard first for the workload finds no translation for that
// family there, and no other shard stands in for it.
func derived(shards []bgpv1alpha1.EgressExitRuleShardStatus, generation int64) []metav1.Condition {
	applied := cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionTrue, "AllShardsApplied",
		"every reporting shard applied the rule")
	placement := cond(bgpv1alpha1.EgressExitRuleConditionPlacementPinned, metav1.ConditionTrue, "ShardsServeRule",
		"every selecting shard serves the address families the rule uses")
	var gaps []string
	for _, s := range shards {
		if s.Reason == ReasonFamilyNotServed {
			gaps = append(gaps, s.Name)
		}
		if applied.Status != metav1.ConditionTrue {
			continue
		}
		switch {
		case !s.Applied:
			applied = cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse, nonEmpty(s.Reason),
				fmt.Sprintf("shard %s did not apply the rule: %s", s.Name, s.Message))
		case s.ObservedGeneration != generation:
			applied = cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse, "GenerationPending",
				fmt.Sprintf("shard %s has applied generation %d, not %d", s.Name, s.ObservedGeneration, generation))
		}
	}
	if len(gaps) > 0 {
		placement = cond(bgpv1alpha1.EgressExitRuleConditionPlacementPinned, metav1.ConditionFalse,
			ReasonFamilyNotServed, fmt.Sprintf("shard %s cannot serve an address family the rule uses; "+
				"a node that ranks it first drops flows to the rule's dedicated addresses of that family "+
				"and does not use another shard", strings.Join(gaps, ", ")))
	}
	applied.ObservedGeneration, placement.ObservedGeneration = generation, generation
	return []metav1.Condition{applied, placement}
}

func nonEmpty(s string) string {
	if s == "" {
		return "NotApplied"
	}
	return s
}

// reportSynced writes the shard's RulesSynced condition. It writes nothing
// when the shard is not known yet, and never touches Ready, so a shard still
// syncing rules keeps serving shared egress.
func (c *Controller) reportSynced(ctx context.Context, shard Shard, known, synced bool, reason, msg string) {
	if !known {
		return
	}
	status := metav1.ConditionFalse
	if synced {
		status = metav1.ConditionTrue
	}
	_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur bgpv1alpha1.EgressShard
		key := types.NamespacedName{Namespace: shard.Namespace, Name: shard.Name}
		if err := c.opt.Client.Get(ctx, key, &cur); err != nil {
			return client404(err)
		}
		cd := metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeRulesSynced, Status: status, Reason: reason, Message: msg,
			ObservedGeneration: cur.Generation,
		}
		next := cur.DeepCopy()
		meta.SetStatusCondition(&next.Status.Conditions, cd)
		if equality.Semantic.DeepEqual(next.Status, cur.Status) {
			return nil
		}
		return c.opt.Client.Status().Update(ctx, next)
	})
}
