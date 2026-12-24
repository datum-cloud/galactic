// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// writeStatus records this shard's view of a rule on the rule: its own entry
// in status.shards, the conditions this shard derived from the workload, and
// the Applied and PlacementPinned conditions derived from every shard's entry.
// A shard that no longer selects the rule leaves its entry out.
//
// The write is a server-side apply of only those fields under a field manager
// named for the shard, so N shards writing one rule never conflict on its
// resource version, and each shard owns, and so can remove, only its own
// entry. Entries of shards that no longer exist are pruned first; any live
// shard may do it.
func (c *Controller) writeStatus(ctx context.Context, r *bgpv1alpha1.EgressExitRule, shard Shard,
	live map[string]bool, out outcome,
) error {
	key := keyOf(r)
	var cur bgpv1alpha1.EgressExitRule
	if err := c.opt.Client.Get(ctx, key, &cur); err != nil {
		return client404(err)
	}
	if err := c.pruneStale(ctx, &cur, shard.Name, live); err != nil {
		return fmt.Errorf("prune stale shard entries of rule %s: %w", key, err)
	}

	next := cur.Status.DeepCopy()
	i := slices.IndexFunc(next.Shards, func(s bgpv1alpha1.EgressExitRuleShardStatus) bool {
		return s.Name == shard.Name
	})
	var entry *bgpv1alpha1.EgressExitRuleShardStatus
	if !out.selected {
		if i < 0 && len(next.Shards) == 0 {
			return nil
		}
		if i >= 0 {
			next.Shards = slices.Delete(next.Shards, i, i+1)
		}
	} else {
		e := bgpv1alpha1.EgressExitRuleShardStatus{
			Name: shard.Name, Applied: out.applied, ObservedGeneration: out.generation,
			IPv4Entries: out.v4, IPv6Entries: out.v6, SuspendedEntries: out.suspended,
			Reason: out.reason, Message: truncate(out.message, 1024),
		}
		entry = &e
		if i < 0 {
			next.Shards = append(next.Shards, e)
		} else {
			next.Shards[i] = e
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

	// The conditions this shard sets, with the transition times the merge above
	// kept.
	mine := []string{bgpv1alpha1.EgressExitRuleConditionApplied, bgpv1alpha1.EgressExitRuleConditionPlacementPinned}
	if out.selected {
		for _, cd := range out.conds {
			mine = append(mine, cd.Type)
		}
	}
	var conds []metav1.Condition
	for _, t := range mine {
		if cd := meta.FindStatusCondition(next.Conditions, t); cd != nil {
			conds = append(conds, *cd)
		}
	}
	status := map[string]any{}
	if out.selected {
		status["observedGeneration"] = next.ObservedGeneration
		if out.resolved != nil {
			status["resolved"] = out.resolved
		}
		status["shards"] = []any{entry}
	}
	if len(conds) > 0 {
		status["conditions"] = conds
	}
	raw, err := json.Marshal(map[string]any{
		"apiVersion": bgpv1alpha1.GroupVersion.String(),
		"kind":       "EgressExitRule",
		"metadata":   map[string]any{"name": cur.Name, "namespace": cur.Namespace},
		"status":     status,
	})
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(raw); err != nil {
		return err
	}
	owner := client.FieldOwner(fieldManager(shard.Name))
	if err := c.opt.Client.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(u), owner,
		client.ForceOwnership); err != nil {
		return fmt.Errorf("write status of rule %s: %w", key, err)
	}
	return nil
}

// fieldManager is the server-side apply manager of one shard's status writes.
func fieldManager(shard string) string { return "galactic-nat-exit-" + shard }

// pruneStale removes the status entries of shards that no longer exist, with
// a JSON patch that tests each entry's name first so a concurrent change of the
// list cannot remove another shard's entry. The patch updates cur.
func (c *Controller) pruneStale(ctx context.Context, cur *bgpv1alpha1.EgressExitRule, own string,
	live map[string]bool,
) error {
	var ops []map[string]any
	for i := len(cur.Status.Shards) - 1; i >= 0; i-- {
		name := cur.Status.Shards[i].Name
		if name == own || live[name] {
			continue
		}
		path := fmt.Sprintf("/status/shards/%d", i)
		ops = append(ops,
			map[string]any{"op": "test", "path": path + "/name", "value": name},
			map[string]any{"op": "remove", "path": path})
	}
	if len(ops) == 0 {
		return nil
	}
	raw, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	if err := c.opt.Client.Status().Patch(ctx, cur, client.RawPatch(types.JSONPatchType, raw)); err != nil {
		return client404(err)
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
// address family the rule uses. The latter is the shard's own view: such a
// shard holds none of the rule's entries for that family, so a workload placed
// on it gets ordinary shared egress there, not the rule's dedicated addresses.
// Placement must therefore also require the rule Applied on the candidate
// shard.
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
				"a workload placed on it gets ordinary shared egress for that family, not the rule's "+
				"dedicated addresses", strings.Join(gaps, ", ")))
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
