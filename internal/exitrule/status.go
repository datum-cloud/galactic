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

// writtenConditions are the conditions a selecting shard writes, and so owns.
// Every pass of a selecting shard sends all of them it has a value for, taken
// from the rule when this pass computed none, so a pass that fails part way
// never makes the server drop a condition this shard owns.
var writtenConditions = []string{
	bgpv1alpha1.EgressExitRuleConditionWorkloadResolved,
	bgpv1alpha1.EgressExitRuleConditionAttachmentInVPC,
	bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
	bgpv1alpha1.EgressExitRuleConditionConflicting,
	bgpv1alpha1.EgressExitRuleConditionApplied,
	bgpv1alpha1.EgressExitRuleConditionPlacementPinned,
}

// writeStatus records this shard's view of a rule on the rule.
//
// A shard that selects the rule writes its own entry in status.shards, the
// observed generation, the resolved workload, and the conditions it derived
// from the workload and, for Applied and PlacementPinned, from the entries of
// every shard that selects the rule. A shard that does not select it writes
// nothing but the release of what it wrote before: it sends an empty status, so
// the server removes its entry and, when no other shard still sends them, the
// conditions.
//
// The write is a server-side apply of only those fields under a field manager
// named for the shard, so N shards writing one rule never conflict on its
// resource version. It is skipped when it would change nothing, which keeps two
// shards that agree from waking each other. Entries of shards that no longer
// exist are pruned first; any live shard may do it.
func (c *Controller) writeStatus(ctx context.Context, r *bgpv1alpha1.EgressExitRule, shard Shard,
	live map[string]bool, selected []string, out outcome,
) error {
	key := keyOf(r)
	var cur bgpv1alpha1.EgressExitRule
	if err := c.opt.Client.Get(ctx, key, &cur); err != nil {
		return client404(err)
	}
	if err := c.pruneStale(ctx, &cur, shard.Name, live); err != nil {
		return fmt.Errorf("prune stale shard entries of rule %s: %w", key, err)
	}

	if out.selected && out.applied && out.reason == ReasonApplied && shard.ClassGap != "" {
		// The entries are programmed, but the node cannot place a workload on
		// this shard, so the rule's dedicated addresses are not in use.
		out.reason, out.message = ReasonPlacementGap, shard.ClassGap
	}

	ownIndex := slices.IndexFunc(cur.Status.Shards, func(s bgpv1alpha1.EgressExitRuleShardStatus) bool {
		return s.Name == shard.Name
	})
	status := map[string]any{}
	if out.selected {
		next := nextStatus(&cur, shard.Name, selected, out)
		if equality.Semantic.DeepEqual(*next, cur.Status) {
			return nil
		}
		entry := next.Shards[slices.IndexFunc(next.Shards, func(s bgpv1alpha1.EgressExitRuleShardStatus) bool {
			return s.Name == shard.Name
		})]
		status["observedGeneration"] = next.ObservedGeneration
		if next.Resolved != nil {
			status["resolved"] = next.Resolved
		}
		status["shards"] = []any{entry}
		var conds []metav1.Condition
		for _, t := range writtenConditions {
			if cd := meta.FindStatusCondition(next.Conditions, t); cd != nil {
				conds = append(conds, *cd)
			}
		}
		if len(conds) > 0 {
			status["conditions"] = conds
		}
	} else if out.gateOff {
		// Every shard that selects the rule has the gate off. Say so, or the
		// rule would lose all its conditions and read as never evaluated. The
		// entry this shard held, if any, is released by the same write.
		next := cur.Status.DeepCopy()
		cd := gateCondition()
		cd.ObservedGeneration = cur.Generation
		changed := meta.SetStatusCondition(&next.Conditions, cd)
		if ownIndex < 0 && !changed {
			return nil
		}
		status["observedGeneration"] = cur.Generation
		status["conditions"] = []metav1.Condition{*meta.FindStatusCondition(next.Conditions, cd.Type)}
	} else if out.notApplicable != "" {
		// The workload is on a node where no shard holds the rule: none the rule
		// selects runs there, or the node runs hashed egress mode. No shard
		// writes the rule's status then, so every shard that resolved the
		// workload says so, or the rule would read as never evaluated.
		next := cur.Status.DeepCopy()
		var conds []metav1.Condition
		changed := false
		for _, cd := range notApplicableConditions(out.notApplicable) {
			cd.ObservedGeneration = cur.Generation
			changed = meta.SetStatusCondition(&next.Conditions, cd) || changed
			conds = append(conds, *meta.FindStatusCondition(next.Conditions, cd.Type))
		}
		if ownIndex < 0 && !changed {
			return nil
		}
		status["observedGeneration"] = cur.Generation
		status["conditions"] = conds
	} else if ownIndex < 0 && !hasNotApplicableCondition(&cur) {
		return nil
	} else {
		// Releasing every other field leaves the server an empty status when this
		// is the last shard, which it rejects as null. observedGeneration stays,
		// so the status is always an object.
		status["observedGeneration"] = cur.Generation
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
	// A rule deleted since the read has no status left to write.
	if err := c.opt.Client.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(u), owner,
		client.ForceOwnership); client404(err) != nil {
		return fmt.Errorf("write status of rule %s: %w", key, err)
	}
	return nil
}

// notApplicableConditions are the Applied and PlacementPinned conditions of a
// rule whose workload is on a node where no shard holds it, with reason the
// outcome's notApplicable.
func notApplicableConditions(reason string) []metav1.Condition {
	msg := "no NAT shard that the rule's shardSelector matches runs on the workload's node, " +
		"so dedicated egress does not apply to it"
	if reason == ReasonHashedEgressMode {
		msg = "the workload's node runs hashed egress mode, so dedicated egress does not apply to it"
	}
	return []metav1.Condition{
		cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse, reason, msg),
		cond(bgpv1alpha1.EgressExitRuleConditionPlacementPinned, metav1.ConditionFalse, reason, msg),
	}
}

// hasNotApplicableCondition reports whether the rule carries the conditions of
// notApplicableConditions, so a shard that wrote them releases them once they
// stop holding.
func hasNotApplicableCondition(r *bgpv1alpha1.EgressExitRule) bool {
	cd := meta.FindStatusCondition(r.Status.Conditions, bgpv1alpha1.EgressExitRuleConditionPlacementPinned)
	return cd != nil && (cd.Reason == ReasonNoLocalShard || cd.Reason == ReasonHashedEgressMode)
}

// nextStatus returns the status of cur with this selecting shard's entry,
// workload and conditions from out merged in. A field out carries no value for
// keeps the value cur has.
func nextStatus(cur *bgpv1alpha1.EgressExitRule, shard string, selected []string, out outcome,
) *bgpv1alpha1.EgressExitRuleStatus {
	next := cur.Status.DeepCopy()
	entry := bgpv1alpha1.EgressExitRuleShardStatus{
		Name: shard, Applied: out.applied, ObservedGeneration: out.generation,
		IPv4Entries: out.v4, IPv6Entries: out.v6, SuspendedEntries: out.suspended,
		Reason: out.reason, Message: truncate(out.message, 1024),
	}
	if i := slices.IndexFunc(next.Shards, func(s bgpv1alpha1.EgressExitRuleShardStatus) bool {
		return s.Name == shard
	}); i < 0 {
		next.Shards = append(next.Shards, entry)
	} else {
		next.Shards[i] = entry
	}
	slices.SortFunc(next.Shards, func(a, b bgpv1alpha1.EgressExitRuleShardStatus) int {
		return strings.Compare(a.Name, b.Name)
	})
	next.ObservedGeneration = cur.Generation
	if out.resolved != nil {
		next.Resolved = out.resolved
	}
	for _, cd := range out.conds {
		cd.ObservedGeneration = cur.Generation
		meta.SetStatusCondition(&next.Conditions, cd)
	}
	for _, cd := range derived(next.Shards, selected, cur.Generation) {
		meta.SetStatusCondition(&next.Conditions, cd)
	}
	return next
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

// derived returns the conditions computed from the entries of the shards that
// select the rule. Applied is true only when every one of them has reported
// the current generation applied, so a shard that has not reported yet holds it
// false. PlacementPinned is false when a selecting shard cannot serve an
// address family the rule uses: such a shard holds none of the rule's entries
// for that family, so a workload placed on it gets ordinary shared egress there,
// not the rule's dedicated addresses. Placement must therefore also require the
// rule Applied on the candidate shard.
func derived(shards []bgpv1alpha1.EgressExitRuleShardStatus, selected []string, generation int64,
) []metav1.Condition {
	applied := cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionTrue, "AllShardsApplied",
		"every shard that selects the rule applied it")
	placement := cond(bgpv1alpha1.EgressExitRuleConditionPlacementPinned, metav1.ConditionTrue, "ShardsServeRule",
		"every selecting shard serves the address families the rule uses")
	byName := make(map[string]bgpv1alpha1.EgressExitRuleShardStatus, len(shards))
	for _, s := range shards {
		byName[s.Name] = s
	}
	names := selected
	if len(names) == 0 {
		for _, s := range shards {
			names = append(names, s.Name)
		}
	}
	slices.Sort(names)
	var gaps, classGaps []string
	for _, name := range names {
		s, reported := byName[name]
		if reported && s.Reason == ReasonFamilyNotServed {
			gaps = append(gaps, name)
		}
		if reported && s.Reason == ReasonPlacementGap {
			classGaps = append(classGaps, name)
		}
		if applied.Status != metav1.ConditionTrue {
			continue
		}
		switch {
		case !reported:
			applied = cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse, "ShardPending",
				fmt.Sprintf("shard %s has not reported on the rule yet", name))
		case !s.Applied:
			applied = cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse, nonEmpty(s.Reason),
				fmt.Sprintf("shard %s did not apply the rule: %s", name, s.Message))
		case s.ObservedGeneration != generation:
			applied = cond(bgpv1alpha1.EgressExitRuleConditionApplied, metav1.ConditionFalse, "GenerationPending",
				fmt.Sprintf("shard %s has applied generation %d, not %d", name, s.ObservedGeneration, generation))
		}
	}
	if len(gaps) > 0 {
		placement = cond(bgpv1alpha1.EgressExitRuleConditionPlacementPinned, metav1.ConditionFalse,
			ReasonFamilyNotServed, fmt.Sprintf("shard %s cannot serve an address family the rule uses; "+
				"a workload placed on it gets ordinary shared egress for that family, not the rule's "+
				"dedicated addresses", strings.Join(gaps, ", ")))
	}
	if len(classGaps) > 0 && len(gaps) == 0 {
		placement = cond(bgpv1alpha1.EgressExitRuleConditionPlacementPinned, metav1.ConditionFalse,
			ReasonPlacementGap, fmt.Sprintf("shard %s cannot take the workload: its node routes a translation "+
				"class the shard does not translate; the workload gets ordinary placement, not the rule's "+
				"dedicated addresses", strings.Join(classGaps, ", ")))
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

// reportSynced writes the shard's RulesSynced condition, which says whether the
// shard has processed every rule at least once; a rule the table refused shows
// on that rule's status, not here. It writes nothing when the shard is not
// known yet, and never touches Ready, so a shard still syncing rules keeps
// serving shared egress.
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
