// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/tenantsrc"
)

// ruleAttachmentKey is an attachment's (VPC, attachment) identifiers, which the
// source-block check names its rows by.
type ruleAttachmentKey struct{ vpc, attachment string }

// ruleHolder answers tenantsrc.RuleHolder from the exit rules in the cluster.
// An attachment holds a rule when an EgressExitRule names it, whatever shards
// the rule selects and whether or not a shard has applied it, so the workload
// is checked before any address is dedicated to it.
type ruleHolder struct {
	mu     sync.RWMutex
	held   map[ruleAttachmentKey]struct{}
	synced atomic.Bool

	// releasing holds each VPC a rule no longer names until the time given: the
	// shard removes a rule's entries after the rule is gone, or names another
	// VPC, and drains them for up to its drain limit, so the VPC's attachments
	// stay in enforce mode until then. The node-local exit table belongs to the
	// shard's process and is not pinned where this one could read when it is
	// empty, so the wait is a bound, not a reading. Nothing reports its end, so
	// follow arms one timer for the earliest.
	releasing map[string]time.Time
	hold      time.Duration
	now       func() time.Time
	// rearm tells follow that a hold was added outside its own read.
	rearm chan struct{}
}

// SeedHold starts a release hold for each VPC no rule names now, for the full
// hold from this moment. galactic-cni calls it on its first pass with the VPCs
// whose rows it finds enforced: a rule may have gone while it was down, and the
// shard may still hold the entries. A restart therefore at most doubles the
// time a VPC stays enforced after its last rule. A hold already running keeps
// its own end.
func (h *ruleHolder) SeedHold(vpcs []string) {
	h.mu.Lock()
	for _, vpc := range vpcs {
		if _, named := h.held[ruleAttachmentKey{vpc: vpc}]; named {
			continue
		}
		if _, running := h.releasing[vpc]; !running {
			h.releasing[vpc] = h.now().Add(h.hold)
		}
	}
	h.mu.Unlock()
	select {
	case h.rearm <- struct{}{}:
	default:
	}
}

// ruleReleaseHold is how long a VPC stays in enforce mode after the last rule
// naming it goes: the shard's rebind grace, the longest drain it allows, and a
// margin for the shard to notice the change. A shard that is down for longer
// leaves its entries in the table, and the VPC's attachments are then
// returned to the global mode while they still match.
const ruleReleaseHold = 2*time.Minute + config.NATExitDrainLimitMax + 5*time.Minute

// Synced reports whether the holder has read the rules at least once. Until it
// has, the source-block check runs no pass: a pass would write each row without
// enforce, which the rules, once known, would set back.
func (h *ruleHolder) Synced() bool { return h.synced.Load() }

func newRuleHolder() *ruleHolder {
	return &ruleHolder{
		held: map[ruleAttachmentKey]struct{}{}, releasing: map[string]time.Time{},
		hold: ruleReleaseHold, now: time.Now, rearm: make(chan struct{}, 1),
	}
}

// HoldsRule reports whether a rule names the attachment.
func (h *ruleHolder) HoldsRule(vpc, vpcAttachment string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.held[ruleAttachmentKey{vpc, vpcAttachment}]
	return ok
}

// HoldsRuleVPC reports whether a rule names the VPC, through any attachment of
// it, whether or not the rule's own attachment still exists, or did within the
// release hold. Such VPCs are the entries of the held set with no attachment.
func (h *ruleHolder) HoldsRuleVPC(vpc string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if _, ok := h.held[ruleAttachmentKey{vpc: vpc}]; ok {
		return true
	}
	until, ok := h.releasing[vpc]
	return ok && h.now().Before(until)
}

// replace swaps in set and reports whether it differs from the previous one.
// A VPC the old set named and the new one does not starts its release hold.
func (h *ruleHolder) replace(set map[ruleAttachmentKey]struct{}) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	changed := len(set) != len(h.held)
	if !changed {
		for k := range set {
			if _, ok := h.held[k]; !ok {
				changed = true
				break
			}
		}
	}
	for k := range h.held {
		if _, ok := set[k]; !ok && k.attachment == "" {
			h.releasing[k.vpc] = h.now().Add(h.hold)
		}
	}
	for k := range set {
		if k.attachment == "" {
			delete(h.releasing, k.vpc)
		}
	}
	h.held = set
	return changed
}

// nextRelease returns when the earliest release hold ends, and false when none
// is running.
func (h *ruleHolder) nextRelease() (time.Time, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var first time.Time
	for _, t := range h.releasing {
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	return first, !first.IsZero()
}

// expire forgets the release holds that have ended and reports whether any had.
func (h *ruleHolder) expire() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	var any bool
	for vpc, until := range h.releasing {
		if !h.now().Before(until) {
			delete(h.releasing, vpc)
			any = true
		}
	}
	return any
}

// heldAttachments resolves each rule's workload reference to the attachment's
// identifiers, and to its VPC. A rule whose attachment does not exist holds no
// attachment, but its VPC is still held, found through any other attachment
// the rule's namespace has in the VPC it names: the other attachments of that
// VPC stay checked in enforce mode while the rule is there, since the shard
// keeps the rule's entries for a grace period when the holder goes. An
// attachment that belongs to another VPC than the rule names holds nothing.
//
// Only a holder placed on node holds anything here: the exit entries match
// traffic that leaves the holder's node, so the VPC's attachments on other nodes
// are not made stricter by the rule, and keep the audit-first rollout. A holder
// that has no node yet holds nothing until it has one.
func heldAttachments(ctx context.Context, r client.Reader, node string) (map[ruleAttachmentKey]struct{}, error) {
	var rules bgpv1alpha1.EgressExitRuleList
	if err := r.List(ctx, &rules); err != nil {
		return nil, fmt.Errorf("list EgressExitRules: %w", err)
	}
	out := map[ruleAttachmentKey]struct{}{}
	for _, rule := range rules.Items {
		ref := rule.Spec.WorkloadRef
		var atts cloudv1alpha1.VPCAttachmentList
		if err := r.List(ctx, &atts, client.InNamespace(ref.Namespace)); err != nil {
			return nil, fmt.Errorf("list VPCAttachments in %s: %w", ref.Namespace, err)
		}
		for i := range atts.Items {
			att := &atts.Items[i]
			if att.Name != ref.VPCAttachmentRef || att.Spec.VPC.Name != ref.VPCRef ||
				att.Status.VPC == "" || att.Status.Node != node {
				continue
			}
			out[ruleAttachmentKey{vpc: att.Status.VPC}] = struct{}{}
			if att.Status.VPCAttachment != "" {
				out[ruleAttachmentKey{att.Status.VPC, att.Status.VPCAttachment}] = struct{}{}
			}
		}
	}
	return out, nil
}

// follow reads the rules with read after each signal on refresh, until ctx
// ends. It calls onChange when the held set changes and after the first
// successful read, which is also when the holder becomes Synced.
func (h *ruleHolder) follow(ctx context.Context, refresh <-chan struct{},
	read func() (map[ruleAttachmentKey]struct{}, error), onChange func(),
) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	// arm points the one timer at the end of the earliest release hold, the one
	// thing here no event reports: a hold ends by the clock.
	arm := func() {
		timer.Stop()
		select {
		case <-timer.C:
		default:
		}
		if at, ok := h.nextRelease(); ok {
			timer.Reset(max(at.Sub(h.now()), 0))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.rearm:
			arm()
			continue
		case <-timer.C:
			if h.expire() {
				onChange()
			}
			arm()
			continue
		case <-refresh:
		}
		set, err := read()
		if err != nil {
			slog.Warn("Cannot read the exit rules for the tenant source-block check", "err", err)
			continue
		}
		changed := h.replace(set)
		arm()
		if first := !h.synced.Swap(true); first || changed {
			onChange()
		}
	}
}

// newTenantRuleHolder returns the answer to "does this attachment hold a
// dedicated-egress rule", fed by informers on the rules and the attachments.
// onChange runs when the set of attachments that hold a rule changes, and once
// the first read of the rules is in. The holder reports Synced false until then,
// and the check holds its passes.
func newTenantRuleHolder(ctx context.Context, node string, onChange func()) (tenantsrc.RuleHolder, error) {
	restConfig, err := newRestConfigFn()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster config: %w", err)
	}
	c, err := newRuleCacheFn(restConfig, cache.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("create exit rule cache: %w", err)
	}
	return followRules(ctx, c, node, onChange)
}

// newRuleCacheFn is an override point so tests can feed the holder without a
// cluster.
var newRuleCacheFn = cache.New

// followRules feeds a holder from the cache c, which it starts, and returns it.
func followRules(ctx context.Context, c cache.Cache, node string, onChange func()) (*ruleHolder, error) {
	holder := newRuleHolder()
	refresh := make(chan struct{}, 1)
	poke := func(any) {
		select {
		case refresh <- struct{}{}:
		default:
		}
	}
	for _, obj := range []client.Object{&bgpv1alpha1.EgressExitRule{}, &cloudv1alpha1.VPCAttachment{}} {
		informer, err := c.GetInformer(ctx, obj, cache.BlockUntilSynced(false))
		if err != nil {
			return nil, fmt.Errorf("get %T informer: %w", obj, err)
		}
		if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
			AddFunc: poke, UpdateFunc: func(_, n any) { poke(n) }, DeleteFunc: poke,
		}); err != nil {
			return nil, fmt.Errorf("watch %T: %w", obj, err)
		}
	}
	go func() {
		if err := c.Start(ctx); err != nil {
			slog.Error("Exit rule watch stopped", "err", err)
		}
	}()
	go func() {
		if !c.WaitForCacheSync(ctx) {
			return
		}
		poke(nil)
		holder.follow(ctx, refresh, func() (map[ruleAttachmentKey]struct{}, error) {
			return heldAttachments(ctx, c, node)
		}, onChange)
	}()
	return holder, nil
}
