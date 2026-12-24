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

	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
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
}

// Synced reports whether the holder has read the rules at least once. Until it
// has, the source-block check runs no pass: a pass would write each row without
// enforce, which the rules, once known, would set back.
func (h *ruleHolder) Synced() bool { return h.synced.Load() }

func newRuleHolder() *ruleHolder { return &ruleHolder{held: map[ruleAttachmentKey]struct{}{}} }

// HoldsRule reports whether a rule names the attachment.
func (h *ruleHolder) HoldsRule(vpc, vpcAttachment string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.held[ruleAttachmentKey{vpc, vpcAttachment}]
	return ok
}

// HoldsRuleVPC reports whether a rule names the VPC, through any attachment of
// it, whether or not the rule's own attachment still exists. Such VPCs are the
// entries of the held set with no attachment.
func (h *ruleHolder) HoldsRuleVPC(vpc string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.held[ruleAttachmentKey{vpc: vpc}]
	return ok
}

// replace swaps in set and reports whether it differs from the previous one.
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
	h.held = set
	return changed
}

// heldAttachments resolves each rule's workload reference to the attachment's
// identifiers, and to its VPC. A rule whose attachment does not exist holds no
// attachment, but its VPC is still held, found through any other attachment
// the rule's namespace has in the VPC it names: the other attachments of that
// VPC stay checked in enforce mode while the rule is there, since the shard
// keeps the rule's entries for a grace period when the holder goes. An
// attachment that belongs to another VPC than the rule names holds nothing.
func heldAttachments(ctx context.Context, r client.Reader) (map[ruleAttachmentKey]struct{}, error) {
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
			if att.Spec.VPC.Name != ref.VPCRef || att.Status.VPC == "" {
				continue
			}
			out[ruleAttachmentKey{vpc: att.Status.VPC}] = struct{}{}
			if att.Name == ref.VPCAttachmentRef && att.Status.VPCAttachment != "" {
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
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh:
		}
		set, err := read()
		if err != nil {
			slog.Warn("Cannot read the exit rules for the tenant source-block check", "err", err)
			continue
		}
		changed := h.replace(set)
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
func newTenantRuleHolder(ctx context.Context, onChange func()) (tenantsrc.RuleHolder, error) {
	restConfig, err := newRestConfigFn()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster config: %w", err)
	}
	c, err := cache.New(restConfig, cache.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("create exit rule cache: %w", err)
	}
	return followRules(ctx, c, onChange)
}

// followRules feeds a holder from the cache c, which it starts, and returns it.
func followRules(ctx context.Context, c cache.Cache, onChange func()) (*ruleHolder, error) {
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
			return heldAttachments(ctx, c)
		}, onChange)
	}()
	return holder, nil
}
