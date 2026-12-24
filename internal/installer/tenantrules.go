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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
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
// identifiers. A rule whose attachment does not exist, or belongs to another
// VPC than the rule names, holds nothing: nothing is dedicated to it either.
func heldAttachments(ctx context.Context, r client.Reader) (map[ruleAttachmentKey]struct{}, error) {
	var rules bgpv1alpha1.EgressExitRuleList
	if err := r.List(ctx, &rules); err != nil {
		return nil, fmt.Errorf("list EgressExitRules: %w", err)
	}
	out := map[ruleAttachmentKey]struct{}{}
	for _, rule := range rules.Items {
		ref := rule.Spec.WorkloadRef
		var att cloudv1alpha1.VPCAttachment
		err := r.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.VPCAttachmentRef}, &att)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("get VPCAttachment %s/%s: %w", ref.Namespace, ref.VPCAttachmentRef, err)
		}
		if att.Spec.VPC.Name != ref.VPCRef || att.Status.VPC == "" || att.Status.VPCAttachment == "" {
			continue
		}
		out[ruleAttachmentKey{att.Status.VPC, att.Status.VPCAttachment}] = struct{}{}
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
