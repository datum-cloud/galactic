// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"go.datum.net/galactic/internal/config"
)

// A rule that is deleted, or pointed at another VPC, leaves the shard to remove
// its entries, which it may not have done yet or may never do while it is down.
// The VPC stays held for the release hold, so its attachments are not returned
// to the global mode while entries that match them may be live; it is released
// once the hold has run out, and a rule that names it again cancels the hold.
func TestRuleDeletedWhileTheShardIsDownKeepsNeighboursEnforcedUntilTheHoldEnds(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		attachmentNamed("nic-1", "vpc-a", "vpcid1", "att1"),
		attachmentNamed("nic-2", "vpc-b", "vpcid2", "att2"),
		exitRuleFor("r1", "vpc-a", "nic-1"),
	).Build()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := newRuleHolder()
	h.now = func() time.Time { return now }
	update := func() {
		t.Helper()
		set, err := heldAttachments(ctx, c, tsNode)
		if err != nil {
			t.Fatal(err)
		}
		h.replace(set)
	}
	update()
	if !h.HoldsRuleVPC("vpcid1") {
		t.Fatal("the VPC of a rule is not held")
	}

	// The rule is deleted: the VPC stays held, the attachment no longer holds.
	if err := c.Delete(ctx, exitRuleFor("r1", "vpc-a", "nic-1")); err != nil {
		t.Fatal(err)
	}
	update()
	if h.HoldsRule("vpcid1", "att1") || !h.HoldsRuleVPC("vpcid1") {
		t.Fatalf("after the delete: holds rule = %v, holds VPC = %v",
			h.HoldsRule("vpcid1", "att1"), h.HoldsRuleVPC("vpcid1"))
	}
	now = now.Add(h.hold - time.Second)
	if !h.HoldsRuleVPC("vpcid1") {
		t.Error("the VPC was released before the hold ended")
	}
	if ruleReleaseHold <= 2*time.Minute+config.NATExitDrainLimitMax {
		t.Errorf("the hold %v is not longer than the rebind grace plus the longest drain", ruleReleaseHold)
	}

	// A rule naming the VPC again cancels the hold: it is held by the rule, and
	// when that goes the hold starts afresh.
	if err := c.Create(ctx, exitRuleFor("r2", "vpc-a", "nic-1")); err != nil {
		t.Fatal(err)
	}
	update()
	if len(h.releasing) != 0 {
		t.Fatalf("a rule naming the VPC left a hold running: %v", h.releasing)
	}
	if err := c.Delete(ctx, exitRuleFor("r2", "vpc-a", "nic-1")); err != nil {
		t.Fatal(err)
	}
	update()
	now = now.Add(h.hold - time.Second)
	if !h.HoldsRuleVPC("vpcid1") {
		t.Error("the new hold was cut short by the old one")
	}
	now = now.Add(2 * time.Second)
	if h.HoldsRuleVPC("vpcid1") {
		t.Error("the VPC stayed held after the hold ended")
	}
}

// Pointing the rule at another VPC releases the first one the same way.
func TestRulePointedAtAnotherVPCHoldsTheFirstOne(t *testing.T) {
	ctx := context.Background()
	rule := exitRuleFor("r1", "vpc-a", "nic-1")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		attachmentNamed("nic-1", "vpc-a", "vpcid1", "att1"),
		attachmentNamed("nic-2", "vpc-b", "vpcid2", "att2"),
		rule,
	).Build()
	h := newRuleHolder()
	set, err := heldAttachments(ctx, c, tsNode)
	if err != nil {
		t.Fatal(err)
	}
	h.replace(set)
	rule.Spec.WorkloadRef.VPCRef, rule.Spec.WorkloadRef.VPCAttachmentRef = "vpc-b", "nic-2"
	if err := c.Update(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if set, err = heldAttachments(ctx, c, tsNode); err != nil {
		t.Fatal(err)
	}
	h.replace(set)
	if !h.HoldsRuleVPC("vpcid2") || !h.HoldsRuleVPC("vpcid1") {
		t.Errorf("held VPCs: new = %v, old = %v, want both", h.HoldsRuleVPC("vpcid2"), h.HoldsRuleVPC("vpcid1"))
	}
}

// readFrom returns a read function that reports the sets sent on sets, and
// fails with the context's error once the channel closes.
func readFrom(sets chan map[ruleAttachmentKey]struct{}) func() (map[ruleAttachmentKey]struct{}, error) {
	return func() (map[ruleAttachmentKey]struct{}, error) {
		set, ok := <-sets
		if !ok {
			return nil, errors.New("no more rule sets")
		}
		return set, nil
	}
}

// follow asks for a pass when a release hold ends, since nothing else reports
// it, and the VPC is no longer held by then.
func TestFollowCallsOnChangeWhenAReleaseHoldEnds(t *testing.T) {
	h := newRuleHolder()
	h.hold = 50 * time.Millisecond
	refresh := make(chan struct{}, 1)
	sets := make(chan map[ruleAttachmentKey]struct{}, 2)
	changes := make(chan struct{}, 8)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.follow(ctx, refresh, readFrom(sets), func() { changes <- struct{}{} })
	wait := func(what string) {
		t.Helper()
		select {
		case <-changes:
		case <-time.After(5 * time.Second):
			t.Fatalf("onChange was not called: %s", what)
		}
	}

	sets <- map[ruleAttachmentKey]struct{}{{vpc: "vpcid1"}: {}}
	refresh <- struct{}{}
	wait("the first read")
	sets <- map[ruleAttachmentKey]struct{}{}
	refresh <- struct{}{}
	wait("the rule going")
	wait("the release hold ending")
	if h.HoldsRuleVPC("vpcid1") {
		t.Error("the VPC is still held after the hold ended")
	}
}
