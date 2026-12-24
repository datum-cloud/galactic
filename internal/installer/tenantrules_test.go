// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

func exitRuleFor(name, vpc, attachment string) *bgpv1alpha1.EgressExitRule {
	const ns = "p"
	return &bgpv1alpha1.EgressExitRule{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: bgpv1alpha1.EgressExitRuleSpec{
			WorkloadRef: bgpv1alpha1.EgressExitWorkloadRef{Namespace: ns, VPCRef: vpc, VPCAttachmentRef: attachment},
		},
	}
}

func attachmentNamed(name, ns, vpcName, vpcID, attID string) *cloudv1alpha1.VPCAttachment {
	return &cloudv1alpha1.VPCAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       cloudv1alpha1.VPCAttachmentSpec{VPC: cloudv1alpha1.VPCRef{Name: vpcName}},
		Status:     cloudv1alpha1.VPCAttachmentStatus{VPC: vpcID, VPCAttachment: attID},
	}
}

func TestRuleHolderFollowsRulesAndAttachments(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		attachmentNamed("nic-1", "p", "vpc-a", "vpcid1", "att1"),
		attachmentNamed("nic-2", "p", "vpc-b", "vpcid2", "att2"),
		attachmentNamed("nic-3", "p", "vpc-c", "vpcid3", "att3"),
		exitRuleFor("r1", "vpc-a", "nic-1"),
		// Names a VPC the attachment is not in, so it holds nothing.
		exitRuleFor("r2", "vpc-x", "nic-2"),
		// Names an attachment that does not exist.
		exitRuleFor("r3", "vpc-a", "gone"),
	).Build()

	h := newRuleHolder()
	set, err := heldAttachments(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !h.replace(set) {
		t.Fatal("the first set was not reported as a change")
	}
	if !h.HoldsRule("vpcid1", "att1") || h.HoldsRule("vpcid2", "att2") || h.HoldsRule("vpcid3", "att3") {
		t.Fatalf("held = %v", set)
	}
	if h.replace(set) {
		t.Error("an identical set was reported as a change")
	}

	// A rule for the third workload appears: the holder changes, which is what
	// kicks a source-check pass.
	if err := c.Create(ctx, exitRuleFor("r4", "vpc-c", "nic-3")); err != nil {
		t.Fatal(err)
	}
	set, err = heldAttachments(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !h.replace(set) || !h.HoldsRule("vpcid3", "att3") {
		t.Fatalf("a new rule did not make its attachment a holder: %v", set)
	}

	// A rule goes.
	if err := c.Delete(ctx, exitRuleFor("r1", "vpc-a", "nic-1")); err != nil {
		t.Fatal(err)
	}
	set, err = heldAttachments(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !h.replace(set) || h.HoldsRule("vpcid1", "att1") {
		t.Fatalf("a deleted rule left its attachment a holder: %v", set)
	}
}

// The holder is not synced until its first read of the rules, which is also
// when it asks for a pass; a later change of the set asks again and an
// unchanged set does not.
func TestRuleHolderReportsSyncedAndCallsOnChange(t *testing.T) {
	h := newRuleHolder()
	if h.Synced() {
		t.Fatal("a holder that has read nothing reports synced")
	}
	refresh := make(chan struct{}, 1)
	sets := make(chan map[ruleAttachmentKey]struct{}, 4)
	changes := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.follow(ctx, refresh, func() (map[ruleAttachmentKey]struct{}, error) { return <-sets, nil },
			func() { changes <- struct{}{} })
		close(done)
	}()
	wait := func(what string) {
		t.Helper()
		select {
		case <-changes:
		case <-time.After(2 * time.Second):
			t.Fatalf("onChange was not called: %s", what)
		}
	}
	quiet := func(what string) {
		t.Helper()
		select {
		case <-changes:
			t.Fatalf("onChange was called: %s", what)
		case <-time.After(100 * time.Millisecond):
		}
	}

	sets <- map[ruleAttachmentKey]struct{}{}
	refresh <- struct{}{}
	wait("the first read, with no rules")
	if !h.Synced() {
		t.Error("the holder is not synced after its first read")
	}
	sets <- map[ruleAttachmentKey]struct{}{}
	refresh <- struct{}{}
	quiet("an unchanged set")
	sets <- map[ruleAttachmentKey]struct{}{{"v1", "a1"}: {}}
	refresh <- struct{}{}
	wait("a rule appeared")
	if !h.HoldsRule("v1", "a1") {
		t.Error("the new rule is not held")
	}
	cancel()
	<-done
}

// Deleting the holder's attachment leaves its VPC held while the rule exists,
// so the other attachments of the VPC stay checked in enforce mode; the holder
// itself no longer holds anything. With no attachment of the VPC left there is
// nothing to protect.
func TestRuleHolderKeepsTheVPCWhenTheHoldersAttachmentIsGone(t *testing.T) {
	ctx := context.Background()
	holder := attachmentNamed("nic-1", "p", "vpc-a", "vpcid1", "att1")
	peer := attachmentNamed("nic-4", "p", "vpc-a", "vpcid1", "att4")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(peer, exitRuleFor("r1", "vpc-a", "nic-1")).Build()
	set, err := heldAttachments(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	h := newRuleHolder()
	h.replace(set)
	if !h.HoldsRuleVPC("vpcid1") {
		t.Errorf("held = %v, want the VPC held through the peer", set)
	}
	if h.HoldsRule("vpcid1", "att1") || h.HoldsRule("vpcid1", "att4") {
		t.Errorf("held = %v, want no attachment held while the holder is gone", set)
	}

	// With the holder there, it is held too, and so is its VPC.
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(holder, peer, exitRuleFor("r1", "vpc-a", "nic-1")).Build()
	if set, err = heldAttachments(ctx, c); err != nil {
		t.Fatal(err)
	}
	h.replace(set)
	if !h.HoldsRule("vpcid1", "att1") || h.HoldsRule("vpcid1", "att4") || !h.HoldsRuleVPC("vpcid1") {
		t.Errorf("held = %v", set)
	}
	if h.HoldsRuleVPC("vpcid2") {
		t.Error("a VPC no rule names is held")
	}

	// No attachment of the VPC left: nothing is held.
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(exitRuleFor("r1", "vpc-a", "nic-1")).Build()
	if set, err = heldAttachments(ctx, c); err != nil || len(set) != 0 {
		t.Errorf("held = %v err = %v, want nothing", set, err)
	}
}

// stubCache is a controller-runtime cache whose informers are not backed by a
// server. It reads from a fake client and keeps the handlers registered on it,
// so a test drives the same events the real informers deliver.
type stubCache struct {
	cache.Cache
	reader client.Reader

	mu       sync.Mutex
	handlers []toolscache.ResourceEventHandler
}

func (s *stubCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return s.reader.Get(ctx, key, obj, opts...)
}

func (s *stubCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return s.reader.List(ctx, list, opts...)
}

func (s *stubCache) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	return &stubInformer{s: s}, nil
}

func (s *stubCache) Start(ctx context.Context) error { <-ctx.Done(); return nil }

func (s *stubCache) WaitForCacheSync(context.Context) bool { return true }

func (s *stubCache) fire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.handlers {
		h.OnAdd(nil, false)
	}
}

type stubInformer struct {
	cache.Informer
	s *stubCache
}

func (i *stubInformer) AddEventHandler(
	h toolscache.ResourceEventHandler,
) (toolscache.ResourceEventHandlerRegistration, error) {
	i.s.mu.Lock()
	defer i.s.mu.Unlock()
	i.s.handlers = append(i.s.handlers, h)
	return nil, nil
}

// followRules calls the callback it was given once the first read is in and
// again when a rule or an attachment change changes the held set. An empty
// callback, or informer handlers that are not registered, fail this.
func TestFollowRulesCallsOnChangeAndWatchesTheInformers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		attachmentNamed("nic-1", "p", "vpc-a", "vpcid1", "att1"),
		attachmentNamed("nic-2", "p", "vpc-b", "vpcid2", "att2"),
		exitRuleFor("r1", "vpc-a", "nic-1"),
	).Build()
	sc := &stubCache{reader: reader}
	changes := make(chan struct{}, 8)
	holder, err := followRules(ctx, sc, func() { changes <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	wait := func(what string) {
		t.Helper()
		select {
		case <-changes:
		case <-time.After(2 * time.Second):
			t.Fatalf("onChange was not called: %s", what)
		}
	}
	wait("the first read of the rules")
	if !holder.Synced() || !holder.HoldsRule("vpcid1", "att1") {
		t.Fatalf("synced = %v, holds = %v", holder.Synced(), holder.HoldsRule("vpcid1", "att1"))
	}
	if len(sc.handlers) != 2 {
		t.Fatalf("%d informer handlers, want one for the rules and one for the attachments", len(sc.handlers))
	}

	if err := reader.Create(ctx, exitRuleFor("r2", "vpc-b", "nic-2")); err != nil {
		t.Fatal(err)
	}
	sc.fire()
	wait("a new rule")
	if !holder.HoldsRule("vpcid2", "att2") {
		t.Error("the new rule's attachment is not held")
	}
}
