// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package hostscope

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/hostattach"
	"go.datum.net/galactic/internal/edge/maintenance"
)

// countingClient counts the reads that reach the API server.
type countingClient struct {
	client.Client
	gets, lists atomic.Int64
}

func (c *countingClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	c.gets.Add(1)
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *countingClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	c.lists.Add(1)
	return c.Client.List(ctx, list, opts...)
}

func (c *countingClient) reads() int64 { return c.gets.Load() + c.lists.Load() }

// TestIdlePassIssuesNoAPIReads is the contract behind the Worker's steady
// state: a reconcile pass over a scope whose desired and host state did not
// change reads nothing from the API server, so the pass count does not set
// the request rate. Plan, Current and the edge guard Plan consults answer from
// the node's informer cache, which the test stands in for with Reader.
func TestIdlePassIssuesNoAPIReads(t *testing.T) {
	ctx := context.Background()
	s := runtime.NewScheme()
	utilruntime.Must(bgpv1alpha1.AddToScheme(s))
	utilruntime.Must(galacticv1alpha1.AddToScheme(s))
	build := func() *countingClient {
		return &countingClient{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(instance()).Build()}
	}
	direct, cached := build(), build()
	links := func() ([]hostattach.ObservedAttachment, error) { return nil, nil }
	k := newIdleKernel(direct, cached,
		&maintenance.Guard{Reader: direct, NodeName: testNode, HostLinks: links},
		&maintenance.Guard{Reader: cached, NodeName: testNode, HostLinks: links})

	gw := netip.MustParseAddr("2001:db8:ff::1")
	want := []Advertisement{{AttachmentUID: testAtt, PodUID: testPod, Addresses: []netip.Addr{gw}}}
	pass := func() {
		// Errors are irrelevant here: this test counts reads, and the unit
		// test environment has no router or VRF to find.
		_, _ = k.Plan(ctx, testVPC, true)
		_, _ = k.Plan(ctx, testVPC, false)
		_, _ = k.Current(ctx, testVPC, want)
	}

	const passes = 20
	for range passes {
		pass()
	}
	if got := direct.reads(); got != 0 {
		t.Fatalf("%d idle passes issued %d API reads (%d per pass), want 0", passes, got, got/passes)
	}
	if direct.lists.Load() != 0 {
		t.Fatalf("idle passes listed through the uncached client %d times, want 0", direct.lists.Load())
	}
	if cached.reads() == 0 {
		t.Fatal("the cached reader answered no read: the test exercised nothing")
	}
}

// TestStateChangingCallsReadUncached guards the other side: Ensure-side
// allocation, Advertise and Reclaim must not trust the cache, or two writers
// could claim the same Argument and a stale cache could hide an instance.
func TestStateChangingCallsReadUncached(t *testing.T) {
	ctx := context.Background()
	s := runtime.NewScheme()
	utilruntime.Must(bgpv1alpha1.AddToScheme(s))
	utilruntime.Must(galacticv1alpha1.AddToScheme(s))
	mk := func(objs ...client.Object) *countingClient {
		return &countingClient{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()}
	}
	direct, cached := mk(instance()), mk() // the cache has not seen the instance
	k := &Kernel{K8s: direct, Reader: cached, Namespace: testNS, Node: testNode}

	gw := netip.MustParseAddr("2001:db8:ff::1")
	want := []Advertisement{{AttachmentUID: testAtt, PodUID: testPod, Addresses: []netip.Addr{gw}}}
	if err := k.Advertise(ctx, testVPC, want); err != nil {
		t.Fatalf("Advertise with a cache that lacks the instance: %v", err)
	}
	if got := cached.reads(); got != 0 {
		t.Fatalf("Advertise read the cache %d times, want 0", got)
	}
	if direct.reads() == 0 {
		t.Fatal("Advertise read nothing from the API server")
	}
}

// TestPlanConfirmsAbsentInstanceUncached: a cache that has not yet seen an
// instance must not make Plan report a scope with no VRF as having nothing
// left, or Worker forgets the scope and releases its record.
func TestPlanConfirmsAbsentInstanceUncached(t *testing.T) {
	ctx := context.Background()
	s := runtime.NewScheme()
	utilruntime.Must(bgpv1alpha1.AddToScheme(s))
	utilruntime.Must(galacticv1alpha1.AddToScheme(s))
	direct := &countingClient{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(instance()).Build()}
	stale := &countingClient{Client: fake.NewClientBuilder().WithScheme(s).Build()}
	k := &Kernel{K8s: direct, Reader: stale, Namespace: testNS, Node: testNode}

	p, err := k.Plan(ctx, testVPC, false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Present || !p.Leftover {
		t.Fatalf("Plan = present %t, leftover %t; want a leftover instance the stale cache missed", p.Present, p.Leftover)
	}
}
