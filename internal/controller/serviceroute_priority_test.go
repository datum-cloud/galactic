// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	edgeapi "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/serviceroute"
)

// requeueAfterReconcile re-adds req the way the controller does after a
// reconcile that ran at priority and returned result.
func requeueAfterReconcile(q priorityqueue.PriorityQueue[reconcile.Request], req reconcile.Request,
	priority int, result ctrl.Result,
) {
	if result.Priority != nil {
		priority = *result.Priority
	}
	q.AddWithOpts(priorityqueue.AddOpts{After: result.RequeueAfter, Priority: new(priority)}, req)
}

// A new consumer of one policy must not wait for every other policy. Every
// programmed policy sits in the queue for its periodic recheck, and a policy's
// spec change requeues all of them. The event aimed at the changed policy, or
// at its new edge consumer, must put that policy first, even though it was
// the last to be requeued.
func TestTargetedPolicyEventOvertakesResync(t *testing.T) {
	const others = 40
	pin := networkv1alpha1.ServiceRouteEdgeServiceReference{Namespace: requeueNS, Name: "gateway", UID: "priority-grant"}
	// The target sorts last by name too, so neither its place in the resync
	// nor its place in the fan-out puts it first.
	target := requeuePolicy("z-dns", "dns", map[string]string{requeueRole: requeueGuest}, nil)
	target.Spec.EdgeServiceRefs = []networkv1alpha1.ServiceRouteEdgeServiceReference{pin}
	policies := make([]*networkv1alpha1.ServiceRoutePolicy, 0, others+1)
	for i := range others {
		policies = append(policies, requeuePolicy(fmt.Sprintf("p%02d", i), "dns", nil, nil))
	}
	policies = append(policies, target)
	objs := make([]client.Object, 0, 1+len(policies))
	objs = append(objs, requeueEndpoint("dns", nil, nil))
	for _, p := range policies {
		objs = append(objs, p)
	}
	scheme := runtime.NewScheme()
	utilruntime.Must(networkv1alpha1.AddToScheme(scheme))
	utilruntime.Must(edgeapi.AddToScheme(scheme))
	r := &ServiceRoutePolicyReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()}
	ctx := context.Background()
	endpoint := &networkv1alpha1.ServiceEndpoint{}
	intents := []serviceroute.RouteIntent{{}}

	changed := target.DeepCopy()
	changed.ResourceVersion, changed.Generation = "2", 2
	policyChange := event.UpdateEvent{ObjectOld: target, ObjectNew: changed}
	attachment := &edgeapi.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{
		Namespace: "providers", Name: "ea-pod-grant", ResourceVersion: "1",
	}}
	attachment.Spec.ServiceRef = edgeapi.EdgeServiceReference(pin)
	ready := attachment.DeepCopy()
	ready.ResourceVersion = "2"
	attachmentChange := event.UpdateEvent{ObjectOld: attachment, ObjectNew: ready}

	fanOut := func(q priorityqueue.PriorityQueue[reconcile.Request]) {
		fanOutAtResyncPriority(r.policyEventPolicies).Update(ctx, policyChange, q)
	}
	for _, tc := range []struct {
		name   string
		events []func(priorityqueue.PriorityQueue[reconcile.Request])
	}{
		{"spec change, fan-out first", []func(priorityqueue.PriorityQueue[reconcile.Request]){
			fanOut,
			func(q priorityqueue.PriorityQueue[reconcile.Request]) {
				(&handler.EnqueueRequestForObject{}).Update(ctx, policyChange, q)
			},
		}},
		{"spec change, fan-out last", []func(priorityqueue.PriorityQueue[reconcile.Request]){
			func(q priorityqueue.PriorityQueue[reconcile.Request]) {
				(&handler.EnqueueRequestForObject{}).Update(ctx, policyChange, q)
			},
			fanOut,
		}},
		{"edge attachment event during a fan-out", []func(priorityqueue.PriorityQueue[reconcile.Request]){
			fanOut,
			func(q priorityqueue.PriorityQueue[reconcile.Request]) {
				handler.EnqueueRequestsFromMapFunc(r.edgeServicePolicies).Update(ctx, attachmentChange, q)
			},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := priorityqueue.New[reconcile.Request]("service-route-priority-test")
			defer q.ShutDown()
			for _, p := range policies {
				requeueAfterReconcile(q, policyRequest(p), 0, serviceRouteRequeue(p, endpoint, intents, time.Now()))
			}
			for _, fire := range tc.events {
				fire(q)
			}
			if n := q.Len(); n != len(policies) {
				t.Fatalf("%d policies ready, want %d", n, len(policies))
			}
			req, _, _ := q.GetWithPriority()
			if req.Name != target.Name {
				t.Fatalf("reconciled %s first, want %s", req.Name, target.Name)
			}
		})
	}
}

// Without targeted work the periodic recheck still runs when it is due.
func TestResyncRunsWhenNothingElseIsQueued(t *testing.T) {
	q := priorityqueue.New[reconcile.Request]("service-route-resync-test")
	defer q.ShutDown()
	policy := requeuePolicy("dns", "dns", nil, nil)
	result := serviceRouteRequeue(policy, &networkv1alpha1.ServiceEndpoint{}, []serviceroute.RouteIntent{{}}, time.Now())
	if result.RequeueAfter != serviceRouteMapResyncInterval || result.Priority == nil ||
		*result.Priority != resyncPriority {
		t.Fatalf("periodic recheck %+v", result)
	}
	result.RequeueAfter = time.Millisecond
	requeueAfterReconcile(q, policyRequest(policy), 0, result)
	done := make(chan reconcile.Request, 1)
	go func() {
		req, _, _ := q.GetWithPriority()
		done <- req
	}()
	select {
	case req := <-done:
		if req.Name != policy.Name {
			t.Fatalf("got %s", req.Name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("periodic recheck never became ready")
	}
}
