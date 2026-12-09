// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/serviceroute"
)

// requeuePriority is the priority controller-runtime requeues result at: its
// own, or else the priority the request was dequeued at.
func requeuePriority(result ctrl.Result, dequeued int) int {
	if result.Priority != nil {
		return *result.Priority
	}
	return dequeued
}

func producerRenewedAgo(now time.Time, ago time.Duration) *networkv1alpha1.ServiceEndpoint {
	renewed := metav1.NewTime(now.Add(-ago))
	return &networkv1alpha1.ServiceEndpoint{Status: networkv1alpha1.ServiceEndpointStatus{
		Producers: []networkv1alpha1.ServiceEndpointProducerStatus{{
			Namespace: testServiceRoutePolicyNamespace, Name: "resolver-a", AttachmentUID: "uid-a",
			Node: "node-a", Port: 8053, State: networkv1alpha1.BackendHealthHealthy, Reason: "ProbeSucceeded",
			RenewTime: &renewed,
		}},
	}}
}

// The map resync of a programmed policy is queued below event-driven work,
// whatever priority the policy was last queued at. A producer report's
// expiry, which moves consumers, is not.
func TestServiceRouteRequeuePriority(t *testing.T) {
	now := time.Now()
	intents := []serviceroute.RouteIntent{{}}
	policy := &networkv1alpha1.ServiceRoutePolicy{}
	frontend := &networkv1alpha1.ServiceRoutePolicy{Spec: networkv1alpha1.ServiceRoutePolicySpec{
		Frontend: &networkv1alpha1.ServiceRouteFrontend{Address: "fd00::53"},
	}}
	lifetime := networkv1alpha1.ServiceEndpointProducerReportLifetime
	for _, tc := range []struct {
		name         string
		policy       *networkv1alpha1.ServiceRoutePolicy
		endpoint     *networkv1alpha1.ServiceEndpoint
		intents      []serviceroute.RouteIntent
		wantAfter    time.Duration
		wantPriority int
	}{
		{"programmed policy", policy, &networkv1alpha1.ServiceEndpoint{}, intents,
			serviceRouteMapResyncInterval, handler.LowPriority},
		{"frontend with no local intents", frontend, &networkv1alpha1.ServiceEndpoint{}, nil,
			serviceRouteMapResyncInterval, handler.LowPriority},
		{"producer report expires before the resync", policy, producerRenewedAgo(now, lifetime-5*time.Second),
			intents, 5 * time.Second, eventPriority},
		{"producer report expires after the resync", policy, producerRenewedAgo(now, 0), intents,
			serviceRouteMapResyncInterval, handler.LowPriority},
	} {
		result := serviceRouteRequeue(tc.policy, tc.endpoint, tc.intents, now)
		if result.RequeueAfter != tc.wantAfter {
			t.Errorf("%s: RequeueAfter = %v, want %v", tc.name, result.RequeueAfter, tc.wantAfter)
		}
		if got := requeuePriority(result, eventPriority); got != tc.wantPriority {
			t.Errorf("%s: requeue priority = %d, want %d", tc.name, got, tc.wantPriority)
		}
	}
}

// A policy holding a consumer for its interface rechecks at event priority;
// once it holds nothing it keeps the low-priority resync.
func TestServiceRouteRetryHeldPriority(t *testing.T) {
	programmer := &holdingProgrammer{holding: true}
	reconciler := &ServiceRoutePolicyReconciler{Programmer: programmer}
	key := types.NamespacedName{Namespace: testServiceRoutePolicyNamespace, Name: testServiceRouteName}

	held := reconciler.retryHeld(logr.Discard(), key, nil, resync())
	if held.RequeueAfter != heldInterfaceRetry || requeuePriority(held, handler.LowPriority) != eventPriority {
		t.Fatalf("held retry = %v at priority %d, want %v at %d", held.RequeueAfter,
			requeuePriority(held, handler.LowPriority), heldInterfaceRetry, eventPriority)
	}
	programmer.holding = false
	idle := reconciler.retryHeld(logr.Discard(), key, nil, resync())
	if idle.RequeueAfter != serviceRouteMapResyncInterval || requeuePriority(idle, eventPriority) != handler.LowPriority {
		t.Fatalf("resync = %v at priority %d, want %v at %d", idle.RequeueAfter,
			requeuePriority(idle, eventPriority), serviceRouteMapResyncInterval, handler.LowPriority)
	}
}

// A policy queued by an event, such as a new consumer's attachment becoming
// ready, runs before every resync that is already due, so it does not wait a
// pass over every programmed policy.
func TestServiceRouteEventPolicyRunsBeforeDueResyncs(t *testing.T) {
	queue := priorityqueue.New[ctrl.Request]("service-route-priority-test")
	defer queue.ShutDown()

	now := time.Now()
	resynced := serviceRouteRequeue(&networkv1alpha1.ServiceRoutePolicy{}, &networkv1alpha1.ServiceEndpoint{},
		[]serviceroute.RouteIntent{{}}, now)
	// Each of these was last queued by an event, so without a priority of
	// its own its resync would keep eventPriority.
	priority := requeuePriority(resynced, eventPriority)
	for i := range 200 {
		queue.AddWithOpts(priorityqueue.AddOpts{Priority: new(priority)},
			ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: fmt.Sprintf("policy-%d", i)}})
	}
	dns := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "dns"}}
	queue.Add(dns)

	got, gotPriority, shutdown := queue.GetWithPriority()
	if shutdown {
		t.Fatal("queue shut down")
	}
	if got != dns {
		t.Fatalf("first request = %s at priority %d, want %s ahead of 200 due resyncs", got, gotPriority, dns)
	}
}
