// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller"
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
		*result.Priority != handler.LowPriority {
		t.Fatalf("periodic recheck after %v at priority %s, want after %v at %d", result.RequeueAfter,
			priorityString(result.Priority), serviceRouteMapResyncInterval, handler.LowPriority)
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

func priorityString(p *int) string {
	if p == nil {
		return "unset"
	}
	return strconv.Itoa(*p)
}

// requeueRecord is one requeue controller-runtime made after a reconcile.
type requeueRecord struct {
	dequeued int
	opts     priorityqueue.AddOpts
}

// recordingQueue is a real priority queue that reports the priority of the
// first request it hands out and the options of the first re-add after it.
type recordingQueue struct {
	priorityqueue.PriorityQueue[reconcile.Request]
	dequeued chan int
	added    chan priorityqueue.AddOpts
}

func (q *recordingQueue) GetWithPriority() (reconcile.Request, int, bool) {
	req, priority, shutdown := q.PriorityQueue.GetWithPriority()
	select {
	case q.dequeued <- priority:
	default:
	}
	return req, priority, shutdown
}

func (q *recordingQueue) AddWithOpts(opts priorityqueue.AddOpts, items ...reconcile.Request) {
	select {
	case q.added <- opts:
	default:
	}
	q.PriorityQueue.AddWithOpts(opts, items...)
}

// requeueAfterLowPriorityDequeue runs r in a real controller-runtime
// controller on a real priority queue that holds only req, added at low
// priority as a periodic recheck or a fan-out adds it, and returns how the
// controller re-added req after the reconcile.
func requeueAfterLowPriorityDequeue(t *testing.T, r reconcile.Reconciler, req reconcile.Request) requeueRecord {
	t.Helper()
	q := &recordingQueue{dequeued: make(chan int, 1), added: make(chan priorityqueue.AddOpts, 1)}
	c, err := controller.NewTypedUnmanaged("service-route-retry-"+t.Name(), controller.TypedOptions[reconcile.Request]{
		Reconciler:         r,
		SkipNameValidation: new(true),
		NewQueue: func(name string, limiter workqueue.TypedRateLimiter[reconcile.Request],
		) workqueue.TypedRateLimitingInterface[reconcile.Request] {
			q.PriorityQueue = priorityqueue.New(name, func(o *priorityqueue.Opts[reconcile.Request]) {
				o.RateLimiter = limiter
			})
			q.PriorityQueue.AddWithOpts(priorityqueue.AddOpts{Priority: new(handler.LowPriority)}, req)
			return q
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Start(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	var got requeueRecord
	for _, wait := range []func() bool{
		func() bool {
			select {
			case got.dequeued = <-q.dequeued:
				return true
			case <-time.After(10 * time.Second):
				return false
			}
		},
		func() bool {
			select {
			case got.opts = <-q.added:
				return true
			case <-time.After(10 * time.Second):
				return false
			}
		},
	} {
		if !wait() {
			t.Fatal("controller did not reconcile and requeue the policy")
		}
	}
	if got.dequeued != handler.LowPriority {
		t.Fatalf("dequeued at priority %d, want %d", got.dequeued, handler.LowPriority)
	}
	return got
}

// A policy reached by a periodic recheck or a fan-out runs at low priority.
// Its retries for a held consumer or an error are not rechecks and must come
// back at the default priority, ahead of the other policies' rechecks.
func TestRetryAfterLowPriorityDequeueUsesDefaultPriority(t *testing.T) {
	statusFails := func(r *ServiceRoutePolicyReconciler) {
		r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
			SubResourceUpdate: func(context.Context, client.Client, string, client.Object,
				...client.SubResourceUpdateOption,
			) error {
				return errors.New("status update failed")
			},
		})
	}
	for _, tc := range []struct {
		name        string
		setup       func(*ServiceRoutePolicyReconciler)
		after       time.Duration
		rateLimited bool
	}{
		{"held consumer", func(r *ServiceRoutePolicyReconciler) {
			r.Programmer = &holdingProgrammer{holding: true}
		}, heldInterfaceRetry, false},
		{"program failure", func(r *ServiceRoutePolicyReconciler) {
			r.Programmer = &retryRouteProgrammer{failApply: 1}
		}, 0, true},
		{"status failure on a result carrying the recheck", func(r *ServiceRoutePolicyReconciler) {
			expired := r.Now().Add(2 * time.Minute)
			r.Now = func() time.Time { return expired }
			statusFails(r)
		}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, p, _ := pscFixture(t)
			tc.setup(r)
			req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}}
			got := requeueAfterLowPriorityDequeue(t, r, req)
			if got.opts.Priority == nil || *got.opts.Priority != 0 {
				t.Fatalf("requeued at priority %s, want 0", priorityString(got.opts.Priority))
			}
			if got.opts.After != tc.after || got.opts.RateLimited != tc.rateLimited {
				t.Fatalf("requeue after %v, rate limited %v, want after %v, rate limited %v",
					got.opts.After, got.opts.RateLimited, tc.after, tc.rateLimited)
			}
		})
	}
}

// A periodic recheck reached at low priority stays at low priority.
func TestRecheckAfterLowPriorityDequeueStaysLow(t *testing.T) {
	r, p, _ := pscFixture(t)
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}}
	got := requeueAfterLowPriorityDequeue(t, r, req)
	if got.opts.Priority == nil || *got.opts.Priority != handler.LowPriority || got.opts.After == 0 {
		t.Fatalf("recheck requeued after %v at priority %s, want after a delay at %d",
			got.opts.After, priorityString(got.opts.Priority), handler.LowPriority)
	}
}
