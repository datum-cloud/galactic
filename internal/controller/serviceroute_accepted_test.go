// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

func acceptedReconciler(
	t *testing.T, funcs interceptor.Funcs,
) (*ServiceRoutePolicyReconciler, *networkv1alpha1.ServiceRoutePolicy) {
	t.Helper()
	scheme := runtime.NewScheme()
	utilruntime.Must(networkv1alpha1.AddToScheme(scheme))
	policy := requeuePolicy("accept", "dns", nil, nil)
	policy.Generation = 1
	policy.UID = "accept-uid"
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&networkv1alpha1.ServiceRoutePolicy{}).
		WithObjects(policy).WithInterceptorFuncs(funcs).Build()
	r := &ServiceRoutePolicyReconciler{Client: c}
	got := &networkv1alpha1.ServiceRoutePolicy{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(policy), got); err != nil {
		t.Fatal(err)
	}
	return r, got
}

func policyAccepted(t *testing.T, r *ServiceRoutePolicyReconciler, p *networkv1alpha1.ServiceRoutePolicy) bool {
	t.Helper()
	got := &networkv1alpha1.ServiceRoutePolicy{}
	key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
	if err := r.Get(context.Background(), key, got); err != nil {
		t.Fatal(err)
	}
	return meta.IsStatusConditionTrue(got.Status.Conditions, networkv1alpha1.ConditionTypeServiceRouteAccepted)
}

func conflict() error {
	return apierrors.NewConflict(schema.GroupResource{Resource: "serviceroutepolicies"}, "accept", errors.New("stale"))
}

// A conflicting status write from another node is retried against a fresh
// copy and is not a reconcile error.
func TestSetAcceptedRetriesConflict(t *testing.T) {
	var mu sync.Mutex
	conflicts := 2
	r, p := acceptedReconciler(t, interceptor.Funcs{
		SubResourceUpdate: func(
			ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption,
		) error {
			mu.Lock()
			defer mu.Unlock()
			if conflicts > 0 {
				conflicts--
				return conflict()
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	if err := r.setAccepted(context.Background(), p, metav1.ConditionTrue, "Accepted", "policy is valid"); err != nil {
		t.Fatalf("conflict reported as error: %v", err)
	}
	if !policyAccepted(t, r, p) {
		t.Fatal("policy not accepted after conflicts")
	}
}

// Nodes that accept the same policy from the same stale copy at once all
// succeed, and the policy ends up accepted.
func TestSetAcceptedConcurrentNodes(t *testing.T) {
	r, p := acceptedReconciler(t, interceptor.Funcs{})
	const nodes = 8
	errs := make(chan error, nodes)
	var wg sync.WaitGroup
	for range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- r.setAccepted(context.Background(), p.DeepCopy(), metav1.ConditionTrue, "Accepted", "policy is valid")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent accept failed: %v", err)
		}
	}
	if !policyAccepted(t, r, p) {
		t.Fatal("policy not accepted")
	}
}

// Another node having already recorded the same result needs no write.
func TestSetAcceptedSkipsWriteWhenAlreadyAccepted(t *testing.T) {
	writes := 0
	r, p := acceptedReconciler(t, interceptor.Funcs{
		SubResourceUpdate: func(
			ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption,
		) error {
			writes++
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	stale := p.DeepCopy()
	if err := r.setAccepted(context.Background(), p, metav1.ConditionTrue, "Accepted", "policy is valid"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := r.setAccepted(ctx, stale, metav1.ConditionTrue, "Accepted", "policy is valid"); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatalf("writes=%d, want 1", writes)
	}
}

// A write that never succeeds is still reported.
func TestSetAcceptedPersistentConflictIsError(t *testing.T) {
	r, p := acceptedReconciler(t, interceptor.Funcs{
		SubResourceUpdate: func(
			context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption,
		) error {
			return conflict()
		},
	})
	err := r.setAccepted(context.Background(), p, metav1.ConditionTrue, "Accepted", "policy is valid")
	if err == nil || !apierrors.IsConflict(errors.Unwrap(err)) {
		t.Fatalf("err=%v, want conflict error", err)
	}
	if policyAccepted(t, r, p) {
		t.Fatal("policy accepted despite failing writes")
	}
}

// A result for a policy generation that has since changed is dropped, not
// reported: the change requeues the policy.
func TestSetAcceptedDropsStaleGeneration(t *testing.T) {
	r, p := acceptedReconciler(t, interceptor.Funcs{})
	stale := p.DeepCopy()
	p.Generation++
	if err := r.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := r.setAccepted(ctx, stale, metav1.ConditionTrue, "Accepted", "policy is valid"); err != nil {
		t.Fatalf("stale generation reported as error: %v", err)
	}
	if policyAccepted(t, r, p) {
		t.Fatal("stale result overwrote the newer policy")
	}
}
