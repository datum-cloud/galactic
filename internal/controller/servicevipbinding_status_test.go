// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"net"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/healthprobe"
)

// statusWriteCounter counts status subresource writes and, when beforeWrite is
// set, runs it once before the first write lands.
type statusWriteCounter struct {
	writes      int
	beforeWrite func(ctx context.Context, c client.Client, obj client.Object) error
}

func (s *statusWriteCounter) funcs() interceptor.Funcs {
	before := func(ctx context.Context, c client.Client, obj client.Object) error {
		s.writes++
		if s.beforeWrite == nil {
			return nil
		}
		hook := s.beforeWrite
		s.beforeWrite = nil
		return hook(ctx, c, obj)
	}
	return interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption,
		) error {
			if err := before(ctx, c, obj); err != nil {
				return err
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			patch client.Patch, opts ...client.SubResourcePatchOption,
		) error {
			if err := before(ctx, c, obj); err != nil {
				return err
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}
}

func newStatusTestReconciler(t *testing.T, counter *statusWriteCounter) (*ServiceVIPBindingReconciler, client.Client) {
	t.Helper()
	router, adv, vrf := newBackendFixtures(testVPCRef)
	fakeClient := fake.NewClientBuilder().
		WithScheme(newRuleTestScheme(t)).
		WithStatusSubresource(&bgpv1alpha1.ServiceVIPBinding{}).
		WithObjects(router, adv, vrf, newVethTestBinding()).
		WithInterceptorFuncs(counter.funcs()).
		Build()
	stubVIPFns(t,
		func(net.IP) error { return nil },
		func(net.IP) error { return nil },
		func(net.IP) error { return nil },
	)
	r := &ServiceVIPBindingReconciler{
		Client: fakeClient, NodeName: testComputeNodeName, VIPTranslationTable: &fakeVIPTable{},
	}
	return r, fakeClient
}

// TestServiceVIPBindingReconciler_StatusSurvivesHealthPatch checks that a
// status.health patch landing between the reconciler's read and its status
// write neither fails the reconcile nor is lost.
func TestServiceVIPBindingReconciler_StatusSurvivesHealthPatch(t *testing.T) {
	counter := &statusWriteCounter{}
	counter.beforeWrite = func(ctx context.Context, c client.Client, obj client.Object) error {
		current := &bgpv1alpha1.ServiceVIPBinding{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
			return err
		}
		base := current.DeepCopy()
		current.Status.Health = &bgpv1alpha1.ServiceVIPBindingHealth{
			State:  bgpv1alpha1.BackendHealthHealthy,
			Reason: healthprobe.ReasonProbeSucceeded,
		}
		return c.Status().Patch(ctx, current, client.MergeFrom(base))
	}
	r, fakeClient := newStatusTestReconciler(t, counter)

	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: bindingKey()}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	got := &bgpv1alpha1.ServiceVIPBinding{}
	if err := fakeClient.Get(context.Background(), bindingKey(), got); err != nil {
		t.Fatalf("get: %v", err)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, bgpv1alpha1.ConditionTypeBound) {
		t.Errorf("Bound condition = %+v, want True", got.Status.Conditions)
	}
	if got.Status.Health == nil || got.Status.Health.Reason != healthprobe.ReasonProbeSucceeded {
		t.Errorf("status.health = %+v, want the concurrent health patch kept", got.Status.Health)
	}
}

// TestServiceVIPBindingReconciler_UnchangedStatusNotWritten checks that
// reconciling a binding whose status is already current writes nothing.
func TestServiceVIPBindingReconciler_UnchangedStatusNotWritten(t *testing.T) {
	counter := &statusWriteCounter{}
	r, _ := newStatusTestReconciler(t, counter)
	req := ctrl.Request{NamespacedName: bindingKey()}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	if counter.writes != 1 {
		t.Fatalf("status writes after first reconcile = %d, want 1", counter.writes)
	}
	for i := range 2 {
		if _, err := r.Reconcile(context.Background(), req); err != nil {
			t.Fatalf("Reconcile %d: %v", i+2, err)
		}
	}
	if counter.writes != 1 {
		t.Errorf("status writes after 3 reconciles of an unchanged binding = %d, want 1", counter.writes)
	}
}

func TestBindingChangePredicate(t *testing.T) {
	base := newVethTestBinding()
	base.ResourceVersion = "10"
	base.Generation = 1
	base.Labels = map[string]string{"a": "b"}

	now := metav1.NewTime(time.Unix(1700000000, 0))
	tests := []struct {
		name   string
		mutate func(b *bgpv1alpha1.ServiceVIPBinding)
		want   bool
	}{
		{name: "resync", mutate: func(*bgpv1alpha1.ServiceVIPBinding) {}, want: true},
		{name: "status only", mutate: func(b *bgpv1alpha1.ServiceVIPBinding) {
			b.ResourceVersion = "11"
			b.Status.Health = &bgpv1alpha1.ServiceVIPBindingHealth{LastProbeTime: now}
		}, want: false},
		{name: "spec", mutate: func(b *bgpv1alpha1.ServiceVIPBinding) {
			b.ResourceVersion = "11"
			b.Generation = 2
		}, want: true},
		{name: "labels", mutate: func(b *bgpv1alpha1.ServiceVIPBinding) {
			b.ResourceVersion = "11"
			b.Labels = map[string]string{"a": "c"}
		}, want: true},
		{name: "annotations", mutate: func(b *bgpv1alpha1.ServiceVIPBinding) {
			b.ResourceVersion = "11"
			b.Annotations = map[string]string{"x": "y"}
		}, want: true},
		{name: "finalizers", mutate: func(b *bgpv1alpha1.ServiceVIPBinding) {
			b.ResourceVersion = "11"
			b.Finalizers = []string{serviceVIPBindingFinalizer}
		}, want: true},
		{name: "deletion", mutate: func(b *bgpv1alpha1.ServiceVIPBinding) {
			b.ResourceVersion = "11"
			b.DeletionTimestamp = &now
		}, want: true},
	}
	p := bindingChangePredicate()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newObj := base.DeepCopy()
			tt.mutate(newObj)
			if got := p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: newObj}); got != tt.want {
				t.Errorf("Update = %v, want %v", got, tt.want)
			}
		})
	}
	if !p.Create(event.CreateEvent{Object: base}) || !p.Delete(event.DeleteEvent{Object: base}) {
		t.Error("create and delete events must pass")
	}
}
