// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// failPoolCreates makes the controller's next n pool creates fail, as a busy
// API server would, until the test sets f.c.Client back to f.admin.
func (f *wiFixture) failPoolCreates(n int) {
	f.t.Helper()
	direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
	if err != nil {
		f.t.Fatal(err)
	}
	f.c.Client = interceptor.NewClient(direct, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*galacticv1alpha1.EdgeService); ok && n > 0 {
				n--
				return apierrors.NewServiceUnavailable("the API server is busy")
			}
			return c.Create(ctx, obj, opts...)
		},
	})
}

// poolPolicy returns the TrafficPolicy of one direction of the fixture's
// VPC's pool, read again, or nil when there is none.
func (f *wiFixture) poolPolicy(direction string) *galacticv1alpha1.TrafficPolicy {
	f.t.Helper()
	p := &galacticv1alpha1.TrafficPolicy{}
	key := client.ObjectKey{Namespace: tenantNS, Name: PolicyName(poolConnector(string(f.vpc.UID)), direction)}
	if err := f.admin.Get(context.Background(), key, p); err != nil {
		if !apierrors.IsNotFound(err) {
			f.t.Fatal(err)
		}
		return nil
	}
	return p
}

// TestWorkloadIdentityLeavesAPolicyOfAnUnknownOwner seeds the TrafficPolicies
// of the VPC's pool with the authority's labels and an owner no resource has,
// as anyone who can write TrafficPolicies in the namespace could: the
// resource is refused for them, and they stay as they were, owner included,
// through the resource's disabling.
func TestWorkloadIdentityLeavesAPolicyOfAnUnknownOwner(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	connector := poolConnector(string(f.vpc.UID))
	spec := networkWorkloadIdentity("rules").Spec.TrafficPolicy.Ingress
	for _, direction := range []string{policyIngress, policyEgress} {
		f.create(&galacticv1alpha1.TrafficPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: PolicyName(connector, direction),
				Labels:      map[string]string{LabelConnector: connector, LabelManagedBy: ManagedBy},
				Annotations: map[string]string{AnnotationPolicyOwner: "unrelated-owner"}},
			Spec: *spec.DeepCopy(),
		})
	}
	w := networkWorkloadIdentity("network")
	f.create(w)
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("a resource wrote over policies of an unknown owner")
	}
	f.expectReason(w, ReasonTrafficPolicyFailed)
	f.expectNothingWritten("refused for its policies")
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.expectReason(w, ReasonDisabled)
	for _, direction := range []string{policyIngress, policyEgress} {
		p := f.poolPolicy(direction)
		if p == nil || p.Annotations[AnnotationPolicyOwner] != "unrelated-owner" ||
			!equality.Semantic.DeepEqual(p.Spec, *spec) {
			t.Fatalf("%s policy %+v, want it untouched", direction, p)
		}
	}
}

// TestWorkloadIdentityRefusesPoliciesWhoseOwnerIsGone fails a replacement's
// create, so the pool is gone and its policies stay, then deletes that
// resource: no resource left names their owner, so a new resource for the VPC
// is refused for them, for an operator to remove, rather than taking them.
func TestWorkloadIdentityRefusesPoliciesWhoseOwnerIsGone(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	first := networkWorkloadIdentity("first")
	f.create(first)
	f.sync()
	f.expectReason(first, ReasonApplied)
	f.failPoolCreates(1)
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Pool.ClientPool = newClientPool })
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("the replacement's create didn't fail")
	}
	f.c.Client = f.admin
	if err := f.admin.Delete(ctx, first); err != nil {
		t.Fatal(err)
	}
	f.sync()
	f.expectNothingWritten("the first resource deleted")

	second := networkWorkloadIdentity("second")
	f.create(second)
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("a resource took over policies whose owner is gone")
	}
	f.expectReason(second, ReasonTrafficPolicyFailed)
	if p := f.poolPolicy(policyIngress); p == nil || p.Annotations[AnnotationPolicyOwner] != string(first.UID) {
		t.Fatalf("policy %+v, want it left with the first resource as its owner", p)
	}
}

// TestWorkloadIdentityOneWriterConvergesAfterAFailedCreate has a later
// resource write the VPC's policies and fail its pool's create, then enables
// an earlier one for the same VPC: one of them writes the pool and the
// configuration, and the other waits on it, with no operator.
func TestWorkloadIdentityOneWriterConvergesAfterAFailedCreate(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	first := networkWorkloadIdentity("first")
	first.Spec.Enabled = false
	f.create(first)
	second := networkWorkloadIdentity("second")
	f.create(second)
	f.failPoolCreates(1)
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("the pool's create didn't fail")
	}
	f.c.Client = f.admin
	if f.poolPolicy(policyIngress) == nil {
		t.Fatal("the later resource wrote no policies before its pool failed")
	}
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
	f.sync()
	f.sync()
	f.expectReason(first, ReasonApplied)
	f.expectReason(second, ReasonVPCHeld)
	pool, cm := f.written()
	if pool == nil || cm == nil || pool.Annotations[AnnotationWorkloadIdentityOwner] != string(first.UID) {
		t.Fatalf("pool %v, configuration %v, want both written for the first resource", pool, cm)
		return
	}
	f.policiesOf(pool, first)
}
