// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestWorkloadIdentityWaitsOnAPolicyBeforeVPCHeld has a holder whose rules
// cover egress only, and an unrelated TrafficPolicy at the name of the pool's
// ingress policy, then a successor with rules for both directions: the
// successor reports the policy, not VPCHeld, so a writer never retires the
// holder for it, and the holder keeps serving. Once the policy is removed,
// the successor reports VPCHeld and takes the pool over once the holder is
// disabled.
func TestWorkloadIdentityWaitsOnAPolicyBeforeVPCHeld(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	holder := networkWorkloadIdentity("holder")
	holder.Spec.TrafficPolicy.Ingress = nil
	f.create(holder)
	f.sync()
	f.expectReason(holder, ReasonApplied)
	unrelated := &galacticv1alpha1.TrafficPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS,
			Name: PolicyName(poolConnector(string(f.vpc.UID)), policyIngress)},
		Spec: *networkWorkloadIdentity("rules").Spec.TrafficPolicy.Ingress.DeepCopy(),
	}
	f.create(unrelated)

	successor := networkWorkloadIdentity("successor")
	f.create(successor)
	for range 2 {
		if err := f.c.Sync(ctx); err == nil {
			t.Fatal("the successor didn't report the unrelated policy")
		}
	}
	f.expectReason(holder, ReasonApplied)
	f.expectReason(successor, ReasonTrafficPolicyFailed)
	if pool, _ := f.written(); pool == nil || pool.Annotations[AnnotationWorkloadIdentityOwner] != string(holder.UID) {
		t.Fatalf("pool %+v, want the holder's", pool)
	}

	if err := f.admin.Delete(ctx, unrelated); err != nil {
		t.Fatal(err)
	}
	f.sync()
	f.expectReason(successor, ReasonVPCHeld)
	f.update(holder, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.sync()
	f.expectReason(successor, ReasonApplied)
	pool, _ := f.written()
	if pool == nil || pool.Annotations[AnnotationWorkloadIdentityOwner] != string(successor.UID) {
		t.Fatalf("pool %+v, want the successor's", pool)
		return
	}
	f.policiesOf(pool, successor)
}
