// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestWorkloadIdentityWaitsOnAPolicyBeingDeleted removes a holder's ingress
// rules while a finalizer holds the ingress policy, then adds a successor
// needing both directions: the successor waits on the policy, reported, not
// VPCHeld, and stays not Applied once the holder is disabled, so no pool ever
// names a policy that is about to go. Once the policy is gone, the successor
// writes its pool with both policies.
func TestWorkloadIdentityWaitsOnAPolicyBeingDeleted(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	holder := networkWorkloadIdentity("holder")
	f.create(holder)
	f.sync()
	f.expectReason(holder, ReasonApplied)
	ingress := f.poolPolicy(policyIngress)
	if ingress == nil {
		t.Fatal("no ingress policy written")
		return
	}
	f.hold(ingress, false)
	f.update(holder, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.TrafficPolicy.Ingress = nil })
	f.sync()
	f.expectReason(holder, ReasonApplied)
	if p := f.poolPolicy(policyIngress); p == nil || p.DeletionTimestamp.IsZero() {
		t.Fatalf("ingress policy %+v, want it held while being deleted", p)
	}

	successor := networkWorkloadIdentity("successor")
	f.create(successor)
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("the successor didn't wait on the policy being deleted")
	}
	f.expectReason(successor, ReasonTrafficPolicyFailed)
	f.expectReason(holder, ReasonApplied)
	f.update(holder, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	for range 2 {
		if err := f.c.Sync(ctx); err == nil {
			t.Fatal("the successor didn't wait on the policy being deleted")
		}
	}
	if c := f.ready(successor); c == nil || c.Reason == ReasonApplied {
		t.Fatalf("Ready = %+v while a policy it needs is being deleted", c)
	}

	f.hold(f.poolPolicy(policyIngress), true)
	for range 3 {
		if err := f.c.Sync(ctx); err == nil {
			break
		}
	}
	f.sync()
	f.expectReason(successor, ReasonApplied)
	pool, _ := f.written()
	if pool == nil {
		t.Fatal("no pool written")
		return
	}
	f.policiesOf(pool, successor)
}
