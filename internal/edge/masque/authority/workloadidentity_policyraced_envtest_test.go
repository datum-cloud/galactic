// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestWorkloadIdentityWaitsOnAPolicyDeletedBetweenReads has a successor wait
// on a holder, then disables the holder while a finalizer holds the pool's
// ingress policy, and starts that policy's deletion between the successor's
// check of it and its write's own read: the write refuses the policy, the
// successor reports it, not Applied, and once the policy is gone it writes its
// pool with both policies.
func TestWorkloadIdentityWaitsOnAPolicyDeletedBetweenReads(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	holder := networkWorkloadIdentity("holder")
	f.create(holder)
	successor := networkWorkloadIdentity("successor")
	f.create(successor)
	f.sync()
	f.sync()
	f.expectReason(holder, ReasonApplied)
	f.expectReason(successor, ReasonVPCHeld)
	ingress := f.poolPolicy(policyIngress)
	if ingress == nil {
		t.Fatal("no ingress policy written")
		return
	}
	f.hold(ingress, false)
	f.update(holder, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })

	direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	f.c.Client = interceptor.NewClient(direct, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if _, ok := obj.(*galacticv1alpha1.TrafficPolicy); ok && key.Name == ingress.Name {
				if reads++; reads == 2 {
					if err := f.admin.Delete(ctx, ingress); err != nil {
						t.Fatal(err)
					}
				}
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	if err := f.c.Sync(ctx); err == nil || reads < 2 {
		t.Fatalf("sync across the policy's deletion: %v after %d reads, want the successor to wait", err, reads)
	}
	f.c.Client = f.admin
	if c := f.ready(successor); c == nil || c.Reason != ReasonTrafficPolicyFailed {
		t.Fatalf("Ready = %+v, want TrafficPolicyFailed while a policy it needs is being deleted", c)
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
