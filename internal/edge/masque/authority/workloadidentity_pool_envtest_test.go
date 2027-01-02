// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// newClientPool and newPoolPrefix are ranges inside the fixture's VPC, apart
// from wiClientPool, wiPoolPrefix and each other.
const (
	newClientPool = "fd20:a1b:2c3d:20:3::/120"
	newPoolPrefix = "fd20:a1b:2c3d:20:5::/80"
)

// policiesOf returns the ingress and egress TrafficPolicies pool names, read
// again, and fails unless both exist and the authority wrote them for w with
// w's rules.
func (f *wiFixture) policiesOf(pool *galacticv1alpha1.EdgeService,
	w *galacticv1alpha1.NetworkWorkloadIdentity) []galacticv1alpha1.TrafficPolicy {
	f.t.Helper()
	refs := pool.Spec.TrafficPolicy
	if refs == nil || refs.IngressPolicyRef == nil || refs.EgressPolicyRef == nil {
		f.t.Fatalf("pool %s names no policies: %+v", pool.Name, refs)
		return nil
	}
	var policies []galacticv1alpha1.TrafficPolicy
	for _, name := range []string{refs.IngressPolicyRef.Name, refs.EgressPolicyRef.Name} {
		var p galacticv1alpha1.TrafficPolicy
		if err := f.admin.Get(context.Background(), client.ObjectKey{Namespace: tenantNS, Name: name}, &p); err != nil {
			f.t.Fatalf("policy %s: %v", name, err)
		}
		if p.Annotations[AnnotationPolicyOwner] != string(w.UID) ||
			!equality.Semantic.DeepEqual(p.Spec, *w.Spec.TrafficPolicy.Ingress) {
			f.t.Fatalf("policy %s: owner %s, spec %+v; want %s's", name, p.Annotations[AnnotationPolicyOwner], p.Spec, w.Name)
		}
		policies = append(policies, p)
	}
	return policies
}

// TestWorkloadIdentityReplacesThePoolForANewClientPool changes a resource's
// pool prefix and client pool together: an EdgeService's client pool can't
// change once set, so the authority writes a new pool with both, and keeps
// the same traffic policies and the configuration.
func TestWorkloadIdentityReplacesThePoolForANewClientPool(t *testing.T) {
	f := startWIFixture(t)
	w := networkWorkloadIdentity("network")
	f.create(w)
	f.sync()
	f.expectReason(w, ReasonApplied)
	before, _ := f.written()
	if before == nil {
		t.Fatal("no pool written")
		return
	}
	policies := f.policiesOf(before, w)
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Pool.Prefix, w.Spec.Pool.ClientPool = newPoolPrefix, newClientPool
	})
	f.sync()
	f.expectReason(w, ReasonApplied)
	after, cm := f.written()
	if after == nil || cm == nil {
		t.Fatalf("pool written %v, configuration written %v", after != nil, cm != nil)
		return
	}
	if after.UID == before.UID || after.Spec.ClientPool != newClientPool || len(after.Spec.Prefixes) != 1 ||
		after.Spec.Prefixes[0] != newPoolPrefix {
		t.Fatalf("pool %s with %v and client pool %s, want a new pool with %s and %s", after.UID, after.Spec.Prefixes,
			after.Spec.ClientPool, newPoolPrefix, newClientPool)
	}
	for i, p := range f.policiesOf(after, w) {
		if p.UID != policies[i].UID {
			t.Fatalf("policy %s was written again", p.Name)
		}
	}
}

// TestWorkloadIdentityRewritesAPoolOnceItIsGone replaces a pool a finalizer
// holds: nothing is written or reported Applied for it while it is being
// deleted, even once the client pool changes back, and the pool is written
// again once it is gone.
func TestWorkloadIdentityRewritesAPoolOnceItIsGone(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	w := networkWorkloadIdentity("network")
	f.create(w)
	f.sync()
	f.expectReason(w, ReasonApplied)
	before, _ := f.written()
	if before == nil {
		t.Fatal("no pool written")
		return
	}
	f.hold(before, false)
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Pool.ClientPool = newClientPool })
	if err := f.c.Sync(ctx); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("sync while the old pool is held: %v, want it to wait for the old pool", err)
	}
	// The client pool changes back while the old pool is still held: it is
	// being deleted, so it isn't taken as written.
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Pool.ClientPool = wiClientPool })
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("a pool being deleted was taken as written")
	}
	if c := f.ready(w); c != nil && c.ObservedGeneration == w.Generation {
		t.Fatalf("Ready = %+v for a generation whose pool is being deleted", c)
	}
	f.hold(before, true)
	f.sync()
	f.expectReason(w, ReasonApplied)
	after, _ := f.written()
	if after == nil || after.UID == before.UID || after.Spec.ClientPool != wiClientPool {
		t.Fatalf("pool %+v, want a new pool with %s", after, wiClientPool)
		return
	}
	f.policiesOf(after, w)
}

// TestWorkloadIdentityTakesOverPoliciesLeftBehind fails a replacement's
// create, so the pool is gone and its policies stay, then disables that
// resource: a new resource for the VPC takes the policies over rather than
// being refused for them.
func TestWorkloadIdentityTakesOverPoliciesLeftBehind(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	first := networkWorkloadIdentity("first")
	f.create(first)
	f.sync()
	f.expectReason(first, ReasonApplied)
	direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
	if err != nil {
		t.Fatal(err)
	}
	failed := false
	f.c.Client = interceptor.NewClient(direct, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*galacticv1alpha1.EdgeService); ok && !failed {
				failed = true
				return apierrors.NewServiceUnavailable("the API server is busy")
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Pool.ClientPool = newClientPool })
	if err := f.c.Sync(ctx); err == nil || !failed {
		t.Fatalf("the replacement's create didn't fail: %v", err)
	}
	f.c.Client = f.admin
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.expectReason(first, ReasonDisabled)
	if pool, _ := f.written(); pool != nil {
		t.Fatal("the pool came back")
	}

	second := networkWorkloadIdentity("second")
	f.create(second)
	f.sync()
	f.expectReason(second, ReasonApplied)
	pool, _ := f.written()
	if pool == nil {
		t.Fatal("no pool written")
		return
	}
	f.policiesOf(pool, second)
}
