// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	edge "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/pkg/serviceplan"
)

// pscPolicies returns pscFixture with count translated policies that do not
// overlap, each with its own ServiceEndpoint and frontend, and their keys.
func pscPolicies(t *testing.T, count int) (*ServiceRoutePolicyReconciler, []types.NamespacedName) {
	t.Helper()
	r, p, e := pscFixture(t)
	ctx := context.Background()
	keys := []types.NamespacedName{{Namespace: p.Namespace, Name: p.Name}}
	for i := 1; i < count; i++ {
		endpoint := e.DeepCopy()
		endpoint.Name = fmt.Sprintf("endpoint-%d", i)
		endpoint.UID = types.UID(endpoint.Name)
		endpoint.ResourceVersion = ""
		endpoint.Spec.Address = fmt.Sprintf("fd70::%x", 0x100+i)
		policy := p.DeepCopy()
		policy.Name = fmt.Sprintf("policy-%d", i)
		policy.UID = types.UID(policy.Name)
		policy.ResourceVersion = ""
		policy.Spec.ServiceRef.Name = endpoint.Name
		policy.Spec.Frontend.Address = fmt.Sprintf("fd53::%x", 0x100+i)
		if err := r.Create(ctx, endpoint); err != nil {
			t.Fatal(err)
		}
		if err := r.Create(ctx, policy); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name})
	}
	return r, keys
}

// reasonConflicting is the Accepted reason of a policy that fails closed on
// a conflict.
const reasonConflicting = "ConflictingPolicies"

// createCompetingPolicy creates a copy of p, named testPSCCompetingName, with
// its own ServiceEndpoint at another address but the same frontend, after
// edit adjusts them, and returns its key.
func createCompetingPolicy(t *testing.T, r *ServiceRoutePolicyReconciler, p *networkv1alpha1.ServiceRoutePolicy,
	e *networkv1alpha1.ServiceEndpoint, edit func(*networkv1alpha1.ServiceRoutePolicy, *networkv1alpha1.ServiceEndpoint),
) types.NamespacedName {
	t.Helper()
	endpoint := e.DeepCopy()
	endpoint.Name = testPSCCompetingName
	endpoint.UID = "other-endpoint"
	endpoint.ResourceVersion = ""
	endpoint.Spec.Address = "fd70::20"
	policy := p.DeepCopy()
	policy.Name = testPSCCompetingName
	policy.UID = testPSCCompetingName
	policy.ResourceVersion = ""
	policy.Spec.ServiceRef.Name = endpoint.Name
	if edit != nil {
		edit(policy, endpoint)
	}
	ctx := context.Background()
	if err := r.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(ctx, policy); err != nil {
		t.Fatal(err)
	}
	return types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
}

// reconcileCounting reconciles each key once and returns how many policies
// were compiled.
func reconcileCounting(t *testing.T, r *ServiceRoutePolicyReconciler, keys ...types.NamespacedName) int {
	t.Helper()
	compiles := 0
	r.compileHook = func() { compiles++ }
	defer func() { r.compileHook = nil }()
	for _, key := range keys {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
	}
	return compiles
}

func TestConflictScanCompilesUnchangedPoliciesOnce(t *testing.T) {
	const count = 20
	r, keys := pscPolicies(t, count)
	// The first round compiles each policy for the conflict scan, again for
	// itself, and once more after its own status write changes its
	// resourceVersion. Without the cache it compiles count × (count + 1).
	if got := reconcileCounting(t, r, keys...); got > 4*count {
		t.Fatalf("first round compiled %d policies for %d reconciles, want at most %d", got, count, 4*count)
	}
	if len(r.Applied) != count {
		t.Fatalf("applied %d policies, want %d", len(r.Applied), count)
	}
	reconcileCounting(t, r, keys...)
	// Once nothing changes, each reconcile compiles only its own policy.
	if got := reconcileCounting(t, r, keys...); got != count {
		t.Fatalf("unchanged round compiled %d policies for %d reconciles, want %d", got, count, count)
	}
	// A periodic recheck of one unchanged policy compiles no other policy.
	if got := reconcileCounting(t, r, keys[count/2]); got != 1 {
		t.Fatalf("recheck of one unchanged policy compiled %d policies, want 1", got)
	}
}

func TestConflictScanFollowsAttachmentChange(t *testing.T) {
	r, p, e := pscFixture(t)
	ctx := context.Background()
	const otherLabel = "other-consumer"
	// The competing policy claims the same frontend tuple, but only for
	// consumers labeled otherLabel, which the consumer starts without.
	selectLabeled := func(policy *networkv1alpha1.ServiceRoutePolicy, _ *networkv1alpha1.ServiceEndpoint) {
		policy.Spec.AttachmentSelector = metav1.LabelSelector{
			MatchLabels: map[string]string{otherLabel: testPSCEligibleLabel},
		}
	}
	otherKey := createCompetingPolicy(t, r, p, e, selectLabeled)
	key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
	consumerKey := types.NamespacedName{Namespace: testServiceRouteConsumerName, Name: "client"}
	reason := func() string {
		t.Helper()
		got := &networkv1alpha1.ServiceRoutePolicy{}
		if err := r.Get(ctx, key, got); err != nil {
			t.Fatal(err)
		}
		if len(got.Status.Conditions) == 0 {
			return ""
		}
		return got.Status.Conditions[0].Reason
	}
	label := func(add bool) {
		t.Helper()
		consumer := &cloudv1alpha1.VPCAttachment{}
		if err := r.Get(ctx, consumerKey, consumer); err != nil {
			t.Fatal(err)
		}
		if add {
			consumer.Labels[otherLabel] = testPSCEligibleLabel
		} else {
			delete(consumer.Labels, otherLabel)
		}
		if err := r.Update(ctx, consumer); err != nil {
			t.Fatal(err)
		}
	}
	// Warm the cache with both policies before any change.
	reconcileCounting(t, r, key, otherKey, key, otherKey)
	if got := reason(); got != reasonAccepted || len(r.Applied[key]) == 0 {
		t.Fatalf("before overlap: reason %q, applied %d", got, len(r.Applied[key]))
	}

	label(true)
	reconcileCounting(t, r, key)
	if got := reason(); got != reasonConflicting || len(r.Applied) != 0 {
		t.Fatalf("after overlap: reason %q, applied %v", got, r.Applied)
	}

	label(false)
	reconcileCounting(t, r, key)
	if got := reason(); got != reasonAccepted || len(r.Applied[key]) == 0 {
		t.Fatalf("after overlap cleared: reason %q, applied %d", got, len(r.Applied[key]))
	}
}

func TestConflictScanFollowsEndpointChange(t *testing.T) {
	r, p, e := pscFixture(t)
	ctx := context.Background()
	// The competing policy shares the frontend but starts on another port,
	// so the two claim different tuples.
	var recreated *networkv1alpha1.ServiceEndpoint
	otherPort := func(_ *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint) {
		endpoint.Spec.Port = 54
		recreated = endpoint.DeepCopy()
	}
	otherKey := createCompetingPolicy(t, r, p, e, otherPort)
	key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
	endpointKey := types.NamespacedName{Namespace: recreated.Namespace, Name: recreated.Name}
	expect := func(when, want string) {
		t.Helper()
		reconcileCounting(t, r, key)
		got := &networkv1alpha1.ServiceRoutePolicy{}
		if err := r.Get(ctx, key, got); err != nil {
			t.Fatal(err)
		}
		if len(got.Status.Conditions) == 0 || got.Status.Conditions[0].Reason != want {
			t.Fatalf("%s: status %+v, want reason %s", when, got.Status, want)
		}
		if conflicted := want == reasonConflicting; conflicted != (len(r.Applied[key]) == 0) {
			t.Fatalf("%s: applied %d intents", when, len(r.Applied[key]))
		}
	}
	setPort := func(port int32) {
		t.Helper()
		endpoint := &networkv1alpha1.ServiceEndpoint{}
		if err := r.Get(ctx, endpointKey, endpoint); err != nil {
			t.Fatal(err)
		}
		endpoint.Spec.Port = port
		if err := r.Update(ctx, endpoint); err != nil {
			t.Fatal(err)
		}
	}
	reconcileCounting(t, r, key, otherKey, key, otherKey)
	expect("distinct ports", reasonAccepted)

	setPort(53)
	expect("endpoint moved onto the same port", reasonConflicting)

	// Without its endpoint the competing policy drops out of the scan.
	if err := r.Delete(ctx, recreated.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	expect("competing endpoint deleted", reasonAccepted)

	// When it returns, its claims are compiled again rather than forgotten.
	recreated.Spec.Port = 53
	if err := r.Create(ctx, recreated); err != nil {
		t.Fatal(err)
	}
	expect("competing endpoint recreated", reasonConflicting)
}

func TestConflictEntryExpiry(t *testing.T) {
	r, keys := pscPolicies(t, 2)
	reconcileCounting(t, r, keys[0], keys[1], keys[0], keys[1])
	if got := reconcileCounting(t, r, keys[0]); got != 1 {
		t.Fatalf("warm recheck compiled %d policies, want 1", got)
	}
	// An entry whose expiry has passed is compiled again even though its
	// digest still matches.
	entry := r.conflictClaims[keys[1]]
	entry.expires = r.now()
	r.conflictClaims[keys[1]] = entry
	if got := reconcileCounting(t, r, keys[0]); got != 2 {
		t.Fatalf("recheck with an expired entry compiled %d policies, want 2", got)
	}
}

func TestConflictInputsEdgeExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	r, _ := pscPolicies(t, 1)
	r.Now = func() time.Time { return now }
	service := func(validUntil *time.Time) edge.EdgeService {
		s := edge.EdgeService{}
		if validUntil != nil {
			s.Spec.ValidUntil = &metav1.Time{Time: *validUntil}
		}
		return s
	}
	past, soon, later := now.Add(-time.Minute), now.Add(time.Minute), now.Add(time.Hour)
	inputs, err := r.newConflictInputs(context.Background(), nil, serviceplan.EdgeInputs{
		Services: []edge.EdgeService{service(&later), service(nil), service(&past), service(&soon)},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !inputs.edgeExpiry.Equal(soon) {
		t.Fatalf("edge expiry %v, want the earliest future validUntil %v", inputs.edgeExpiry, soon)
	}
}
