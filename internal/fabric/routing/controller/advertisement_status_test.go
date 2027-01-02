// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	adviserRouter = "edge-a"
	otherRouter   = "edge-b"
)

func statusTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := networkv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func fabricRouter(name string) *networkv1alpha1.BGPRouter {
	class := testClass
	return &networkv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name, Generation: 1},
		Spec:       networkv1alpha1.BGPRouterSpec{RouterClassName: &class},
	}
}

func advertisementOn(name, routerName string, generation int64) *networkv1alpha1.BGPAdvertisement {
	return &networkv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name, Generation: generation},
		Spec: networkv1alpha1.BGPAdvertisementSpec{
			RouterRef: networkv1alpha1.RouterRef{Name: routerName},
			Prefixes:  []networkv1alpha1.Prefix{"192.0.2.0/24", "198.51.100.0/24"},
		},
	}
}

func aggregateAdvertisementOn(name, routerName string) *networkv1alpha1.BGPAdvertisement {
	adv := advertisementOn(name, routerName, 1)
	adv.Spec.Prefixes = nil
	adv.Spec.Aggregation = &networkv1alpha1.BGPAggregation{Prefix: "203.0.113.0/24"}
	return adv
}

func statusTestReconciler(t *testing.T, objs ...client.Object) (*Reconciler, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().
		WithScheme(statusTestScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&networkv1alpha1.BGPRouter{}, &networkv1alpha1.BGPPeer{},
			&networkv1alpha1.BGPAdvertisement{}).
		Build()
	return &Reconciler{Client: c}, c
}

func advertisement(t *testing.T, c client.Client, name string) *networkv1alpha1.BGPAdvertisement {
	t.Helper()
	adv := &networkv1alpha1.BGPAdvertisement{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: name}, adv); err != nil {
		t.Fatal(err)
	}
	return adv
}

func wantCondition(t *testing.T, adv *networkv1alpha1.BGPAdvertisement, condType string,
	status metav1.ConditionStatus, reason string,
) {
	t.Helper()
	cond := meta.FindStatusCondition(adv.Status.Conditions, condType)
	if cond == nil {
		t.Errorf("%s has no %s condition: status %+v", adv.Name, condType, adv.Status)
		return
	}
	if cond.Status != status || cond.Reason != reason {
		t.Errorf("%s %s = %s/%s, want %s/%s", adv.Name, condType, cond.Status, cond.Reason, status, reason)
	}
	if cond.ObservedGeneration != adv.Generation {
		t.Errorf("%s %s observedGeneration = %d, want %d", adv.Name, condType, cond.ObservedGeneration, adv.Generation)
	}
}

func revisionFor(name string) *networkv1alpha1.FabricRouterRevision {
	return &networkv1alpha1.FabricRouterRevision{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name}}
}

// A Ready fabric router reports each advertisement that names it as
// advertised, with its prefix count and generation.
func TestAcceptedReadyRouterAdvertisementsReportStatus(t *testing.T) {
	router := fabricRouter(adviserRouter)
	prefixes := advertisementOn("prefixes", adviserRouter, 3)
	aggregate := aggregateAdvertisementOn("aggregate", adviserRouter)
	elsewhere := advertisementOn("elsewhere", otherRouter, 1)
	r, c := statusTestReconciler(t, router, prefixes, aggregate, elsewhere)

	if err := r.accept(context.Background(), router, revisionFor("edge-a-1")); err != nil {
		t.Fatal(err)
	}

	got := advertisement(t, c, "prefixes")
	if got.Status.AdvertisedPrefixes != 2 {
		t.Errorf("advertisedPrefixes = %d, want 2", got.Status.AdvertisedPrefixes)
	}
	if got.Status.ObservedGeneration != 3 {
		t.Errorf("observedGeneration = %d, want 3", got.Status.ObservedGeneration)
	}
	wantCondition(t, got, "Advertised", metav1.ConditionTrue, "Advertised")
	wantCondition(t, got, networkv1alpha1.ConditionTypeReady, metav1.ConditionTrue, "Advertised")

	agg := advertisement(t, c, "aggregate")
	if agg.Status.AdvertisedPrefixes != 1 {
		t.Errorf("aggregate advertisedPrefixes = %d, want 1", agg.Status.AdvertisedPrefixes)
	}
	wantCondition(t, agg, "Advertised", metav1.ConditionTrue, "Advertised")

	if other := advertisement(t, c, "elsewhere"); len(other.Status.Conditions) != 0 || other.Status.ObservedGeneration != 0 {
		t.Errorf("an advertisement of another router got status: %+v", other.Status)
	}
}

// Until the router is Ready, its advertisements say why they are not
// advertised instead of having no status.
func TestNotReadyRouterAdvertisementsReportWhy(t *testing.T) {
	router := fabricRouter(adviserRouter)
	peer := &networkv1alpha1.BGPPeer{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: "spine"},
		Spec: networkv1alpha1.BGPPeerSpec{RouterTarget: networkv1alpha1.RouterTarget{
			RouterRef: &networkv1alpha1.RouterRef{Name: adviserRouter}}},
		Status: networkv1alpha1.BGPPeerStatus{SessionState: "Active"},
	}
	adv := advertisementOn("prefixes", adviserRouter, 1)
	r, c := statusTestReconciler(t, router, peer, adv)

	if err := r.accept(context.Background(), router, revisionFor("edge-a-1")); err != nil {
		t.Fatal(err)
	}

	got := advertisement(t, c, "prefixes")
	if got.Status.AdvertisedPrefixes != 0 {
		t.Errorf("advertisedPrefixes = %d, want 0 while the router is not Ready", got.Status.AdvertisedPrefixes)
	}
	wantCondition(t, got, "Advertised", metav1.ConditionFalse, "RouterNotReady")
	wantCondition(t, got, networkv1alpha1.ConditionTypeReady, metav1.ConditionFalse, "RouterNotReady")

	// The peer comes up; the router reconciles again and the advertisement follows.
	live := &networkv1alpha1.BGPPeer{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(peer), live); err != nil {
		t.Fatal(err)
	}
	live.Status.SessionState = networkv1alpha1.BGPPeerStateEstablished
	if err := c.Status().Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	if err := r.accept(context.Background(), router, revisionFor("edge-a-1")); err != nil {
		t.Fatal(err)
	}
	got = advertisement(t, c, "prefixes")
	if got.Status.AdvertisedPrefixes != 2 {
		t.Errorf("advertisedPrefixes = %d, want 2 once the router is Ready", got.Status.AdvertisedPrefixes)
	}
	wantCondition(t, got, "Advertised", metav1.ConditionTrue, "Advertised")
}

// A router the controller refuses advertises nothing, and its
// advertisements say so.
func TestRefusedRouterAdvertisementsReportNotAccepted(t *testing.T) {
	router := fabricRouter(adviserRouter)
	adv := advertisementOn("prefixes", adviserRouter, 1)
	adv.Status = networkv1alpha1.BGPAdvertisementStatus{AdvertisedPrefixes: 2}
	r, c := statusTestReconciler(t, router, adv)

	if err := r.refuse(context.Background(), router, reasonTargetNotFound, "Node edge-a does not exist", false); err != nil {
		t.Fatal(err)
	}

	got := advertisement(t, c, "prefixes")
	if got.Status.AdvertisedPrefixes != 0 {
		t.Errorf("advertisedPrefixes = %d, want 0 for a refused router", got.Status.AdvertisedPrefixes)
	}
	wantCondition(t, got, "Advertised", metav1.ConditionFalse, "RouterNotAccepted")
	wantCondition(t, got, networkv1alpha1.ConditionTypeReady, metav1.ConditionFalse, "RouterNotAccepted")
}
