// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// Two sites in one cluster: testNodeGWA allocates project VIPs from
// testPoolA, which holds testVIP, and testNodeGWB from testPoolB.
const (
	testPoolA = "2001:db8:5::/64"
	testPoolB = "2001:db8:7::/64"

	// testVIPB is a VIP only testPoolB holds.
	testVIPB = "2001:db8:7::5"
)

// poolScope is testProjectScope allocating from pool.
func poolScope(pool string) ServiceScope {
	s := testProjectScope
	s.VIPPrefixes = []netip.Prefix{netip.MustParsePrefix(pool)}
	return s
}

// newPoolGateway is newTestGateway publishing pool, or none when pool is
// empty.
func newPoolGateway(node, pool string) *bgpv1alpha1.NetworkGateway {
	gw := newTestGateway(node)
	if pool != "" {
		gw.Status.VIPPrefixes = []string{pool}
	}
	return gw
}

func reconcileServiceAs(t *testing.T, c client.Client, key client.ObjectKey, node string, scope ServiceScope) {
	t.Helper()
	r := &NetworkServiceReconciler{Client: c, APIReader: c, Scheme: c.Scheme(), NodeName: node, Scope: scope}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("Reconcile NetworkService %s as %s: %v", key, node, err)
	}
}

func reconcileGatewayAs(t *testing.T, c client.Client, node string, scope ServiceScope) {
	t.Helper()
	r := newGatewayReconciler(c, c.Scheme(), newFakeGatewayEngine(), node)
	r.Scope = scope
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: testRuleKey(node)}); err != nil {
		t.Fatalf("Reconcile NetworkGateway %s: %v", node, err)
	}
}

func getRule(t *testing.T, c client.Client, key client.ObjectKey) *bgpv1alpha1.NetworkService {
	t.Helper()
	rule := &bgpv1alpha1.NetworkService{}
	if err := c.Get(context.Background(), key, rule); err != nil {
		t.Fatalf("get NetworkService %s: %v", key, err)
	}
	return rule
}

// TestTenantService_GatewaysWithDisjointPools covers two gateways in one
// namespace, at two sites with disjoint VIP pools, and a project service
// whose VIP only the first site's pool holds. Both gateways write the same
// Accepted, so its status stops changing. Only the first loads the service
// and reports on it, and the service reaches Programmed and Ready once it
// does.
func TestTenantService_GatewaysWithDisjointPools(t *testing.T) {
	ctx := context.Background()
	backendRouter, backendAdv, backendVRF := newBackendFixtures(testVPCRef)
	rule := newTenantRule(testRuleName, testVIP)
	c := newTenantClient(t, newPoolGateway(testNodeGWA, testPoolA), newPoolGateway(testNodeGWB, testPoolB),
		newTestRouter(), backendRouter, backendAdv, backendVRF, newBackendAttachment(testVPCRef),
		newTenantVPC(testVPCRef), rule)
	key := client.ObjectKeyFromObject(rule)
	scopeA, scopeB := poolScope(testPoolA), poolScope(testPoolB)

	reconcileServiceAs(t, c, key, testNodeGWA, scopeA)
	accepted := getRule(t, c, key)
	cond := meta.FindStatusCondition(accepted.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != bgpv1alpha1.AcceptedReasonOwnershipVerified {
		t.Fatalf("Accepted from %s = %+v, want True/%s", testNodeGWA, cond, bgpv1alpha1.AcceptedReasonOwnershipVerified)
	}
	for _, step := range []struct {
		node  string
		scope ServiceScope
	}{{testNodeGWB, scopeB}, {testNodeGWA, scopeA}, {testNodeGWB, scopeB}} {
		reconcileServiceAs(t, c, key, step.node, step.scope)
		got := getRule(t, c, key)
		if got.ResourceVersion != accepted.ResourceVersion {
			t.Fatalf("reconcile from %s rewrote the service's status: Accepted = %+v",
				step.node, meta.FindStatusCondition(got.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted))
		}
	}

	reconcileGatewayAs(t, c, testNodeGWA, scopeA)
	reconcileGatewayAs(t, c, testNodeGWB, scopeB)
	got := getRule(t, c, key)
	if c := meta.FindStatusCondition(got.Status.Conditions, programmedConditionType(testNodeGWA)); c == nil ||
		c.Status != metav1.ConditionTrue {
		t.Fatalf("%s Programmed = %+v, want True", testNodeGWA, c)
	}
	for _, condType := range []string{
		programmedConditionType(testNodeGWB), advertisedConditionType(testNodeGWB), ipv4ServedConditionType(testNodeGWB),
	} {
		if c := meta.FindStatusCondition(got.Status.Conditions, condType); c != nil {
			t.Errorf("%s = %+v, want none: %s's pool does not hold the VIP", condType, c, testNodeGWB)
		}
	}

	// galactic-router reports the route advertised and the backends bound.
	advs := &bgpv1alpha1.BGPAdvertisementList{}
	if err := c.List(ctx, advs, ruleSelector(rule, testNamespace)); err != nil {
		t.Fatalf("list advertisements: %v", err)
	}
	if len(advs.Items) != 1 {
		t.Fatalf("advertisements = %d, want 1 from %s", len(advs.Items), testNodeGWA)
	}
	// newTenantClient gives BGPAdvertisement no status subresource, so the
	// condition is written with a plain update.
	adv := advs.Items[0]
	meta.SetStatusCondition(&adv.Status.Conditions, metav1.Condition{
		Type: ConditionAdvertised, Status: metav1.ConditionTrue, Reason: reasonAdvertised,
		ObservedGeneration: adv.Generation,
	})
	if err := c.Update(ctx, &adv); err != nil {
		t.Fatalf("report %s advertised: %v", adv.Name, err)
	}
	reconcileGatewayAs(t, c, testNodeGWA, scopeA)
	got = getRule(t, c, key)
	meta.SetStatusCondition(&got.Status.Conditions, metav1.Condition{
		Type: "worker-1/" + conditionTypeBackendsBound, Status: metav1.ConditionTrue, Reason: reasonBindingsBound,
		ObservedGeneration: got.Generation,
	})
	if err := c.Status().Update(ctx, got); err != nil {
		t.Fatalf("report backends bound: %v", err)
	}

	reconcileServiceAs(t, c, key, testNodeGWB, scopeB)
	got = getRule(t, c, key)
	for _, condType := range []string{bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady} {
		if c := meta.FindStatusCondition(got.Status.Conditions, condType); c == nil || c.Status != metav1.ConditionTrue {
			t.Errorf("%s = %+v, want True", condType, c)
		}
	}
	if c := meta.FindStatusCondition(got.Status.Conditions, programmedConditionType(testNodeGWB)); c != nil {
		t.Errorf("%s wrote %+v, want nothing", testNodeGWB, c)
	}
}

// TestTenantService_SamePoolUnchanged covers gateways that publish the same
// pool: both serve the service and report on it, as before pools were
// published.
func TestTenantService_SamePoolUnchanged(t *testing.T) {
	backendRouter, backendAdv, backendVRF := newBackendFixtures(testVPCRef)
	rule := newTenantRule(testRuleName, testVIP)
	c := newTenantClient(t, newPoolGateway(testNodeGWA, testPoolA), newPoolGateway(testNodeGWB, testPoolA),
		newTestRouter(), backendRouter, backendAdv, backendVRF, newBackendAttachment(testVPCRef),
		newTenantVPC(testVPCRef), rule)
	key := client.ObjectKeyFromObject(rule)
	scope := poolScope(testPoolA)

	reconcileServiceAs(t, c, key, testNodeGWA, scope)
	reconcileGatewayAs(t, c, testNodeGWA, scope)
	reconcileGatewayAs(t, c, testNodeGWB, scope)
	got := getRule(t, c, key)
	for _, node := range []string{testNodeGWA, testNodeGWB} {
		if c := meta.FindStatusCondition(got.Status.Conditions, programmedConditionType(node)); c == nil ||
			c.Status != metav1.ConditionTrue {
			t.Errorf("%s Programmed = %+v, want True", node, c)
		}
	}
}

// TestPoolAccepts covers which project services some gateway's pool accepts.
func TestPoolAccepts(t *testing.T) {
	gws := []bgpv1alpha1.NetworkGateway{
		*newPoolGateway(testNodeGWA, testPoolA),
		*newPoolGateway(testNodeGWB, testPoolB),
		*newPoolGateway("gw-old", ""),
	}
	for _, tc := range []struct {
		name     string
		scope    ServiceScope
		vips     []string
		want     bool
		wantVIP  string
		gateways []bgpv1alpha1.NetworkGateway
	}{
		{"OwnPool", poolScope(testPoolA), []string{testVIP}, true, "", gws},
		{"OtherGatewaysPool", poolScope(testPoolA), []string{testVIPB}, true, "", gws},
		{"OutsideEveryPool", poolScope(testPoolA), []string{"2001:db8:9::5"}, false, "2001:db8:9::5", gws},
		{"SpansTwoPools", poolScope(testPoolA), []string{testVIP, testVIPB}, false, testVIPB, gws},
		{"UnpublishedPoolAddsNothing", poolScope(testPoolA), []string{testVIPB}, false, testVIPB,
			gws[2:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := newTenantRule(testRuleName, tc.vips...)
			got, vip := tc.scope.poolAccepts(tc.gateways, rule)
			if got != tc.want || vip != tc.wantVIP {
				t.Errorf("poolAccepts = %v, %q, want %v, %q", got, vip, tc.want, tc.wantVIP)
			}
		})
	}
}

// TestRuleNodeNames covers which gateways serve a service: every one for a
// service in the gateway namespace, and for a project service those whose
// published pool holds it or that publish none.
func TestRuleNodeNames(t *testing.T) {
	gws := []bgpv1alpha1.NetworkGateway{
		*newPoolGateway(testNodeGWA, testPoolA),
		*newPoolGateway(testNodeGWB, testPoolB),
		*newPoolGateway("gw-old", ""),
	}
	scope := poolScope(testPoolA)
	project := newTenantRule(testRuleName, testVIPB)
	if got, want := scope.ruleNodeNames(gws, project), []string{testNodeGWB, "gw-old"}; !slices.Equal(got, want) {
		t.Errorf("project service nodes = %v, want %v", got, want)
	}
	platform := newTestRule(testRuleName, testVPCRef, testVIPB)
	if got, want := scope.ruleNodeNames(gws, platform), []string{testNodeGWA, testNodeGWB, "gw-old"}; !slices.Equal(
		got, want) {
		t.Errorf("gateway-namespace service nodes = %v, want %v", got, want)
	}
}

// TestPassHealthGates covers the backend-health gate per service: a gateway
// that does not filter turns health off for the services it serves, and not
// for a project service only another site's pool holds.
func TestPassHealthGates(t *testing.T) {
	filtering := newPoolGateway(testNodeGWA, testPoolA)
	filtering.Status.BackendHealthFiltering = true
	otherSite := newPoolGateway(testNodeGWB, testPoolB)
	unpublished := newPoolGateway("gw-old", "")
	scope := poolScope(testPoolA)
	r := &NetworkGatewayReconciler{NodeName: testNodeGWA, BackendHealth: true, Scope: scope}
	project := newTenantRule(testRuleName, testVIP)
	platform := newTestRule(testRuleName, testVPCRef, testVIP)

	p := r.passHealth([]bgpv1alpha1.NetworkGateway{*filtering, *otherSite})
	if g := p.gate(scope, project); !g.apply {
		t.Errorf("project service gate = %+v, want applied: %s serves another site's pool", g, testNodeGWB)
	}
	if g := p.gate(scope, platform); g.apply {
		t.Errorf("gateway-namespace service gate = %+v, want not applied: %s serves it", g, testNodeGWB)
	}

	p = r.passHealth([]bgpv1alpha1.NetworkGateway{*filtering, *unpublished})
	if g := p.gate(scope, project); g.apply {
		t.Errorf("project service gate = %+v, want not applied: gw-old publishes no pool", g)
	}

	r.BackendHealth = false
	if g := r.passHealth([]bgpv1alpha1.NetworkGateway{*filtering}).gate(scope, project); g.apply || g.why == "" {
		t.Errorf("gate with health off = %+v, want not applied, with a reason", g)
	}
}

// TestGatewayHealthFilteringChanged_VIPPrefixes: a gateway publishing a
// different pool re-queues the namespace's gateways.
func TestGatewayHealthFilteringChanged_VIPPrefixes(t *testing.T) {
	p := gatewayHealthFilteringChanged()
	before := newPoolGateway(testNodeGWB, testPoolA)
	after := newPoolGateway(testNodeGWB, testPoolB)
	if !p.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: after}) {
		t.Error("a VIPPrefixes change did not pass")
	}
	if p.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: before.DeepCopy()}) {
		t.Error("an unchanged pool passed")
	}
}

// TestStampStatus_VIPPrefixes: a gateway publishes its pool only while it
// serves project services.
func TestStampStatus_VIPPrefixes(t *testing.T) {
	gw := newPoolGateway(testNodeGWA, testPoolB)
	r := &NetworkGatewayReconciler{NodeName: testNodeGWA, Scope: poolScope(testPoolA)}
	r.stampStatus(gw)
	if want := []string{testPoolA}; !slices.Equal(gw.Status.VIPPrefixes, want) {
		t.Errorf("vipPrefixes = %v, want %v", gw.Status.VIPPrefixes, want)
	}
	r.Scope.ProjectServices = false
	r.stampStatus(gw)
	if gw.Status.VIPPrefixes != nil {
		t.Errorf("vipPrefixes with project services off = %v, want none", gw.Status.VIPPrefixes)
	}
}

// deletingProjectAddress returns a project NetworkServiceAddress being
// deleted, whose VIP only testPoolA holds, after testNodeGWA reported it no
// longer loaded or advertised.
func deletingProjectAddress() *bgpv1alpha1.NetworkServiceAddress {
	now := metav1.Now()
	address := &bgpv1alpha1.NetworkServiceAddress{
		ObjectMeta: metav1.ObjectMeta{
			Name: "address-1", Namespace: testTenantNamespace, UID: "anchor-1", Generation: 1,
			Finalizers: []string{serviceAddressFinalizer}, DeletionTimestamp: &now,
		},
		Spec: bgpv1alpha1.NetworkServiceAddressSpec{
			VIPAddress: testVIP, VPCRef: testVPCRef,
			Group: bgpv1alpha1.NetworkServiceAddressGroup{UID: "allocation-1", Generation: 1, Revision: "inventory-1"},
		},
	}
	for _, condType := range []string{programmedConditionType(testNodeGWA), advertisedConditionType(testNodeGWA)} {
		address.Status.Conditions = append(address.Status.Conditions, metav1.Condition{
			Type: condType, Status: metav1.ConditionFalse, Reason: "Withdrawn", ObservedGeneration: 1,
			LastTransitionTime: now,
		})
	}
	return address
}

// TestFinalizeAddress_GatewaysWithDisjointPools covers deleting a project
// shared address with gateways at two sites: it waits only for the gateway
// whose pool holds its VIP, and still waits for one that publishes no pool.
func TestFinalizeAddress_GatewaysWithDisjointPools(t *testing.T) {
	for _, tc := range []struct {
		name     string
		poolB    string
		wantGone bool
	}{
		{"OtherSitesPool", testPoolB, true},
		{"UnpublishedPool", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			scheme := newRuleTestScheme(t)
			address := deletingProjectAddress()
			c := fake.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&bgpv1alpha1.NetworkServiceAddress{}, &bgpv1alpha1.NetworkGateway{}).
				WithObjects(address, newPoolGateway(testNodeGWA, testPoolA), newPoolGateway(testNodeGWB, tc.poolB)).
				Build()
			r := newGatewayReconciler(c, scheme, newFakeGatewayEngine(), testNodeGWA)
			r.Scope = poolScope(testPoolA)
			if err := r.finalizeAddress(ctx, address); err != nil {
				t.Fatalf("finalizeAddress: %v", err)
			}
			err := c.Get(ctx, client.ObjectKeyFromObject(address), &bgpv1alpha1.NetworkServiceAddress{})
			if gone := apierrors.IsNotFound(err); gone != tc.wantGone {
				t.Errorf("address deleted = %v (get: %v), want %v", gone, err, tc.wantGone)
			}
		})
	}
}
