// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"net/netip"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// Shared fixture identifiers for internal/controller's NetworkGateway/
// NetworkService tests (this file, networkgateway_controller_test.go, and
// usidresolver_test.go).
const (
	testNamespace  = "ns"
	testNodeGWA    = "gw-a"
	testNodeGWB    = "gw-b"
	testRouterName = "router-a"
	testRuleName   = "rule-1"
	testVIP        = "2001:db8:5::5"
	testVIPPrefix  = testVIP + "/128"

	// testVIP4 is an IPv4 VIP, which the gateway leaves out of the engine
	// unless IPv4VIPs is set.
	testVIP4 = "203.0.113.5"

	// testBackendAddr4 is an IPv4 backend address in testBackendPrefix4,
	// which newBackendFixtures' advertisement also carries, so it resolves
	// like testBackendAddr.
	testBackendAddr4   = "10.60.0.5"
	testBackendPrefix4 = "10.60.0.0/24"

	// testBackendAddr is the default backend address newTestRule uses.
	// testBackendRouterName/testBackendPrefix/testBackendVRFID describe the
	// BGPRouter/BGPAdvertisement newBackendFixtures returns, which resolves
	// it to a real SRv6 uSID — required for buildDesiredRule to succeed
	// (design plan decision #5; see usidresolver.go).
	testBackendAddr       = "fd00:10::1"
	testBackendPrefix     = "fd00:10::/64"
	testBackendRouterName = "backend-router"
	testBackendLocator    = "2001:db8:ff01::/48"
	testBackendNodeID     = 7
	testBackendVRFID      = 100
	testComputeNodeName   = "compute-node-1"

	// testTargetRefKind is the TargetRef.Kind used by every fixture in
	// this test package -- extracted to a constant per goconst.
	testTargetRefKind = "Node"

	// testBackendRouterID and testRouteTargetValue are shared placeholder
	// values for BGPRouter.Spec.RouterID / BGPVRFInstance route targets
	// across this file's and usidresolver_test.go's fixtures -- extracted
	// to constants per goconst.
	testBackendRouterID  = "1.1.1.2"
	testRouteTargetValue = "65000:1"
)

// testRuleAdv is node-qualified by testNodeGWA -- see
// NetworkGatewayReconciler.applyBGPAdvertisements's doc comment for why every
// gateway node's own BGPAdvertisement name must include its node name.
var testRuleAdv = ruleAdvertisementName(testRuleName, testNodeGWA, "v6")

func newRuleTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := bgpv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme: %v", err)
	}
	if err := cloudv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme cloud: %v", err)
	}
	if err := galacticv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme galactic: %v", err)
	}
	return scheme
}

func newTestGateway(node string) *bgpv1alpha1.NetworkGateway {
	return &bgpv1alpha1.NetworkGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: node},
		Spec:       bgpv1alpha1.NetworkGatewaySpec{TargetRef: bgpv1alpha1.TargetRef{Kind: testTargetRefKind, Name: node}},
	}
}

func newTestRule(name, vpcRef string, vips ...string) *bgpv1alpha1.NetworkService {
	return &bgpv1alpha1.NetworkService{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name},
		Spec: bgpv1alpha1.NetworkServiceSpec{
			VPCRef:       vpcRef,
			VIPAddresses: vips,
			Protocol:     bgpv1alpha1.NetworkServiceProtocolTCP,
			Port:         443,
			BackendSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{testBackendLabel: testBackendLabelValue},
			},
			BackendPort: testBackendPort,
		},
	}
}

// testBackendLabel and testBackendLabelValue are the label newTestRule's
// selector matches and newBackendAttachment sets; testBackendPort is the
// rule's backend port.
const (
	testBackendLabel      = "app"
	testOtherNode         = "node-elsewhere"
	testBackendLabelValue = "backend"
	testBackendPort       = 8443
)

// newBackendAttachment returns the VPCAttachment newTestRule's selector picks
// for vpcRef: addrs on testComputeNodeName, the node newBackendFixtures'
// router targets, so the two together resolve one backend per address. With no
// addr it carries testBackendAddr. An IPv6 address gets a /64 and an IPv4 one a
// /24.
func newBackendAttachment(vpcRef string, addrs ...string) *cloudv1alpha1.VPCAttachment {
	if len(addrs) == 0 {
		addrs = []string{testBackendAddr}
	}
	interfaceAddrs := make([]cloudv1alpha1.IPAddress, 0, len(addrs))
	for _, a := range addrs {
		suffix := "/64"
		if addr, err := netip.ParseAddr(a); err == nil && addr.Is4() {
			suffix = "/24"
		}
		interfaceAddrs = append(interfaceAddrs, cloudv1alpha1.IPAddress(a+suffix))
	}
	return &cloudv1alpha1.VPCAttachment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "tenant-" + vpcRef,
			Name:      "backend-" + vpcRef,
			Labels:    map[string]string{testBackendLabel: testBackendLabelValue},
		},
		Spec: cloudv1alpha1.VPCAttachmentSpec{
			VPC: cloudv1alpha1.VPCRef{Name: vpcRef},
			Interface: cloudv1alpha1.VPCAttachmentInterface{
				Name:      "eth0",
				Mode:      cloudv1alpha1.VPCAttachmentInterfaceModeNetns,
				Addresses: interfaceAddrs,
			},
		},
		Status: cloudv1alpha1.VPCAttachmentStatus{VPC: vpcRef, Node: testComputeNodeName},
	}
}

// newBackendFixtures returns the BGPRouter/BGPAdvertisement/BGPVRFInstance
// triple that resolves testBackendAddr (newTestRule's default backend) to a
// real SRv6 uSID via usidresolver.go's containment-plus-tenant-ownership
// matching — without these, every rule newTestRule builds for vpcRef fails
// buildDesiredRule and is silently excluded from desired state.
//
// The BGPVRFInstance is what verifyTenantOwnership checks a candidate
// BGPAdvertisement against: its name is crdnames.BGPVRFInstanceName(vpcRef,
// testComputeNodeName), the exact deterministic name galactic-bgp would
// have written for this VPC on this node, and its VRFID must equal the
// advertisement's own VRFID for the match to be trusted. Two calls with
// different vpcRef values produce independently-named advertisements and
// VRF instances (crdnames.BGPAdvertisementName includes vpcRef), so callers
// resolving more than one VPC in the same fake client never collide.
func newBackendFixtures(
	vpcRef string,
) (*bgpv1alpha1.BGPRouter, *bgpv1alpha1.BGPAdvertisement, *bgpv1alpha1.BGPVRFInstance) {
	vrfID := int32(testBackendVRFID)
	function := bgpv1alpha1.SRv6FunctionEndDT46
	router := &bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testBackendRouterName},
		Spec: bgpv1alpha1.BGPRouterSpec{
			TargetRef:   bgpv1alpha1.TargetRef{Kind: testTargetRefKind, Name: testComputeNodeName},
			LocalASN:    65000,
			RouterID:    testBackendRouterID,
			SRv6Locator: testBackendLocator,
			NodeID:      testBackendNodeID,
		},
	}
	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace,
			Name:      crdnames.BGPAdvertisementName(vpcRef, "attach-1", testComputeNodeName),
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: testBackendRouterName},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{testBackendPrefix, testBackendPrefix4},
			VRFID:         &vrfID,
			Function:      &function,
		},
	}
	vrfInstanceName := crdnames.BGPVRFInstanceName(vpcRef, testComputeNodeName)
	vrfInstance := &bgpv1alpha1.BGPVRFInstance{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: vrfInstanceName},
		Spec: bgpv1alpha1.BGPVRFInstanceSpec{
			RouterTarget:       bgpv1alpha1.RouterTarget{RouterRef: &bgpv1alpha1.RouterRef{Name: testBackendRouterName}},
			VRFID:              vrfID,
			ImportRouteTargets: []bgpv1alpha1.RouteTarget{{Value: testRouteTargetValue}},
			ExportRouteTargets: []bgpv1alpha1.RouteTarget{{Value: testRouteTargetValue}},
		},
	}
	return router, adv, vrfInstance
}

func testRuleKey(name string) types.NamespacedName {
	return types.NamespacedName{Namespace: testNamespace, Name: name}
}

func TestNetworkServiceReconciler_SetsFinalizerAndAccepted(t *testing.T) {
	scheme := newRuleTestScheme(t)
	gwA := newTestGateway(testNodeGWA)
	gwB := newTestGateway(testNodeGWB)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(gwA, gwB, rule).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}

	got := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(context.Background(), req.NamespacedName, got); err != nil {
		t.Fatalf("get rule: %v", err)
	}
	if !controllerutil.ContainsFinalizer(got, networkRuleFinalizer) {
		t.Fatal("finalizer was not added")
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted) {
		t.Fatal("Accepted condition was not set to True once gateway nodes exist")
	}

	// Reconcile again after the gateway pool changes -- under DSR's anycast
	// model there is no primary/secondary assignment to flip, but Accepted
	// must stay True and reconciling must remain a no-op/idempotent.
	gwC := newTestGateway("gw-c")
	if err := fakeClient.Create(context.Background(), gwC); err != nil {
		t.Fatalf("create gw-c: %v", err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("second Reconcile: unexpected error: %v", err)
	}
	got2 := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(context.Background(), req.NamespacedName, got2); err != nil {
		t.Fatalf("get rule after second reconcile: %v", err)
	}
	if !meta.IsStatusConditionTrue(got2.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted) {
		t.Fatal("Accepted condition did not remain True across a second reconcile")
	}
}

// TestNetworkServiceReconciler_AcceptedFollowsSpecGeneration covers a spec edit to
// an accepted rule: Accepted stays True but records the new generation, so
// anything waiting on Accepted for the current spec, kubectl wait among them,
// does not see a stale condition.
func TestNetworkServiceReconciler_AcceptedFollowsSpecGeneration(t *testing.T) {
	scheme := newRuleTestScheme(t)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)
	rule.Generation = 2
	rule.Finalizers = []string{networkRuleFinalizer}
	meta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{
		Type: bgpv1alpha1.ConditionTypeAccepted, Status: metav1.ConditionTrue,
		Reason: reasonGatewayNodesRegistered, ObservedGeneration: 1,
	})

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(newTestGateway(testNodeGWA), rule).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}

	got := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(context.Background(), req.NamespacedName, got); err != nil {
		t.Fatalf("get rule: %v", err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.ObservedGeneration != got.Generation {
		t.Errorf("Accepted = %+v, want True at generation %d", cond, got.Generation)
	}
}

// TestNetworkServiceReconciler_UpdateAcceptedCondition_FalseWithNoGatewayNodes
// covers the converse of the above directly against updateAcceptedCondition:
// with no NetworkGateway registered in the namespace, Accepted must be
// False, not merely absent, so NetworkGatewayReconciler's
// IsStatusConditionTrue gate and any status consumer both see an explicit,
// not-yet-eligible signal.
//
// This bypasses Reconcile/isGatewayNode deliberately: isGatewayNode derives
// "is this node a gateway" from the very same NetworkGateway list
// updateAcceptedCondition's own zero-nodes branch checks, so with zero
// NetworkGateways registered anywhere, Reconcile would never reach
// updateAcceptedCondition in the first place -- the branch under test here
// is exercised directly, the way it would be reached by a genuine
// list-changed-between-calls race rather than through the reconciler's
// normal entrypoint.
func TestNetworkServiceReconciler_UpdateAcceptedCondition_FalseWithNoGatewayNodes(t *testing.T) {
	scheme := newRuleTestScheme(t)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(rule).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	if err := r.updateAcceptedCondition(context.Background(), rule, testNamespace); err != nil {
		t.Fatalf("updateAcceptedCondition: unexpected error: %v", err)
	}

	got := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(context.Background(), testRuleKey(testRuleName), got); err != nil {
		t.Fatalf("get rule: %v", err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted)
	if cond == nil {
		t.Fatal("Accepted condition was not set at all")
	}
	if cond.Status != metav1.ConditionFalse {
		t.Fatalf("Accepted condition status = %v, want False", cond.Status)
	}
}

// TestNetworkServiceReconciler_GatewayAppearanceRequeuesParkedRule covers the
// full recovery path for a rule created before any gateway node registered:
// it parks at Accepted=False, and the NetworkGateway watch's mapper
// (gatewayToRuleRequests) enqueues it as soon as a gateway registers, at
// which point the ordinary reconcile flips it to Accepted=True. Without that
// watch the rule waits for the informer's periodic resync (#367).
func TestNetworkServiceReconciler_GatewayAppearanceRequeuesParkedRule(t *testing.T) {
	ctx := context.Background()
	scheme := newRuleTestScheme(t)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(rule).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}

	// No NetworkGateway exists yet, so this is the zero-nodes branch (see
	// TestNetworkServiceReconciler_UpdateAcceptedCondition_FalseWithNoGatewayNodes
	// for why it is reached directly rather than through Reconcile).
	if err := r.updateAcceptedCondition(ctx, rule, testNamespace); err != nil {
		t.Fatalf("updateAcceptedCondition: unexpected error: %v", err)
	}
	parked := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(ctx, testRuleKey(testRuleName), parked); err != nil {
		t.Fatalf("get rule: %v", err)
	}
	if meta.IsStatusConditionTrue(parked.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted) {
		t.Fatal("Accepted must not be True with no gateway nodes registered")
	}

	// A gateway node registers: the mapper must enqueue the parked rule.
	gwA := newTestGateway(testNodeGWA)
	if err := fakeClient.Create(ctx, gwA); err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	reqs := gatewayToRuleRequests(ctx, fakeClient, ServiceScope{}, gwA)
	want := testRuleKey(testRuleName)
	found := false
	for _, req := range reqs {
		if req.NamespacedName == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("gatewayToRuleRequests(%s) = %v, want a request for %s", gwA.Name, reqs, want)
	}

	// Non-NetworkGateway objects must map to nothing.
	if got := gatewayToRuleRequests(ctx, fakeClient, ServiceScope{}, rule); got != nil {
		t.Fatalf("gatewayToRuleRequests on a non-NetworkGateway = %v, want nil", got)
	}

	// Reconciling that enqueued request must unpark the rule.
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: want}); err != nil {
		t.Fatalf("Reconcile after gateway registration: unexpected error: %v", err)
	}
	got := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(ctx, want, got); err != nil {
		t.Fatalf("get rule after requeue: %v", err)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted) {
		t.Fatal("Accepted was not flipped to True after a gateway node registered")
	}
}

func TestNetworkServiceReconciler_NoOpOnNonGatewayNode(t *testing.T) {
	scheme := newRuleTestScheme(t)
	gwA := newTestGateway(testNodeGWA)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(gwA, rule).
		Build()

	// compute-node-1 is not a registered NetworkGateway target.
	r := &NetworkServiceReconciler{
		Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testComputeNodeName,
	}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}

	got := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(context.Background(), req.NamespacedName, got); err != nil {
		t.Fatalf("get rule: %v", err)
	}
	if meta.IsStatusConditionTrue(got.Status.Conditions, bgpv1alpha1.ConditionTypeAccepted) {
		t.Fatal("non-gateway node reconciler must not update the Accepted condition")
	}
	if controllerutil.ContainsFinalizer(got, networkRuleFinalizer) {
		t.Fatal("non-gateway node reconciler must not add the finalizer")
	}
}

func TestNetworkServiceReconciler_TeardownOrder_WithdrawsBGPBeforeRemovingFinalizer(t *testing.T) {
	scheme := newRuleTestScheme(t)
	gwA := newTestGateway(testNodeGWA)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)
	rule.Finalizers = []string{networkRuleFinalizer}
	now := metav1.Now()
	rule.DeletionTimestamp = &now

	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace,
			Name:      testRuleAdv,
			Labels:    map[string]string{networkRuleLabel: testRuleName},
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: testRouterName},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{testVIPPrefix},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(gwA, rule, adv).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}

	// BGPAdvertisement must have been deleted (step 1: BGP withdrawal).
	gotAdv := &bgpv1alpha1.BGPAdvertisement{}
	err := fakeClient.Get(context.Background(), testRuleKey(testRuleAdv), gotAdv)
	if err == nil {
		t.Fatal("BGPAdvertisement was not withdrawn on NetworkService deletion")
	}

	// The NetworkService itself should now be gone (finalizer removed and no
	// other finalizers/owners keeping it around in the fake client).
	gotRule := &bgpv1alpha1.NetworkService{}
	err = fakeClient.Get(context.Background(), req.NamespacedName, gotRule)
	if err == nil {
		t.Fatal("NetworkService was not removed after finalizer teardown completed")
	}
}

// TestNetworkServiceReconciler_TeardownWithdrawsAdvertisementForDepartedNode is
// the regression test for issue #367: an advertisement created for a node
// that has since left the namespace (no corresponding NetworkGateway object
// exists any more) must still be withdrawn on rule teardown. Discovery by
// networkRuleLabel doesn't depend on the namespace's current gateway-node
// membership the way reconstructing the name from gatewayNodeNames did.
func TestNetworkServiceReconciler_TeardownWithdrawsAdvertisementForDepartedNode(t *testing.T) {
	scheme := newRuleTestScheme(t)
	// Only gw-a is registered now; the advertisement below was created for
	// gw-b, which has since left.
	gwA := newTestGateway(testNodeGWA)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)
	rule.Finalizers = []string{networkRuleFinalizer}
	now := metav1.Now()
	rule.DeletionTimestamp = &now

	departedNodeAdvName := ruleAdvertisementName(testRuleName, testNodeGWB, "v4")
	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace,
			Name:      departedNodeAdvName,
			Labels:    map[string]string{networkRuleLabel: testRuleName},
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: testRouterName},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{testVIPPrefix},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(gwA, rule, adv).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}

	gotAdv := &bgpv1alpha1.BGPAdvertisement{}
	err := fakeClient.Get(context.Background(), testRuleKey(departedNodeAdvName), gotAdv)
	if err == nil {
		t.Fatal("BGPAdvertisement for a departed node was not withdrawn on NetworkService deletion")
	}
}

// TestNetworkServiceReconciler_TeardownIgnoresAdvertisementForDifferentRule
// guards against a label selector broad enough to sweep up another rule's
// advertisement in the same namespace.
func TestNetworkServiceReconciler_TeardownIgnoresAdvertisementForDifferentRule(t *testing.T) {
	scheme := newRuleTestScheme(t)
	gwA := newTestGateway(testNodeGWA)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)
	rule.Finalizers = []string{networkRuleFinalizer}
	now := metav1.Now()
	rule.DeletionTimestamp = &now

	const otherRuleName = "rule-2"
	otherAdvName := ruleAdvertisementName(otherRuleName, testNodeGWA, "v4")
	otherAdv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace,
			Name:      otherAdvName,
			Labels:    map[string]string{networkRuleLabel: otherRuleName},
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: testRouterName},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{testVIPPrefix},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(gwA, rule, otherAdv).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}

	gotAdv := &bgpv1alpha1.BGPAdvertisement{}
	if err := fakeClient.Get(context.Background(), testRuleKey(otherAdvName), gotAdv); err != nil {
		t.Fatalf("another rule's BGPAdvertisement was incorrectly withdrawn: %v", err)
	}
}

func TestNetworkServiceReconciler_TeardownIsIdempotentWhenAdvertisementAlreadyGone(t *testing.T) {
	scheme := newRuleTestScheme(t)
	gwA := newTestGateway(testNodeGWA)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)
	rule.Finalizers = []string{networkRuleFinalizer}
	now := metav1.Now()
	rule.DeletionTimestamp = &now

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(gwA, rule).
		Build()

	r := &NetworkServiceReconciler{Client: fakeClient, APIReader: fakeClient, Scheme: scheme, NodeName: testNodeGWA}
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile: unexpected error when no BGPAdvertisement exists: %v", err)
	}
}

// staleListClient hides every object of the wrapped kinds from List, the way
// an informer cache that has not yet seen another node's writes does. Get and
// every write go to the wrapped client.
type staleListClient struct {
	client.Client
	hideAdvertisements bool
	hideRules          bool
}

func (c staleListClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	switch list.(type) {
	case *bgpv1alpha1.BGPAdvertisementList:
		if c.hideAdvertisements {
			return nil
		}
	case *bgpv1alpha1.NetworkServiceList:
		if c.hideRules {
			return nil
		}
	}
	return c.Client.List(ctx, list, opts...)
}

// TestNetworkServiceReconciler_TeardownWithdrawsAdvertisementMissingFromCache is
// the regression test for #763: an advertisement another gateway node created
// after this node's cache was last updated must be found through APIReader
// and withdrawn, and the finalizer kept until a pass finds none.
func TestNetworkServiceReconciler_TeardownWithdrawsAdvertisementMissingFromCache(t *testing.T) {
	scheme := newRuleTestScheme(t)
	rule := newTestRule(testRuleName, "vpc-1", testVIP)
	rule.Finalizers = []string{networkRuleFinalizer}
	now := metav1.Now()
	rule.DeletionTimestamp = &now
	adv := newNodeAdvertisement(testRuleName, testNodeGWB, "v4")

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&bgpv1alpha1.NetworkService{}).
		WithObjects(newTestGateway(testNodeGWA), rule, adv).
		Build()

	r := &NetworkServiceReconciler{
		Client:    staleListClient{Client: fakeClient, hideAdvertisements: true},
		APIReader: fakeClient,
		Scheme:    scheme,
		NodeName:  testNodeGWA,
	}
	ctx := context.Background()
	req := ctrl.Request{NamespacedName: testRuleKey(testRuleName)}

	res, err := r.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("Reconcile: unexpected error: %v", err)
	}
	if err := fakeClient.Get(ctx, testRuleKey(adv.Name), &bgpv1alpha1.BGPAdvertisement{}); !apierrors.IsNotFound(err) {
		t.Fatalf("BGPAdvertisement %s still exists (err=%v), want withdrawn", adv.Name, err)
	}
	gotRule := &bgpv1alpha1.NetworkService{}
	if err := fakeClient.Get(ctx, req.NamespacedName, gotRule); err != nil {
		t.Fatalf("NetworkService removed on the pass that found a missed advertisement: %v", err)
	}
	if !controllerutil.ContainsFinalizer(gotRule, networkRuleFinalizer) {
		t.Fatal("finalizer removed on the pass that found a missed advertisement")
	}
	if res.RequeueAfter == 0 {
		t.Error("RequeueAfter = 0, want a requeue to check again")
	}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("second Reconcile: unexpected error: %v", err)
	}
	if err := fakeClient.Get(ctx, req.NamespacedName, &bgpv1alpha1.NetworkService{}); !apierrors.IsNotFound(err) {
		t.Fatalf("NetworkService still exists after a pass found no advertisements (err=%v)", err)
	}
}
