// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/healthprobe"
)

const (
	testListenerName = "masque-public"
	testEdgeNodeA    = "edge-a"
	// testListenerUIDA is servingListenerBackend("a", ...)'s UID.
	testListenerUIDA = "uid-a"
)

// newListenerRule returns a gateway-namespace rule in testVPCRef that names
// testListenerName in place of a BackendSelector, as core writes it.
func newListenerRule(name string, vips ...string) *bgpv1alpha1.NetworkService {
	rule := newTestRule(name, testVPCRef, vips...)
	rule.Spec.BackendSelector = metav1.LabelSelector{}
	rule.Spec.EdgeListenerRef = &bgpv1alpha1.NetworkServiceEdgeListenerReference{Name: testListenerName}
	return rule
}

// servingListenerBackend returns a serving backend of testListenerName on
// node holding addr, with every field core reports.
func servingListenerBackend(name, node, addr string) galacticv1alpha1.EdgeListenerBackend {
	return galacticv1alpha1.EdgeListenerBackend{
		Attachment: "provider/" + name, UID: "uid-" + name, Node: node, Address: addr,
		HostLink: "eh-" + name, Serving: true,
	}
}

// testListeners returns listeners holding backends under testListenerName in
// testNamespace.
func testListeners(backends ...galacticv1alpha1.EdgeListenerBackend) listenerBackends {
	return listenerBackends{{Namespace: testNamespace, Name: testListenerName}: backends}
}

// TestSelectRuleBackends_EdgeListener covers a listener service: its
// backends are exactly the listener's serving backends, on the rule's
// backendPort with egress kind veth and the attachment's UID, sorted by
// address. A serving backend reported without its UID, host link, node or a
// plain IPv6 address is pending; one core does not report serving is left out
// quietly. An attachment in the rule's VPC is never selected.
func TestSelectRuleBackends_EdgeListener(t *testing.T) {
	rule := newListenerRule(testRuleName, testVIP)
	attachment := newBackendAttachment(testVPCRef, "fd00:10::99")

	notServing := servingListenerBackend("draining", "edge-b", "fd00:20::3")
	notServing.Serving = false
	noUID := servingListenerBackend("no-uid", "edge-b", "fd00:20::4")
	noUID.UID = ""
	noLink := servingListenerBackend("no-link", "edge-b", "fd00:20::5")
	noLink.HostLink = ""
	mapped := servingListenerBackend("mapped", "edge-b", "::ffff:192.0.2.1")
	listeners := testListeners(
		servingListenerBackend("b", "edge-b", "fd00:20::2"),
		servingListenerBackend("a", testEdgeNodeA, "fd00:20::1"),
		notServing, noUID, noLink, mapped,
	)

	sel, err := selectRuleBackends(rule, []*cloudv1alpha1.VPCAttachment{attachment}, listeners, nil, familyIPv6,
		testNamespace)
	if err != nil {
		t.Fatalf("selectRuleBackends: %v", err)
	}
	if len(sel.backends) != 2 {
		t.Fatalf("backends = %+v, want the two serving backends", sel.backends)
	}
	want := []ruleBackend{
		{attachment: types.NamespacedName{Namespace: "provider", Name: "a"}, uid: testListenerUIDA, node: testEdgeNodeA,
			addr: netip.MustParseAddr("fd00:20::1"), port: testBackendPort,
			egressKind: bgpv1alpha1.ServiceVIPBindingEgressKindVeth},
		{attachment: types.NamespacedName{Namespace: "provider", Name: "b"}, uid: "uid-b", node: "edge-b",
			addr: netip.MustParseAddr("fd00:20::2"), port: testBackendPort,
			egressKind: bgpv1alpha1.ServiceVIPBindingEgressKindVeth},
	}
	for i := range want {
		if sel.backends[i] != want[i] {
			t.Errorf("backends[%d] = %+v, want %+v", i, sel.backends[i], want[i])
		}
	}
	joined := strings.Join(sel.pending, "\n")
	if strings.Contains(joined, "provider/draining") {
		t.Errorf("pending = %v names a backend core does not report serving, want it left out", sel.pending)
	}
	for _, w := range []string{
		"provider/no-uid: no attachment UID",
		"provider/no-link: no host link",
		`provider/mapped: address "::ffff:192.0.2.1" is not a plain IPv6 address`,
	} {
		if !strings.Contains(joined, w) {
			t.Errorf("pending = %v, want %q", sel.pending, w)
		}
	}
	if strings.Contains(joined, attachment.Name) {
		t.Errorf("pending = %v names a VPCAttachment, want listener backends only", sel.pending)
	}
}

// TestSelectRuleBackends_EdgeListenerUnavailable covers a listener service
// with nothing to resolve: the API is not served, the listener does not
// exist, it reports no backends, or the service is not in the gateway
// namespace. Each selects nothing and says why.
func TestSelectRuleBackends_EdgeListenerUnavailable(t *testing.T) {
	tenant := newListenerRule(testRuleName, testVIP)
	tenant.Namespace = "project-a"
	for _, tc := range []struct {
		name      string
		rule      *bgpv1alpha1.NetworkService
		listeners listenerBackends
		want      string
	}{
		{"not served", newListenerRule(testRuleName, testVIP), nil, "API is not served"},
		{"not found", newListenerRule(testRuleName, testVIP), listenerBackends{}, "EdgeListener not found"},
		{"no backends", newListenerRule(testRuleName, testVIP), testListeners(), "reports no backends"},
		{"none serving", newListenerRule(testRuleName, testVIP), testListeners(stoppedListenerBackend()),
			"none of the EdgeListener's 1 backends is serving"},
		{"tenant", tenant, testListeners(servingListenerBackend("a", testEdgeNodeA, "fd00:20::1")),
			"only a NetworkService in " + testNamespace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sel, err := selectRuleBackends(tc.rule, nil, tc.listeners, nil, familyIPv6, testNamespace)
			if err != nil {
				t.Fatalf("selectRuleBackends: %v", err)
			}
			if len(sel.backends) != 0 {
				t.Errorf("backends = %+v, want none", sel.backends)
			}
			if len(sel.pending) != 1 || !strings.Contains(sel.pending[0], tc.want) {
				t.Errorf("pending = %v, want %q", sel.pending, tc.want)
			}
		})
	}
}

// TestRuleBackendOwners_EdgeListener covers backend ownership for listener
// services: each listener backend is claimed by the oldest service naming it,
// so the gateway and the backend's node agree on one owner.
func TestRuleBackendOwners_EdgeListener(t *testing.T) {
	older := newListenerRule("older", testVIP)
	older.CreationTimestamp = metav1.Unix(100, 0)
	newer := newListenerRule("newer", "2001:db8:5::6")
	newer.CreationTimestamp = metav1.Unix(200, 0)
	listeners := testListeners(servingListenerBackend("a", testEdgeNodeA, "fd00:20::1"))

	owners := ruleBackendOwners([]bgpv1alpha1.NetworkService{*newer, *older}, nil, listeners, testNamespace)
	sel, err := selectRuleBackends(newer, nil, listeners, owners, familyIPv6, testNamespace)
	if err != nil {
		t.Fatalf("selectRuleBackends: %v", err)
	}
	if len(sel.backends) != 0 || len(sel.claimed) != 1 || sel.claimed[0].owner.Name != "older" {
		t.Errorf("backends = %+v, claimed = %+v, want the backend claimed by older", sel.backends, sel.claimed)
	}
}

// TestBuildDesiredRule_EdgeListener covers the gateway's whole build of a
// listener service: its serving backend resolves to its node's uSID, the
// same way an attachment's does.
func TestBuildDesiredRule_EdgeListener(t *testing.T) {
	backendRouter, backendAdv, backendVRF := newBackendFixtures("vpc-1")
	idx := &backendSIDIndex{
		routers:      map[string]*bgpv1alpha1.BGPRouter{backendRouter.Name: backendRouter},
		advs:         []*bgpv1alpha1.BGPAdvertisement{backendAdv},
		vrfInstances: map[string]*bgpv1alpha1.BGPVRFInstance{backendVRF.Name: backendVRF},
	}
	listeners := testListeners(servingListenerBackend("a", testComputeNodeName, testBackendAddr))

	dr, unresolved, _, _, err := buildDesiredRule(newListenerRule(testRuleName, testVIP), nil, listeners,
		idx, nil, false, nil, healthGate{}, testNamespace)
	if err != nil {
		t.Fatalf("buildDesiredRule: %v", err)
	}
	if len(unresolved) != 0 {
		t.Errorf("unresolved = %v, want none", unresolved)
	}
	if len(dr.Backends) != 1 || dr.Backends[0].Address != netip.MustParseAddr(testBackendAddr) {
		t.Fatalf("backends = %+v, want %s", dr.Backends, testBackendAddr)
	}

	// The same listener with its backend no longer serving leaves the rule
	// with no backend, so it fails to build and its VIPs are not served.
	listeners = testListeners(galacticv1alpha1.EdgeListenerBackend{
		Attachment: "provider/a", UID: testListenerUIDA, Node: testComputeNodeName, Address: testBackendAddr,
		HostLink: "eh-a",
	})
	if _, _, _, _, err := buildDesiredRule(newListenerRule(testRuleName, testVIP), nil, listeners,
		idx, nil, false, nil, healthGate{}, testNamespace); err == nil {
		t.Error("buildDesiredRule with no serving backend succeeded, want an error")
	}
}

// TestListenerBackendOnNode covers the health prober's lookup: only a
// serving backend on the node holding the address is found.
func TestListenerBackendOnNode(t *testing.T) {
	rule := newListenerRule(testRuleName, testVIP)
	stopped := servingListenerBackend("stopped", testEdgeNodeA, "fd00:20::2")
	stopped.Serving = false
	listeners := testListeners(
		servingListenerBackend("a", testEdgeNodeA, "fd00:20::1"),
		servingListenerBackend("b", "edge-b", "fd00:20::3"),
		stopped,
	)
	for _, tc := range []struct {
		node, addr, want string
	}{
		{testEdgeNodeA, "fd00:20::1", testListenerUIDA},
		{testEdgeNodeA, "fd00:20::3", ""},
		{testEdgeNodeA, "fd00:20::2", ""},
		{"edge-b", "fd00:20::3", "uid-b"},
	} {
		got := listenerBackendOnNode(rule, listeners, tc.node, netip.MustParseAddr(tc.addr))
		switch {
		case tc.want == "" && got != nil:
			t.Errorf("node %s addr %s = %+v, want none", tc.node, tc.addr, got)
		case tc.want != "" && (got == nil || got.UID != tc.want):
			t.Errorf("node %s addr %s = %+v, want UID %s", tc.node, tc.addr, got, tc.want)
		}
	}
}

// TestEdgeListenerBackendsChanged covers the watch predicate: only a change
// to status.backends passes an update.
func TestEdgeListenerBackendsChanged(t *testing.T) {
	base := &galacticv1alpha1.EdgeListener{Status: galacticv1alpha1.EdgeListenerStatus{
		Backends: []galacticv1alpha1.EdgeListenerBackend{servingListenerBackend("a", testEdgeNodeA, "fd00:20::1")},
	}}
	conditions := base.DeepCopy()
	conditions.Status.Conditions = []metav1.Condition{{Type: "Programmed", Status: metav1.ConditionTrue}}
	conditions.Status.ObservedGeneration = 2
	stopped := base.DeepCopy()
	stopped.Status.Backends[0].Serving = false

	p := edgeListenerBackendsChanged()
	if p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: conditions}) {
		t.Error("a condition-only update passed, want it dropped")
	}
	if !p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: stopped}) {
		t.Error("a backend that stopped serving was dropped, want it passed")
	}
	if !p.Create(event.CreateEvent{Object: base}) || !p.Delete(event.DeleteEvent{Object: base}) {
		t.Error("create or delete dropped, want both passed")
	}
}

// newTestListener returns testListenerName in testNamespace reporting
// backends.
func newTestListener(backends ...galacticv1alpha1.EdgeListenerBackend) *galacticv1alpha1.EdgeListener {
	return &galacticv1alpha1.EdgeListener{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testListenerName},
		Status:     galacticv1alpha1.EdgeListenerStatus{Backends: backends},
	}
}

// newListenerBindingRule returns an accepted listener service as core writes
// it, with one IPv6 VIP.
func newListenerBindingRule() *bgpv1alpha1.NetworkService {
	rule := newListenerRule(testRuleName, testBindingVIP)
	rule.UID = "rule-uid"
	acceptRule(rule)
	return rule
}

// TestNetworkServiceBindingReconciler_EdgeListener covers the router on a
// listener backend's node: it writes a veth binding for its own serving
// backend only, and removes it once core stops reporting that backend
// serving, so the node's rows follow the gateways' Maglev table.
func TestNetworkServiceBindingReconciler_EdgeListener(t *testing.T) {
	l := newTestListener(
		servingListenerBackend("local", testComputeNodeName, testBackendAddr),
		servingListenerBackend("remote", "edge-b", "fd00:10::2"),
	)
	r, c := newBindingWriter(t, newListenerBindingRule(), l)
	r.Namespace = testNamespace
	r.listenersServed = true

	reconcileBindings(t, r)
	bindings := listBindings(t, c)
	if got := backendAddresses(bindings); len(got) != 1 || got[0] != testBackendAddr {
		t.Fatalf("bindings = %v, want only the local backend %s", got, testBackendAddr)
	}
	if bindings[0].Spec.EgressKind != bgpv1alpha1.ServiceVIPBindingEgressKindVeth ||
		bindings[0].Spec.VPCRef != testVPCRef || bindings[0].Spec.BackendPort != testBackendPort {
		t.Errorf("binding spec = %+v, want a veth binding in %s on %d", bindings[0].Spec, testVPCRef, testBackendPort)
	}

	l.Status.Backends[0].Serving = false
	if err := c.Update(context.Background(), l); err != nil {
		t.Fatalf("update EdgeListener: %v", err)
	}
	reconcileBindings(t, r)
	if got := backendAddresses(listBindings(t, c)); len(got) != 0 {
		t.Errorf("bindings = %v after the backend stopped serving, want none", got)
	}
}

// TestNetworkServiceBindingReconciler_EdgeListenerNotServed covers a router
// on a cluster without the EdgeListener API: a listener service gets no
// bindings, and nothing fails.
func TestNetworkServiceBindingReconciler_EdgeListenerNotServed(t *testing.T) {
	r, c := newBindingWriter(t, newListenerBindingRule(),
		newTestListener(servingListenerBackend("local", testComputeNodeName, testBackendAddr)))
	r.Namespace = testNamespace

	reconcileBindings(t, r)
	if got := backendAddresses(listBindings(t, c)); len(got) != 0 {
		t.Errorf("bindings = %v, want none while EdgeListener is not served", got)
	}
}

// TestBackendHealthReconciler_EdgeListener covers the health probe of a
// listener backend: it leaves through the attachment's host link and its
// decision names the EdgeAttachment's UID, which the gateways' health gate
// compares against the backend.
func TestBackendHealthReconciler_EdgeListener(t *testing.T) {
	rule := newListenerBindingRule()
	rule.Spec.HealthCheck = &bgpv1alpha1.NetworkServiceHealthCheck{
		FailurePolicy: bgpv1alpha1.NetworkServiceHealthFailOpen, Port: 9443,
		IntervalSeconds: 5, TimeoutSeconds: 2, UnhealthyThreshold: 3, HealthyThreshold: 3,
	}
	l := newTestListener(servingListenerBackend("local", testComputeNodeName, testBackendAddr))
	writer, c := newBindingWriter(t, rule, l)
	writer.Namespace = testNamespace
	writer.listenersServed = true
	reconcileBindings(t, writer)
	bindings := listBindings(t, c)
	if len(bindings) != 1 {
		t.Fatalf("bindings = %d, want 1", len(bindings))
	}
	binding := &bindings[0]

	prober := newFakeProber(healthprobe.Decision{
		State: healthprobe.StateHealthy, Reason: healthprobe.ReasonProbeSucceeded,
	})
	r := &BackendHealthReconciler{Client: c, NodeName: testComputeNodeName, Prober: prober, listenersServed: true}
	reconcileHealth(t, r, binding)

	target := prober.targets[client.ObjectKeyFromObject(binding).String()]
	if target.Interface != "eh-local" || target.Addr.String() != testBackendAddr || target.Port != 9443 {
		t.Errorf("target = %+v, want %s port 9443 over eh-local", target, testBackendAddr)
	}
	if got := getHealth(t, c, binding); got == nil || got.AttachmentUID != "uid-local" {
		t.Errorf("status.health = %+v, want a decision naming uid-local", got)
	}
}

// stoppedListenerBackend returns backend "a" on testEdgeNodeA, which core
// does not report serving.
func stoppedListenerBackend() galacticv1alpha1.EdgeListenerBackend {
	b := servingListenerBackend("a", testEdgeNodeA, "fd00:20::1")
	b.Serving = false
	return b
}

// TestListenerVPCRuleRequests covers the router's EdgeListener watch: it
// re-queues every rule in the VPC of the services naming the listener, since
// they compete for backend claims, and no rule in another VPC.
func TestListenerVPCRuleRequests(t *testing.T) {
	naming := newListenerRule(testRuleName, testVIP)
	competing := newTestRule("competing", testVPCRef, "2001:db8:5::6")
	elsewhere := newTestRule("elsewhere", "vpc-2", "2001:db8:5::7")
	_, c := newBindingWriter(t, naming, competing, elsewhere, newTestListener())

	reqs := listenerVPCRuleRequests(context.Background(), c, newTestListener())
	got := make([]string, 0, len(reqs))
	for _, req := range reqs {
		got = append(got, req.Name)
	}
	slices.Sort(got)
	if strings.Join(got, ",") != "competing,"+testRuleName {
		t.Errorf("requests = %v, want [competing %s]", got, testRuleName)
	}
}
