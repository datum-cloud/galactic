// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package fabricconfig

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// frrNeighbors is `show bgp neighbors json` for three sessions in different
// states. The IPv6 neighbor is spelled as FRR prints it.
const frrNeighbors = `{
  "192.0.2.1":   {"bgpState": "Established"},
  "2001:db8::2": {"bgpState": "Active"},
  "192.0.2.3":   {"bgpState": "Idle"}
}`

func classed() *string { s := "fabric"; return &s }

func testRouter(class *string) *networkv1alpha1.BGPRouter {
	return &networkv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: depNamespace, Name: depNode, UID: depRouterUID,
			Labels: map[string]string{"tier": "edge"}},
		Spec: networkv1alpha1.BGPRouterSpec{RouterClassName: class},
	}
}

func testPeer(name, addr string, target networkv1alpha1.RouterTarget) *networkv1alpha1.BGPPeer {
	return &networkv1alpha1.BGPPeer{
		ObjectMeta: metav1.ObjectMeta{Namespace: depNamespace, Name: name, Generation: 3},
		Spec:       networkv1alpha1.BGPPeerSpec{RouterTarget: target, Address: addr},
	}
}

func peerAgent(t *testing.T, neighbors string, objs ...client.Object) (*DeploymentAgent, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := networkv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	objs = append(objs, deployment(networkv1alpha1.FabricConfigSourceCRD))
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&networkv1alpha1.BGPPeer{}).
		WithIndex(&networkv1alpha1.FabricRouterDeployment{}, "spec.target.nodeName", func(o client.Object) []string {
			return []string{o.(*networkv1alpha1.FabricRouterDeployment).Spec.Target.NodeName}
		}).Build()
	return &DeploymentAgent{
		Client: c, Namespace: depNamespace, NodeName: depNode, NodeUID: depNodeUID,
		BGP: &fakeBGP{neighbors: neighbors},
	}, c
}

func peerStatus(t *testing.T, c client.Client, name string) networkv1alpha1.BGPPeerStatus {
	t.Helper()
	var p networkv1alpha1.BGPPeer
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: depNamespace, Name: name}, &p); err != nil {
		t.Fatal(err)
	}
	return p.Status
}

// TestReportPeerStatus checks the fabric status writer sets sessionState and
// Ready on the peers of the node's router by address, and only on those.
func TestReportPeerStatus(t *testing.T) {
	ref := networkv1alpha1.RouterTarget{RouterRef: &networkv1alpha1.RouterRef{Name: depNode}}
	sel := networkv1alpha1.RouterTarget{RouterSelector: &networkv1alpha1.RouterSelector{
		MatchLabels: map[string]string{"tier": "edge"}}}
	other := networkv1alpha1.RouterTarget{RouterRef: &networkv1alpha1.RouterRef{Name: "other"}}
	agent, c := peerAgent(t, frrNeighbors, testRouter(classed()),
		testPeer("up", "192.0.2.1", ref),
		testPeer("active", "2001:0db8:0:0:0:0:0:2", ref), // another spelling of the same address
		testPeer("selected", "192.0.2.1", sel),           // a selector peer is never in this router's FRR
		testPeer("idle", "192.0.2.3", ref),
		testPeer("absent", "192.0.2.9", ref),    // FRR has no such neighbor
		testPeer("foreign", "192.0.2.1", other)) // another router's peer, same address

	if err := agent.ReportPeerStatus(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		state  networkv1alpha1.BGPPeerState
		ready  metav1.ConditionStatus
		reason string
	}{
		"up":     {networkv1alpha1.BGPPeerStateEstablished, metav1.ConditionTrue, "Established"},
		"active": {networkv1alpha1.BGPPeerStateActive, metav1.ConditionFalse, string(networkv1alpha1.BGPPeerStateActive)},
		"idle":   {networkv1alpha1.BGPPeerStateIdle, metav1.ConditionFalse, "Idle"},
	} {
		st := peerStatus(t, c, name)
		ready := meta.FindStatusCondition(st.Conditions, networkv1alpha1.ConditionTypeReady)
		if st.SessionState != want.state || ready == nil || ready.Status != want.ready ||
			ready.Reason != want.reason || st.ObservedGeneration != 3 {
			t.Errorf("%s: state %q ready %v observedGeneration %d, want %q %s/%s", name,
				st.SessionState, ready, st.ObservedGeneration, want.state, want.ready, want.reason)
		}
	}
	for _, name := range []string{"absent", "foreign", "selected"} {
		if st := peerStatus(t, c, name); st.SessionState != "" || len(st.Conditions) != 0 {
			t.Errorf("%s: status written: %+v", name, st)
		}
	}
}

// TestReportPeerStatusLeavesUnchangedPeers checks a second pass over the same
// FRR state writes nothing, and a state change is written.
func TestReportPeerStatusLeavesUnchangedPeers(t *testing.T) {
	ref := networkv1alpha1.RouterTarget{RouterRef: &networkv1alpha1.RouterRef{Name: depNode}}
	agent, c := peerAgent(t, frrNeighbors, testRouter(classed()), testPeer("up", "192.0.2.1", ref))
	ctx := context.Background()
	if err := agent.ReportPeerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	var first networkv1alpha1.BGPPeer
	_ = c.Get(ctx, client.ObjectKey{Namespace: depNamespace, Name: "up"}, &first)
	if err := agent.ReportPeerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	var second networkv1alpha1.BGPPeer
	_ = c.Get(ctx, client.ObjectKey{Namespace: depNamespace, Name: "up"}, &second)
	if first.ResourceVersion != second.ResourceVersion {
		t.Errorf("unchanged state rewrote the peer: %s then %s", first.ResourceVersion, second.ResourceVersion)
	}

	agent.BGP = &fakeBGP{neighbors: `{"192.0.2.1": {"bgpState": "Connect"}}`}
	if err := agent.ReportPeerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	if st := peerStatus(t, c, "up"); st.SessionState != networkv1alpha1.BGPPeerStateConnect {
		t.Errorf("sessionState %q after the session dropped, want Connect", st.SessionState)
	}
}

// TestReportPeerStatusSkipsUnclassedRouter checks the writer leaves the peers
// of a router without a class to galactic-router, so one peer never has two
// writers.
func TestReportPeerStatusSkipsUnclassedRouter(t *testing.T) {
	ref := networkv1alpha1.RouterTarget{RouterRef: &networkv1alpha1.RouterRef{Name: depNode}}
	agent, c := peerAgent(t, frrNeighbors, testRouter(nil), testPeer("up", "192.0.2.1", ref))
	if err := agent.ReportPeerStatus(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := peerStatus(t, c, "up"); st.SessionState != "" {
		t.Errorf("wrote %q for a peer of an unclassed router", st.SessionState)
	}
}

// TestReportPeerStatusClearsVanishedSession checks a peer FRR stops reporting
// does not keep its old Established state.
func TestReportPeerStatusClearsVanishedSession(t *testing.T) {
	ref := networkv1alpha1.RouterTarget{RouterRef: &networkv1alpha1.RouterRef{Name: depNode}}
	agent, c := peerAgent(t, frrNeighbors, testRouter(classed()), testPeer("up", "192.0.2.1", ref))
	ctx := context.Background()
	if err := agent.ReportPeerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	agent.BGP = &fakeBGP{neighbors: `{}`}
	if err := agent.ReportPeerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	st := peerStatus(t, c, "up")
	ready := meta.FindStatusCondition(st.Conditions, networkv1alpha1.ConditionTypeReady)
	if st.SessionState != unknownState || ready == nil || ready.Status != metav1.ConditionFalse {
		t.Errorf("state %q ready %v after FRR dropped the session, want Unknown and Ready=False", st.SessionState, ready)
	}
}

// TestPeerHasOneWriter checks that for any router exactly one of galactic-router
// and this agent writes its peers' status: galactic-router owns a router
// exactly when IsLegacyOwned says so, and the agent writes only the others.
func TestPeerHasOneWriter(t *testing.T) {
	ref := networkv1alpha1.RouterTarget{RouterRef: &networkv1alpha1.RouterRef{Name: depNode}}
	for name, class := range map[string]*string{"classed": classed(), "unclassed": nil} {
		t.Run(name, func(t *testing.T) {
			router := testRouter(class)
			agent, c := peerAgent(t, frrNeighbors, router, testPeer("up", "192.0.2.1", ref))
			if err := agent.ReportPeerStatus(context.Background()); err != nil {
				t.Fatal(err)
			}
			agentWrites := peerStatus(t, c, "up").SessionState != ""
			if agentWrites == networkv1alpha1.IsLegacyOwned(router) {
				t.Errorf("agent writes %v, galactic-router owns %v: want exactly one writer", agentWrites,
					networkv1alpha1.IsLegacyOwned(router))
			}
		})
	}
}
