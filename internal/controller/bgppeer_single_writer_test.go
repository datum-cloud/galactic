// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/model"
)

// TestUpdatePeerStatusesSkipsClassedRouter checks the GoBGP writer leaves the
// peers of a classed (FRR-backed) router to the fabric config agent, and still
// writes the peers of an unclassed one: each peer has one writer.
func TestUpdatePeerStatusesSkipsClassedRouter(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := bgpv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	class := "fabric"
	routers := map[string]*bgpv1alpha1.BGPRouter{
		"frr":   {ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "frr"}, Spec: bgpv1alpha1.BGPRouterSpec{RouterClassName: &class}},
		"gobgp": {ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "gobgp"}},
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&bgpv1alpha1.BGPPeer{})
	for name := range routers {
		b = b.WithObjects(&bgpv1alpha1.BGPPeer{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name},
			Spec: bgpv1alpha1.BGPPeerSpec{
				RouterTarget: bgpv1alpha1.RouterTarget{RouterRef: &bgpv1alpha1.RouterRef{Name: name}},
				Address:      "192.0.2.1",
			},
		})
	}
	c := b.WithIndex(&bgpv1alpha1.BGPPeer{}, BGPPeerByRouterName, routerRefIndex).Build()
	r := &BGPRouterReconciler{Client: c, Scheme: scheme}
	rs := model.RuntimeStatus{Peers: []model.PeerStatus{
		{Address: "192.0.2.1", SessionState: model.BGPPeerStateEstablished},
	}}
	for _, router := range routers {
		r.updatePeerStatuses(context.Background(), router, rs)
	}

	for name, want := range map[string]bgpv1alpha1.BGPPeerState{
		"frr": "", "gobgp": bgpv1alpha1.BGPPeerStateEstablished,
	} {
		var p bgpv1alpha1.BGPPeer
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: name}, &p); err != nil {
			t.Fatal(err)
		}
		if p.Status.SessionState != want {
			t.Errorf("peer of %s router: sessionState %q, want %q", name, p.Status.SessionState, want)
		}
	}
}
