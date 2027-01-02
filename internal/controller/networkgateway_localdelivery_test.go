// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"testing"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// TestReportsLocalDelivery covers the status.localDelivery every status write
// of the gateway carries: what LocalDelivery answers now, never while the
// gateway is Disabled, and false when nothing can answer.
func TestReportsLocalDelivery(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	for _, tt := range []struct {
		name string
		r    *NetworkGatewayReconciler
		want bool
	}{
		{name: "delivers locally", r: &NetworkGatewayReconciler{LocalDelivery: yes}, want: true},
		{name: "cannot deliver locally", r: &NetworkGatewayReconciler{LocalDelivery: no}},
		{name: "nothing to ask", r: &NetworkGatewayReconciler{}},
		{name: "disabled", r: &NetworkGatewayReconciler{LocalDelivery: yes, Disabled: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.r.reportsLocalDelivery(); got != tt.want {
				t.Errorf("reportsLocalDelivery = %t, want %t", got, tt.want)
			}
		})
	}

	// The answer is asked again on every write, so a gateway that starts
	// before galactic-cni attaches reports it once the attachment appears.
	attached := false
	r := &NetworkGatewayReconciler{LocalDelivery: func() bool { return attached }}
	if r.reportsLocalDelivery() {
		t.Fatal("reported local delivery before usid_ingress was attached")
	}
	attached = true
	if !r.reportsLocalDelivery() {
		t.Error("did not report local delivery once usid_ingress was attached")
	}
}

// TestReconcileWritesLocalDelivery: a reconcile writes status.localDelivery
// from what LocalDelivery answers, and a later pass clears it once the
// answer turns false.
func TestReconcileWritesLocalDelivery(t *testing.T) {
	c, _, r := reconcileHealthGateway(t, true, healthFixtureObjects()...)
	delivers := true
	r.LocalDelivery = func() bool { return delivers }

	read := func() bool {
		t.Helper()
		gw := &bgpv1alpha1.NetworkGateway{}
		if err := c.Get(context.Background(), testRuleKey(testNodeGWA), gw); err != nil {
			t.Fatal(err)
		}
		return gw.Status.LocalDelivery
	}

	runGatewayPass(t, r)
	if !read() {
		t.Error("status.localDelivery is false while LocalDelivery reports true")
	}

	delivers = false
	runGatewayPass(t, r)
	if read() {
		t.Error("status.localDelivery is true while LocalDelivery reports false")
	}
}
