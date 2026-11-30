// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// testGateway returns a NetworkGateway reporting localDelivery and, when
// ready is set, a True Ready condition.
func testGateway(localDelivery, ready bool) *bgpv1alpha1.NetworkGateway {
	gw := &bgpv1alpha1.NetworkGateway{Status: bgpv1alpha1.NetworkGatewayStatus{LocalDelivery: localDelivery}}
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	gw.Status.Conditions = []metav1.Condition{{Type: bgpv1alpha1.ConditionTypeReady, Status: status}}
	return gw
}

// TestDeliversLocally: a gateway counts as delivering to its own node's
// backends only while it reports it and is Ready, so a stopped or failed
// gateway's old report does not keep its node's backends serving.
func TestDeliversLocally(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		localDelivery, ready bool
		want                 bool
	}{
		{name: "reports it and is ready", localDelivery: true, ready: true, want: true},
		{name: "reports it but is not ready", localDelivery: true},
		{name: "ready but does not report it", ready: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := deliversLocally(testGateway(tt.localDelivery, tt.ready)); got != tt.want {
				t.Errorf("deliversLocally = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestLocalDeliveryChanged: a status update re-decides the listeners only
// when it changes whether the gateway delivers locally.
func TestLocalDeliveryChanged(t *testing.T) {
	p := localDeliveryChanged()
	for _, tt := range []struct {
		name     string
		old, new *bgpv1alpha1.NetworkGateway
		want     bool
	}{
		{name: "starts reporting", old: testGateway(false, true), new: testGateway(true, true), want: true},
		{name: "becomes not ready", old: testGateway(true, true), new: testGateway(true, false), want: true},
		{name: "not ready either way", old: testGateway(true, false), new: testGateway(false, false)},
		{name: "unchanged", old: testGateway(true, true), new: testGateway(true, true)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.Update(event.UpdateEvent{ObjectOld: tt.old, ObjectNew: tt.new}); got != tt.want {
				t.Errorf("Update = %t, want %t", got, tt.want)
			}
		})
	}
	if p.Create(event.CreateEvent{Object: testGateway(true, true)}) {
		t.Error("Create passed, want it left to the generation predicate")
	}
}
