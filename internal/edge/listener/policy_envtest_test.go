// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// TestControllerNetworkServicePolicy checks that galactic-controller, under
// the shipped RBAC and policies, may create, update and delete a
// NetworkService in the gateway namespace only when it names an EdgeListener
// and carries the listener label, and may not touch any other.
func TestControllerNetworkServicePolicy(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	core, err := client.New(f.controllerConfig(), client.Options{Scheme: f.scheme})
	if err != nil {
		t.Fatal(err)
	}
	const refusal, listenerUID = "galactic-controller", "uid-listener"
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Errorf("%s: err = %v, want a policy refusal", what, err)
		}
	}
	plain := netService(gatewayNS, "platform", vip6, bgpv1alpha1.NetworkServiceProtocolTCP, 443)
	plain.Spec.VPCRef = "platformvpc"
	plain.Spec.BackendSelector = webSelector

	// The policy takes a moment to load after it is created.
	eventually(t, "core's create of a non-listener service to be refused", func() bool {
		attempt := plain.DeepCopy()
		err := core.Create(ctx, attempt)
		if err == nil {
			if err := f.admin.Delete(ctx, attempt); err != nil {
				t.Fatal(err)
			}
			return false
		}
		return strings.Contains(err.Error(), refusal)
	})

	// One the platform wrote is not core's to change or delete.
	existing := plain.DeepCopy()
	f.create(existing)
	existing.Spec.Port = 8443
	refused("update of a non-listener service", core.Update(ctx, existing))
	refused("delete of a non-listener service", core.Delete(ctx, existing))
	// Nor may core turn it into a listener's.
	f.get(client.ObjectKeyFromObject(existing), existing)
	existing.Labels = map[string]string{crdnames.LabelEdgeListener: listenerUID}
	existing.Spec.BackendSelector = metav1.LabelSelector{}
	existing.Spec.EdgeListenerRef = &bgpv1alpha1.NetworkServiceEdgeListenerReference{Name: publicListener}
	refused("adoption of a non-listener service", core.Update(ctx, existing))

	// A listener's service is core's to write.
	own := netService(gatewayNS, udp443, vip6, bgpv1alpha1.NetworkServiceProtocolUDP, 443)
	own.Labels = map[string]string{crdnames.LabelEdgeListener: listenerUID}
	own.Spec.VPCRef = "ingressvpc"
	own.Spec.EdgeListenerRef = &bgpv1alpha1.NetworkServiceEdgeListenerReference{Name: publicListener}
	own.Spec.HealthCheck = &bgpv1alpha1.NetworkServiceHealthCheck{Port: 8443, IntervalSeconds: 5, TimeoutSeconds: 2,
		UnhealthyThreshold: 3, HealthyThreshold: 3}
	if err := core.Create(ctx, &own); err != nil {
		t.Fatalf("create of a listener service: %v", err)
	}
	own.Spec.BackendPort = 9443
	if err := core.Update(ctx, &own); err != nil {
		t.Fatalf("update of a listener service: %v", err)
	}
	if err := core.Delete(ctx, &own); err != nil {
		t.Fatalf("delete of a listener service: %v", err)
	}
}
