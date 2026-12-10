// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"testing"

	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"go.datum.net/galactic/internal/serviceroute"
)

type heldEdgeProgrammer struct {
	retryRouteProgrammer
	held int
}

func (p *heldEdgeProgrammer) HeldEdgeGrants() int { return p.held }

func heldEdgeGrantsGauge(t *testing.T) float64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() == "galactic_service_route_held_edge_grants" {
			return family.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatal("galactic_service_route_held_edge_grants is not registered")
	return 0
}

// The route gauges carry the programmer's count of held edge grants, and a
// programmer that does not count them reports none.
func TestUpdateProgrammedGaugeSetsHeldEdgeGrants(t *testing.T) {
	programmer := &heldEdgeProgrammer{held: 2}
	reconciler := &ServiceRoutePolicyReconciler{Programmer: programmer, Metrics: serviceroute.NewMetrics()}

	reconciler.updateProgrammedGauge()
	if got := heldEdgeGrantsGauge(t); got != 2 {
		t.Fatalf("held_edge_grants = %v, want 2", got)
	}

	programmer.held = 0
	reconciler.updateProgrammedGauge()
	if got := heldEdgeGrantsGauge(t); got != 0 {
		t.Fatalf("held_edge_grants after the grant = %v, want 0", got)
	}

	programmer.held = 3
	reconciler.updateProgrammedGauge()
	reconciler.Programmer = &retryRouteProgrammer{}
	reconciler.updateProgrammedGauge()
	if got := heldEdgeGrantsGauge(t); got != 0 {
		t.Fatalf("held_edge_grants without a counting programmer = %v, want 0", got)
	}
}
