// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/edgepreflight"
)

const (
	gateUplink  = "up0"
	gateUplink2 = "up1"
	gateVLAN    = "up0.100"
)

// fakeGate is a gate over fixed uplinks, redirect targets and support.
func fakeGate(uplinks []string, targets map[string]string, accepts map[string]bool,
	unknown map[string]bool) *egressXmitGate {
	return &egressXmitGate{
		uplinks: func() ([]string, error) { return uplinks, nil },
		target: func(u string) (string, error) {
			if t, ok := targets[u]; ok {
				return t, nil
			}
			return u, nil
		},
		accepts: func(i string) (bool, error) {
			if unknown[i] {
				return false, edgepreflight.ErrXDPFeaturesUnavailable
			}
			return accepts[i], nil
		},
	}
}

func TestEgressXmitGate(t *testing.T) {
	for _, tt := range []struct {
		name    string
		gate    *egressXmitGate
		blocked string
	}{
		{name: "every uplink accepts",
			gate: fakeGate([]string{gateUplink, gateUplink2}, nil, map[string]bool{gateUplink: true, gateUplink2: true}, nil)},
		{name: "a veth whose peer has no NAPI",
			gate:    fakeGate([]string{gateUplink, gateUplink2}, nil, map[string]bool{gateUplink: true}, nil),
			blocked: "uplink " + gateUplink2 + " does not accept"},
		{name: "a VLAN uplink is judged by its lower device",
			gate: fakeGate([]string{gateVLAN}, map[string]string{gateVLAN: gateUplink},
				map[string]bool{gateUplink: false, gateVLAN: true}, nil),
			blocked: "uplink " + gateVLAN + "'s lower device " + gateUplink + " does not accept"},
		{name: "a VLAN uplink whose lower device accepts",
			gate: fakeGate([]string{gateVLAN}, map[string]string{gateVLAN: gateUplink},
				map[string]bool{gateUplink: true}, nil)},
		{name: "features the kernel cannot report do not block",
			gate: fakeGate([]string{gateUplink}, nil, nil, map[string]bool{gateUplink: true})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.gate.blocked()
			if (tt.blocked == "") != (got == "") || !strings.Contains(got, tt.blocked) {
				t.Errorf("blocked = %q, want %q", got, tt.blocked)
			}
		})
	}

	g := fakeGate(nil, nil, nil, nil)
	g.uplinks = func() ([]string, error) { return nil, errors.New("no uplink route yet") }
	if got := g.blocked(); got != "" {
		t.Errorf("blocked with no uplinks selected = %q, want none", got)
	}
}

// TestNATWorker_EgressBlockedReleasesClaims: while an uplink cannot take
// native XDP redirects, the shard releases its claims and requests none, and
// reports every VPC not ready with the reason; once it can, it claims again.
func TestNATWorker_EgressBlockedReleasesClaims(t *testing.T) {
	w, claims, plumb := newTestWorker()
	blocked := ""
	w.egress = func() string { return blocked }
	w.SetShard(testShard)
	w.SetVPCs([]string{vpcA})
	w.reconcile(context.Background(), claims)
	w.handleStatus(pairStatus(vpcA, 20, "fc00::a", true, workerv1alpha1.ReasonAsExpected))
	if r := w.snapshot().VPCs[vpcA]; !r.Ready {
		t.Fatalf("readiness = %+v, want ready before the uplink check fails", r)
	}

	blocked = "uplink " + gateUplink2 + " does not accept native XDP redirects"
	w.reconcile(context.Background(), claims)
	if len(claims.released) != 1 || claims.released[0].GetVpc() != vpcA {
		t.Fatalf("released %v, want vpcA's claim", claims.released)
	}
	if len(plumb.removed) != 1 || plumb.removed[0].VPC != vpcA {
		t.Errorf("removed %+v, want vpcA's pair", plumb.removed)
	}
	w.reconcile(context.Background(), claims)
	if got := len(claims.requests()); got != 1 {
		t.Errorf("requested %d claims while blocked, want only the first", got)
	}
	if r := w.snapshot().VPCs[vpcA]; r.Ready || r.Reason != reasonEgressXDPTransmitUnsupported {
		t.Errorf("readiness = %+v, want not ready, %s", r, reasonEgressXDPTransmitUnsupported)
	}

	blocked = ""
	w.reconcile(context.Background(), claims)
	if got := len(claims.requests()); got != 2 {
		t.Errorf("requested %d claims once the uplinks accept, want 2", got)
	}
	if r := w.snapshot().VPCs[vpcA]; r.Reason == reasonEgressXDPTransmitUnsupported {
		t.Errorf("readiness = %+v, still blocked once the uplinks accept", r)
	}
}
