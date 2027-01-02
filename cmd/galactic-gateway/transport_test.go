// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	grpchealth "google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/transport"
)

// Synthetic interface names. None is expected to exist on a test host.
const (
	tBond     = "tgbond0"
	tMember1  = "tgmem1"
	tMember2  = "tgmem2"
	tNIC      = "tgnic0"
	tVLAN     = "tgnic0.100"
	tVLANZero = "tgnic0.0"
	tVLANQinQ = "tgnic0.ad"
	tStacked  = "tgstack"
	tBridge   = "tgbr0"
	tOnBridge = "tgbr0.100"
	tMissing  = "tgmissing"
)

// fakeLinks is an in-memory transport.Links.
type fakeLinks []netlink.Link

func (f fakeLinks) LinkByName(name string) (netlink.Link, error) {
	for _, l := range f {
		if l.Attrs().Name == name {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f fakeLinks) LinkByIndex(index int) (netlink.Link, error) {
	for _, l := range f {
		if l.Attrs().Index == index {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f fakeLinks) LinkList() ([]netlink.Link, error) { return f, nil }

func fakeVLAN(name string, index, parent, id int, proto netlink.VlanProtocol) *netlink.Vlan {
	return &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Name: name, Index: index, ParentIndex: parent},
		VlanId:       id,
		VlanProtocol: proto,
	}
}

// topology is a bond with two members, a NIC carrying one valid VLAN and one
// of each VLAN the contract refuses, and a bridge with a VLAN on it. vlanID is
// the valid VLAN's ID, so a test can break it.
func topology(vlanID int) fakeLinks {
	return fakeLinks{
		&netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: tBond, Index: 10}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: tMember1, Index: 11, MasterIndex: 10}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: tMember2, Index: 12, MasterIndex: 10}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: tNIC, Index: 13}},
		fakeVLAN(tVLAN, 14, 13, vlanID, netlink.VLAN_PROTOCOL_8021Q),
		fakeVLAN(tVLANZero, 15, 13, 0, netlink.VLAN_PROTOCOL_8021Q),
		fakeVLAN(tVLANQinQ, 16, 13, 200, netlink.VLAN_PROTOCOL_8021AD),
		fakeVLAN(tStacked, 17, 14, 300, netlink.VLAN_PROTOCOL_8021Q),
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: tBridge, Index: 18}},
		fakeVLAN(tOnBridge, 19, 18, 100, netlink.VLAN_PROTOCOL_8021Q),
	}
}

// useTransport points the gateway's transport resolution at links and gives
// it a fresh tracker, whose series are removed when the test ends.
func useTransport(t *testing.T, links fakeLinks) {
	t.Helper()
	origLinks, origTracker := transportLinks, gatewayTransport
	transportLinks = links
	gatewayTransport = transport.NewTracker("galactic-gateway")
	t.Cleanup(func() {
		gatewayTransport.Observe(nil)
		transportLinks, gatewayTransport = origLinks, origTracker
	})
}

// captureLog sends the default logger to a buffer for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return &buf
}

// TestInstallGatewayRefusesInvalidTransport covers #1546: a public or
// internal interface that breaks a transport contract rule fails the
// gateway's startup before anything is resolved to hook targets or attached,
// and the log names the side, the interface and the rule.
func TestInstallGatewayRefusesInvalidTransport(t *testing.T) {
	tests := []struct {
		name     string
		public   string
		internal []string
		side     transport.Side
		rule     transport.Rule
		iface    string
	}{
		{"missing public interface", tMissing, nil, transport.SidePublic, transport.RuleNotFound, tMissing},
		{"missing internal interface", tBond, []string{tMissing}, transport.SideFabric, transport.RuleNotFound, tMissing},
		{"VLAN ID 0", tVLANZero, []string{tBond}, transport.SidePublic, transport.RuleVLANID, tVLANZero},
		{"802.1ad VLAN", tBond, []string{tVLANQinQ}, transport.SideFabric, transport.RuleVLANProtocol, tVLANQinQ},
		{"stacked VLAN", tStacked, nil, transport.SidePublic, transport.RuleStackedVLAN, tStacked},
		{"unsupported parent type", tOnBridge, nil, transport.SidePublic, transport.RuleParentType, tOnBridge},
		{"public and internal on one interface", tBond, []string{tBond}, transport.SideFabric,
			transport.RuleSidesOverlap, tBond},
		{"return path only, VLAN ID 0", "", []string{tVLANZero}, transport.SideFabric, transport.RuleVLANID, tVLANZero},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useTransport(t, topology(100))
			log := captureLog(t)

			err := installGateway(context.Background(), publicList(tt.public), tt.internal, xdpConfig{}, nil,
				newDatapathCoverage(nil), nil)
			var ve *transport.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("installGateway(%q, %v) error = %v, want a *transport.ValidationError",
					tt.public, tt.internal, err)
			}
			if ve.Side != tt.side || ve.Rule != tt.rule || ve.Interface != tt.iface {
				t.Errorf("installGateway(%q, %v) refused %s side %q for %s, want %s side %q for %s",
					tt.public, tt.internal, ve.Side, ve.Interface, ve.Rule, tt.side, tt.iface, tt.rule)
			}
			for _, want := range []string{"reason=" + string(tt.rule), "interface=" + tt.iface,
				"side=" + string(tt.side)} {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log does not contain %q:\n%s", want, log)
				}
			}
			t.Logf("startup error: %v", err)
		})
	}
}

// TestResyncTargetsReportsNotReadyOnInvalidTransport covers the
// re-resolution half of #1546: a side that starts breaking a rule after
// startup turns readiness off, naming the rule, and readiness returns once it
// passes again.
func TestResyncTargetsReportsNotReadyOnInvalidTransport(t *testing.T) {
	useTransport(t, topology(100))
	log := captureLog(t)
	nudges := 0
	coverage := newDatapathCoverage(func() { nudges++ })

	readiness := func() grpc_health_v1.HealthCheckResponse_ServingStatus {
		t.Helper()
		srv := grpchealth.NewServer()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		followCoverage(ctx, coverage, srv, nil)
		resp, err := srv.Check(context.Background(),
			&grpc_health_v1.HealthCheckRequest{Service: config.GRPCReadinessService})
		if err != nil {
			t.Fatalf("readiness check: %v", err)
		}
		return resp.GetStatus()
	}
	// No program sets: a pass only resolves and reports the sides.
	resync := func() {
		resyncTargets(context.Background(), []string{tVLAN}, nil, []string{tBond}, nil, nil, coverage, nil, nil)
	}

	resync()
	if coverage.TransportInvalid() != nil || nudges != 0 {
		t.Fatalf("valid sides: TransportInvalid() = %v, nudges = %d; want nil, 0", coverage.TransportInvalid(), nudges)
	}
	if got := readiness(); got != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Errorf("readiness with valid sides = %v, want SERVING", got)
	}

	transportLinks = topology(0)
	resync()
	invalid := coverage.TransportInvalid()
	if invalid == nil || invalid.Rule != transport.RuleVLANID || invalid.Side != transport.SidePublic || nudges != 1 {
		t.Fatalf("VLAN ID 0: TransportInvalid() = %v, nudges = %d; want public %s, 1", invalid, nudges,
			transport.RuleVLANID)
	}
	if got := readiness(); got != grpc_health_v1.HealthCheckResponse_NOT_SERVING {
		t.Errorf("readiness with VLAN ID 0 = %v, want NOT_SERVING", got)
	}
	if !strings.Contains(log.String(), "reason="+string(transport.RuleVLANID)) {
		t.Errorf("log does not name %s:\n%s", transport.RuleVLANID, log)
	}

	// The same failure on the next event is neither a change nor logged again.
	before := strings.Count(log.String(), "side failed validation")
	resync()
	if nudges != 1 || strings.Count(log.String(), "side failed validation") != before {
		t.Errorf("a persisting failure nudged or logged again: nudges = %d", nudges)
	}

	transportLinks = topology(100)
	resync()
	if coverage.TransportInvalid() != nil || nudges != 2 {
		t.Fatalf("fixed side: TransportInvalid() = %v, nudges = %d; want nil, 2", coverage.TransportInvalid(), nudges)
	}
	if got := readiness(); got != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Errorf("readiness once the side passes = %v, want SERVING", got)
	}
}

// publicList is the gateway's public interface list for a test case naming at
// most one: none for "", otherwise just that one.
func publicList(public string) []string {
	if public == "" {
		return nil
	}
	return []string{public}
}
