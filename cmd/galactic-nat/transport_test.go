// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.miloapis.com/instrumentation/metrics"
	grpchealth "google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/transport"
)

// Synthetic interface names. None is expected to exist on a test host.
const (
	tBond     = "tnbond0"
	tMember1  = "tnmem1"
	tMember2  = "tnmem2"
	tNIC      = "tnnic0"
	tVLAN     = "tnnic0.100"
	tVLANZero = "tnnic0.0"
	tVLANQinQ = "tnnic0.ad"
	tStacked  = "tnstack"
	tBridge   = "tnbr0"
	tOnBridge = "tnbr0.100"
	tMissing  = "tnmissing"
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

// useTransport points the shard's transport resolution at links and gives it
// a fresh tracker, whose series are removed when the test ends.
func useTransport(t *testing.T, links fakeLinks) {
	t.Helper()
	origLinks, origTracker := transportLinks, natTransport
	transportLinks = links
	natTransport = transport.NewTracker("galactic-nat")
	t.Cleanup(func() {
		natTransport.Observe(nil)
		transportLinks, natTransport = origLinks, origTracker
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

// TestWaitForUplinksRefusesInvalidTransport covers #1546: every uplink that
// breaks a transport contract rule fails the shard's startup, before
// anything is resolved to hook targets or attached, and the log names the
// interface and the rule.
func TestWaitForUplinksRefusesInvalidTransport(t *testing.T) {
	tests := []struct {
		name     string
		override []string
		rule     transport.Rule
		iface    string
	}{
		{"missing interface", []string{tMissing}, transport.RuleNotFound, tMissing},
		{"VLAN ID 0", []string{tBond, tVLANZero}, transport.RuleVLANID, tVLANZero},
		{"802.1ad VLAN", []string{tVLANQinQ}, transport.RuleVLANProtocol, tVLANQinQ},
		{"stacked VLAN", []string{tStacked}, transport.RuleStackedVLAN, tStacked},
		{"unsupported parent type", []string{tOnBridge}, transport.RuleParentType, tOnBridge},
		{"uplink listed twice", []string{tBond, tBond}, transport.RuleSidesOverlap, tBond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useTransport(t, topology(100))
			log := captureLog(t)

			_, _, err := waitForUplinks(context.Background(), tt.override)
			var ve *transport.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("waitForUplinks(%v) error = %v, want a *transport.ValidationError", tt.override, err)
			}
			if ve.Rule != tt.rule || ve.Interface != tt.iface {
				t.Errorf("waitForUplinks(%v) refused %q for %s, want %q for %s",
					tt.override, ve.Interface, ve.Rule, tt.iface, tt.rule)
			}
			for _, want := range []string{"reason=" + string(tt.rule), "interface=" + tt.iface} {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log does not contain %q:\n%s", want, log)
				}
			}
			t.Logf("startup error: %v", err)
		})
	}
}

// TestUplinkTransportReportsTheBondNotItsMembers covers #1547: a bond uplink
// is published in galactic_transport_side_info as the bond the shard was
// pointed at, never as the members its program attaches to.
func TestUplinkTransportReportsTheBondNotItsMembers(t *testing.T) {
	useTransport(t, topology(100))
	if invalid := checkUplinkTransport([]string{tBond, tVLAN}); invalid != nil {
		t.Fatalf("checkUplinkTransport() = %v, want nil", invalid)
	}

	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Result().Body)
	var info []string
	for line := range strings.SplitSeq(string(body), "\n") {
		if strings.HasPrefix(line, "galactic_transport_side_info{") {
			info = append(info, line)
		}
	}
	t.Logf("galactic_transport_side_info:\n%s", strings.Join(info, "\n"))
	joined := strings.Join(info, "\n")
	for _, want := range []string{`interface="` + tBond + `"`, `interface="` + tVLAN + `"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("galactic_transport_side_info has no series with %s", want)
		}
	}
	for _, member := range []string{tMember1, tMember2} {
		if strings.Contains(joined, `interface="`+member+`"`) {
			t.Errorf("galactic_transport_side_info reports bond member %q as a side", member)
		}
	}
}

// TestResyncUplinksReportsNotReadyOnInvalidTransport covers the re-resolution
// half of #1546: an uplink that starts breaking a rule after startup turns
// readiness off, naming the rule, and readiness returns once it passes again.
func TestResyncUplinksReportsNotReadyOnInvalidTransport(t *testing.T) {
	useTransport(t, topology(100))
	log := captureLog(t)
	d := &natDatapath{configured: map[string]bool{}}
	override := []string{tVLAN}
	nudges := 0
	onCoverage := func() { nudges++ }
	cover := func(ready []string) []string { return ready }

	readiness := func() grpc_health_v1.HealthCheckResponse_ServingStatus {
		t.Helper()
		srv := grpchealth.NewServer()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		followCoverage(ctx, d, srv, nil, nil)
		resp, err := srv.Check(context.Background(),
			&grpc_health_v1.HealthCheckRequest{Service: config.GRPCReadinessService})
		if err != nil {
			t.Fatalf("readiness check: %v", err)
		}
		return resp.GetStatus()
	}

	// The synthetic VLAN does not exist on the host, so the pass stops at
	// expanding hook targets; the transport check before it is what counts.
	d.resyncUplinks(override, cover, onCoverage)
	if d.TransportInvalid() != nil || nudges != 0 {
		t.Fatalf("valid uplink: TransportInvalid() = %v, nudges = %d; want nil, 0", d.TransportInvalid(), nudges)
	}

	transportLinks = topology(0)
	d.resyncUplinks(override, cover, onCoverage)
	invalid := d.TransportInvalid()
	if invalid == nil || invalid.Rule != transport.RuleVLANID || nudges != 1 {
		t.Fatalf("VLAN ID 0: TransportInvalid() = %v, nudges = %d; want %s, 1", invalid, nudges, transport.RuleVLANID)
	}
	if got := readiness(); got != grpc_health_v1.HealthCheckResponse_NOT_SERVING {
		t.Errorf("readiness with VLAN ID 0 = %v, want NOT_SERVING", got)
	}
	if !strings.Contains(log.String(), "reason="+string(transport.RuleVLANID)) {
		t.Errorf("log does not name %s:\n%s", transport.RuleVLANID, log)
	}

	// The same failure on the next event is neither a change nor logged again.
	before := strings.Count(log.String(), "side failed validation")
	d.resyncUplinks(override, cover, onCoverage)
	if nudges != 1 || strings.Count(log.String(), "side failed validation") != before {
		t.Errorf("a persisting failure nudged or logged again: nudges = %d", nudges)
	}

	transportLinks = topology(100)
	d.resyncUplinks(override, cover, onCoverage)
	if d.TransportInvalid() != nil || nudges != 2 {
		t.Fatalf("fixed uplink: TransportInvalid() = %v, nudges = %d; want nil, 2", d.TransportInvalid(), nudges)
	}
	if got := readiness(); got != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Errorf("readiness once the uplink passes = %v, want SERVING", got)
	}
}
