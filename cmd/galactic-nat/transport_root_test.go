// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/vishvananda/netlink"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/plumbing/transport"
)

// Synthetic interface names, created in a private network namespace.
const (
	kBond     = "kbond0"
	kMember1  = "km0"
	kMember2  = "km1"
	kNIC      = "knic0"
	kVLAN     = "knic0.100"
	kVLANZero = "knic0.0"
	kVLANQinQ = "knic0.ad"
	kStacked  = "kstack"
	kBridge   = "kbr0"
	kOnBridge = "kbr0.100"
	kMissing  = "kmissing"
)

// inNetNS runs f in a fresh network namespace that is removed afterwards.
func inNetNS(t *testing.T, f func()) {
	t.Helper()
	n, err := testutils.NewNS()
	if err != nil {
		t.Fatalf("create netns: %v", err)
	}
	t.Cleanup(func() {
		_ = n.Close()
		_ = testutils.UnmountNS(n)
	})
	if err := n.Do(func(ns.NetNS) error { f(); return nil }); err != nil {
		t.Fatal(err)
	}
}

func addKernelLink(t *testing.T, l netlink.Link) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(l); err != nil {
		t.Fatalf("add %s %q: %v", l.Type(), l.Attrs().Name, err)
	}
	got, err := netlink.LinkByName(l.Attrs().Name)
	if err != nil {
		t.Fatalf("find %q: %v", l.Attrs().Name, err)
	}
	return got
}

func addKernelVLAN(t *testing.T, name string, parent netlink.Link, vid int, proto netlink.VlanProtocol) {
	t.Helper()
	addKernelLink(t, &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Name: name, ParentIndex: parent.Attrs().Index},
		VlanId:       vid,
		VlanProtocol: proto,
	})
}

// kernelTransportTopology builds, in the current netns, a bond of two veths,
// a veth "NIC", a bridge, and on them every VLAN the kernel accepts that the
// transport contract refuses: ID 0, 802.1ad, one stacked on another VLAN, and
// one on a bridge.
func kernelTransportTopology(t *testing.T) {
	t.Helper()
	b := netlink.NewLinkBond(netlink.LinkAttrs{Name: kBond})
	b.Mode = netlink.BOND_MODE_802_3AD
	bondLink := addKernelLink(t, b)
	for _, m := range []string{kMember1, kMember2} {
		ml := addKernelLink(t, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: m}, PeerName: m + "p"})
		if err := netlink.LinkSetBondSlave(ml, bondLink.(*netlink.Bond)); err != nil {
			t.Fatalf("enslave %s: %v", m, err)
		}
	}
	nicLink := addKernelLink(t, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: kNIC}, PeerName: kNIC + "p"})
	brLink := addKernelLink(t, &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: kBridge}})
	q := netlink.VLAN_PROTOCOL_8021Q
	addKernelVLAN(t, kVLANZero, nicLink, 0, q)
	addKernelVLAN(t, kVLANQinQ, nicLink, 200, netlink.VLAN_PROTOCOL_8021AD)
	addKernelVLAN(t, kVLAN, nicLink, 100, q)
	vlanLink, err := netlink.LinkByName(kVLAN)
	if err != nil {
		t.Fatal(err)
	}
	addKernelVLAN(t, kStacked, vlanLink, 300, q)
	addKernelVLAN(t, kOnBridge, brLink, 100, q)
}

// TestWaitForUplinksKernelTransport runs the shard's startup selection against
// real kernel devices (#1546, #1547). Every refused VLAN fails startup with
// its rule. A bond uplink resolves to its members as hook targets, while the
// transport side reported in galactic_transport_side_info is the bond.
func TestWaitForUplinksKernelTransport(t *testing.T) {
	requireRoot(t)
	orig := natTransport
	t.Cleanup(func() { natTransport = orig })
	inNetNS(t, func() {
		kernelTransportTopology(t)

		for _, tt := range []struct {
			name string
			rule transport.Rule
		}{
			{kMissing, transport.RuleNotFound},
			{kVLANZero, transport.RuleVLANID},
			{kVLANQinQ, transport.RuleVLANProtocol},
			{kStacked, transport.RuleStackedVLAN},
			{kOnBridge, transport.RuleParentType},
		} {
			natTransport = transport.NewTracker("galactic-nat")
			_, _, err := waitForUplinks(context.Background(), []string{tt.name})
			var ve *transport.ValidationError
			if !errors.As(err, &ve) || ve.Rule != tt.rule || ve.Interface != tt.name {
				t.Errorf("waitForUplinks(%s) error = %v, want %s", tt.name, err, tt.rule)
			}
			t.Logf("%s: %v", tt.name, err)
		}
		natTransport = transport.NewTracker("galactic-nat")
		_, _, err := waitForUplinks(context.Background(), []string{kBond, kBond})
		var ve *transport.ValidationError
		if !errors.As(err, &ve) || ve.Rule != transport.RuleSidesOverlap {
			t.Errorf("waitForUplinks(%s,%s) error = %v, want %s", kBond, kBond, err, transport.RuleSidesOverlap)
		}

		natTransport = transport.NewTracker("galactic-nat")
		defer natTransport.Observe(nil)
		logical, targets, err := waitForUplinks(context.Background(), []string{kBond, kVLAN})
		if err != nil {
			t.Fatalf("waitForUplinks(%s,%s) error = %v", kBond, kVLAN, err)
		}
		if !slices.Equal(logical, []string{kBond, kVLAN}) {
			t.Errorf("logical uplinks = %v, want [%s %s]", logical, kBond, kVLAN)
		}
		slices.Sort(targets)
		if !slices.Equal(targets, []string{kMember1, kMember2, kVLAN}) {
			t.Errorf("hook targets = %v, want the bond's members and the VLAN", targets)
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
		joined := strings.Join(info, "\n")
		t.Logf("galactic_transport_side_info:\n%s", joined)
		if !strings.Contains(joined, `interface="`+kBond+`"`) {
			t.Errorf("galactic_transport_side_info does not report the bond %s", kBond)
		}
		for _, m := range []string{kMember1, kMember2} {
			if strings.Contains(joined, `interface="`+m+`"`) {
				t.Errorf("galactic_transport_side_info reports bond member %s as a side", m)
			}
		}
	})
}
