// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/vishvananda/netlink"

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

// TestInstallGatewayKernelTransport runs the gateway's startup check against
// real kernel devices (#1546): every refused side fails startup with its side
// and rule, before anything is attached.
func TestInstallGatewayKernelTransport(t *testing.T) {
	requireRoot(t)
	orig := gatewayTransport
	t.Cleanup(func() { gatewayTransport = orig })
	inNetNS(t, func() {
		kernelTransportTopology(t)
		for _, tt := range []struct {
			public   string
			internal []string
			side     transport.Side
			rule     transport.Rule
		}{
			{kMissing, nil, transport.SidePublic, transport.RuleNotFound},
			{kVLANZero, []string{kBond}, transport.SidePublic, transport.RuleVLANID},
			{kBond, []string{kVLANQinQ}, transport.SideFabric, transport.RuleVLANProtocol},
			{kStacked, nil, transport.SidePublic, transport.RuleStackedVLAN},
			{kBond, []string{kOnBridge}, transport.SideFabric, transport.RuleParentType},
			{kBond, []string{kBond}, transport.SideFabric, transport.RuleSidesOverlap},
		} {
			gatewayTransport = transport.NewTracker("galactic-gateway")
			err := installGateway(context.Background(), publicList(tt.public), tt.internal, xdpConfig{}, nil,
				newDatapathCoverage(nil), nil)
			var ve *transport.ValidationError
			if !errors.As(err, &ve) || ve.Rule != tt.rule || ve.Side != tt.side {
				t.Errorf("installGateway(%q, %v) error = %v, want %s side %s", tt.public, tt.internal, err,
					tt.side, tt.rule)
			}
			t.Logf("%q %v: %v", tt.public, tt.internal, err)
		}
	})
}
