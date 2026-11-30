// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
)

// TestResolvePublicUplink_TaggedSides covers the DSR return uplink on a node
// whose sides are VLANs on one bond: public VLAN 101 and fabric VLAN 202.
// usid_egress redirects a backend's VIP-sourced reply to this uplink, and a
// tc redirect to a VLAN netdevice inserts that VLAN's tag, so the choice
// decides which tag the reply carries.
//
// ResolvePublicUplink takes the first selected interface, in
// GALACTIC_CNI_EBPF_INTERFACES order, that has carrier and a resolved
// neighbor. It picks the VLAN netdevice, never the bond or a member, and it
// does not tell public from fabric: listing the public VLAN first sends the
// reply out the public side. Every name, address and MAC is synthetic.
func TestResolvePublicUplink_TaggedSides(t *testing.T) {
	requireRoot(t)

	const (
		bondName = "srv6vbond0"
		pubName  = "srv6vbond0.101"
		fabName  = "srv6vbond0.202"
	)
	bondMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xB0, 0x00}
	pubMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xB1, 0x01}
	fabMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xB2, 0x02}

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	index := make(map[string]int)
	err = nsObj.Do(func(_ ns.NetNS) error {
		// Active-backup: its carrier follows a member without the LACP
		// negotiation an 802.3ad bond of dummies may or may not finish.
		bond := netlink.NewLinkBond(netlink.LinkAttrs{Name: bondName})
		bond.Mode = netlink.BOND_MODE_ACTIVE_BACKUP
		if err := netlink.LinkAdd(bond); err != nil {
			return fmt.Errorf("add bond: %w", err)
		}
		bondLink, err := netlink.LinkByName(bondName)
		if err != nil {
			return fmt.Errorf("look up bond: %w", err)
		}
		for _, member := range []string{"srv6vm0", "srv6vm1"} {
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: member}}); err != nil {
				return fmt.Errorf("add member %s: %w", member, err)
			}
			m, err := netlink.LinkByName(member)
			if err != nil {
				return fmt.Errorf("look up member %s: %w", member, err)
			}
			if err := netlink.LinkSetMasterByIndex(m, bondLink.Attrs().Index); err != nil {
				return fmt.Errorf("enslave %s: %w", member, err)
			}
			if err := netlink.LinkSetUp(m); err != nil {
				return fmt.Errorf("set %s up: %w", member, err)
			}
		}
		if err := netlink.LinkSetUp(bondLink); err != nil {
			return fmt.Errorf("set bond up: %w", err)
		}
		for _, v := range []struct {
			name string
			id   int
		}{{pubName, 101}, {fabName, 202}} {
			vlan := &netlink.Vlan{
				LinkAttrs:    netlink.LinkAttrs{Name: v.name, ParentIndex: bondLink.Attrs().Index},
				VlanId:       v.id,
				VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
			}
			if err := netlink.LinkAdd(vlan); err != nil {
				return fmt.Errorf("add VLAN %s: %w", v.name, err)
			}
			link, err := netlink.LinkByName(v.name)
			if err != nil {
				return fmt.Errorf("look up VLAN %s: %w", v.name, err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return fmt.Errorf("set %s up: %w", v.name, err)
			}
		}
		// A neighbor on each logical interface, the bond included, so the
		// result names which one was chosen.
		for i, n := range []struct {
			name string
			mac  net.HardwareAddr
		}{{bondName, bondMAC}, {pubName, pubMAC}, {fabName, fabMAC}} {
			link, err := netlink.LinkByName(n.name)
			if err != nil {
				return fmt.Errorf("look up %s: %w", n.name, err)
			}
			index[n.name] = link.Attrs().Index
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex:    link.Attrs().Index,
				Family:       netlink.FAMILY_V6,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP(fmt.Sprintf("2001:db8:b:%d::1", i)),
				HardwareAddr: n.mac,
			}); err != nil {
				return fmt.Errorf("add neighbor on %s: %w", n.name, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	// The bond, and the VLANs above it, gain carrier asynchronously once a
	// member is up. Wait for it rather than race the resolution.
	err = nsObj.Do(func(_ ns.NetNS) error {
		deadline := time.Now().Add(5 * time.Second)
		for _, name := range []string{pubName, fabName} {
			for {
				link, err := netlink.LinkByName(name)
				if err != nil {
					return fmt.Errorf("look up %s: %w", name, err)
				}
				if link.Attrs().RawFlags&unix.IFF_LOWER_UP != 0 {
					break
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("%s has no carrier after 5s", name)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("wait for carrier: %v", err)
	}

	for _, tc := range []struct {
		selection string
		wantName  string
		wantMAC   net.HardwareAddr
	}{
		{fabName, fabName, fabMAC},
		{fabName + "," + pubName, fabName, fabMAC},
		{pubName + "," + fabName, pubName, pubMAC},
	} {
		t.Setenv(config.EnvCNIEBPFInterfaces, tc.selection)
		var gotIndex int
		var gotDmac net.HardwareAddr
		err := nsObj.Do(func(_ ns.NetNS) error {
			var doErr error
			gotIndex, gotDmac, _, doErr = ResolvePublicUplink()
			return doErr
		})
		if err != nil {
			t.Fatalf("selection %q: ResolvePublicUplink: %v", tc.selection, err)
		}
		if gotIndex != index[tc.wantName] || gotDmac.String() != tc.wantMAC.String() {
			t.Errorf("selection %q: ResolvePublicUplink() = %d %s, want %s (%d) %s", tc.selection,
				gotIndex, gotDmac, tc.wantName, index[tc.wantName], tc.wantMAC)
		}
	}
}
