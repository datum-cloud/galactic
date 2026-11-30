// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
)

// TestResolvePublicUplink_NamedPublicSide covers an edge node whose untagged
// fabric interface is listed before its tagged public VLAN. Without
// GALACTIC_CNI_EBPF_PUBLIC_INTERFACE the DSR reply takes the first interface
// with a neighbor, the fabric one, as before. Naming the public VLAN sends it
// there, whatever the order, while the fabric next hop private-service
// tunnels use stays on the fabric. A public side that is not selected, or has
// no neighbor, is an error rather than a fall back to the fabric. Every name,
// address and MAC is synthetic.
func TestResolvePublicUplink_NamedPublicSide(t *testing.T) {
	requireRoot(t)

	const (
		fabName    = "srv6pfab0"
		parentName = "srv6ppub0"
		pubName    = "srv6ppub0.101"
		spareName  = "srv6pspare0"
		peerName   = "srv6ppubp"
	)
	fabMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xC0, 0x01}
	pubMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xC1, 0x01}

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	index := make(map[string]int)
	err = nsObj.Do(func(_ ns.NetNS) error {
		for _, name := range []string{fabName, spareName} {
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
				return fmt.Errorf("add %s: %w", name, err)
			}
		}
		// A VLAN's parent must be a NIC or bond; a veth stands in for the
		// NIC, as the transport contract allows in tests.
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: parentName}, PeerName: peerName,
		}); err != nil {
			return fmt.Errorf("add %s: %w", parentName, err)
		}
		parent, err := netlink.LinkByName(parentName)
		if err != nil {
			return fmt.Errorf("look up %s: %w", parentName, err)
		}
		if err := netlink.LinkAdd(&netlink.Vlan{
			LinkAttrs:    netlink.LinkAttrs{Name: pubName, ParentIndex: parent.Attrs().Index},
			VlanId:       101,
			VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
		}); err != nil {
			return fmt.Errorf("add VLAN %s: %w", pubName, err)
		}
		for _, name := range []string{fabName, peerName, parentName, pubName, spareName} {
			link, err := netlink.LinkByName(name)
			if err != nil {
				return fmt.Errorf("look up %s: %w", name, err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return fmt.Errorf("set %s up: %w", name, err)
			}
			index[name] = link.Attrs().Index
		}
		for i, n := range []struct {
			name string
			mac  net.HardwareAddr
		}{{fabName, fabMAC}, {pubName, pubMAC}} {
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex:    index[n.name],
				Family:       netlink.FAMILY_V6,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP(fmt.Sprintf("2001:db8:c:%d::1", i)),
				HardwareAddr: n.mac,
			}); err != nil {
				return fmt.Errorf("add neighbor on %s: %w", n.name, err)
			}
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			link, err := netlink.LinkByName(pubName)
			if err != nil {
				return fmt.Errorf("look up %s: %w", pubName, err)
			}
			if link.Attrs().RawFlags&unix.IFF_LOWER_UP != 0 {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%s has no carrier after 5s", pubName)
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	resolve := func(fn func() (int, net.HardwareAddr, net.HardwareAddr, error)) (int, net.HardwareAddr, error) {
		var idx int
		var dmac net.HardwareAddr
		err := nsObj.Do(func(_ ns.NetNS) error {
			var doErr error
			idx, dmac, _, doErr = fn()
			return doErr
		})
		return idx, dmac, err
	}

	t.Setenv(config.EnvCNIEBPFInterfaces, fabName+","+pubName)

	for _, tc := range []struct {
		name, public string
		wantPublic   string
		wantPubMAC   net.HardwareAddr
	}{
		{name: "unset keeps the first uplink", public: "", wantPublic: fabName, wantPubMAC: fabMAC},
		{name: "public listed second", public: pubName, wantPublic: pubName, wantPubMAC: pubMAC},
		{name: "per-node entry", public: "other-node=" + fabName + ";" + "edge-a=" + pubName,
			wantPublic: pubName, wantPubMAC: pubMAC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(config.EnvCNIEBPFPublicInterface, tc.public)
			t.Setenv(config.EnvCNINodeName, "edge-a")
			idx, dmac, err := resolve(ResolvePublicUplink)
			if err != nil {
				t.Fatalf("ResolvePublicUplink: %v", err)
			}
			if idx != index[tc.wantPublic] || dmac.String() != tc.wantPubMAC.String() {
				t.Errorf("ResolvePublicUplink() = %d %s, want %s (%d) %s",
					idx, dmac, tc.wantPublic, index[tc.wantPublic], tc.wantPubMAC)
			}
			idx, dmac, err = resolve(ResolveFabricUplink)
			if err != nil {
				t.Fatalf("ResolveFabricUplink: %v", err)
			}
			if idx != index[fabName] || dmac.String() != fabMAC.String() {
				t.Errorf("ResolveFabricUplink() = %d %s, want %s (%d) %s",
					idx, dmac, fabName, index[fabName], fabMAC)
			}
		})
	}

	t.Run("unselected public side is rejected", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFPublicInterface, spareName)
		if _, _, err := resolve(ResolvePublicUplink); err == nil ||
			!strings.Contains(err.Error(), "public_not_selected") {
			t.Fatalf("ResolvePublicUplink err = %v, want public_not_selected", err)
		}
	})

	t.Run("no fabric neighbor with a public side named", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfaces, spareName+","+pubName)
		t.Setenv(config.EnvCNIEBPFPublicInterface, pubName)
		if _, _, err := resolve(ResolveFabricUplink); !errors.Is(err, ErrNoFabricUplink) {
			t.Fatalf("ResolveFabricUplink err = %v, want ErrNoFabricUplink", err)
		}
	})

	t.Run("public side without a neighbor does not fall back to the fabric", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfaces, fabName+","+spareName)
		t.Setenv(config.EnvCNIEBPFPublicInterface, spareName)
		if idx, _, err := resolve(ResolvePublicUplink); err == nil {
			t.Fatalf("ResolvePublicUplink = %d, want an error for a public side with no neighbor", idx)
		}
	})
}

// TestResolveFabricUplink_LeavesOutPublicBondMembers: a public bond's members
// follow it in the attached list. A member holding a resolved neighbor must
// still not become the fabric next hop, or a private-service tunnel would
// leave through the public side's port. Every name, address and MAC is
// synthetic.
func TestResolveFabricUplink_LeavesOutPublicBondMembers(t *testing.T) {
	requireRoot(t)

	const (
		bondName   = "srv6pb0"
		memberName = "srv6pbm0"
		fabName    = "srv6pf1"
	)
	memberMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xD0, 0x01}
	fabMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xD1, 0x01}

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	index := make(map[string]int)
	err = nsObj.Do(func(_ ns.NetNS) error {
		bond := netlink.NewLinkBond(netlink.LinkAttrs{Name: bondName})
		bond.Mode = netlink.BOND_MODE_ACTIVE_BACKUP
		if err := netlink.LinkAdd(bond); err != nil {
			return fmt.Errorf("add bond: %w", err)
		}
		for _, name := range []string{memberName, fabName} {
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
				return fmt.Errorf("add %s: %w", name, err)
			}
		}
		bondLink, err := netlink.LinkByName(bondName)
		if err != nil {
			return err
		}
		member, err := netlink.LinkByName(memberName)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetMasterByIndex(member, bondLink.Attrs().Index); err != nil {
			return fmt.Errorf("enslave %s: %w", memberName, err)
		}
		for _, name := range []string{memberName, bondName, fabName} {
			link, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return fmt.Errorf("set %s up: %w", name, err)
			}
			index[name] = link.Attrs().Index
		}
		for i, n := range []struct {
			name string
			mac  net.HardwareAddr
		}{{memberName, memberMAC}, {fabName, fabMAC}} {
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex:    index[n.name],
				Family:       netlink.FAMILY_V6,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP(fmt.Sprintf("2001:db8:d:%d::1", i)),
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

	t.Setenv(config.EnvCNIEBPFInterfaces, bondName+","+fabName)
	t.Setenv(config.EnvCNIEBPFPublicInterface, bondName)
	var idx int
	var dmac net.HardwareAddr
	err = nsObj.Do(func(_ ns.NetNS) error {
		var doErr error
		idx, dmac, _, doErr = ResolveFabricUplink()
		return doErr
	})
	if err != nil {
		t.Fatalf("ResolveFabricUplink: %v", err)
	}
	if idx != index[fabName] || dmac.String() != fabMAC.String() {
		t.Errorf("ResolveFabricUplink() = %d %s, want %s (%d) %s, not the public bond's member",
			idx, dmac, fabName, index[fabName], fabMAC)
	}
}
