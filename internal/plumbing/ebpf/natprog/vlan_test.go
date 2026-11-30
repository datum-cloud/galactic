// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// xdpMD is struct xdp_md, the context a program test run takes.
type xdpMD struct {
	Data, DataEnd, DataMeta, IngressIfindex, RxQueueIndex, EgressIfindex uint32
}

// TestNatIngress_ForwardToTaggedUplinkPushesTheTag translates a tenant's
// egress packet whose route leaves through a tagged uplink, a VLAN netdevice.
// The program pushes exactly that uplink's tag and leaves through the VLAN's
// lower device: XDP_REDIRECT from another interface, XDP_TX from the lower
// device itself. A native redirect to the VLAN netdevice the FIB names would
// put nothing on the wire.
func TestNatIngress_ForwardToTaggedUplinkPushesTheTag(t *testing.T) {
	requireRoot(t)
	netns, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create namespace: %v", err)
	}
	t.Cleanup(func() { _ = netns.Close() })

	const vid = 101
	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	destAddr := netip.MustParseAddr("2001:db8:9998::1")
	local, nextHop := netip.MustParseAddr("fd00:a::1"), netip.MustParseAddr("fd00:a::2")
	nextHopMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x22}

	err = netns.Do(func(ns.NetNS) error {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/default/forwarding", []byte("1"), 0o644); err != nil {
			return err
		}
		for _, pair := range [][2]string{{"up0", "up1"}, {"in0", "in1"}} {
			veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: pair[0]}, PeerName: pair[1]}
			if err := netlink.LinkAdd(veth); err != nil {
				return err
			}
			for _, name := range pair {
				l, _ := netlink.LinkByName(name)
				if err := netlink.LinkSetUp(l); err != nil {
					return err
				}
			}
		}
		up0, _ := netlink.LinkByName("up0")
		if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "up0.101", ParentIndex: up0.Attrs().Index},
			VlanId: vid, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}); err != nil {
			return err
		}
		vlan, _ := netlink.LinkByName("up0.101")
		if err := netlink.LinkSetUp(vlan); err != nil {
			return err
		}
		if err := netlink.AddrAdd(vlan, &netlink.Addr{IPNet: &net.IPNet{IP: local.AsSlice(), Mask: net.CIDRMask(64, 128)},
			Flags: unix.IFA_F_NODAD}); err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: vlan.Attrs().Index, Gw: nextHop.AsSlice(),
			Dst: &net.IPNet{IP: destAddr.AsSlice(), Mask: net.CIDRMask(128, 128)}}); err != nil {
			return err
		}
		if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: vlan.Attrs().Index, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: nextHop.AsSlice(), HardwareAddr: nextHopMAC}); err != nil {
			return err
		}

		objs := loadObjects(t)
		populateProgArray(t, objs)
		if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
			ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
		}); err != nil {
			return err
		}
		if err := objs.VlanEgress.Put(uint32(vlan.Attrs().Index),
			NatVlanEgressValue{LowerIfindex: uint32(up0.Attrs().Index), Vid: vid}); err != nil {
			return err
		}

		in0, _ := netlink.LinkByName("in0")
		for _, tt := range []struct {
			name    string
			ingress int
			want    uint32
		}{
			{"from another interface", in0.Attrs().Index, xdpRedirect},
			{"from the lower device", up0.Attrs().Index, xdpTx},
		} {
			// Not a subtest: a test run resolves the ingress interface in the
			// calling thread's namespace, and a subtest runs on another thread.
			func() {
				// The Argument carries the tenant's VRF ID, nonzero as in a real
				// tenant's packet.
				withArg := shardSID.As16()
				withArg[8], withArg[9] = (withArg[8]&0xF0)|0x01, 0x23
				pkt := buildEncappedUDPPacket(t, netip.AddrFrom16(withArg), netip.MustParseAddr("fc00:3:4::a1b2"),
					netip.MustParseAddr("fd20:60::5"), destAddr, []byte("tagged uplink"))
				out := make([]byte, len(pkt)+64)
				ctx := xdpMD{DataEnd: uint32(len(pkt)), IngressIfindex: uint32(tt.ingress)}
				ret, err := objs.NatIngress.Run(&ebpf.RunOptions{Data: pkt, DataOut: out, Context: ctx})
				if err != nil {
					t.Errorf("%s: program test-run: %v", tt.name, err)
					return
				}
				if ret != tt.want {
					t.Errorf("%s: verdict = %d, want %d", tt.name, ret, tt.want)
					return
				}
				if got := binary.BigEndian.Uint16(out[12:14]); got != 0x8100 {
					t.Errorf("%s: EtherType = %#04x, want 0x8100", tt.name, got)
					return
				}
				if got := binary.BigEndian.Uint16(out[14:16]) & 0x0fff; got != vid {
					t.Errorf("%s: VLAN ID = %d, want %d", tt.name, got, vid)
				}
				if got := binary.BigEndian.Uint16(out[16:18]); got != 0x86DD {
					t.Errorf("%s: EtherType inside the tag = %#04x, want 0x86dd: exactly one tag", tt.name, got)
				}
				if got := net.HardwareAddr(out[0:6]); got.String() != nextHopMAC.String() {
					t.Errorf("%s: destination MAC = %s, want the next hop's %s", tt.name, got, nextHopMAC)
				}
				if got := net.HardwareAddr(out[6:12]); got.String() != up0.Attrs().HardwareAddr.String() {
					t.Errorf("%s: source MAC = %s, want the VLAN's %s", tt.name, got, up0.Attrs().HardwareAddr)
				}
				var saddr [16]byte
				copy(saddr[:], out[ethLen+4+8:ethLen+4+24])
				if saddr != shardPub.As16() {
					t.Errorf("%s: source after translation = %x, want %x", tt.name, saddr, shardPub.As16())
				}
			}()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
