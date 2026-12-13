// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"fmt"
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

// The VLAN tests below give the shard one parent, up0, carrying a tagged
// public uplink (VLAN vlanPub) and a tagged fabric uplink (VLAN vlanFab), as
// two VLANs on one parent. All addresses are documentation or unique local
// ranges.
const (
	vlanPub = 101
	vlanFab = 202
	// parentUplink is the shard's uplink: the VLANs' parent in the VLAN
	// tests, the plain uplink in the others.
	parentUplink = "up0"
)

var (
	vlanShardSID  = netip.MustParseAddr("fc00:1:2::1")
	vlanShardPub  = netip.MustParseAddr("2001:db8:9999::1")
	vlanShardPub4 = netip.MustParseAddr("192.0.2.10")
	vlanTenant    = netip.MustParseAddr("fc00:3:4::a1b2")
	vlanBackend   = netip.MustParseAddr("fd20:60::5")
	vlanDest6     = netip.MustParseAddr("2001:db8:9998::1")
	vlanPeer4     = netip.MustParseAddr("1.1.1.1")
	vlanPubHop    = netip.MustParseAddr("fd00:a::2")
	vlanPubHop4   = netip.MustParseAddr("192.0.2.2")
	vlanFabHop    = netip.MustParseAddr("fd00:b::2")
	vlanPubMAC    = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x22}
	vlanFabMAC    = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x33}
)

// vlanLink is one test interface's index and MAC address.
type vlanLink struct {
	index int
	mac   net.HardwareAddr
}

// vlanUplinks builds the parent, both VLANs, and a separate untagged
// interface in0, with routes and warm neighbors toward each side, in the
// current namespace.
func vlanUplinks() (map[string]vlanLink, error) {
	for _, key := range []string{"ipv6/conf/all/forwarding", "ipv6/conf/default/forwarding",
		"ipv4/conf/all/forwarding", "ipv4/conf/default/forwarding"} {
		if err := os.WriteFile("/proc/sys/net/"+key, []byte("1"), 0o644); err != nil {
			return nil, err
		}
	}
	for _, pair := range [][2]string{{parentUplink, "up1"}, {"in0", "in1"}} {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: pair[0]}, PeerName: pair[1]}
		if err := netlink.LinkAdd(veth); err != nil {
			return nil, err
		}
		for _, name := range pair {
			l, _ := netlink.LinkByName(name)
			if err := netlink.LinkSetUp(l); err != nil {
				return nil, err
			}
		}
	}
	up0, err := netlink.LinkByName(parentUplink)
	if err != nil {
		return nil, err
	}
	sides := []struct {
		vid        int
		local, hop netip.Addr
		mac        net.HardwareAddr
		dst        netip.Addr
	}{
		{vlanPub, netip.MustParseAddr("fd00:a::1"), vlanPubHop, vlanPubMAC, vlanDest6},
		{vlanFab, netip.MustParseAddr("fd00:b::1"), vlanFabHop, vlanFabMAC, vlanTenant},
	}
	for _, s := range sides {
		name := fmt.Sprintf(parentUplink+".%d", s.vid)
		vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: up0.Attrs().Index},
			VlanId: s.vid, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}
		if err := netlink.LinkAdd(vlan); err != nil {
			return nil, err
		}
		if err := netlink.LinkSetUp(vlan); err != nil {
			return nil, err
		}
		if err := vlanAddrRouteNeigh(vlan, s.local, 64, s.hop, s.mac, s.dst); err != nil {
			return nil, err
		}
	}
	pub, err := netlink.LinkByName(fmt.Sprintf(parentUplink+".%d", vlanPub))
	if err != nil {
		return nil, err
	}
	if err := vlanAddrRouteNeigh(pub, netip.MustParseAddr("192.0.2.1"), 24, vlanPubHop4, vlanPubMAC,
		vlanPeer4); err != nil {
		return nil, err
	}

	out := map[string]vlanLink{}
	for _, name := range []string{parentUplink, "in0",
		fmt.Sprintf("%s.%d", parentUplink, vlanPub), fmt.Sprintf("%s.%d", parentUplink, vlanFab)} {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return nil, err
		}
		out[name] = vlanLink{index: l.Attrs().Index, mac: l.Attrs().HardwareAddr}
	}
	return out, nil
}

func vlanAddrRouteNeigh(l netlink.Link, local netip.Addr, bits int, hop netip.Addr, mac net.HardwareAddr,
	dst netip.Addr,
) error {
	if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: &net.IPNet{IP: local.AsSlice(),
		Mask: net.CIDRMask(bits, local.BitLen())}, Flags: unix.IFA_F_NODAD}); err != nil {
		return err
	}
	family := netlink.FAMILY_V6
	if hop.Is4() {
		family = netlink.FAMILY_V4
	}
	if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: l.Attrs().Index, Family: family,
		State: netlink.NUD_PERMANENT, IP: hop.AsSlice(), HardwareAddr: mac}); err != nil {
		return err
	}
	return netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: hop.AsSlice(),
		Dst: &net.IPNet{IP: dst.AsSlice(), Mask: net.CIDRMask(dst.BitLen(), dst.BitLen())}})
}

// vlanRun runs nat_ingress on pkt as if it arrived on ingress.
func vlanRun(objs *NatObjects, pkt []byte, ingress int) (uint32, []byte, error) {
	out := make([]byte, len(pkt)+128)
	ctx := xdpMD{DataEnd: uint32(len(pkt)), IngressIfindex: uint32(ingress)}
	opts := &ebpf.RunOptions{Data: pkt, DataOut: out, Context: ctx}
	ret, err := objs.NatIngress.Run(opts)
	return ret, opts.DataOut, err
}

// vlanFrame checks out carries exactly one 802.1Q tag with vid, from srcMAC
// to dstMAC, in front of etherType, and returns what follows the tag.
func vlanFrame(out []byte, vid uint16, srcMAC, dstMAC net.HardwareAddr, etherType uint16) ([]byte, error) {
	if len(out) < 18 {
		return nil, fmt.Errorf("frame is %d bytes", len(out))
	}
	if got := binary.BigEndian.Uint16(out[12:14]); got != 0x8100 {
		return nil, fmt.Errorf("EtherType %#04x, want 0x8100", got)
	}
	if got := binary.BigEndian.Uint16(out[14:16]) & 0x0fff; got != vid {
		return nil, fmt.Errorf("VLAN ID %d, want %d", got, vid)
	}
	if got := binary.BigEndian.Uint16(out[16:18]); got != etherType {
		return nil, fmt.Errorf("EtherType inside the tag %#04x, want %#04x: exactly one tag", got, etherType)
	}
	if got := net.HardwareAddr(out[0:6]); got.String() != dstMAC.String() {
		return nil, fmt.Errorf("destination MAC %s, want %s", got, dstMAC)
	}
	if got := net.HardwareAddr(out[6:12]); got.String() != srcMAC.String() {
		return nil, fmt.Errorf("source MAC %s, want %s", got, srcMAC)
	}
	return out[18:], nil
}

// vlanTenantPacket is a tenant's encapsulated UDP packet to dst.
func vlanTenantPacket(t *testing.T, dst netip.Addr, payload string) []byte {
	return buildEncappedUDPPacket(t, sidWithArgument(vlanShardSID, 0x123), vlanTenant, vlanBackend, dst,
		[]byte(payload))
}

// TestNatIngress_TaggedUplinksPushTheirTag runs NAT66 and NAT64, outbound and
// return, between a tagged fabric uplink and a tagged public uplink on one
// parent. Each translated packet leaves through the parent carrying exactly
// the egress side's tag: XDP_REDIRECT when the hook ran on the other VLAN
// netdevice, where a tagged uplink's hook runs, and XDP_TX when it ran on the
// parent itself. A native redirect to the VLAN netdevice the FIB names would
// put nothing on the wire.
func TestNatIngress_TaggedUplinksPushTheirTag(t *testing.T) {
	requireRoot(t)
	netns, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create namespace: %v", err)
	}
	t.Cleanup(func() { _ = netns.Close() })

	// Not subtests: a test run resolves the ingress interface in the calling
	// thread's namespace, and a subtest runs on another thread.
	err = netns.Do(func(ns.NetNS) error {
		links, err := vlanUplinks()
		if err != nil {
			return err
		}
		up0 := links[parentUplink]
		pub, fab := links[fmt.Sprintf(parentUplink+".%d", vlanPub)], links[fmt.Sprintf(parentUplink+".%d", vlanFab)]

		objs := loadObjects(t)
		populateProgArray(t, objs)
		if err := objs.ShardConfigTable.Put(uint32(0),
			nat64ShardConfig(vlanShardSID, vlanShardPub, vlanShardPub4)); err != nil {
			return err
		}
		for vid, l := range map[uint16]vlanLink{vlanPub: pub, vlanFab: fab} {
			if err := objs.VlanEgress.Put(uint32(l.index),
				NatVlanEgressValue{LowerIfindex: uint32(up0.index), Vid: vid}); err != nil {
				return err
			}
		}
		vlanNAT66Outbound(t, objs, links)
		return vlanReturns(t, objs, pub, fab)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func vlanNAT66Outbound(t *testing.T, objs *NatObjects, links map[string]vlanLink) {
	pub, fab := links[fmt.Sprintf(parentUplink+".%d", vlanPub)], links[fmt.Sprintf(parentUplink+".%d", vlanFab)]
	for _, tt := range []struct {
		name    string
		ingress int
		want    uint32
	}{
		{"from the fabric VLAN", fab.index, xdpRedirect},
		{"from another interface", links["in0"].index, xdpRedirect},
		{"from the parent", links[parentUplink].index, xdpTx},
	} {
		ret, out, err := vlanRun(objs, vlanTenantPacket(t, vlanDest6, "nat66 outbound"), tt.ingress)
		if err != nil || ret != tt.want {
			t.Errorf("NAT66 outbound %s: verdict %d, err %v; want %d", tt.name, ret, err, tt.want)
			continue
		}
		ip6, err := vlanFrame(out, vlanPub, pub.mac, vlanPubMAC, 0x86DD)
		if err != nil {
			t.Errorf("NAT66 outbound %s: %v", tt.name, err)
			continue
		}
		if got := netip.AddrFrom16([16]byte(ip6[8:24])); got != vlanShardPub {
			t.Errorf("NAT66 outbound %s: source %s, want %s", tt.name, got, vlanShardPub)
		}
	}
}

// vlanReturns runs NAT66 return, NAT64 outbound and NAT64 return. A reply
// arrives on the public VLAN netdevice and leaves re-encapsulated toward the
// tenant through the fabric VLAN.
func vlanReturns(t *testing.T, objs *NatObjects, pub, fab vlanLink) error {
	_, out, err := vlanRun(objs, vlanTenantPacket(t, vlanDest6, "nat66 port"), fab.index)
	if err != nil {
		return err
	}
	port := binary.BigEndian.Uint16(out[18+ip6Len : 18+ip6Len+2])
	ret, out, err := vlanRun(objs, buildUDPPacket(t, vlanShardPub, vlanDest6, encappedDstPort, port,
		[]byte("nat66 return")), pub.index)
	if err != nil || ret != xdpRedirect {
		return fmt.Errorf("NAT66 return: verdict %d, err %w; want XDP_REDIRECT", ret, err)
	}
	if err := vlanToTenant(out, fab); err != nil {
		return fmt.Errorf("NAT66 return: %w", err)
	}

	ret, out, err = vlanRun(objs, vlanTenantPacket(t, synthesize(nat64Prefix, vlanPeer4), "nat64 outbound"),
		fab.index)
	if err != nil || ret != xdpRedirect {
		return fmt.Errorf("NAT64 outbound: verdict %d, err %w; want XDP_REDIRECT", ret, err)
	}
	ip4, err := vlanFrame(out, vlanPub, pub.mac, vlanPubMAC, 0x0800)
	if err != nil {
		return fmt.Errorf("NAT64 outbound: %w", err)
	}
	if got := netip.AddrFrom4([4]byte(ip4[12:16])); got != vlanShardPub4 {
		return fmt.Errorf("NAT64 outbound: source %s, want %s", got, vlanShardPub4)
	}
	port = binary.BigEndian.Uint16(ip4[ip4Len : ip4Len+2])

	ret, out, err = vlanRun(objs, buildIPv4UDPPacket(t, vlanShardPub4, vlanPeer4, encappedDstPort, port,
		[]byte("nat64 return")), pub.index)
	if err != nil || ret != xdpRedirect {
		return fmt.Errorf("NAT64 return: verdict %d, err %w; want XDP_REDIRECT", ret, err)
	}
	if err := vlanToTenant(out, fab); err != nil {
		return fmt.Errorf("NAT64 return: %w", err)
	}
	return nil
}

// vlanToTenant checks out leaves through the fabric VLAN, encapsulated to the
// tenant.
func vlanToTenant(out []byte, fab vlanLink) error {
	ip6, err := vlanFrame(out, vlanFab, fab.mac, vlanFabMAC, 0x86DD)
	if err != nil {
		return err
	}
	if got := netip.AddrFrom16([16]byte(ip6[24:40])); got != vlanTenant {
		return fmt.Errorf("outer destination %s, want the tenant %s", got, vlanTenant)
	}
	return nil
}
