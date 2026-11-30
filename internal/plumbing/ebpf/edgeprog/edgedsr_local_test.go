// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprog

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// localEncap is an encapsulation source on testUSID's node: its first 64
// bits, the Block and Node ID, are testUSID's.
var localEncap = netip.MustParseAddr("fc00:1:2::1")

// TestEdgeLB_LocalBackendGoesToKernel covers a backend on the gateway's own
// node, for both VIP families: edge_lb pushes the outer header as for any
// backend but hands the packet to the kernel, framed as it arrived, without a
// FIB lookup, so the uplink's usid_ingress decapsulates and delivers it. No
// route to the uSID exists, as on a node whose own locator is a discard
// route. The packet counts in local_deliveries, not as a drop or a neighbor
// fallback.
func TestEdgeLB_LocalBackendGoesToKernel(t *testing.T) {
	for _, tt := range []struct {
		name  string
		build func(t *testing.T, objs *EdgedsrObjects) (EdgedsrVipKey, []byte, int)
	}{
		{name: "IPv6 VIP", build: func(t *testing.T, objs *EdgedsrObjects) (EdgedsrVipKey, []byte, int) {
			vip := netip.MustParseAddr("2001:db8::100")
			key := putIPv4VIP(t, objs, ipprotoTCP, 443, vip, testUSID)
			pkt := buildL4Packet(t, ipprotoTCP, vip, netip.MustParseAddr("2001:db8:ffff::1"), 41000, 443, nil)
			return key, pkt, ipprotoIPv6Encap
		}},
		{name: "IPv4 VIP", build: func(t *testing.T, objs *EdgedsrObjects) (EdgedsrVipKey, []byte, int) {
			key := putIPv4VIP(t, objs, ipprotoTCP, 443, testVIP4, testUSID)
			pkt := buildIPv4Packet(t, ipprotoTCP, testVIP4, testClient4, 41000, 443, nil, ip4Opts{})
			return key, pkt, ipprotoIPIP
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			installChainStub(t, objs, roleGatewayLB|roleEgress)
			key, pkt, nexthdr := tt.build(t, objs)
			if err := objs.EncapConfigTable.Put(uint32(0), EdgedsrEncapConfig{EncapSrc: localEncap.As16()}); err != nil {
				t.Fatalf("populate encap_config_table: %v", err)
			}

			ret, out := runLB(t, objs, pkt)
			if ret != xdpPass {
				t.Fatalf("verdict = %d, want XDP_PASS (%d)", ret, xdpPass)
			}
			if len(out) < ethLen+ip6Len {
				t.Fatalf("output is %d bytes, too short for Ethernet and an outer IPv6 header", len(out))
			}
			if !bytes.Equal(out[:12], pkt[:12]) {
				t.Errorf("MAC addresses = % x, want the arriving frame's % x", out[:12], pkt[:12])
			}
			if got := binary.BigEndian.Uint16(out[12:14]); got != 0x86DD {
				t.Errorf("EtherType = %#04x, want IPv6", got)
			}
			if got := out[ethLen+6]; got != byte(nexthdr) {
				t.Errorf("outer next header = %d, want %d", got, nexthdr)
			}
			if got := netip.AddrFrom16([16]byte(out[ethLen+8 : ethLen+24])); got != localEncap {
				t.Errorf("outer source = %v, want the encapsulation source %v", got, localEncap)
			}
			if got := netip.AddrFrom16([16]byte(out[ethLen+24 : ethLen+40])); got != testUSID {
				t.Errorf("outer destination = %v, want the backend's uSID %v", got, testUSID)
			}
			if !bytes.Equal(out[ethLen+ip6Len:], pkt[ethLen:]) {
				t.Errorf("inner packet changed:\n got: % x\nwant: % x", out[ethLen+ip6Len:], pkt[ethLen:])
			}

			if got := sumPerCPU(t, objs.LocalDeliveries, 0); got != 1 {
				t.Errorf("local_deliveries = %d, want 1", got)
			}
			if got := sumPerCPU(t, objs.NeighFallbacks, 0); got != 0 {
				t.Errorf("neigh_fallbacks = %d, want 0", got)
			}
			if got := sumPerCPU(t, objs.DropReasons, DropReasonFibUnreachable); got != 0 {
				t.Errorf("drop_reasons[fib_unreachable] = %d, want 0", got)
			}
			var stats EdgedsrVipStatsValue
			if err := objs.VipStatsTable.Lookup(key, &stats); err != nil {
				t.Fatalf("lookup vip_stats_table: %v", err)
			}
			if stats.Packets != 1 || stats.DroppedPackets != 0 {
				t.Errorf("vip stats packets/dropped = %d/%d, want 1/0", stats.Packets, stats.DroppedPackets)
			}
		})
	}
}

// TestEdgeLB_RemoteBackendIsNotLocal covers the same backend seen from a
// gateway on another node: an encapsulation source whose Node ID differs
// takes the FIB lookup as before. With no route to the uSID that lookup
// fails, so the packet is a counted drop and never a local delivery.
func TestEdgeLB_RemoteBackendIsNotLocal(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	installChainStub(t, objs, roleGatewayLB|roleEgress)
	vip := netip.MustParseAddr("2001:db8::100")
	putIPv4VIP(t, objs, ipprotoTCP, 443, vip, testUSID)
	pkt := buildL4Packet(t, ipprotoTCP, vip, netip.MustParseAddr("2001:db8:ffff::1"), 41000, 443, nil)

	ret, _ := runLB(t, objs, pkt)
	if ret == xdpPass {
		t.Fatalf("verdict = XDP_PASS, want the remote backend to take the FIB lookup")
	}
	if got := sumPerCPU(t, objs.LocalDeliveries, 0); got != 0 {
		t.Errorf("local_deliveries = %d, want 0", got)
	}
}

// TestEdgeLB_LocalComparisonWidth pins backend_is_local to exactly the first
// 64 bits. testUSID is fc00:1:2::a1b2. An encapsulation source that shares its
// first 48 bits but differs in bits 48 to 63 is another node and takes the FIB
// lookup; one that differs only from bit 64 on, the first bit past the Node
// ID, is this node and is delivered locally.
func TestEdgeLB_LocalComparisonWidth(t *testing.T) {
	for _, tt := range []struct {
		name  string
		encap netip.Addr
		local bool
	}{
		{name: "differs in bits 48 to 63", encap: netip.MustParseAddr("fc00:1:2:1::1"), local: false},
		{name: "differs from bit 64", encap: netip.MustParseAddr("fc00:1:2:0:8000::1"), local: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			installChainStub(t, objs, roleGatewayLB|roleEgress)
			vip := netip.MustParseAddr("2001:db8::100")
			putIPv4VIP(t, objs, ipprotoTCP, 443, vip, testUSID)
			if err := objs.EncapConfigTable.Put(uint32(0), EdgedsrEncapConfig{EncapSrc: tt.encap.As16()}); err != nil {
				t.Fatalf("populate encap_config_table: %v", err)
			}
			pkt := buildL4Packet(t, ipprotoTCP, vip, netip.MustParseAddr("2001:db8:ffff::1"), 41000, 443, nil)

			ret, _ := runLB(t, objs, pkt)
			if got := ret == xdpPass; got != tt.local {
				t.Errorf("XDP_PASS = %v (verdict %d), want %v", got, ret, tt.local)
			}
			want := uint64(0)
			if tt.local {
				want = 1
			}
			if got := sumPerCPU(t, objs.LocalDeliveries, 0); got != want {
				t.Errorf("local_deliveries = %d, want %d", got, want)
			}
		})
	}
}
