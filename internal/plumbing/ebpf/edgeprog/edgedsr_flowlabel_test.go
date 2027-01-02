// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprog

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// mirrorFlowLabel mirrors edgedsr.c's flow_label: FNV-1a over the client's and
// the VIP's 16 address bytes, the protocol and both ports in wire order, then
// fmix32, keeping the low 20 bits and turning 0 into 1.
func mirrorFlowLabel(client, vip netip.Addr, proto uint8, sport, dport uint16) uint32 {
	h := uint32(2166136261)
	mix := func(b byte) {
		h ^= uint32(b)
		h *= 16777619
	}
	c, v := client.As16(), vip.As16()
	for _, b := range c {
		mix(b)
	}
	for _, b := range v {
		mix(b)
	}
	for _, b := range []byte{proto, byte(sport >> 8), byte(sport), byte(dport >> 8), byte(dport)} {
		mix(b)
	}
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	h &= 0xFFFFF
	if h == 0 {
		return 1
	}
	return h
}

// outerFlowLabel reads the 20-bit flow label from the outer IPv6 header
// edge_lb pushed, and fails the test when the version or traffic class is
// not 6 and 0.
func outerFlowLabel(t *testing.T, out []byte) uint32 {
	t.Helper()
	if len(out) < ethLen+ip6Len {
		t.Fatalf("output packet too short (%d bytes)", len(out))
	}
	word := binary.BigEndian.Uint32(out[ethLen : ethLen+4])
	if word>>28 != 6 || (word>>20)&0xFF != 0 {
		t.Fatalf("outer version/traffic class = %d/%d, want 6/0", word>>28, (word>>20)&0xFF)
	}
	return word & 0xFFFFF
}

// TestEdgeLB_OuterFlowLabelFollowsInnerFlow checks that the outer header
// edge_lb pushes carries a nonzero flow label from the client's 5-tuple: the
// same for every packet of a flow, and different across flows, so a fabric
// hash can spread one gateway's traffic to one backend node over several links
// (RFC 6438).
func TestEdgeLB_OuterFlowLabelFollowsInnerFlow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	vip := netip.MustParseAddr("2001:db8::100")
	client := netip.MustParseAddr("2001:db8:ffff::1")
	backendUSID := netip.MustParseAddr("fc00:1:2::a1b2")
	encapSrc := netip.MustParseAddr("fc00:0:2::1")
	const vipPort = 443

	var value EdgedsrVipValue
	value.BackendCount = 1
	value.Backends[0] = EdgedsrBackend{Addr: netip.MustParseAddr("fd20:60::5").As16(), Port: bswap16(30080),
		Usid: backendUSID.As16()}
	for _, proto := range []uint8{ipprotoUDP, ipprotoTCP} {
		if err := objs.VipTable.Put(vipKey(proto, vipPort, vip), value); err != nil {
			t.Fatalf("populate vip_table: %v", err)
		}
	}
	if err := objs.EncapConfigTable.Put(uint32(0), EdgedsrEncapConfig{EncapSrc: encapSrc.As16()}); err != nil {
		t.Fatalf("populate encap_config_table: %v", err)
	}

	label := func(proto uint8, sport uint16) uint32 {
		t.Helper()
		// The FIB lookup against the synthetic uSID fails, but only after
		// push_outer_header wrote the outer header this reads.
		_, out, err := objs.EdgeLb.Test(buildL4Packet(t, proto, vip, client, sport, vipPort, []byte("x")))
		if err != nil {
			t.Fatalf("program test-run: %v", err)
		}
		return outerFlowLabel(t, out)
	}

	first := label(ipprotoUDP, 5000)
	if first == 0 {
		t.Fatal("outer flow label = 0, want the flow's nonzero label")
	}
	if want := mirrorFlowLabel(client, vip, ipprotoUDP, 5000, vipPort); first != want {
		t.Errorf("outer flow label = %#x, want %#x (flow_label of the client's 5-tuple)", first, want)
	}
	if again := label(ipprotoUDP, 5000); again != first {
		t.Errorf("second packet of one flow got label %#x, first got %#x; one flow must keep one label", again, first)
	}

	seen := map[uint32]bool{first: true}
	for sport := uint16(5001); sport < 5008; sport++ {
		seen[label(ipprotoUDP, sport)] = true
	}
	seen[label(ipprotoTCP, 5000)] = true
	if len(seen) < 2 {
		t.Errorf("9 flows from one client all got label %#x; flows must spread over labels", first)
	}
}

// TestEdgeLB_IPv4OuterFlowLabelFollowsInnerFlow is the IPv4 VIP half: the
// label hashes the client's IPv4-mapped address and the IPv4-mapped VIP.
func TestEdgeLB_IPv4OuterFlowLabelFollowsInnerFlow(t *testing.T) {
	requireRoot(t)
	narrowFabric4(t, []netip.Addr{testUSID})
	objs := loadObjects(t)
	const vipPort = 443
	putIPv4VIP(t, objs, ipprotoTCP, vipPort, testVIP4, testUSID)

	label := func(sport uint16) uint32 {
		t.Helper()
		pkt := buildIPv4Packet(t, ipprotoTCP, testVIP4, testClient4, sport, vipPort, []byte("x"), ip4Opts{fragOff: ipDF})
		ret, out := runLB(t, objs, pkt)
		if ret != xdpRedirect {
			t.Fatalf("verdict = %d, want XDP_REDIRECT (%d) over the fabric link", ret, xdpRedirect)
		}
		return outerFlowLabel(t, out)
	}

	first := label(41000)
	mapped := func(a netip.Addr) netip.Addr { return netip.AddrFrom16(a.As16()) }
	if want := mirrorFlowLabel(mapped(testClient4), mapped(testVIP4), ipprotoTCP, 41000, vipPort); first != want {
		t.Errorf("outer flow label = %#x, want %#x (flow_label of the client's 5-tuple)", first, want)
	}
	if again := label(41000); again != first {
		t.Errorf("second packet of one flow got label %#x, first got %#x; one flow must keep one label", again, first)
	}
	seen := map[uint32]bool{first: true}
	for sport := uint16(41001); sport < 41008; sport++ {
		seen[label(sport)] = true
	}
	if len(seen) < 2 {
		t.Errorf("8 flows from one client all got label %#x; flows must spread over labels", first)
	}
}
