// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// Tests for #1519: an ICMPv6 error an Edge public listener sends about one of
// its VIP flows leaves from the VIP like a reply. For an IPv4 VIP it becomes
// the ICMPv4 error RFC 7915 section 5.2 specifies. Every other error is still
// dropped as listener_unmatched_egress.
//
// Each expected packet is built here from scratch: the client's packet as it
// was sent to the VIP, its checksums computed over the whole packet, then
// quoted in an error whose checksums are computed over the result. The
// program's output must match it byte for byte.

var (
	icmpListenerAddr  = netip.MustParseAddr("fd20:1519::a")
	icmpOtherLinkAddr = netip.MustParseAddr("fd20:1519::b")
	icmpVIP6          = netip.MustParseAddr("2001:db8:1519::1")
	icmpVIP4          = netip.MustParseAddr("203.0.113.19")
	icmpClient6       = netip.MustParseAddr("2001:db8:0:19::1")
	icmpClient4       = netip.MustParseAddr("198.51.100.19")
	icmpClient4Mapped = netip.MustParseAddr("64:ff9b::c633:6413") // 64:ff9b::198.51.100.19
)

const (
	icmpClientPort  = 43219
	icmpVIPPort     = 443
	icmpBackendPort = 8443
	icmpErrHopLimit = 64
	icmpClientHop   = 51
	// The largest IPv6 error: the 1280-byte minimum MTU.
	icmpErrMaxLen = 1280
)

// listenerICMPFixture registers a listener link whose own address is
// icmpListenerAddr, with the public uplink configured, and the rows its
// replies from icmpBackendPort take for TCP and UDP: to icmpVIP6:icmpVIPPort,
// and translated to icmpVIP4:icmpVIPPort. icmpOtherLinkAddr, another link's
// address in the same VRF, has rows too.
func listenerICMPFixture(t *testing.T) *UsidObjects {
	t.Helper()
	requireRoot(t)
	objs := loadObjects(t)
	block, argument := uint64(0xFEED19), uint16(0x519)
	setUpEgressRouteAttachment(t, objs, block, argument, 19)
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{
		LinkIfindex: 1, Dmac: xlat4UplinkDMAC, Smac: xlat4UplinkSMAC,
	}); err != nil {
		t.Fatalf("populate public_uplink_table: %v", err)
	}
	if err := objs.EdgeLinkTable.Put(listenerLinkIfindex, icmpListenerAddr.As16()); err != nil {
		t.Fatalf("populate edge_link_table: %v", err)
	}
	if err := objs.EdgeListenerLinkTable.Put(listenerLinkIfindex, uint8(1)); err != nil {
		t.Fatalf("populate edge_listener_link_table: %v", err)
	}
	for _, backend := range []netip.Addr{icmpListenerAddr, icmpOtherLinkAddr} {
		for _, proto := range []uint8{ipProtoTCP, ipProtoUDP} {
			putXlatRow(t, objs, block, argument, 0, proto, usidVIPXlatDirEgress,
				backend, icmpBackendPort, icmpVIP6, icmpVIPPort)
			putXlatRow(t, objs, block, argument, 0, proto, usidVIPXlatDirEgressXlat,
				backend, icmpBackendPort, icmpVIP4, icmpVIPPort)
		}
	}
	return objs
}

// clientPacket returns the client's checksummed packet from src:icmpClientPort
// to dst:dport, IPv4 or IPv6 by the family of src, with hop limit or TTL
// icmpClientHop, traffic class or TOS 0x28, and a payload of n bytes.
func clientPacket(proto byte, src, dst netip.Addr, dport uint16, n int) []byte {
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	l4 := l4Header(proto, icmpClientPort, dport, payload)
	setL4Checksum(proto, src, dst, l4)
	if src.Is4() {
		pkt := ip4Datagram(proto, src, dst, 0x28, nil, 0x4000, 0, l4)
		pkt[8] = icmpClientHop
		pkt[10], pkt[11] = 0, 0
		binary.BigEndian.PutUint16(pkt[10:12], ^fold(onesComplementSum(0, pkt[:20])))
		return pkt
	}
	pkt := ip6Datagram(proto, src, dst, 0x28, 0, l4)
	pkt[7] = icmpClientHop
	return pkt
}

// icmp6Error returns an ICMPv6 error from src to dst of type and code, with
// the 4-byte word, quoting as much of quoted as fits in icmpErrMaxLen, and a
// correct checksum.
func icmp6Error(src, dst netip.Addr, typ, code byte, word uint32, quoted []byte) []byte {
	if maxQuote := icmpErrMaxLen - 48; len(quoted) > maxQuote {
		quoted = quoted[:maxQuote]
	}
	msg := make([]byte, 8, 8+len(quoted))
	msg[0], msg[1] = typ, code
	binary.BigEndian.PutUint32(msg[4:8], word)
	msg = append(msg, quoted...)
	sum := onesComplementSum(0, src.AsSlice())
	sum = onesComplementSum(sum, dst.AsSlice())
	sum += uint32(len(msg)) + ipProtoICMPv6
	binary.BigEndian.PutUint16(msg[2:4], ^fold(onesComplementSum(sum, msg)))

	hdr := make([]byte, 40, 40+len(msg))
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(msg)))
	hdr[6] = ipProtoICMPv6
	hdr[7] = icmpErrHopLimit
	copy(hdr[8:24], src.AsSlice())
	copy(hdr[24:40], dst.AsSlice())
	return append(hdr, msg...)
}

// icmp4Error returns the IPv4 error from src to dst of type and code, with
// the 4-byte word, quoting quoted whole, TTL ttl, ID 0, Don't Fragment, and
// both checksums correct.
func icmp4Error(src, dst netip.Addr, typ, code byte, word uint32, quoted []byte, ttl byte) []byte {
	msg := make([]byte, 8, 8+len(quoted))
	msg[0], msg[1] = typ, code
	binary.BigEndian.PutUint32(msg[4:8], word)
	msg = append(msg, quoted...)
	binary.BigEndian.PutUint16(msg[2:4], ^fold(onesComplementSum(0, msg)))
	pkt := ip4Datagram(ipProtoICMP, src, dst, 0, nil, 0x4000, 0, msg)
	pkt[8] = ttl
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], ^fold(onesComplementSum(0, pkt[:20])))
	return pkt
}

// runListenerError sends the IPv6 error l3 from the listener link through
// usid_egress and returns the verdict and output frame.
func runListenerError(t *testing.T, objs *UsidObjects, l3 []byte) (uint32, []byte) {
	t.Helper()
	ret, out, err := objs.UsidEgress.Test(withEth(0x86DD, l3))
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	return ret, out
}

// wantSent checks that out is a frame to the public uplink of etherType
// carrying exactly want, and that nothing was dropped.
func wantSent(t *testing.T, objs *UsidObjects, ret uint32, out []byte, etherType uint16, want []byte) {
	t.Helper()
	if ret != tcActRedirect {
		t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
	}
	for _, reason := range []uint32{DropReasonListenerUnmatchedEgress, DropReasonVIPXlatFailed, DropReasonVIPTTLExceeded} {
		if got := sumPerCPU(t, objs.DropReasons, reason); got != 0 {
			t.Errorf("drop_reasons[%d] = %d, want 0", reason, got)
		}
	}
	if !bytes.Equal(out[0:6], xlat4UplinkDMAC[:]) || !bytes.Equal(out[6:12], xlat4UplinkSMAC[:]) {
		t.Errorf("MACs = % x / % x, want the public uplink's", out[0:6], out[6:12])
	}
	if got := binary.BigEndian.Uint16(out[12:14]); got != etherType {
		t.Errorf("EtherType = %#04x, want %#04x", got, etherType)
	}
	if got := out[ethHeaderLen:]; !bytes.Equal(got, want) {
		t.Errorf("packet differs from the expected error (%d bytes, want %d)", len(got), len(want))
		for i := 0; i < len(got) && i < len(want); i++ {
			if got[i] != want[i] {
				t.Errorf("first difference at L3 byte %d: got %#02x, want %#02x", i, got[i], want[i])
				break
			}
		}
	}
}

// wantDropped checks that the error was dropped and counted under reason.
func wantDropped(t *testing.T, objs *UsidObjects, ret uint32, reason uint32) {
	t.Helper()
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if got := sumPerCPU(t, objs.DropReasons, reason); got != 1 {
		t.Errorf("drop_reasons[%d] = %d, want 1", reason, got)
	}
}

// TestUsidEgress_ListenerPacketTooBigIPv6VIP: a listener's Packet Too Big
// about a client's TCP segment to an IPv6 VIP leaves from the VIP, quoting
// the segment as the client sent it to the VIP, with every checksum valid.
func TestUsidEgress_ListenerPacketTooBigIPv6VIP(t *testing.T) {
	objs := listenerICMPFixture(t)
	received := clientPacket(ipProtoTCP, icmpClient6, icmpListenerAddr, icmpBackendPort, 1400)
	sent := clientPacket(ipProtoTCP, icmpClient6, icmpVIP6, icmpVIPPort, 1400)

	ret, out := runListenerError(t, objs, icmp6Error(icmpListenerAddr, icmpClient6, 2, 0, 1280, received))
	wantSent(t, objs, ret, out, 0x86DD, icmp6Error(icmpVIP6, icmpClient6, 2, 0, 1280, sent))
}

// TestUsidEgress_ListenerPortUnreachableIPv6VIP: a UDP datagram to a listener
// port with no socket gets its Port Unreachable from the VIP.
func TestUsidEgress_ListenerPortUnreachableIPv6VIP(t *testing.T) {
	objs := listenerICMPFixture(t)
	received := clientPacket(ipProtoUDP, icmpClient6, icmpListenerAddr, icmpBackendPort, 64)
	sent := clientPacket(ipProtoUDP, icmpClient6, icmpVIP6, icmpVIPPort, 64)

	ret, out := runListenerError(t, objs, icmp6Error(icmpListenerAddr, icmpClient6, 1, 4, 0, received))
	wantSent(t, objs, ret, out, 0x86DD, icmp6Error(icmpVIP6, icmpClient6, 1, 4, 0, sent))
}

// TestUsidEgress_ListenerPacketTooBigIPv4VIP: the same Packet Too Big about
// an IPv4 VIP's client, sent to its 64:ff9b:: address, leaves as an ICMPv4
// Fragmentation Needed from the IPv4 VIP to the client, with the MTU 20 lower
// and the quote translated back to the IPv4 packet the client sent the VIP.
// The quote keeps every byte past its IP header.
func TestUsidEgress_ListenerPacketTooBigIPv4VIP(t *testing.T) {
	objs := listenerICMPFixture(t)
	received := clientPacket(ipProtoTCP, icmpClient4Mapped, icmpListenerAddr, icmpBackendPort, 1400)
	errPkt := icmp6Error(icmpListenerAddr, icmpClient4Mapped, 2, 0, 1280, received)
	quoteLen := len(errPkt) - 48 - 20 // the IPv6 quote, less the 20 bytes its header loses

	sent := clientPacket(ipProtoTCP, icmpClient4, icmpVIP4, icmpVIPPort, 1400)
	ret, out := runListenerError(t, objs, errPkt)
	wantSent(t, objs, ret, out, 0x0800,
		icmp4Error(icmpVIP4, icmpClient4, 3, 4, 1260, sent[:quoteLen], icmpErrHopLimit-1))
}

// TestUsidEgress_ListenerICMPv4Translation: each ICMPv6 error RFC 7915
// translates becomes its ICMPv4 counterpart, for a UDP quote. A Packet Too
// Big's MTU drops by 20, never below 68 and at most 65535.
func TestUsidEgress_ListenerICMPv4Translation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		typ6, code6 byte
		word6       uint32
		typ4, code4 byte
		word4       uint32
	}{
		{"no route", 1, 0, 0, 3, 1, 0},
		{"prohibited", 1, 1, 0, 3, 10, 0},
		{"beyond scope", 1, 2, 0, 3, 1, 0},
		{"address unreachable", 1, 3, 0, 3, 1, 0},
		{"port unreachable", 1, 4, 0, 3, 3, 0},
		{"too big", 2, 0, 1500, 3, 4, 1480},
		{"too big floor", 2, 0, 80, 3, 4, 68},
		{"too big ceiling", 2, 0, 0x20000, 3, 4, 0xFFFF},
		{"hop limit exceeded", 3, 0, 0, 11, 0, 0},
		{"reassembly time exceeded", 3, 1, 0, 11, 1, 0},
		{"next header", 4, 1, 0, 3, 2, 0},
		{"pointer payload length", 4, 0, 4, 12, 0, 2 << 24},
		{"pointer next header", 4, 0, 6, 12, 0, 9 << 24},
		{"pointer hop limit", 4, 0, 7, 12, 0, 8 << 24},
		{"pointer source", 4, 0, 8, 12, 0, 12 << 24},
		{"pointer destination", 4, 0, 39, 12, 0, 16 << 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := listenerICMPFixture(t)
			received := clientPacket(ipProtoUDP, icmpClient4Mapped, icmpListenerAddr, icmpBackendPort, 32)
			sent := clientPacket(ipProtoUDP, icmpClient4, icmpVIP4, icmpVIPPort, 32)

			ret, out := runListenerError(t, objs,
				icmp6Error(icmpListenerAddr, icmpClient4Mapped, tc.typ6, tc.code6, tc.word6, received))
			wantSent(t, objs, ret, out, 0x0800,
				icmp4Error(icmpVIP4, icmpClient4, tc.typ4, tc.code4, tc.word4, sent, icmpErrHopLimit-1))
		})
	}
}

// TestUsidEgress_ListenerICMPErrorDropped: an error is dropped and counted as
// listener_unmatched_egress, as before, when its quote matches no row, matches
// another link's row, is too short to carry ports, quotes something other than
// TCP or UDP, does not come from the client it quotes, or is one RFC 7915 does
// not translate to ICMPv4.
func TestUsidEgress_ListenerICMPErrorDropped(t *testing.T) {
	tcp6 := func(dst netip.Addr, dport uint16) []byte {
		return clientPacket(ipProtoTCP, icmpClient6, dst, dport, 100)
	}
	udp4 := clientPacket(ipProtoUDP, icmpClient4Mapped, icmpListenerAddr, icmpBackendPort, 32)
	icmpEcho := ip6Datagram(ipProtoICMPv6, icmpClient6, icmpListenerAddr, 0, 0, []byte{128, 0, 0, 0, 0, 1, 0, 1})

	for _, tc := range []struct {
		name string
		l3   []byte
	}{
		{"no row", icmp6Error(icmpListenerAddr, icmpClient6, 2, 0, 1280, tcp6(icmpListenerAddr, 9999))},
		{"another link's row", icmp6Error(icmpListenerAddr, icmpClient6, 2, 0, 1280,
			tcp6(icmpOtherLinkAddr, icmpBackendPort))},
		{"quote too short", icmp6Error(icmpListenerAddr, icmpClient6, 2, 0, 1280,
			tcp6(icmpListenerAddr, icmpBackendPort)[:40+2])},
		{"quote of ICMPv6", icmp6Error(icmpListenerAddr, icmpClient6, 1, 4, 0, icmpEcho)},
		{"not to the quoted client", icmp6Error(icmpListenerAddr, netip.MustParseAddr("2001:db8:0:19::2"), 2, 0, 1280,
			tcp6(icmpListenerAddr, icmpBackendPort))},
		{"untranslatable unreachable", icmp6Error(icmpListenerAddr, icmpClient4Mapped, 1, 5, 0, udp4)},
		{"untranslatable parameter problem", icmp6Error(icmpListenerAddr, icmpClient4Mapped, 4, 2, 0, udp4)},
		{"untranslatable pointer", icmp6Error(icmpListenerAddr, icmpClient4Mapped, 4, 0, 2, udp4)},
		{"informational", icmp6Error(icmpListenerAddr, icmpClient6, 129, 0, 0, tcp6(icmpListenerAddr, icmpBackendPort))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := listenerICMPFixture(t)
			ret, _ := runListenerError(t, objs, tc.l3)
			wantDropped(t, objs, ret, DropReasonListenerUnmatchedEgress)
		})
	}
}

// TestUsidEgress_ListenerICMPv4HopLimitExceeded: an IPv4 VIP's error whose
// hop limit translation would exhaust is dropped as vip_ttl_exceeded.
func TestUsidEgress_ListenerICMPv4HopLimitExceeded(t *testing.T) {
	objs := listenerICMPFixture(t)
	received := clientPacket(ipProtoUDP, icmpClient4Mapped, icmpListenerAddr, icmpBackendPort, 32)
	l3 := icmp6Error(icmpListenerAddr, icmpClient4Mapped, 1, 4, 0, received)
	l3[7] = 1

	ret, _ := runListenerError(t, objs, l3)
	wantDropped(t, objs, ret, DropReasonVIPTTLExceeded)
}

// TestUsidEgress_ListenerICMPErrorWithoutUplinkDropped: as for a VIP reply, an
// error on a node whose public uplink is not configured is dropped.
func TestUsidEgress_ListenerICMPErrorWithoutUplinkDropped(t *testing.T) {
	objs := listenerICMPFixture(t)
	if err := objs.PublicUplinkTable.Delete(uint32(0)); err != nil {
		if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{}); err != nil {
			t.Fatalf("clear public_uplink_table: %v", err)
		}
	}
	received := clientPacket(ipProtoTCP, icmpClient6, icmpListenerAddr, icmpBackendPort, 100)

	ret, _ := runListenerError(t, objs, icmp6Error(icmpListenerAddr, icmpClient6, 2, 0, 1280, received))
	wantDropped(t, objs, ret, DropReasonListenerUnmatchedEgress)
}
