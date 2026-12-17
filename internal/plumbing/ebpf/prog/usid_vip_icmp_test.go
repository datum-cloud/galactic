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

// Tests for usid_ingress translating an ICMP error about a VIP flow, which
// galactic-gateway forwards to the backend's node, into the error the
// backend's own stack matches to its socket (vip_icmp_ingress,
// vip_siit_icmp_ingress). The error quotes the backend's reply as it left the
// VIP, from the VIP's address and port to the client; the backend sent it
// from its own address and port.
//
// Every translation is checked against checksums computed here from the
// translated packet alone: the ICMPv6 checksum over its pseudo-header, and the
// quoted TCP or UDP checksum over the quote's own addresses.

var (
	vipICMPClient6  = netip.MustParseAddr("2001:db8:ffff::1")
	vipICMPRouter6  = netip.MustParseAddr("2001:db8:eeee::1")
	vipICMPRouter4  = netip.MustParseAddr("192.0.2.1")
	vipICMPRouter4M = netip.MustParseAddr("64:ff9b::c000:201") // 64:ff9b::192.0.2.1
)

// icmpMessage is an ICMP or ICMPv6 message: type, code, a zero checksum and
// the four type-specific bytes word, then quote.
func icmpMessage(typ, code byte, word uint32, quote []byte) []byte {
	msg := []byte{typ, code, 0, 0}
	msg = binary.BigEndian.AppendUint32(msg, word)
	return append(msg, quote...)
}

// vipReply6 is the IPv6 VIP's reply to the client as the backend's node sent
// it toward the gateway, quoted whole: from xlat4VIP6:xlat4VIPPort.
func vipReply6(proto byte) []byte {
	l4 := l4Header(proto, xlat4VIPPort, xlat4ClientPort, []byte("reply data"))
	setL4Checksum(proto, xlat4VIP6, vipICMPClient6, l4)
	return ip6Datagram(proto, xlat4VIP6, vipICMPClient6, 0, 0, l4)
}

// vipReply4 is the IPv4 VIP's reply to the client, quoted whole: from
// xlat4VIP:xlat4VIPPort.
func vipReply4(proto byte) []byte {
	l4 := l4Header(proto, xlat4VIPPort, xlat4ClientPort, []byte("reply data"))
	setL4Checksum(proto, xlat4VIP, xlat4Client, l4)
	return ip4Datagram(proto, xlat4VIP, xlat4Client, 0, nil, 0x4000, 0x55, l4)
}

// vipICMP6Error is an ICMPv6 error from the router to the IPv6 VIP, checksummed.
func vipICMP6Error(typ, code byte, word uint32, quote []byte) []byte {
	msg := icmpMessage(typ, code, word, quote)
	binary.BigEndian.PutUint16(msg[2:4], ^fold(l4Sum(ipProtoICMPv6, vipICMPRouter6, xlat4VIP6, msg)))
	return ip6Datagram(ipProtoICMPv6, vipICMPRouter6, xlat4VIP6, 0, 0, msg)
}

// vipICMP4Error is an ICMPv4 error from the router to the IPv4 VIP, checksummed.
func vipICMP4Error(typ, code byte, word uint32, quote []byte) []byte {
	msg := icmpMessage(typ, code, word, quote)
	binary.BigEndian.PutUint16(msg[2:4], ^fold(onesComplementSum(0, msg)))
	return ip4Datagram(ipProtoICMP, vipICMPRouter4, xlat4VIP, 0, nil, 0, 0x77, msg)
}

// translatedError checks the decapsulated frame out is a valid ICMPv6 error
// from src to the backend and returns its message.
func translatedError(t *testing.T, out []byte, src netip.Addr) []byte {
	t.Helper()
	if got := binary.BigEndian.Uint16(out[12:14]); got != 0x86DD {
		t.Fatalf("EtherType = %#04x, want 0x86dd", got)
	}
	l3 := out[ethHeaderLen:]
	if len(l3) < 40 || l3[0]>>4 != 6 || l3[6] != ipProtoICMPv6 {
		t.Fatalf("not an ICMPv6 packet: % x", l3)
	}
	if got, want := len(l3), 40+int(binary.BigEndian.Uint16(l3[4:6])); got != want {
		t.Fatalf("packet is %d bytes, but its payload length makes it %d", got, want)
	}
	gotSrc, _ := netip.AddrFromSlice(l3[8:24])
	gotDst, _ := netip.AddrFromSlice(l3[24:40])
	if gotSrc != src || gotDst != xlat4Backend {
		t.Errorf("error is %s -> %s, want %s -> %s", gotSrc, gotDst, src, xlat4Backend)
	}
	msg := l3[40:]
	if fold(l4Sum(ipProtoICMPv6, gotSrc, gotDst, msg)) != 0xFFFF {
		t.Errorf("ICMPv6 checksum %#04x is wrong", binary.BigEndian.Uint16(msg[2:4]))
	}
	return msg
}

// assertQuoteFromBackend checks the quote in msg is the backend's own reply:
// from xlat4Backend:xlat4BackendPort to client:xlat4ClientPort, with a valid
// transport checksum and the reply's payload.
func assertQuoteFromBackend(t *testing.T, msg []byte, proto byte, client netip.Addr) ip6View {
	t.Helper()
	q := parseIP6(t, msg[8:])
	if q.src != xlat4Backend || q.sport != xlat4BackendPort {
		t.Errorf("quote source = %s:%d, want %s:%d", q.src, q.sport, xlat4Backend, xlat4BackendPort)
	}
	if q.dst != client || q.dport != xlat4ClientPort {
		t.Errorf("quote destination = %s:%d, want %s:%d", q.dst, q.dport, client, xlat4ClientPort)
	}
	if q.nexthdr != proto {
		t.Errorf("quote next header = %d, want %d", q.nexthdr, proto)
	}
	if !q.l4Valid {
		t.Errorf("quoted checksum %#04x is wrong after the translation", q.l4csum)
	}
	if !bytes.Equal(q.payload, []byte("reply data")) {
		t.Errorf("quoted payload = %q, want %q", q.payload, "reply data")
	}
	return q
}

// TestUsidIngress_VIPICMPv6ErrorReachesBackend: an ICMPv6 error about an IPv6
// VIP's flow reaches the backend addressed to it and quoting its own reply,
// with its type, code and MTU unchanged and every checksum valid.
func TestUsidIngress_VIPICMPv6ErrorReachesBackend(t *testing.T) {
	for _, tc := range []struct {
		name      string
		proto     byte
		typ, code byte
		word      uint32
	}{
		{"PacketTooBigTCP", ipProtoTCP, 2, 0, 1400},
		{"PacketTooBigUDP", ipProtoUDP, 2, 0, 1280},
		{"PortUnreachableUDP", ipProtoUDP, 1, 4, 0},
		{"TimeExceededTCP", ipProtoTCP, 3, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs, usid := vip4IngressFixture(t)
			in := vipICMP6Error(tc.typ, tc.code, tc.word, vipReply6(tc.proto))

			out := runIngressXlat4(t, objs, buildPacketWithV6Inner(usid.addr(t), in))
			msg := translatedError(t, out, vipICMPRouter6)
			if msg[0] != tc.typ || msg[1] != tc.code || binary.BigEndian.Uint32(msg[4:8]) != tc.word {
				t.Errorf("type/code/word = %d/%d/%d, want %d/%d/%d", msg[0], msg[1],
					binary.BigEndian.Uint32(msg[4:8]), tc.typ, tc.code, tc.word)
			}
			assertQuoteFromBackend(t, msg, tc.proto, vipICMPClient6)
		})
	}
}

// TestUsidIngress_VIPICMPv4ErrorReachesBackend: an ICMPv4 error about an IPv4
// VIP's flow reaches the IPv6 backend as the ICMPv6 error RFC 7915 maps it to,
// from the router's 64:ff9b:: address, quoting the backend's own reply to the
// client's 64:ff9b:: address. Fragmentation Needed becomes Packet Too Big
// with 20 bytes more MTU.
func TestUsidIngress_VIPICMPv4ErrorReachesBackend(t *testing.T) {
	for _, tc := range []struct {
		name               string
		proto              byte
		typ, code          byte
		word               uint32
		wantType, wantCode byte
		wantWord           uint32
	}{
		{"FragNeededTCP", ipProtoTCP, 3, 4, 1400, 2, 0, 1420},
		{"FragNeededUDP", ipProtoUDP, 3, 4, 1260, 2, 0, 1280},
		{"PortUnreachable", ipProtoUDP, 3, 3, 0, 1, 4, 0},
		{"HostUnreachable", ipProtoTCP, 3, 1, 0, 1, 0, 0},
		{"AdminProhibited", ipProtoTCP, 3, 13, 0, 1, 1, 0},
		{"ProtocolUnreachable", ipProtoTCP, 3, 2, 0, 4, 1, 6},
		{"TimeExceeded", ipProtoUDP, 11, 0, 0, 3, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs, usid := vip4IngressFixture(t)
			in := vipICMP4Error(tc.typ, tc.code, tc.word, vipReply4(tc.proto))

			out := runIngressXlat4(t, objs, encapsulate4(usid.addr(t), in))
			msg := translatedError(t, out, vipICMPRouter4M)
			if hl := out[ethHeaderLen+7]; hl != xlat4TTL-1 {
				t.Errorf("hop limit = %d, want %d (the TTL less one)", hl, xlat4TTL-1)
			}
			if msg[0] != tc.wantType || msg[1] != tc.wantCode || binary.BigEndian.Uint32(msg[4:8]) != tc.wantWord {
				t.Errorf("type/code/word = %d/%d/%d, want %d/%d/%d", msg[0], msg[1],
					binary.BigEndian.Uint32(msg[4:8]), tc.wantType, tc.wantCode, tc.wantWord)
			}
			q := assertQuoteFromBackend(t, msg, tc.proto, xlat4ClientMapped)
			if q.hopLimit != xlat4TTL {
				t.Errorf("quote hop limit = %d, want the quoted TTL %d", q.hopLimit, xlat4TTL)
			}
		})
	}
}

// TestUsidIngress_VIPICMPErrorLeftAlone: an ICMP error that is not about one
// of the VIP's flows, or that RFC 7915 does not translate, is delivered as it
// arrived.
func TestUsidIngress_VIPICMPErrorLeftAlone(t *testing.T) {
	otherPort := func(q []byte, ihl int) []byte {
		q = bytes.Clone(q)
		binary.BigEndian.PutUint16(q[ihl:ihl+2], 9999)
		return q
	}
	for _, tc := range []struct {
		name  string
		inner []byte
		v4    bool
	}{
		{"IPv6QuotedPortHasNoRow", vipICMP6Error(2, 0, 1400, otherPort(vipReply6(ipProtoUDP), 40)), false},
		{"IPv6EchoRequest", vipICMP6Error(128, 0, 1, []byte("ping")), false},
		{"IPv4QuotedPortHasNoRow", vipICMP4Error(3, 4, 1400, otherPort(vipReply4(ipProtoUDP), 20)), true},
		{"IPv4SourceQuench", vipICMP4Error(3, 14, 0, vipReply4(ipProtoUDP)), true},
		{"IPv4FragNeededWithoutMTU", vipICMP4Error(3, 4, 0, vipReply4(ipProtoUDP)), true},
		{"IPv4EchoRequest", vipICMP4Error(8, 0, 1, []byte("ping")), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs, usid := vip4IngressFixture(t)
			var pkt []byte
			if tc.v4 {
				pkt = encapsulate4(usid.addr(t), tc.inner)
			} else {
				pkt = buildPacketWithV6Inner(usid.addr(t), tc.inner)
			}
			out := runIngressXlat4(t, objs, pkt)
			if !bytes.Equal(out[ethHeaderLen:], tc.inner) {
				t.Errorf("packet changed:\n got % x\nwant % x", out[ethHeaderLen:], tc.inner)
			}
		})
	}
}

// TestUsidIngress_VIPICMPv4ErrorTTLExceeded: a matched ICMPv4 error whose TTL
// would reach zero is dropped and counted, as a request would be.
func TestUsidIngress_VIPICMPv4ErrorTTLExceeded(t *testing.T) {
	objs, usid := vip4IngressFixture(t)
	in := withTTL(vipICMP4Error(3, 4, 1400, vipReply4(ipProtoTCP)), 1)

	ret, _, err := objs.UsidIngress.Test(encapsulate4(usid.addr(t), in))
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Fatalf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyMetricDropReason(t, objs, DropReasonVIPTTLExceeded)
}
