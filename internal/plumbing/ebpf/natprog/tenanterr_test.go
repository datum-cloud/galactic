// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// These tests cover the errors a tenant sends about a packet the shard
// delivered to it: nat66_tenant_icmp_error and nat64_tenant_icmp_error. The
// quoted packet is the one the tenant received, from the peer's port 443 to the
// tenant's port 40000, and the shard has to send the peer an error that quotes
// it as the peer sent it, to the masquerade address and port.

// peerQuote is the UDP packet the tenant received from src, starting at its
// IPv6 header, with the destination port the tenant's socket is bound to.
func (f nat66Fixture) peerQuote(t *testing.T, src netip.Addr, dport uint16) []byte {
	t.Helper()
	return buildUDPPacket(t, f.backend, src, encappedDstPort, dport, make([]byte, 100))[ethLen:]
}

// tenantError is a tenant's ICMPv6 error to dst as it arrives encapsulated.
func (f nat66Fixture) tenantError(dst netip.Addr, typ, code uint8, word uint32, quoted []byte) []byte {
	return encapsulate(sidWithArgument(f.shardSID, 0x123), f.backendUSID,
		buildICMPv6Packet(f.backend, dst, icmpMessage(typ, code, word, quoted)))
}

// TestNat66TenantICMPError_TranslatesErrors covers every ICMPv6 error type: the
// error leaves from the masquerade address to the peer, quotes the packet as
// the peer sent it, and keeps the type, code and word.
func TestNat66TenantICMPError_TranslatesErrors(t *testing.T) {
	tests := []struct {
		name string
		typ  uint8
		code uint8
		word uint32
	}{
		{name: "packet too big", typ: icmpv6PacketTooBig, word: 1280},
		{name: "destination port closed", typ: icmpv6DestUnreach, code: 4},
		{name: "time exceeded", typ: icmpv6TimeExceeded},
		{name: "parameter problem", typ: icmpv6ParamProblem, word: 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newNAT66Fixture(t)
			shardPort := binary.BigEndian.Uint16(f.sendUDP(t)[ethLen+ip6Len:])
			quoted := f.peerQuote(t, f.peer, encappedSrcPort)

			ret, out := f.run(t, f.tenantError(f.peer, tt.typ, tt.code, tt.word, quoted))
			assertLeftFromDatapath(t, ret)

			ip6 := out[ethLen:]
			if got := addrAt(ip6, 8); got != f.shardPub {
				t.Errorf("error source = %v, want the masquerade address %v", got, f.shardPub)
			}
			if got := addrAt(ip6, 24); got != f.peer {
				t.Errorf("error destination = %v, want the peer %v", got, f.peer)
			}
			msg := ip6[ip6Len:]
			if msg[0] != tt.typ || msg[1] != tt.code || binary.BigEndian.Uint32(msg[4:8]) != tt.word {
				t.Errorf("type/code/word = %d/%d/%d, want %d/%d/%d", msg[0], msg[1],
					binary.BigEndian.Uint32(msg[4:8]), tt.typ, tt.code, tt.word)
			}
			if len(msg) != icmpLen+len(quoted) {
				t.Fatalf("message length = %d, want %d", len(msg), icmpLen+len(quoted))
			}
			gotQuote := msg[icmpLen:]
			if got := addrAt(gotQuote, 8); got != f.peer {
				t.Errorf("quoted source = %v, want the peer %v (untouched)", got, f.peer)
			}
			if got := addrAt(gotQuote, 24); got != f.shardPub {
				t.Errorf("quoted destination = %v, want the masquerade address %v", got, f.shardPub)
			}
			if got := binary.BigEndian.Uint16(gotQuote[ip6Len : ip6Len+2]); got != encappedDstPort {
				t.Errorf("quoted source port = %d, want the peer's %d (untouched)", got, encappedDstPort)
			}
			if got := binary.BigEndian.Uint16(gotQuote[ip6Len+2 : ip6Len+4]); got != shardPort {
				t.Errorf("quoted destination port = %d, want the masquerade port %d", got, shardPort)
			}
			assertICMP6Checksum(t, f.shardPub, f.peer, msg)
		})
	}
}

// TestNat66TenantICMPError_Refusals covers what is not translated: an error
// about a flow with no row, one addressed to a host other than the quoted
// packet's sender, and one quoting a packet that is not TCP or UDP. Each is
// dropped and counted as untranslatable.
func TestNat66TenantICMPError_Refusals(t *testing.T) {
	tests := []struct {
		name  string
		build func(f nat66Fixture) []byte
	}{
		{
			name: "no row for the flow",
			build: func(f nat66Fixture) []byte {
				return f.tenantError(f.peer, icmpv6PacketTooBig, 0, 1280, f.peerQuote(t, f.peer, encappedSrcPort+1))
			},
		},
		{
			name: "no row for the peer",
			build: func(f nat66Fixture) []byte {
				other := netip.MustParseAddr("2001:db8:9997::1")
				return f.tenantError(other, icmpv6PacketTooBig, 0, 1280, f.peerQuote(t, other, encappedSrcPort))
			},
		},
		{
			name: "addressed to another host",
			build: func(f nat66Fixture) []byte {
				other := netip.MustParseAddr("2001:db8:9997::1")
				return f.tenantError(other, icmpv6PacketTooBig, 0, 1280, f.peerQuote(t, f.peer, encappedSrcPort))
			},
		},
		{
			name: "another tenant's flow",
			build: func(f nat66Fixture) []byte {
				// The same quote from a tenant on another node: its rows are
				// keyed apart, so it has none.
				return encapsulate(sidWithArgument(f.shardSID, 0x123), netip.MustParseAddr("fc00:3:5::a1b2"),
					buildICMPv6Packet(f.backend, f.peer,
						icmpMessage(icmpv6PacketTooBig, 0, 1280, f.peerQuote(t, f.peer, encappedSrcPort))))
			},
		},
		{
			name: "quoting an echo reply",
			build: func(f nat66Fixture) []byte {
				quoted := ip6Packet(f.peer, f.backend, ipprotoICMPv6,
					icmpMessage(icmpv6EchoReply, 0, echoWord(fixtureEchoID), []byte("ping")))
				return f.tenantError(f.peer, icmpv6DestUnreach, 4, 0, quoted)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newNAT66Fixture(t)
			f.sendUDP(t)
			ret, _ := f.run(t, tt.build(f))
			if ret != xdpDrop {
				t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
			}
			if got := sumPerCPU(t, f.objs.DropReasons, DropReasonNatICMPUntranslatable); got != 1 {
				t.Errorf("drop_reasons[icmp_untranslatable] = %d, want 1", got)
			}
		})
	}
}

// TestNat64TenantICMPError_TranslatesPerRFC7915 covers the type and code
// mapping of RFC 7915 section 5.2 for every ICMPv6 error with an ICMPv4
// counterpart, each quoting a datagram the shard delivered. The message is
// checked whole: the headers, the mapped type, code and word, the quoted packet
// rebuilt as the IPv4 packet the peer sent, and both checksums.
func TestNat64TenantICMPError_TranslatesPerRFC7915(t *testing.T) {
	tests := []struct {
		name     string
		typ      uint8
		code     uint8
		word     uint32
		wantType uint8
		wantCode uint8
		wantWord [4]byte
	}{
		{name: "packet too big", typ: icmpv6PacketTooBig, word: 1280,
			wantType: icmpDestUnreach, wantCode: 4, wantWord: [4]byte{0, 0, 0x04, 0xEC}},
		{name: "destination port closed", typ: icmpv6DestUnreach, code: 4, wantType: icmpDestUnreach, wantCode: 3},
		{name: "no route", typ: icmpv6DestUnreach, code: 0, wantType: icmpDestUnreach, wantCode: 1},
		{name: "prohibited", typ: icmpv6DestUnreach, code: 1, wantType: icmpDestUnreach, wantCode: 10},
		{name: "time exceeded", typ: icmpv6TimeExceeded, wantType: icmpTimeExceeded},
		{name: "unrecognized next header", typ: icmpv6ParamProblem, code: 1, word: 6,
			wantType: icmpDestUnreach, wantCode: 2},
		{name: "parameter problem at hop limit", typ: icmpv6ParamProblem, word: 7,
			wantType: icmpParamProblem, wantWord: [4]byte{8, 0, 0, 0}},
		{name: "parameter problem at destination", typ: icmpv6ParamProblem, word: 30,
			wantType: icmpParamProblem, wantWord: [4]byte{16, 0, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newNAT64Fixture(t, 0)
			shardPort := binary.BigEndian.Uint16(f.sendUDP64(t, []byte("out"))[ip4Len:])
			quoted := f.peerQuote(t, f.synth, encappedSrcPort)

			ret, out := f.run(t, f.tenantError(f.synth, tt.typ, tt.code, tt.word, quoted))
			assertLeftFromDatapath(t, ret)

			wantLen := ethLen + ip4Len + icmpLen + ip4Len + 8
			if len(out) < wantLen {
				t.Fatalf("output is %d bytes, want at least %d", len(out), wantLen)
			}
			ip4 := out[ethLen:]
			if ip4[0] != 0x45 || ip4[9] != ipprotoICMP {
				t.Errorf("version/IHL = %#x, protocol = %d, want 0x45 and ICMP", ip4[0], ip4[9])
			}
			if got := binary.BigEndian.Uint16(ip4[2:4]); got != ip4Len+icmpLen+ip4Len+8 {
				t.Errorf("total length = %d, want %d", got, ip4Len+icmpLen+ip4Len+8)
			}
			if got := netip.AddrFrom4([4]byte(ip4[12:16])); got != f.shardPub4 {
				t.Errorf("source = %v, want the masquerade address %v", got, f.shardPub4)
			}
			if got := netip.AddrFrom4([4]byte(ip4[16:20])); got != f.peer4 {
				t.Errorf("destination = %v, want the peer %v", got, f.peer4)
			}
			assertIPv4HeaderChecksum(t, ip4)

			msg := ip4[ip4Len : ip4Len+icmpLen+ip4Len+8]
			if msg[0] != tt.wantType || msg[1] != tt.wantCode {
				t.Errorf("type/code = %d/%d, want %d/%d", msg[0], msg[1], tt.wantType, tt.wantCode)
			}
			if !bytes.Equal(msg[4:8], tt.wantWord[:]) {
				t.Errorf("type-specific word = %x, want %x", msg[4:8], tt.wantWord)
			}
			assertICMP4Checksum(t, msg)

			q := msg[icmpLen:]
			if q[0] != 0x45 || q[9] != ipprotoUDP {
				t.Errorf("quoted version/IHL = %#x, protocol = %d, want 0x45 and UDP", q[0], q[9])
			}
			if got := binary.BigEndian.Uint16(q[2:4]); got != ip4Len+udpLen+100 {
				t.Errorf("quoted total length = %d, want %d (the datagram as sent)", got, ip4Len+udpLen+100)
			}
			if got := netip.AddrFrom4([4]byte(q[12:16])); got != f.peer4 {
				t.Errorf("quoted source = %v, want the peer %v", got, f.peer4)
			}
			if got := netip.AddrFrom4([4]byte(q[16:20])); got != f.shardPub4 {
				t.Errorf("quoted destination = %v, want the masquerade address %v", got, f.shardPub4)
			}
			assertIPv4HeaderChecksum(t, q)
			if got := binary.BigEndian.Uint16(q[ip4Len : ip4Len+2]); got != encappedDstPort {
				t.Errorf("quoted source port = %d, want the peer's %d", got, encappedDstPort)
			}
			if got := binary.BigEndian.Uint16(q[ip4Len+2 : ip4Len+4]); got != shardPort {
				t.Errorf("quoted destination port = %d, want the masquerade port %d", got, shardPort)
			}
		})
	}
}

// TestNat64TenantICMPError_Refusals covers an error with no ICMPv4
// counterpart and one about a flow with no row.
func TestNat64TenantICMPError_Refusals(t *testing.T) {
	tests := []struct {
		name string
		typ  uint8
		code uint8
		port uint16
	}{
		{name: "no counterpart", typ: icmpv6DestUnreach, code: 5, port: encappedSrcPort},
		{name: "parameter problem for an unknown option", typ: icmpv6ParamProblem, code: 2, port: encappedSrcPort},
		{name: "no row for the flow", typ: icmpv6PacketTooBig, port: encappedSrcPort + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newNAT64Fixture(t, 0)
			f.sendUDP64(t, []byte("out"))
			ret, _ := f.run(t, f.tenantError(f.synth, tt.typ, tt.code, 1280, f.peerQuote(t, f.synth, tt.port)))
			if ret != xdpDrop {
				t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
			}
			if got := sumPerCPU(t, f.objs.DropReasons, DropReasonNatICMPUntranslatable); got != 1 {
				t.Errorf("drop_reasons[icmp_untranslatable] = %d, want 1", got)
			}
		})
	}
}

// TestLocalPair_TenantErrorLeavesFromThePublicAddress covers an error a tenant
// on the shard's own node sends into its pair: it is translated like any other
// outbound packet and leaves the uplink from the masquerade address, quoting
// the packet as the peer sent it.
func TestLocalPair_TenantErrorLeavesFromThePublicAddress(t *testing.T) {
	n := newLocalNet(t)
	p := n.addPair(t, "pa", tenantSID(0x123))

	port := n.forward6(t, p, buildUDPPacket(t, localDest6, localGuest, localGuestPort, localDestPort,
		[]byte("out")), ipprotoUDP)
	quoted := buildUDPPacket(t, localGuest, localDest6, localDestPort, localGuestPort, make([]byte, 100))[ethLen:]
	frame := buildICMPv6Packet(localGuest, localDest6, icmpMessage(icmpv6PacketTooBig, 0, 1280, quoted))

	ret, out := n.run(t, frame, p.nat.Attrs().Index)
	if ret != xdpRedirect {
		t.Fatalf("verdict = %d, want XDP_REDIRECT to the uplink", ret)
	}
	if !bytes.Equal(out[0:6], localGwMAC) || !bytes.Equal(out[6:12], n.up0.Attrs().HardwareAddr) {
		t.Errorf("framed %x -> %x, want the uplink to its gateway", out[6:12], out[0:6])
	}
	if got := addrAt(out, ip6SrcOff); got != localPub6 {
		t.Errorf("error source = %s, want the masquerade address %s", got, localPub6)
	}
	if got := addrAt(out, ip6DstOff); got != localDest6 {
		t.Errorf("error destination = %s, want the peer %s", got, localDest6)
	}
	msg := out[l4Off6 : l4Off6+icmpLen+len(quoted)]
	if got := addrAt(msg[icmpLen:], 24); got != localPub6 {
		t.Errorf("quoted destination = %s, want the masquerade address %s", got, localPub6)
	}
	if got := binary.BigEndian.Uint16(msg[icmpLen+ip6Len+2:]); got != port {
		t.Errorf("quoted destination port = %d, want the masquerade port %d", got, port)
	}
	assertICMP6Checksum(t, localPub6, localDest6, msg)
}

// TestTenantICMPError_HopLimitAndTruncation covers an error that arrives with
// its hop limit spent, which is dropped like any tenant packet, and one whose
// quote is cut before the ports it is matched on.
func TestTenantICMPError_HopLimitAndTruncation(t *testing.T) {
	tests := []struct {
		name   string
		nat64  bool
		build  func(f nat64Fixture, dst netip.Addr) []byte
		reason uint32
	}{
		{
			name: "nat66 hop limit spent", reason: DropReasonNatHopLimitExceeded,
			build: func(f nat64Fixture, dst netip.Addr) []byte {
				return setInnerHopLimit(f.tenantError(dst, icmpv6PacketTooBig, 0, 1280,
					f.peerQuote(t, dst, encappedSrcPort)), 1)
			},
		},
		{
			name: "nat64 hop limit spent", nat64: true, reason: DropReasonNatHopLimitExceeded,
			build: func(f nat64Fixture, dst netip.Addr) []byte {
				return setInnerHopLimit(f.tenantError(dst, icmpv6PacketTooBig, 0, 1280,
					f.peerQuote(t, dst, encappedSrcPort)), 1)
			},
		},
		{
			name: "nat66 quote cut before the ports", reason: DropReasonNat66ICMPMalformed,
			build: func(f nat64Fixture, dst netip.Addr) []byte {
				return f.tenantError(dst, icmpv6PacketTooBig, 0, 1280, f.peerQuote(t, dst, encappedSrcPort)[:ip6Len+2])
			},
		},
		{
			name: "nat64 quote cut before the ports", nat64: true, reason: DropReasonNat64ICMPMalformed,
			build: func(f nat64Fixture, dst netip.Addr) []byte {
				return f.tenantError(dst, icmpv6PacketTooBig, 0, 1280, f.peerQuote(t, dst, encappedSrcPort)[:ip6Len+4])
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newNAT64Fixture(t, 0)
			dst := f.peer
			if tt.nat64 {
				dst = f.synth
				f.sendUDP64(t, []byte("out"))
			} else {
				f.sendUDP(t)
			}
			ret, _ := f.run(t, tt.build(f, dst))
			if ret != xdpDrop {
				t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
			}
			if got := sumPerCPU(t, f.objs.DropReasons, tt.reason); got != 1 {
				t.Errorf("drop reason %d = %d, want 1", tt.reason, got)
			}
		})
	}
}
