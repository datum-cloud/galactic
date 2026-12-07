// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// Synthetic gVPC addresses of peers A and B in a Translated link's /96,
// and an address in it that no peer holds.
var (
	mappedA   = netip.MustParseAddr("2001:db8:120:ff::1")
	mappedB   = netip.MustParseAddr("2001:db8:120:ff::2")
	unmapped  = netip.MustParseAddr("2001:db8:120:ff::99")
	mappingsA = []Mapping{{Tailnet: peerA, Mapped: mappedA}, {Tailnet: peerB, Mapped: mappedB}}
)

// newTranslatedTUN returns a TUN whose table is a Translated external
// tailnet's: peers A and B mapped to mappedA and mappedB, the advertised
// prefix, primary, forwarding until the lease deadline.
func newTranslatedTUN(t *testing.T) (*TUN, *fakeDevice) {
	t.Helper()
	clk := &fakeClock{}
	table := NewTable(clk.read, time.Minute)
	dev := newFakeDevice()
	tn := NewTUN(dev, "test", 0, table)
	t.Cleanup(func() { _ = tn.Close() })
	tn.readOut = reader(tn)
	table.SetExternal(External{Peers: []netip.Addr{peerA, peerB}, Advertised: []netip.Prefix{advertised},
		Primary: true, Translated: true, Mappings: mappingsA})
	table.ForwardUntil(time.Minute)
	return tn, dev
}

// toVPC passes pkt from the engine to the packet device and returns what
// the device got, or nil when it was dropped.
func toVPC(t *testing.T, tn *TUN, dev *fakeDevice, pkt []byte) []byte {
	t.Helper()
	buf := append(make([]byte, 16), pkt...)
	if n, err := tn.Write([][]byte{buf}, 16); err != nil || n != 1 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	select {
	case got := <-dev.out:
		return got
	default:
		return nil
	}
}

// toTailnet queues pkt on the packet device and returns what the engine
// read, or nil when it was dropped.
func toTailnet(t *testing.T, tn *TUN, dev *fakeDevice, pkt []byte) []byte {
	t.Helper()
	dev.in <- pkt
	select {
	case got := <-tn.readOut:
		return got
	case <-time.After(200 * time.Millisecond):
		return nil
	}
}

// sum16 adds b to sum as 16-bit words, padding an odd tail with zero.
func sum16(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

// l4Checksum computes, from scratch, the checksum of the transport segment
// l4 between src and dst over the IPv6 pseudo-header. Over a segment that
// holds a valid checksum, it returns zero.
func l4Checksum(src, dst netip.Addr, proto byte, l4 []byte) uint16 {
	s, d := src.As16(), dst.As16()
	var ph [8]byte
	binary.BigEndian.PutUint32(ph[:4], uint32(len(l4)))
	ph[7] = proto
	sum := sum16(sum16(sum16(sum16(0, s[:]), d[:]), ph[:]), l4)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// checksumOffset is where proto keeps its checksum in its header.
func testChecksumOffset(proto byte) int {
	switch proto {
	case protoTCP:
		return 16
	case protoUDP:
		return 6
	default:
		return 2
	}
}

// segment returns a transport segment of proto with payload, holding its
// valid checksum between src and dst.
func segment(src, dst netip.Addr, proto byte, payload []byte) []byte {
	var hdr []byte
	switch proto {
	case protoTCP:
		hdr = make([]byte, 20)
		binary.BigEndian.PutUint16(hdr[0:2], 40000)
		binary.BigEndian.PutUint16(hdr[2:4], 443)
		binary.BigEndian.PutUint32(hdr[4:8], 1)
		hdr[12] = 5 << 4
		hdr[13] = 0x02
		binary.BigEndian.PutUint16(hdr[14:16], 65535)
	case protoUDP:
		hdr = make([]byte, 8)
		binary.BigEndian.PutUint16(hdr[0:2], 40000)
		binary.BigEndian.PutUint16(hdr[2:4], 53)
		binary.BigEndian.PutUint16(hdr[4:6], uint16(8+len(payload)))
	case protoICMPv6:
		// An echo request.
		hdr = []byte{128, 0, 0, 0, 0x12, 0x34, 0, 1}
	}
	l4 := make([]byte, 0, len(hdr)+len(payload))
	l4 = append(append(l4, hdr...), payload...)
	binary.BigEndian.PutUint16(l4[testChecksumOffset(proto):], l4Checksum(src, dst, proto, l4))
	return l4
}

// ipv6 returns an IPv6 packet from src to dst carrying next then rest.
func ipv6(src, dst netip.Addr, next byte, rest []byte) []byte {
	p := make([]byte, ipv6HeaderLen, ipv6HeaderLen+len(rest))
	p[0] = 6 << 4
	binary.BigEndian.PutUint16(p[4:6], uint16(len(rest)))
	p[6] = next
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[srcOffset:], s[:])
	copy(p[dstOffset:], d[:])
	return append(p, rest...)
}

// icmpError returns an ICMPv6 port unreachable from src to dst quoting
// quoted, with its valid checksum.
func icmpError(src, dst netip.Addr, quoted []byte) []byte {
	msg := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quoted...)
	binary.BigEndian.PutUint16(msg[2:], l4Checksum(src, dst, protoICMPv6, msg))
	return ipv6(src, dst, protoICMPv6, msg)
}

// addrs returns an IPv6 packet's source and destination.
func addrs(p []byte) (netip.Addr, netip.Addr) {
	return netip.AddrFrom16([16]byte(p[srcOffset:])), netip.AddrFrom16([16]byte(p[dstOffset:]))
}

// checkValid fails unless the packet p, with no extension headers, holds a
// valid checksum for its addresses.
func checkValid(t *testing.T, what string, p []byte) {
	t.Helper()
	src, dst := addrs(p)
	if c := l4Checksum(src, dst, p[6], p[ipv6HeaderLen:]); c != 0 {
		t.Errorf("%s: checksum does not verify (residue %#04x)", what, c)
	}
}

// TestTranslatedRewritesBothWays: a peer's TCP, UDP and ICMPv6 packets
// reach the gVPC from the peer's mapped address, and the replies to it
// reach the engine addressed to the peer's tailnet address, each with a
// checksum that verifies from scratch. The gVPC address is not rewritten.
func TestTranslatedRewritesBothWays(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	for _, tc := range []struct {
		name  string
		proto byte
	}{{"TCP", protoTCP}, {"UDP", protoUDP}, {"ICMPv6", protoICMPv6}} {
		payload := []byte("hello, gVPC!")
		out := toVPC(t, tn, dev, ipv6(peerA, gvpcAddr, tc.proto, segment(peerA, gvpcAddr, tc.proto, payload)))
		if out == nil {
			t.Fatalf("%s: the peer's packet was dropped", tc.name)
		}
		if src, dst := addrs(out); src != mappedA || dst != gvpcAddr {
			t.Errorf("%s: the gVPC got %s -> %s, want %s -> %s", tc.name, src, dst, mappedA, gvpcAddr)
		}
		checkValid(t, tc.name+" to the gVPC", out)

		in := toTailnet(t, tn, dev, ipv6(gvpcAddr, mappedA, tc.proto, segment(gvpcAddr, mappedA, tc.proto, payload)))
		if in == nil {
			t.Fatalf("%s: the reply to the peer was dropped", tc.name)
		}
		if src, dst := addrs(in); src != gvpcAddr || dst != peerA {
			t.Errorf("%s: the engine got %s -> %s, want %s -> %s", tc.name, src, dst, gvpcAddr, peerA)
		}
		checkValid(t, tc.name+" to the tailnet", in)
	}
	if n := tn.DroppedTotal(directionToVPC) + tn.DroppedTotal(directionToDevices); n != 0 {
		t.Errorf("%d packets dropped, want 0", n)
	}
}

// TestTranslatedICMPv6ErrorToPeer: an ICMPv6 error the gVPC sends about a
// peer's packet reaches the peer with the quoted packet's source restored
// to the peer's tailnet address, and the error's and the quoted UDP
// checksums both verify.
func TestTranslatedICMPv6ErrorToPeer(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	// The peer's packet as the gVPC saw it: from its mapped address.
	quoted := ipv6(mappedA, gvpcAddr, protoUDP, segment(mappedA, gvpcAddr, protoUDP, []byte("probe")))
	in := toTailnet(t, tn, dev, icmpError(gvpcAddr, mappedA, quoted))
	if in == nil {
		t.Fatal("the ICMPv6 error to the peer was dropped")
	}
	if _, dst := addrs(in); dst != peerA {
		t.Errorf("error destination = %s, want %s", dst, peerA)
	}
	checkValid(t, "ICMPv6 error", in)
	q := in[ipv6HeaderLen+icmpv6HeaderLen:]
	if src, dst := addrs(q); src != peerA || dst != gvpcAddr {
		t.Errorf("quoted packet %s -> %s, want %s -> %s", src, dst, peerA, gvpcAddr)
	}
	checkValid(t, "quoted UDP", q)
}

// TestTranslatedICMPv6ErrorFromPeer: an ICMPv6 error a peer sends about a
// gVPC packet reaches the gVPC from the peer's mapped address, with the
// quoted packet's destination mapped too, and both checksums verify.
func TestTranslatedICMPv6ErrorFromPeer(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	// The gVPC's packet as the peer got it: to its tailnet address.
	quoted := ipv6(gvpcAddr, peerA, protoTCP, segment(gvpcAddr, peerA, protoTCP, nil))
	out := toVPC(t, tn, dev, icmpError(peerA, gvpcAddr, quoted))
	if out == nil {
		t.Fatal("the peer's ICMPv6 error was dropped")
	}
	if src, _ := addrs(out); src != mappedA {
		t.Errorf("error source = %s, want %s", src, mappedA)
	}
	checkValid(t, "ICMPv6 error", out)
	q := out[ipv6HeaderLen+icmpv6HeaderLen:]
	if src, dst := addrs(q); src != gvpcAddr || dst != mappedA {
		t.Errorf("quoted packet %s -> %s, want %s -> %s", src, dst, gvpcAddr, mappedA)
	}
	checkValid(t, "quoted TCP", q)
}

// TestTranslatedTruncatedQuote: a quote cut inside its transport header
// gets its address rewritten and the error's checksum still verifies.
func TestTranslatedTruncatedQuote(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	quoted := ipv6(mappedA, gvpcAddr, protoTCP, segment(mappedA, gvpcAddr, protoTCP, nil))[:ipv6HeaderLen+8]
	in := toTailnet(t, tn, dev, icmpError(gvpcAddr, mappedA, quoted))
	if in == nil {
		t.Fatal("the ICMPv6 error was dropped")
	}
	checkValid(t, "ICMPv6 error", in)
	if src, _ := addrs(in[ipv6HeaderLen+icmpv6HeaderLen:]); src != peerA {
		t.Errorf("quoted source = %s, want %s", src, peerA)
	}
}

// TestTranslatedFragments: the first fragment's UDP checksum, which covers
// the whole datagram, verifies once the datagram is reassembled with the
// mapped source; a later fragment, with no UDP header, has only its address
// rewritten.
func TestTranslatedFragments(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	payload := make([]byte, 64)
	for i := range payload {
		payload[i] = byte(i)
	}
	udp := segment(peerA, gvpcAddr, protoUDP, payload)
	frag := func(offset int, more bool, data []byte) []byte {
		h := make([]byte, 8, 8+len(data))
		h[0], h[7] = protoUDP, 7
		v := uint16(offset/8) << 3
		if more {
			v |= 1
		}
		binary.BigEndian.PutUint16(h[2:4], v)
		return ipv6(peerA, gvpcAddr, protoFragment, append(h, data...))
	}
	first := toVPC(t, tn, dev, frag(0, true, udp[:32]))
	second := toVPC(t, tn, dev, frag(32, false, udp[32:]))
	if first == nil || second == nil {
		t.Fatal("a fragment was dropped")
	}
	for i, f := range [][]byte{first, second} {
		if src, _ := addrs(f); src != mappedA {
			t.Errorf("fragment %d source = %s, want %s", i, src, mappedA)
		}
	}
	if got := second[ipv6HeaderLen+8:]; string(got) != string(udp[32:]) {
		t.Error("the later fragment's data changed")
	}
	reassembled := append(append([]byte(nil), first[ipv6HeaderLen+8:]...), second[ipv6HeaderLen+8:]...)
	if c := l4Checksum(mappedA, gvpcAddr, protoUDP, reassembled); c != 0 {
		t.Errorf("reassembled UDP checksum does not verify (residue %#04x)", c)
	}
}

// TestTranslatedMalformedDropped: a first fragment cut inside its TCP
// header, before the checksum, and a packet whose extension header runs
// past its end are dropped as malformed rather than passed with a checksum
// that cannot verify.
func TestTranslatedMalformedDropped(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	tcp := segment(peerA, gvpcAddr, protoTCP, nil)
	short := ipv6(peerA, gvpcAddr, protoFragment, append([]byte{protoTCP, 0, 0, 1, 0, 0, 0, 9}, tcp[:12]...))
	runover := ipv6(peerA, gvpcAddr, protoDestOpts, []byte{protoUDP, 4, 0, 0, 0, 0, 0, 0})
	for name, pkt := range map[string][]byte{"short first fragment": short, "extension header past the end": runover} {
		before := tn.Dropped(directionToVPC, dropMalformed)
		if toVPC(t, tn, dev, pkt) != nil {
			t.Errorf("%s: forwarded", name)
		}
		if tn.Dropped(directionToVPC, dropMalformed) != before+1 {
			t.Errorf("%s: not counted as %s", name, dropMalformed)
		}
	}
}

// authHeader returns an IPv6 Authentication Header with a 12-byte ICV,
// followed by a transport header next.
func authHeader(next byte) []byte {
	h := make([]byte, 24)
	h[0], h[1] = next, 24/4-2
	return h
}

// TestTranslatedAuthHeaderDropped: a packet with an Authentication Header
// is dropped both ways, also behind a first fragment header. Its
// integrity check covers the addresses, so a rewritten packet would fail
// it at the receiver.
func TestTranslatedAuthHeaderDropped(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	tcp := func(src, dst netip.Addr) []byte { return segment(src, dst, protoTCP, nil) }
	ah := func(src, dst netip.Addr) []byte {
		return ipv6(src, dst, protoAH, append(authHeader(protoTCP), tcp(src, dst)...))
	}
	fragmented := ipv6(peerA, gvpcAddr, protoFragment,
		append([]byte{protoAH, 0, 0, 1, 0, 0, 0, 9}, append(authHeader(protoTCP), tcp(peerA, gvpcAddr)...)...))
	for _, tc := range []struct {
		name string
		pkt  []byte
		vpc  bool
	}{
		{"toward the gVPC", ah(peerA, gvpcAddr), true},
		{"first fragment toward the gVPC", fragmented, true},
		{"toward the tailnet", ah(gvpcAddr, mappedA), false},
	} {
		dir := directionToDevices
		if tc.vpc {
			dir = directionToVPC
		}
		before := tn.Dropped(dir, dropUnsupportedHeader)
		var got []byte
		if tc.vpc {
			got = toVPC(t, tn, dev, tc.pkt)
		} else {
			got = toTailnet(t, tn, dev, tc.pkt)
		}
		if got != nil {
			t.Errorf("%s: forwarded", tc.name)
		}
		if tn.Dropped(dir, dropUnsupportedHeader) != before+1 {
			t.Errorf("%s: not counted as %s", tc.name, dropUnsupportedHeader)
		}
	}
}

// TestTranslatedDrops: a peer without a mapping, a mapped address no peer
// holds, and a peer's tailnet address used from the gVPC are all dropped
// as unknown peers, and a peer that leaves the netmap stops at once both
// ways.
func TestTranslatedDrops(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	table := tn.Table()
	table.SetExternal(External{Peers: []netip.Addr{peerA, peerB, notPeer}, Advertised: []netip.Prefix{advertised},
		Primary: true, Translated: true, Mappings: mappingsA})
	for _, tc := range []struct {
		name string
		pkt  []byte
		vpc  bool
	}{
		{"from a peer with no mapping", packet(notPeer, gvpcAddr), true},
		{"to an address no peer holds", packet(gvpcAddr, unmapped), false},
		{"to a peer's tailnet address", packet(gvpcAddr, peerA), false},
	} {
		dir := directionToDevices
		if tc.vpc {
			dir = directionToVPC
		}
		before := tn.Dropped(dir, dropUnknownPeer)
		var got []byte
		if tc.vpc {
			got = toVPC(t, tn, dev, tc.pkt)
		} else {
			got = toTailnet(t, tn, dev, tc.pkt)
		}
		if got != nil {
			t.Errorf("%s: forwarded", tc.name)
		}
		if tn.Dropped(dir, dropUnknownPeer) != before+1 {
			t.Errorf("%s: not counted as %s", tc.name, dropUnknownPeer)
		}
	}

	// Peer A leaves the netmap; its mapping is still listed.
	table.SetExternal(External{Peers: []netip.Addr{peerB}, Advertised: []netip.Prefix{advertised},
		Primary: true, Translated: true, Mappings: mappingsA})
	if toVPC(t, tn, dev, packet(peerA, gvpcAddr)) != nil {
		t.Error("a peer that left the netmap still reaches the gVPC")
	}
	if toTailnet(t, tn, dev, packet(gvpcAddr, mappedA)) != nil {
		t.Error("the gVPC still reaches a peer that left the netmap")
	}
	if toVPC(t, tn, dev, packet(peerB, gvpcAddr)) == nil {
		t.Error("the peer still in the netmap was dropped")
	}
}

// TestTranslatedNewTailnetAddress: a peer the tailnet gives a new address
// keeps its mapped address, and its old tailnet address no longer
// forwards.
func TestTranslatedNewTailnetAddress(t *testing.T) {
	tn, dev := newTranslatedTUN(t)
	moved := netip.MustParseAddr("fd7a:115c:a1e0::aa")
	tn.Table().SetExternal(External{Peers: []netip.Addr{moved}, Advertised: []netip.Prefix{advertised},
		Primary: true, Translated: true, Mappings: []Mapping{{Tailnet: moved, Mapped: mappedA}}})
	out := toVPC(t, tn, dev, packet(moved, gvpcAddr))
	if out == nil {
		t.Fatal("the peer's packet from its new address was dropped")
	}
	if src, _ := addrs(out); src != mappedA {
		t.Errorf("source = %s, want %s", src, mappedA)
	}
	in := toTailnet(t, tn, dev, packet(gvpcAddr, mappedA))
	if in == nil {
		t.Fatal("the reply was dropped")
	}
	if _, dst := addrs(in); dst != moved {
		t.Errorf("destination = %s, want %s", dst, moved)
	}
	if toVPC(t, tn, dev, packet(peerA, gvpcAddr)) != nil {
		t.Error("the peer's old tailnet address still forwards")
	}
}

// TestTranslationsOneToOne: mappings that share a tailnet or a gVPC
// address are dropped, so no address rewrites to two others.
func TestTranslationsOneToOne(t *testing.T) {
	peers := map[netip.Addr]struct{}{peerA: {}, peerB: {}, notPeer: {}}
	toMapped, toTailnet := translations([]Mapping{
		{Tailnet: peerA, Mapped: mappedA},
		{Tailnet: peerA, Mapped: mappedA}, // an exact repeat is kept once
		{Tailnet: peerB, Mapped: unmapped},
		{Tailnet: notPeer, Mapped: unmapped}, // shares a gVPC address with peer B
	}, peers)
	if len(toMapped) != 1 || toMapped[peerA] != mappedA || toTailnet[mappedA] != peerA || len(toTailnet) != 1 {
		t.Errorf("translations = %v, %v; want only peer A", toMapped, toTailnet)
	}
}

// TestRoutedTableUnchanged: a Routed table never rewrites, even when it is
// given mappings.
func TestRoutedTableUnchanged(t *testing.T) {
	tn, dev, _ := newExternalTUN(t)
	tn.Table().SetExternal(External{Peers: []netip.Addr{peerA}, Advertised: []netip.Prefix{advertised},
		Primary: true, Mappings: mappingsA})
	if !write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Error("a Routed peer's packet was dropped")
	}
}
