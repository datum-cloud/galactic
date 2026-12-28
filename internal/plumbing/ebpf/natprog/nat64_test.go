// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

const ip4Len = 20

// nat64Prefix is the /96 every fixture here synthesizes into. Any documented
// NSP would do; what matters is that it is not 64:ff9b::/96, so a test passing
// against a hardcoded well-known prefix would fail.
var nat64Prefix = netip.MustParseAddr("2001:db8:64::")

// v4ToWire converts an IPv4 address to the uint32 shard_config.shard_pub_addr4
// holds. The datapath copies that word onto the wire verbatim, so its native
// byte order has to already be the on-wire byte order -- reading it as
// BigEndian.Uint32 would put the address on the wire backwards on any
// little-endian host.
func v4ToWire(addr netip.Addr) uint32 {
	a := addr.As4()
	return binary.NativeEndian.Uint32(a[:])
}

// synthesize builds the IPv6 address DNS64 would hand a tenant for an
// IPv4-only destination: the shared /96 with the IPv4 address in its last four
// bytes (RFC 6052).
func synthesize(prefix, v4 netip.Addr) netip.Addr {
	out := prefix.As16()
	a := v4.As4()
	copy(out[12:], a[:])
	return netip.AddrFrom16(out)
}

// udp4Checksum is an independent reference implementation of the IPv4 UDP
// checksum, used only to build and verify fixtures -- never to exercise
// anything in nat.c. It is deliberately a separate implementation from the
// datapath's incremental diff, which is the whole point: a translation that
// merely agrees with itself proves nothing.
func udp4Checksum(src, dst [4]byte, udpHeaderAndPayload []byte) uint16 {
	var sum uint32
	add16 := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add16(src[:])
	add16(dst[:])
	sum += uint32(ipprotoUDP)
	sum += uint32(len(udpHeaderAndPayload))
	add16(udpHeaderAndPayload)
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildIPv4UDPPacket constructs an Ethernet+IPv4+UDP frame with a correct IPv4
// header checksum and a correct UDP checksum -- the shape a reply from the
// IPv4 internet arrives in.
//
//nolint:unparam // every fixture so far replies from the tenant's destination port
func buildIPv4UDPPacket(t *testing.T, dst, src netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()

	udp := make([]byte, udpLen+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], udp4Checksum(src.As4(), dst.As4(), udp))

	ip := make([]byte, ip4Len)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ip4Len+len(udp)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF
	ip[8] = 64
	ip[9] = ipprotoUDP
	srcBytes := src.As4()
	dstBytes := dst.As4()
	copy(ip[12:16], srcBytes[:])
	copy(ip[16:20], dstBytes[:])
	binary.BigEndian.PutUint16(ip[10:12], ipv4HeaderChecksum(ip))

	pkt := make([]byte, 0, ethLen+ip4Len+len(udp))
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x08, 0x00)
	pkt = append(pkt, ip...)
	pkt = append(pkt, udp...)
	return pkt
}

// nat64ShardConfig is the dual-family shard every test in this file runs
// against: it serves NAT66 exactly as before and NAT64 in addition, which is
// the configuration the generalization exists to make possible.
func nat64ShardConfig(shardSID, shardPub netip.Addr, shardPub4 netip.Addr) NatShardConfig {
	return NatShardConfig{
		ShardSid:      shardSID.As16(),
		ShardPubAddr6: shardPub.As16(),
		Nat64Prefix:   nat64Prefix.As16(),
		ShardPubAddr4: v4ToWire(shardPub4),
		ServesV6:      1,
		ServesV4:      1,
	}
}

// sidWithArgument places a tenant's VRFID in the Argument field (bits 69-80) of
// a shard SID, the way a tenant VRF's egress route encapsulates toward it.
func sidWithArgument(shardSID netip.Addr, vrfID uint16) netip.Addr {
	sid := shardSID.As16()
	sid[8] = (sid[8] & 0xF0) | uint8(vrfID>>8&0x0F)
	sid[9] = uint8(vrfID & 0xFF)
	return netip.AddrFrom16(sid)
}

// TestNat64Forward_TranslatesIPv6ToIPv4 covers nat64_forward: a tenant's
// SRv6-encapsulated packet to a synthesized NAT64 address must come out as a
// well-formed IPv4 packet sourced from the shard's own IPv4 address, with both
// checksums verifying against independent full recomputes rather than against
// the datapath's own arithmetic.
func TestNat64Forward_TranslatesIPv6ToIPv4(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")
	if err := objs.ShardConfigTable.Put(uint32(0), nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	backendAddr := netip.MustParseAddr("fd20:60::5")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	peer4 := netip.MustParseAddr("1.1.1.1")
	destAddr := synthesize(nat64Prefix, peer4)

	payload := []byte("nat64 egress payload")
	pkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123), backendUSID,
		backendAddr, destAddr, payload)

	before := trafficSnapshot(t, objs)
	ret, out, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	assertLeftFromDatapath(t, ret)
	assertTranslatedDelta(t, objs, before, TrafficFamilyNAT64, TrafficDirectionOutbound, ret, out)

	if got := binary.BigEndian.Uint16(out[12:14]); got != 0x0800 {
		t.Fatalf("ethertype = %#04x, want 0x0800 -- an IPv4 packet behind an IPv6 EtherType is "+
			"discarded by whatever receives it", got)
	}
	if len(out) != ethLen+ip4Len+udpLen+len(payload) {
		t.Fatalf("translated length = %d, want %d (IPv6's 40-byte header replaced by IPv4's 20)",
			len(out), ethLen+ip4Len+udpLen+len(payload))
	}

	ip := out[ethLen : ethLen+ip4Len]
	if ip[0] != 0x45 {
		t.Errorf("version/IHL = %#02x, want 0x45", ip[0])
	}
	if got, want := binary.BigEndian.Uint16(ip[2:4]), uint16(ip4Len+udpLen+len(payload)); got != want {
		t.Errorf("tot_len = %d, want %d", got, want)
	}
	// A 48-byte packet is far under 1260: DF clear so a small link can split it,
	// and an identification so the receiver can put the pieces back (RFC 7915
	// section 5.1).
	if got := binary.BigEndian.Uint16(ip[6:8]); got != 0 {
		t.Errorf("frag_off = %#04x, want 0 (DF clear, offset zero)", got)
	}
	if got := binary.BigEndian.Uint16(ip[4:6]); got == 0 {
		t.Errorf("identification = 0, want a generated non-zero value")
	}
	// Decremented, not copied: this leg transmits from the driver rather than
	// through the kernel's forwarding path, so the hop decrement every router
	// owes is its own (RFC 7915 section 5.1).
	if ip[8] != fixtureHopLimit-1 {
		t.Errorf("TTL = %d, want %d -- the inner hop limit decremented exactly once",
			ip[8], fixtureHopLimit-1)
	}
	if ip[9] != ipprotoUDP {
		t.Errorf("protocol = %d, want %d", ip[9], ipprotoUDP)
	}
	var gotSrc4, gotDst4 [4]byte
	copy(gotSrc4[:], ip[12:16])
	copy(gotDst4[:], ip[16:20])
	if gotSrc4 != shardPub4.As4() {
		t.Errorf("IPv4 source = %v, want %v (the shard's own masquerade address)",
			netip.AddrFrom4(gotSrc4), shardPub4)
	}
	if gotDst4 != peer4.As4() {
		t.Errorf("IPv4 destination = %v, want %v (the address embedded in the synthesized /96)",
			netip.AddrFrom4(gotDst4), peer4)
	}

	hdrForCsum := append([]byte{}, ip...)
	hdrForCsum[10], hdrForCsum[11] = 0, 0
	if got, want := binary.BigEndian.Uint16(ip[10:12]), ipv4HeaderChecksum(hdrForCsum); got != want {
		t.Errorf("IPv4 header checksum = %#04x, want %#04x (independent full recompute) -- IPv6 carries "+
			"no header checksum, so this one is computed outright rather than adjusted", got, want)
	}

	udpOffset := ethLen + ip4Len
	gotSrcPort := binary.BigEndian.Uint16(out[udpOffset : udpOffset+2])
	gotDstPort := binary.BigEndian.Uint16(out[udpOffset+2 : udpOffset+4])
	if gotDstPort != encappedDstPort {
		t.Errorf("destination port changed unexpectedly: got %d, want %d", gotDstPort, encappedDstPort)
	}
	if gotSrcPort < 32768 || gotSrcPort >= 32768+28000 {
		t.Errorf("allocated masquerade port %d outside the configured PAT range", gotSrcPort)
	}

	gotUDP := out[udpOffset:]
	zeroCsum := append([]byte{}, gotUDP...)
	zeroCsum[6], zeroCsum[7] = 0, 0
	wantCsum := udp4Checksum(shardPub4.As4(), peer4.As4(), zeroCsum)
	if got := binary.BigEndian.Uint16(gotUDP[6:8]); got != wantCsum {
		t.Errorf("UDP checksum after translation = %#04x, want %#04x -- the pseudo-header changed "+
			"address family here, not just address value", got, wantCsum)
	}
}

// TestNat64Forward_CopiesInnerTrafficClassToTOS pins RFC 7915 section 5.1 on
// the forward leg: the IPv4 TOS byte is the tenant's inner IPv6 Traffic Class,
// DSCP and ECN bits both, and never the outer header's. The outer header here
// carries CS1 so that reading the wrong header fails every case but one.
func TestNat64Forward_CopiesInnerTrafficClassToTOS(t *testing.T) {
	requireRoot(t)

	const outerTC = 0x20 // CS1
	cases := []struct {
		name string
		tc   uint8
	}{
		{name: "default", tc: 0x00},
		{name: "AF11", tc: 0x28},
		{name: "EF", tc: 0xB8},
		{name: "CS6", tc: 0xC0},
		{name: "AF11 with ECN capable", tc: 0x2A},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			objs := loadObjects(t)

			shardSID := netip.MustParseAddr("fc00:1:2::1")
			shardPub := netip.MustParseAddr("2001:db8:9999::1")
			shardPub4 := netip.MustParseAddr("192.0.2.10")
			if err := objs.ShardConfigTable.Put(uint32(0), nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
				t.Fatalf("populate shard_config_table: %v", err)
			}

			pkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123),
				netip.MustParseAddr("fc00:3:4::a1b2"), netip.MustParseAddr("fd20:60::5"),
				synthesize(nat64Prefix, netip.MustParseAddr("1.1.1.1")), []byte("tos"))
			setTrafficClass(pkt, ethLen, outerTC)
			setTrafficClass(pkt, ethLen+ip6Len, tc.tc)

			ret, out, err := objs.NatIngress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			assertLeftFromDatapath(t, ret)
			if len(out) < ethLen+ip4Len || binary.BigEndian.Uint16(out[12:14]) != 0x0800 {
				t.Fatalf("output is not an IPv4 frame: % x", out)
			}

			ip := out[ethLen : ethLen+ip4Len]
			if ip[1] != tc.tc {
				t.Errorf("TOS = %#02x, want %#02x (the inner Traffic Class; the outer carried %#02x)",
					ip[1], tc.tc, outerTC)
			}
			hdr := append([]byte{}, ip...)
			hdr[10], hdr[11] = 0, 0
			if got, want := binary.BigEndian.Uint16(ip[10:12]), ipv4HeaderChecksum(hdr); got != want {
				t.Errorf("IPv4 header checksum = %#04x, want %#04x -- it must cover the TOS written", got, want)
			}
		})
	}
}

// TestNat64Return_TranslatesIPv4BackAndReencapsulates covers nat64_return: an
// IPv4 reply must become the IPv6 packet the tenant is expecting -- sourced
// from the synthesized address it originally sent to, not from anything
// IPv4-shaped -- and then be re-encapsulated toward the tenant's worker node.
func TestNat64Return_TranslatesIPv4BackAndReencapsulates(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")
	if err := objs.ShardConfigTable.Put(uint32(0), nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	backendAddr := netip.MustParseAddr("fd20:60::5")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	peer4 := netip.MustParseAddr("1.1.1.1")
	destAddr := synthesize(nat64Prefix, peer4)

	// Forward first, to populate both connection rows and learn the port.
	fwdPkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123), backendUSID,
		backendAddr, destAddr, []byte("out"))
	_, fwdOut, err := objs.NatIngress.Test(fwdPkt)
	if err != nil {
		t.Fatalf("forward program test-run: %v", err)
	}
	masqPort := binary.BigEndian.Uint16(fwdOut[ethLen+ip4Len : ethLen+ip4Len+2])

	replyPkt := buildIPv4UDPPacket(t, shardPub4, peer4, encappedDstPort, masqPort, []byte("reply"))

	before := trafficSnapshot(t, objs)
	ret, out, err := objs.NatIngress.Test(replyPkt)
	if err != nil {
		t.Fatalf("return program test-run: %v", err)
	}
	assertTranslatedDelta(t, objs, before, TrafficFamilyNAT64, TrafficDirectionReturn, ret, out)
	// Same as the NAT66 return leg: push_outer_header's FIB lookup against a
	// synthetic backend uSID cannot resolve on a test host, so the packet is
	// fully translated and then dropped at the last step.
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d) (FIB lookup against a synthetic backend uSID must "+
			"fail on this test host)", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNatFibLookupFailed); got != 1 {
		t.Fatalf("drop_reasons[fib_lookup_failed] = %d, want 1 (push_outer_header must have run)", got)
	}

	// Layout at the drop: eth + outer ip6 + inner ip6 + udp.
	if len(out) != ethLen+ip6Len+ip6Len+udpLen+len("reply") {
		t.Fatalf("length after translate+encap = %d, want %d", len(out),
			ethLen+ip6Len+ip6Len+udpLen+len("reply"))
	}
	// The EtherType is deliberately not asserted here: push_outer_header writes
	// the link header only after its FIB lookup succeeds, and that lookup is the
	// step failing above, so those bytes are still the ones the reply arrived
	// with.
	var gotOuterSrc, gotOuterDst [16]byte
	copy(gotOuterSrc[:], out[ethLen+8:ethLen+24])
	copy(gotOuterDst[:], out[ethLen+24:ethLen+40])
	if gotOuterSrc != shardSID.As16() {
		t.Errorf("outer source = %x, want the shard's own SID %x", gotOuterSrc, shardSID.As16())
	}
	if gotOuterDst != backendUSID.As16() {
		t.Errorf("outer destination = %x, want the tenant's worker uSID %x", gotOuterDst, backendUSID.As16())
	}

	innerOffset := ethLen + ip6Len
	inner := out[innerOffset:]
	if inner[6] != ipprotoUDP {
		t.Errorf("inner next header = %d, want %d", inner[6], ipprotoUDP)
	}
	var gotInnerSrc, gotInnerDst [16]byte
	copy(gotInnerSrc[:], inner[8:24])
	copy(gotInnerDst[:], inner[24:40])
	if gotInnerSrc != destAddr.As16() {
		t.Errorf("inner source = %x, want the synthesized address the tenant sent to %x -- a reply from "+
			"anything else does not match the socket the tenant opened", gotInnerSrc, destAddr.As16())
	}
	if gotInnerDst != backendAddr.As16() {
		t.Errorf("inner destination = %x, want the tenant backend %x", gotInnerDst, backendAddr.As16())
	}

	udpOffset := innerOffset + ip6Len
	if got := binary.BigEndian.Uint16(out[udpOffset+2 : udpOffset+4]); got != encappedSrcPort {
		t.Errorf("restored destination port = %d, want the backend's own port %d", got, encappedSrcPort)
	}

	gotUDP := out[udpOffset:]
	zeroCsum := append([]byte{}, gotUDP...)
	zeroCsum[6], zeroCsum[7] = 0, 0
	wantCsum := udp6Checksum(destAddr.As16(), backendAddr.As16(), zeroCsum)
	if got := binary.BigEndian.Uint16(gotUDP[6:8]); got != wantCsum {
		t.Errorf("UDP checksum after reverse translation = %#04x, want %#04x", got, wantCsum)
	}
}

// TestNat64_TenantIsolationAcrossFamilies proves the conn_key family byte does
// real work: two tenants presenting the identical inner source address, and
// the same tenant's NAT66 and NAT64 flows, must all occupy distinct rows.
func TestNat64_TenantIsolationAcrossFamilies(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")
	if err := objs.ShardConfigTable.Put(uint32(0), nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	// Deliberately identical on both tenants: the colliding case isolation
	// exists for.
	backendAddr := netip.MustParseAddr("fd20:60::5")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	peer4 := netip.MustParseAddr("1.1.1.1")
	nat64Dest := synthesize(nat64Prefix, peer4)
	nat66Dest := netip.MustParseAddr("2001:db8:9998::1")

	run := func(vrfID uint16, dest netip.Addr) {
		pkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, vrfID), backendUSID,
			backendAddr, dest, []byte("x"))
		if _, _, err := objs.NatIngress.Test(pkt); err != nil {
			t.Fatalf("program test-run (vrf %#x): %v", vrfID, err)
		}
	}

	run(0x123, nat64Dest) // tenant A, NAT64
	run(0x456, nat64Dest) // tenant B, NAT64, identical inner source
	run(0x123, nat66Dest) // tenant A, NAT66, identical inner source

	// Three forward rows and three reverse rows: no pair collapsed into one.
	var (
		key   NatConnKey
		value NatConnValue
		rows  int
	)
	it := objs.NatConnTable.Iterate()
	for it.Next(&key, &value) {
		rows++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate nat_conn_table: %v", err)
	}
	if rows != 6 {
		t.Errorf("nat_conn_table rows = %d, want 6 (three flows, forward and reverse each) -- fewer "+
			"means two tenants' or two families' flows collided in one row", rows)
	}
}

// TestNat64Return_DropsFragmentsAndOptions pins the two shapes this
// implementation deliberately does not handle. Both are counted under their own
// reason rather than passed or lumped together, which is what makes "NAT64
// works except for X" readable off a counter.
func TestNat64Return_DropsFragmentsAndOptions(t *testing.T) {
	requireRoot(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")
	peer4 := netip.MustParseAddr("1.1.1.1")

	tests := []struct {
		name    string
		mutate  func(pkt []byte)
		reason  uint32
		reasonN string
	}{
		{
			name: "fragment",
			mutate: func(pkt []byte) {
				// Non-zero fragment offset, MF clear.
				binary.BigEndian.PutUint16(pkt[ethLen+6:ethLen+8], 0x0001)
			},
			reason:  DropReasonNat64V4Fragment,
			reasonN: "nat64_v4_fragment",
		},
		{
			name: "options",
			mutate: func(pkt []byte) {
				pkt[ethLen] = 0x46 // IHL 6: one 4-byte option word
			},
			reason:  DropReasonNat64V4Options,
			reasonN: "nat64_v4_options",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := loadObjects(t)
			if err := objs.ShardConfigTable.Put(uint32(0),
				nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
				t.Fatalf("populate shard_config_table: %v", err)
			}

			pkt := buildIPv4UDPPacket(t, shardPub4, peer4, 443, 40000, []byte("x"))
			tt.mutate(pkt)

			ret, _, err := objs.NatIngress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			if ret != xdpDrop {
				t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
			}
			if got := sumPerCPU(t, objs.DropReasons, tt.reason); got != 1 {
				t.Errorf("drop_reasons[%s] = %d, want 1", tt.reasonN, got)
			}
		})
	}
}

// TestNat64Forward_ShardWithoutIPv4AddressIsUnavailable covers the
// half-configured shard: a NAT64 prefix advertised with no public IPv4 address
// to translate into. The refusal is recorded against the tenant under its own
// cause, separable from a limit refusal.
func TestNat64Forward_ShardWithoutIPv4AddressIsUnavailable(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	cfg := nat64ShardConfig(shardSID, netip.MustParseAddr("2001:db8:9999::1"),
		netip.MustParseAddr("192.0.2.10"))
	cfg.ShardPubAddr4 = 0
	if err := objs.ShardConfigTable.Put(uint32(0), cfg); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	const vrfID = 0x123
	dest := synthesize(nat64Prefix, netip.MustParseAddr("1.1.1.1"))
	pkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, vrfID),
		netip.MustParseAddr("fc00:3:4::a1b2"), netip.MustParseAddr("fd20:60::5"), dest, []byte("x"))

	ret, _, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNat64ShardUnavailable); got != 1 {
		t.Errorf("drop_reasons[nat64_shard_unavailable] = %d, want 1", got)
	}
}

// TestNat64_DisabledShardIsUnchanged is the regression guard for the
// generalization's central claim. A shard with no IPv4 fields configured must
// treat a packet destined into the NAT64 prefix exactly as the NAT66-only
// program did: as ordinary NAT66 traffic, translated against the IPv6
// masquerade address, with no NAT64 code path reached at all.
func TestNat64_DisabledShardIsUnchanged(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	dest := synthesize(nat64Prefix, netip.MustParseAddr("1.1.1.1"))
	pkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123),
		netip.MustParseAddr("fc00:3:4::a1b2"), netip.MustParseAddr("fd20:60::5"), dest, []byte("x"))

	ret, out, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	assertLeftFromDatapath(t, ret)
	if got := binary.BigEndian.Uint16(out[12:14]); got != 0x86DD {
		t.Fatalf("ethertype = %#04x, want 0x86DD -- a shard with serves_v4 unset must never translate "+
			"to IPv4, whatever the destination looks like", got)
	}
	var gotSaddr [16]byte
	copy(gotSaddr[:], out[ethLen+8:ethLen+24])
	if gotSaddr != shardPub.As16() {
		t.Errorf("source = %x, want the IPv6 masquerade address %x", gotSaddr, shardPub.As16())
	}
	for _, reason := range []uint32{
		DropReasonNat64ShardUnavailable, DropReasonNat64MalformedForward, DropReasonNat64PatExhausted,
	} {
		if got := sumPerCPU(t, objs.DropReasons, reason); got != 0 {
			t.Errorf("drop_reasons[%s] = %d, want 0 -- no NAT64 path may be reached at all",
				DropReasonNames[reason], got)
		}
	}
}

// TestConnKey_EncapSourceSeparatesTenantsOnDifferentNodes is the regression
// guard for composed tenant identity.
//
// Two tenants here are indistinguishable by every field the key carried
// before: same inner source address, same ports, same destination, and the
// same SRv6 Argument. Only the outer source differs, because they sit on
// different worker nodes.
//
// That combination is not contrived. Arguments are allocated per BGPRouter
// (internal/cnibgp's allocateArgument scans one router's own
// BGPVRFInstances), so two tenants on different nodes holding the same value
// is ordinary rather than exceptional -- and nothing yet writes a per-tenant
// Argument into a shard SID at all, so today every tenant presents the same
// one. Without the encapsulation source in the key these two flows share a
// row, and the second tenant's replies are re-encapsulated toward the first
// tenant's node: cross-tenant delivery, not merely a lost packet.
func TestConnKey_EncapSourceSeparatesTenantsOnDifferentNodes(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	// Identical on both tenants -- the colliding case.
	backendAddr := netip.MustParseAddr("fd20:60::5")
	destAddr := netip.MustParseAddr("2001:db8:9998::1")
	dst := sidWithArgument(shardSID, 0x123)

	// Differing only in which node the flow was encapsulated from.
	nodeA := netip.MustParseAddr("fc00:3:4::a1b2")
	nodeB := netip.MustParseAddr("fc00:5:6::c3d4")

	ports := make(map[netip.Addr]uint16, 2)
	for _, node := range []netip.Addr{nodeA, nodeB} {
		pkt := buildEncappedUDPPacket(t, dst, node, backendAddr, destAddr, []byte("x"))
		ret, out, err := objs.NatIngress.Test(pkt)
		if err != nil {
			t.Fatalf("program test-run from %s: %v", node, err)
		}
		assertLeftFromDatapath(t, ret)
		ports[node] = binary.BigEndian.Uint16(out[ethLen+ip6Len : ethLen+ip6Len+2])
	}

	if ports[nodeA] == ports[nodeB] {
		t.Errorf("both tenants were given masquerade port %d -- their flows collapsed into one "+
			"connection row, so replies for one would be re-encapsulated toward the other's node",
			ports[nodeA])
	}

	var (
		key   NatConnKey
		value NatConnValue
		rows  int
	)
	it := objs.NatConnTable.Iterate()
	for it.Next(&key, &value) {
		rows++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate nat_conn_table: %v", err)
	}
	if rows != 4 {
		t.Errorf("nat_conn_table rows = %d, want 4 (two flows, forward and reverse each)", rows)
	}
}

// TestNat64Forward_DropsExpiringHopLimit is the NAT64 half of the loop
// protection TestNatIngress_ForwardDropsExpiringHopLimit covers for NAT66.
// Worth its own test rather than a table row on that one: this leg reads the
// hop limit off the IPv6 header and writes it to an IPv4 TTL, so the two legs
// check and decrement different bytes and could diverge silently.
func TestNat64Forward_DropsExpiringHopLimit(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")
	if err := objs.ShardConfigTable.Put(uint32(0), nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	destAddr := synthesize(nat64Prefix, netip.MustParseAddr("1.1.1.1"))
	pkt := setInnerHopLimit(buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123),
		netip.MustParseAddr("fc00:3:4::a1b2"), netip.MustParseAddr("fd20:60::5"),
		destAddr, []byte("expiring")), 1)

	ret, _, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNatHopLimitExceeded); got != 1 {
		t.Errorf("drop_reasons[hop_limit_exceeded] = %d, want 1", got)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNat64PatExhausted); got != 0 {
		t.Errorf("drop_reasons[nat64_pat_exhausted] = %d, want 0 -- the expiry check runs before the "+
			"port allocation, so an expiring packet must not have reached it", got)
	}
}

// TestNat64Forward_RefusesNonGlobalDestinations covers the forward leg's
// destination check at both edges of every refused block, and at the
// addresses just outside them, which must still translate. The check runs
// whatever the prefix, so it is exercised under the Well-Known Prefix too.
func TestNat64Forward_RefusesNonGlobalDestinations(t *testing.T) {
	refused := []string{
		"0.0.0.0", "0.255.255.255",
		"10.0.0.1", "10.255.255.255",
		"100.64.0.1", "100.127.255.255",
		"127.0.0.1", "127.255.255.255",
		"169.254.0.1", "169.254.255.255",
		"172.16.0.1", "172.31.255.255",
		"192.0.0.1", "192.0.0.255",
		"192.0.2.1", "192.0.2.255",
		"192.88.99.1",
		"192.168.0.1", "192.168.255.255",
		"198.18.0.1", "198.19.255.255",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1", "239.255.255.255",
		"240.0.0.1", "255.255.255.255",
	}
	allowed := []string{
		"1.1.1.1", "9.255.255.255", "11.0.0.0",
		"100.63.255.255", "100.128.0.0",
		"126.255.255.255", "128.0.0.0",
		"169.253.255.255", "169.255.0.0",
		"172.15.255.255", "172.32.0.0",
		"192.0.1.1", "192.0.3.0", "192.88.98.1", "192.88.100.1",
		"192.167.255.255", "192.169.0.0",
		"198.17.255.255", "198.20.0.0", "198.51.99.1", "198.51.101.1",
		"203.0.112.1", "203.0.114.1",
		"223.255.255.255",
	}
	prefixes := []netip.Addr{nat64Prefix, netip.MustParseAddr("64:ff9b::")}

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")

	for _, prefix := range prefixes {
		t.Run(prefix.String(), func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			cfg := nat64ShardConfig(shardSID, shardPub, shardPub4)
			cfg.Nat64Prefix = prefix.As16()
			if err := objs.ShardConfigTable.Put(uint32(0), cfg); err != nil {
				t.Fatalf("populate shard_config_table: %v", err)
			}

			send := func(t *testing.T, v4 netip.Addr) (uint32, []byte) {
				t.Helper()
				pkt := buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123),
					netip.MustParseAddr("fc00:3:4::a1b2"), netip.MustParseAddr("fd20:60::5"),
					synthesize(prefix, v4), []byte("non-global"))
				ret, out, err := objs.NatIngress.Test(pkt)
				if err != nil {
					t.Fatalf("program test-run: %v", err)
				}
				return ret, out
			}

			for _, s := range refused {
				v4 := netip.MustParseAddr(s)
				before := sumPerCPU(t, objs.DropReasons, DropReasonNat64NonGlobalDest)
				ret, _ := send(t, v4)
				if ret != xdpDrop {
					t.Errorf("%v: verdict = %d, want XDP_DROP (%d)", v4, ret, xdpDrop)
				}
				if got := sumPerCPU(t, objs.DropReasons, DropReasonNat64NonGlobalDest) - before; got != 1 {
					t.Errorf("%v: drop_reasons[nat64_non_global_dest] rose by %d, want 1", v4, got)
				}
			}
			if n := countConnRows(t, objs); n != 0 {
				t.Errorf("nat_conn_table holds %d rows after refused packets only, want 0", n)
			}

			for _, s := range allowed {
				v4 := netip.MustParseAddr(s)
				ret, out := send(t, v4)
				assertLeftFromDatapath(t, ret)
				if got := sumPerCPU(t, objs.DropReasons, DropReasonNat64NonGlobalDest); got != uint64(len(refused)) {
					t.Fatalf("%v: drop_reasons[nat64_non_global_dest] = %d, want %d -- a global "+
						"destination was refused", v4, got, len(refused))
				}
				var dst4 [4]byte
				copy(dst4[:], out[ethLen+16:ethLen+20])
				if binary.BigEndian.Uint16(out[12:14]) != 0x0800 || dst4 != v4.As4() {
					t.Errorf("%v: not translated to IPv4 toward the embedded address", v4)
				}
			}
		})
	}
}

func countConnRows(t *testing.T, objs *NatObjects) int {
	t.Helper()
	var (
		k    NatConnKey
		v    NatConnValue
		rows int
	)
	it := objs.NatConnTable.Iterate()
	for it.Next(&k, &v) {
		rows++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate nat_conn_table: %v", err)
	}
	return rows
}

// TestNat64Forward_DontFragmentCutoff pins RFC 7915 section 5.1 on the forward
// leg: an IPv4 packet of 1260 bytes or less, which came from an IPv6 packet of
// at most 1280, leaves with DF clear and an identification, so a router on a
// link below the IPv6 minimum can split it; one byte more keeps DF, so larger
// sizes are still discovered, and carries no identification.
func TestNat64Forward_DontFragmentCutoff(t *testing.T) {
	tests := []struct {
		name   string
		ip4Len int
		wantDF bool
	}{
		{name: "1260 bytes clears DF", ip4Len: 1260, wantDF: false},
		{name: "1261 bytes keeps DF", ip4Len: 1261, wantDF: true},
		{name: "1500 bytes keeps DF", ip4Len: 1500, wantDF: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newNAT64Fixture(t, 0)
			out := f.sendUDP64(t, make([]byte, tt.ip4Len-ip4Len-udpLen))
			if got := int(binary.BigEndian.Uint16(out[2:4])); got != tt.ip4Len {
				t.Fatalf("tot_len = %d, want %d", got, tt.ip4Len)
			}
			frag := binary.BigEndian.Uint16(out[6:8])
			id := binary.BigEndian.Uint16(out[4:6])
			if tt.wantDF {
				if frag != 0x4000 {
					t.Errorf("frag_off = %#04x, want 0x4000 (DF set)", frag)
				}
			} else {
				if frag != 0 {
					t.Errorf("frag_off = %#04x, want 0 (DF clear)", frag)
				}
				if id == 0 {
					t.Errorf("identification = 0, want a generated non-zero value")
				}
			}
			hdr := append([]byte{}, out[:ip4Len]...)
			hdr[10], hdr[11] = 0, 0
			if got, want := binary.BigEndian.Uint16(out[10:12]), ipv4HeaderChecksum(hdr); got != want {
				t.Errorf("IPv4 header checksum = %#04x, want %#04x", got, want)
			}
		})
	}
}
