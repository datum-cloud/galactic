// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	xdpPass     = 2
	xdpDrop     = 1
	xdpTx       = 3
	xdpRedirect = 4

	ipprotoUDP = 17

	// encappedSrcPort/encappedDstPort are the backend's own source port
	// and the tenant flow's destination port in every buildEncappedUDPPacket
	// fixture below -- see that function's own doc comment.
	encappedSrcPort = 40000
	encappedDstPort = 443

	// fixtureHopLimit is the IPv6 hop limit every packet built in this file
	// starts out carrying. Named rather than a bare 64 because the forward
	// legs decrement it, so tests assert against it.
	fixtureHopLimit = 64
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_BPF/CAP_NET_ADMIN) to load BPF programs and maps; re-run via sudo")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("rlimit.RemoveMemlock: %v", err)
	}
}

func loadObjects(t *testing.T) *NatObjects {
	t.Helper()

	var objs NatObjects
	if err := LoadNatObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("load objects: verifier rejected program:\n%+v", ve)
		}
		t.Fatalf("load objects: %v", err)
	}
	t.Cleanup(func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close objects: %v", err)
		}
	})
	populateProgArray(t, &objs)
	return &objs
}

// populateProgArray fills nat_progs with every translation leaf, which is
// what makes nat_ingress's tail calls resolve. natattach does the same thing
// before attaching in production; a test that skipped it would exercise only
// the dispatcher's fall-through-to-XDP_PASS path and silently prove nothing.
func populateProgArray(t *testing.T, objs *NatObjects) {
	t.Helper()
	slots := map[uint32]*ebpf.Program{
		ProgNAT66Forward: objs.Nat66Forward,
		ProgNAT66Return:  objs.Nat66Return,
		ProgNAT64Forward: objs.Nat64Forward,
		ProgNAT64Return:  objs.Nat64Return,

		ProgNAT66ICMPForward: objs.Nat66IcmpForward,
		ProgNAT66ICMPReturn:  objs.Nat66IcmpReturn,
		ProgNAT64ICMPForward: objs.Nat64IcmpForward,
		ProgNAT64ICMPReturn:  objs.Nat64IcmpReturn,
		ProgNAT64ICMPError:   objs.Nat64IcmpError,

		ProgNAT66TenantICMPError: objs.Nat66TenantIcmpError,
		ProgNAT64TenantICMPError: objs.Nat64TenantIcmpError,
	}
	for slot, prog := range slots {
		if err := objs.NatProgs.Put(slot, prog); err != nil {
			t.Fatalf("populate nat_progs[%d]: %v", slot, err)
		}
	}
}

// assertLeftFromDatapath is the shared regression guard for #565: no leg of
// this datapath may hand a packet it has translated to the kernel. The one
// exception, a return packet whose next hop has no neighbor entry, is covered
// in neigh_test.go and cannot arise here: these tests route nothing through an
// unresolved neighbor.
//
// A shard's return leg is claimed at ingress and re-encapsulated straight back
// out of the driver, so netfilter never sees a reply. A forward leg that went
// up opened a conntrack entry stuck in SYN_SENT, against which the tenant's own
// ACK was INVALID and was dropped by the node's invalid-state rule -- no TCP
// session through a shard survived its handshake.
//
// What the verdict actually is depends on the host: the FIB lookup each leg now
// performs may resolve (XDP_TX, or XDP_REDIRECT when the route egresses another
// interface) or fail (XDP_DROP against a counted reason), and a synthetic
// program run has no control over the routes a test machine happens to hold.
// Every one of those is the datapath transmitting or refusing on its own.
// XDP_PASS is the only verdict that is not, so it is the only one asserted
// against, and this stays a real assertion on any host.
func assertLeftFromDatapath(t *testing.T, ret uint32) {
	t.Helper()
	switch ret {
	case xdpTx, xdpRedirect, xdpDrop:
		return
	case xdpPass:
		t.Fatalf("verdict = XDP_PASS (%d) -- a translated packet must leave from the datapath, never "+
			"the kernel's forwarding path, or conntrack holds a flow it can never see a reply to (#565)",
			ret)
	default:
		t.Fatalf("verdict = %d, want XDP_TX, XDP_REDIRECT, or a counted XDP_DROP", ret)
	}
}

func sumPerCPU(t *testing.T, m *ebpf.Map, index uint32) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := m.Lookup(index, &perCPU); err != nil {
		t.Fatalf("lookup drop_reasons[%d]: %v", index, err)
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

const ethLen = 14
const ip6Len = 40
const udpLen = 8

// buildUDPPacket constructs a minimal Ethernet+IPv6+UDP frame with a real,
// correctly-computed UDP checksum -- needed here (unlike edgedsr_test.go)
// because this program actually rewrites the checksum via bpf_csum_diff,
// so tests need a starting value to verify the incremental update against.
func buildUDPPacket(t *testing.T, dst, src netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()

	udp := make([]byte, udpLen+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], udp6Checksum(src.As16(), dst.As16(), udp))

	pkt := make([]byte, 0, ethLen+ip6Len+len(udp))
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x86, 0xDD)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	udpTotalLen := uint16(len(udp))
	pkt = append(pkt, byte(udpTotalLen>>8), byte(udpTotalLen))
	pkt = append(pkt, ipprotoUDP)
	pkt = append(pkt, fixtureHopLimit)
	srcBytes := src.As16()
	pkt = append(pkt, srcBytes[:]...)
	dstBytes := dst.As16()
	pkt = append(pkt, dstBytes[:]...)
	pkt = append(pkt, udp...)

	return pkt
}

// udp6Checksum is the same independent reference implementation
// internal/plumbing/ebpf/prog/usid_test.go's identical helper is -- used
// only to build/verify checksums, not to exercise anything in nat.c.
func udp6Checksum(src, dst [16]byte, udpHeaderAndPayload []byte) uint16 {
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
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(udpHeaderAndPayload)))
	add16(lenBuf[:])
	sum += uint32(ipprotoUDP)
	add16(udpHeaderAndPayload)
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildEncappedUDPPacket wraps an inner UDP packet in a plain
// IPv6-in-IPv6 outer header (SEG6_IPTUN_MODE_ENCAP_RED's wire format,
// matching internal/plumbing/srv6/egress.go's RouteEgressAdd) -- the shape
// a tenant's own outbound egress packet actually arrives in.
//
// srcPort/dstPort are always encappedSrcPort/encappedDstPort across every
// caller in this file (unparam) -- not parameterized further since no
// test here needs different backend-side ports.
func buildEncappedUDPPacket(t *testing.T, outerDst, outerSrc, innerSrc, innerDst netip.Addr,
	payload []byte,
) []byte {
	t.Helper()
	// drop the inner packet's own eth header
	inner := buildUDPPacket(t, innerDst, innerSrc, encappedSrcPort, encappedDstPort, payload)[ethLen:]

	pkt := make([]byte, 0, ethLen+ip6Len+len(inner))
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x86, 0xDD)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	payloadLen := uint16(len(inner))
	pkt = append(pkt, byte(payloadLen>>8), byte(payloadLen))
	pkt = append(pkt, 41) // outer nexthdr = IPv6-in-IPv6
	pkt = append(pkt, fixtureHopLimit)
	outerSrcBytes := outerSrc.As16()
	pkt = append(pkt, outerSrcBytes[:]...)
	outerDstBytes := outerDst.As16()
	pkt = append(pkt, outerDstBytes[:]...)
	pkt = append(pkt, inner...)

	return pkt
}

// setInnerHopLimit rewrites the hop limit of the inner header of a packet from
// buildEncappedUDPPacket, for the tests that need one about to expire. Done as
// a mutation rather than a builder parameter because every other caller wants
// the default and there are a dozen of them.
//
// The inner UDP checksum covers no part of the IPv6 header's hop limit, so
// nothing has to be recomputed after this.
func setInnerHopLimit(pkt []byte, hopLimit uint8) []byte {
	pkt[ethLen+ip6Len+7] = hopLimit
	return pkt
}

// setTrafficClass rewrites the Traffic Class of the IPv6 header that starts at
// off in pkt, leaving the version and flow label alone. The field spans the low
// nibble of the first byte and the high nibble of the second.
//
// No checksum covers the IPv6 Traffic Class, so nothing has to be recomputed.
func setTrafficClass(pkt []byte, off int, tc uint8) {
	pkt[off] = pkt[off]&0xF0 | tc>>4
	pkt[off+1] = tc<<4 | pkt[off+1]&0x0F
}

// TestNatIngress_UnclaimedTrafficPassesThrough covers the common case:
// traffic addressed to neither shard_pub_addr6 nor this shard's own
// shard_sid locator must pass through completely unmodified.
func TestNatIngress_UnclaimedTrafficPassesThrough(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid:      netip.MustParseAddr("fc00:1:2::1").As16(),
		ShardPubAddr6: netip.MustParseAddr("2001:db8:9999::1").As16(),
		ServesV6:      1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	pkt := buildUDPPacket(t, netip.MustParseAddr("2001:db8::9999"),
		netip.MustParseAddr("2001:db8:ffff::1"), 5000, 443, []byte("hi"))
	ret, out, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpPass {
		t.Errorf("verdict = %d, want XDP_PASS (%d)", ret, xdpPass)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated on a miss:\n in: % x\nout: % x", pkt, out)
	}
}

// TestNatIngress_UnconfiguredClaimsNothing covers the all-zero row an array
// map holds before the shard is programmed, or after it is cleared. Its zero
// shard_sid matches any outer destination whose top 64 bits are zero, so the
// dispatcher must reject the row for serving no family before comparing it.
func TestNatIngress_UnconfiguredClaimsNothing(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	populateProgArray(t, objs)

	pkt := buildEncappedUDPPacket(t, netip.MustParseAddr("::1:0:0:1"),
		netip.MustParseAddr("fc00:9::1"), netip.MustParseAddr("fd00::10"),
		netip.MustParseAddr("2001:db8::9999"), []byte("hi"))
	ret, out, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpPass {
		t.Errorf("verdict = %d, want XDP_PASS (%d) from an unconfigured shard", ret, xdpPass)
	}
	if string(out) != string(pkt) {
		t.Errorf("unconfigured shard mutated a packet:\n in: % x\nout: % x", pkt, out)
	}
}

// TestNatIngress_ForwardSNATsAndPreservesChecksum covers handle_forward:
// a tenant's own SRv6-encapsulated egress packet must be decapsulated,
// SNAT'd to shard_pub_addr6 with an allocated port, and passed through
// (XDP_PASS) with a checksum that verifies against an independent full
// recompute -- not just "the verifier accepted it".
func TestNatIngress_ForwardSNATsAndPreservesChecksum(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	backendAddr := netip.MustParseAddr("fd20:60::5")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	destAddr := netip.MustParseAddr("2001:db8:9998::1")
	const destPort = 443

	// The Argument nibble (bits 69-80 of shardSID, this uSID's low bits)
	// carries the requesting tenant's VRFID -- 0x123 here, arbitrary but
	// nonzero (Argument 0 is reserved elsewhere in this codebase).
	shardSIDWithArg := shardSID.As16()
	shardSIDWithArg[8] = (shardSIDWithArg[8] & 0xF0) | 0x01
	shardSIDWithArg[9] = 0x23

	payload := []byte("egress payload")
	pkt := buildEncappedUDPPacket(t, netip.AddrFrom16(shardSIDWithArg), backendUSID,
		backendAddr, destAddr, payload)

	before := trafficSnapshot(t, objs)
	ret, out, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	assertLeftFromDatapath(t, ret)
	assertTranslatedDelta(t, objs, before, TrafficFamilyNAT66, TrafficDirectionOutbound, ret, out)

	// The decapsulated frame must still carry a real link header. Widening the
	// head past it and reclaiming 14 bytes exposes the old packet's bytes at
	// that offset unless strip_outer_header carries it across, and there is
	// then nothing well-formed for the FIB resolution to write its addresses
	// over on the paths that reach it.
	if got := binary.BigEndian.Uint16(out[12:14]); got != 0x86DD {
		t.Errorf("EtherType after decap = %#04x, want 0x86DD", got)
	}

	// The hop limit belongs to this program now that the packet leaves from the
	// driver rather than through the kernel's forwarding path, which used to
	// perform the decrement. Without it a routing loop through a shard never
	// expires.
	const hopLimitOffset = ethLen + 7
	if got := out[hopLimitOffset]; got != fixtureHopLimit-1 {
		t.Errorf("hop limit after translation = %d, want %d (decremented exactly once)",
			got, fixtureHopLimit-1)
	}

	// Post-decap layout: eth(14) + ip6(40) + udp -- daddr unchanged
	// (destAddr), saddr rewritten to shardPub, source port rewritten to
	// the allocated masquerade port.
	const saddrOffset = ethLen + 8
	const daddrOffset = ethLen + 24
	const udpOffset = ethLen + ip6Len

	var gotSaddr, gotDaddr [16]byte
	copy(gotSaddr[:], out[saddrOffset:saddrOffset+16])
	copy(gotDaddr[:], out[daddrOffset:daddrOffset+16])
	if gotSaddr != shardPub.As16() {
		t.Errorf("saddr after SNAT = %x, want %x (shard_pub_addr6)", gotSaddr, shardPub.As16())
	}
	if gotDaddr != destAddr.As16() {
		t.Errorf("daddr changed unexpectedly: got %x, want %x (untouched)", gotDaddr, destAddr.As16())
	}

	gotSrcPort := binary.BigEndian.Uint16(out[udpOffset : udpOffset+2])
	gotDstPort := binary.BigEndian.Uint16(out[udpOffset+2 : udpOffset+4])
	if gotDstPort != destPort {
		t.Errorf("dest port changed unexpectedly: got %d, want %d", gotDstPort, destPort)
	}
	if gotSrcPort < 32768 || gotSrcPort >= 32768+28000 {
		t.Errorf("allocated masquerade port %d outside the configured PAT range", gotSrcPort)
	}

	gotUDP := out[udpOffset:]
	gotCsum := binary.BigEndian.Uint16(gotUDP[6:8])
	zeroCsum := append([]byte{}, gotUDP...)
	zeroCsum[6], zeroCsum[7] = 0, 0
	wantCsum := udp6Checksum(shardPub.As16(), destAddr.As16(), zeroCsum)
	if gotCsum != wantCsum {
		t.Errorf("UDP checksum after SNAT = %#04x, want %#04x (independent full recompute)", gotCsum, wantCsum)
	}

	// A second packet on the identical flow must reuse the identical
	// masquerade port (conn_table hit, not a fresh allocation) -- the
	// property that makes a flow's translation stable for its whole
	// lifetime.
	pkt2 := buildEncappedUDPPacket(t, netip.AddrFrom16(shardSIDWithArg), backendUSID,
		backendAddr, destAddr, []byte("second packet"))
	_, out2, err := objs.NatIngress.Test(pkt2)
	if err != nil {
		t.Fatalf("program test-run (2nd packet): %v", err)
	}
	gotSrcPort2 := binary.BigEndian.Uint16(out2[udpOffset : udpOffset+2])
	if gotSrcPort2 != gotSrcPort {
		t.Errorf("masquerade port changed across packets on the same flow: %d then %d", gotSrcPort, gotSrcPort2)
	}
}

// TestNatIngress_ForwardDropsExpiringHopLimit covers the loop protection the
// forward legs took on when they stopped handing packets to the kernel.
//
// The kernel's forwarding path used to perform the hop decrement on its way
// out. Nothing does once the packet leaves from the driver, so the decrement
// and the expiry check are this program's, and a packet arriving with a hop
// limit of 1 has to die here rather than be forwarded with 0 or wrap to 255.
//
// A router owes the sender an ICMPv6 Time Exceeded, which this program cannot
// build. The drop is counted under its own reason instead, so an expiring flow
// reads as a number rather than as silence -- the same trade the absent ICMP
// translation makes.
func TestNatIngress_ForwardDropsExpiringHopLimit(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	shardSIDWithArg := shardSID.As16()
	shardSIDWithArg[8] = (shardSIDWithArg[8] & 0xF0) | 0x01
	shardSIDWithArg[9] = 0x23

	pkt := setInnerHopLimit(buildEncappedUDPPacket(t, netip.AddrFrom16(shardSIDWithArg),
		netip.MustParseAddr("fc00:3:4::a1b2"), netip.MustParseAddr("fd20:60::5"),
		netip.MustParseAddr("2001:db8:9998::1"), []byte("expiring")), 1)

	ret, _, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d) -- a packet whose hop limit expires here must not "+
			"be forwarded", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNatHopLimitExceeded); got != 1 {
		t.Errorf("drop_reasons[hop_limit_exceeded] = %d, want 1", got)
	}

	// Checked before the session lookup, so an expiring packet costs no
	// masquerade port. Otherwise a looping flow burns the PAT range down.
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
	if rows != 0 {
		t.Errorf("nat_conn_table rows = %d, want 0 -- an expiring packet must allocate nothing", rows)
	}
}

// TestNatIngress_DifferentNodeIDPassesThrough proves locator_matches'
// deliberate 64-bit (Block+Node-ID) granularity does NOT accidentally
// widen to a full 128-bit match: two uSIDs sharing shard_sid's Block but
// not its Node-ID must never be treated as this shard's own traffic,
// regardless of what the low 64 bits (Function+Argument) happen to
// contain. This is the actual boundary a real deployment must keep
// disjoint -- see locator_matches' own doc comment for the live
// incident (a shard reusing its co-located compute node's own Node-ID)
// this same 64-bit match cannot, by itself, detect or prevent; this test
// only proves the match's own stated granularity is what's implemented,
// not a fix for that allocation-level constraint.
func TestNatIngress_DifferentNodeIDPassesThrough(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	// Same Block (bytes 0-5) as shardSID, but a different Node-ID (bytes
	// 6-7) -- a different node's own uSID space entirely, sharing only
	// the site's locator.
	otherUSID := shardSID.As16()
	otherUSID[6] = 0x00
	otherUSID[7] = 0x09

	backendAddr := netip.MustParseAddr("fd20:60::5")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	destAddr := netip.MustParseAddr("2001:db8:9998::1")

	pkt := buildEncappedUDPPacket(t, netip.AddrFrom16(otherUSID), backendUSID,
		backendAddr, destAddr, []byte("a different node's own uSID space"))

	ret, out, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpPass {
		t.Fatalf("verdict = %d, want XDP_PASS (%d) -- this is a different Node-ID, not this shard's own traffic",
			ret, xdpPass)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated on a Node-ID mismatch:\n in: % x\nout: % x", pkt, out)
	}
}

// TestNatIngress_ReturnUnNATsAndReencapsulates covers handle_return: a
// reply from the internet, addressed to shard_pub_addr6:allocated_port,
// must be un-SNAT'd back to the tenant backend's own view and
// re-encapsulated via SRv6 toward that backend's worker node.
func TestNatIngress_ReturnUnNATsAndReencapsulates(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: shardSID.As16(), ShardPubAddr6: shardPub.As16(), ServesV6: 1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	backendAddr := netip.MustParseAddr("fd20:60::5")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	destAddr := netip.MustParseAddr("2001:db8:9998::1")
	const backendPort, destPort = 40000, 443

	shardSIDWithArg := shardSID.As16()
	shardSIDWithArg[8] = (shardSIDWithArg[8] & 0xF0) | 0x01
	shardSIDWithArg[9] = 0x23

	// First, run a forward packet to populate conn_table (both rows) and
	// learn the allocated masquerade port.
	fwdPkt := buildEncappedUDPPacket(t, netip.AddrFrom16(shardSIDWithArg), backendUSID,
		backendAddr, destAddr, []byte("out"))
	_, fwdOut, err := objs.NatIngress.Test(fwdPkt)
	if err != nil {
		t.Fatalf("forward program test-run: %v", err)
	}
	const udpOffset = ethLen + ip6Len
	masqPort := binary.BigEndian.Uint16(fwdOut[udpOffset : udpOffset+2])

	// Read as a delta across the reply alone: the forward packet above resolves
	// its own next hop now, so it contributes to this counter too, and an
	// absolute reading here would describe both legs rather than this one.
	fibFailedBefore := sumPerCPU(t, objs.DropReasons, DropReasonNatFibLookupFailed)

	// Now the reply: from destAddr:destPort, to shardPub:masqPort.
	replyPkt := buildUDPPacket(t, shardPub, destAddr, destPort, masqPort, []byte("reply"))

	before := trafficSnapshot(t, objs)
	ret, out, err := objs.NatIngress.Test(replyPkt)
	if err != nil {
		t.Fatalf("return program test-run: %v", err)
	}
	assertTranslatedDelta(t, objs, before, TrafficFamilyNAT66, TrafficDirectionReturn, ret, out)
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d) (FIB lookup against a synthetic backend uSID must "+
			"fail, not succeed, on this test host)", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNatFibLookupFailed) - fibFailedBefore; got != 1 {
		t.Errorf("drop_reasons[fib_lookup_failed] rose by %d over the reply, want 1 "+
			"(push_outer_header must have run)", got)
	}

	// push_outer_header writes the outer header (and handle_return already
	// rewrote the un-SNAT'd inner daddr/dport) before the FIB lookup, so
	// both are already visible in the output bytes despite the drop.
	const outerDaddrOffset = ethLen + 24
	const outerSaddrOffset = ethLen + 8
	var gotOuterDaddr, gotOuterSaddr [16]byte
	copy(gotOuterDaddr[:], out[outerDaddrOffset:outerDaddrOffset+16])
	copy(gotOuterSaddr[:], out[outerSaddrOffset:outerSaddrOffset+16])
	if gotOuterDaddr != backendUSID.As16() {
		t.Errorf("outer daddr = %x, want %x (backend's own worker-node uSID)", gotOuterDaddr, backendUSID.As16())
	}
	if gotOuterSaddr != shardSID.As16() {
		t.Errorf("outer saddr = %x, want %x (this shard's own shard_sid)", gotOuterSaddr, shardSID.As16())
	}

	// Regression guard for the two real bugs found via live-kernel
	// investigation (see edgedsr.c's identical push_outer_header fixes):
	// version nibble must be 6, and payload_len must cover the inner
	// packet's own IPv6 header (40 bytes) plus its own payload, not just
	// the payload alone.
	if gotVersion := out[ethLen] >> 4; gotVersion != 6 {
		t.Errorf("outer header IPv6 version = %d, want 6", gotVersion)
	}
	const replyPayloadLen = len("reply")
	gotOuterPayloadLen := binary.BigEndian.Uint16(out[ethLen+4 : ethLen+6])
	wantOuterPayloadLen := uint16(ip6Len + udpLen + replyPayloadLen)
	if gotOuterPayloadLen != wantOuterPayloadLen {
		t.Errorf("outer header payload_len = %d, want %d (inner ip6 header + inner UDP + payload)",
			gotOuterPayloadLen, wantOuterPayloadLen)
	}

	const innerDaddrOffset = ethLen + ip6Len + 24
	const innerUDPOffset = ethLen + ip6Len + ip6Len
	var gotInnerDaddr [16]byte
	copy(gotInnerDaddr[:], out[innerDaddrOffset:innerDaddrOffset+16])
	if gotInnerDaddr != backendAddr.As16() {
		t.Errorf("inner daddr after un-SNAT = %x, want %x (tenant backend's own address)",
			gotInnerDaddr, backendAddr.As16())
	}
	gotInnerDstPort := binary.BigEndian.Uint16(out[innerUDPOffset+2 : innerUDPOffset+4])
	if gotInnerDstPort != backendPort {
		t.Errorf("inner dest port after un-SNAT = %d, want %d (tenant backend's own port)",
			gotInnerDstPort, backendPort)
	}
}

// TestNatIngress_ReturnWithNoConnDropped covers the claimed-address
// fail-closed contract: a reply to shard_pub_addr6 with no matching
// conn_table row must drop, not pass through (this address is claimed).
func TestNatIngress_ReturnWithNoConnDropped(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	if err := objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid:      netip.MustParseAddr("fc00:1:2::1").As16(),
		ShardPubAddr6: shardPub.As16(),
		ServesV6:      1,
	}); err != nil {
		t.Fatalf("populate shard_config_table: %v", err)
	}

	pkt := buildUDPPacket(t, shardPub, netip.MustParseAddr("2001:db8:9998::1"), 443, 55555, []byte("x"))
	ret, _, err := objs.NatIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonNat66NoReturnConn); got != 1 {
		t.Errorf("drop_reasons[no_return_conn] = %d, want 1", got)
	}
}
