// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
)

// Drop reason indices used below are the exported DropReason* constants
// from dropreason.go (this package) -- see that file's doc comment for why
// they're hand-kept in sync with usid.c's `enum drop_reason` rather than
// generated.

const (
	tcActOK       = 0
	tcActShot     = 2
	tcActRedirect = 7

	// tcActUnspec is TC_ACT_UNSPEC (-1 as a C int), which usid.c returns on
	// its fail-open paths (ecv's review of #283: TC_ACT_UNSPEC hands off
	// to the next tc filter on this device, unlike TC_ACT_OK, which ends
	// the chain in direct-action mode). Program.Test reports the verdict
	// as a uint32, i.e. the raw 32 bits of -1's two's-complement
	// representation, not a negative Go int.
	tcActUnspec = uint32(0xFFFFFFFF)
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

// loadObjects loads a fresh copy of the compiled program and its maps into
// the kernel, returning a cleanup-registered *UsidObjects.
func loadObjects(t *testing.T) *UsidObjects {
	t.Helper()

	var objs UsidObjects
	if err := LoadUsidObjects(&objs, nil); err != nil {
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
	return &objs
}

// testUSID is one synthetic uFMT 48+16 address used across the table
// below. Building it through uformat.Encode (Milestone 2.1) rather than
// hand-packing bytes cross-validates that this program's key-composition
// arithmetic (locator_key/function_key/vrf_key -- see usid.c's map-key
// comment block) agrees with uformat's Go-side field layout.
type testUSID struct {
	block    uint64
	nodeID   uint16
	function uint8
	argument uint16
	slot     uint16
}

func (u testUSID) addr(t *testing.T) netip.Addr {
	t.Helper()
	addr, err := uformat.Encode(uformat.Fields{
		Block: u.block, NodeID: u.nodeID, Function: u.function, Argument: u.argument, Slot: u.slot,
	})
	if err != nil {
		t.Fatalf("uformat.Encode(%+v): %v", u, err)
	}
	return addr
}

func (u testUSID) locatorKey(t *testing.T) uint64 {
	t.Helper()
	key, err := uformat.LocatorKeyFromAddr(u.addr(t))
	if err != nil {
		t.Fatalf("LocatorKeyFromAddr: %v", err)
	}
	return uint64(key)
}

func (u testUSID) functionKey(t *testing.T) uint64 {
	t.Helper()
	key, err := uformat.NewFunctionKey(u.block, u.function)
	if err != nil {
		t.Fatalf("NewFunctionKey: %v", err)
	}
	return uint64(key)
}

// vrfKey mirrors usid.c's `(block << 12) | argument` composition, via
// uformat.NewVRFKey (Milestone 3.3) -- cross-validating that this
// program's vrf_key arithmetic and uformat's Go-side key composition agree,
// the same way testUSID.addr already does for the address encoding itself.
func (u testUSID) vrfKey() uint64 {
	key, err := uformat.NewVRFKey(u.block, u.argument)
	if err != nil {
		panic(err) // test-table values are always in-range; a panic here means the table itself is broken
	}
	return uint64(key)
}

const ethHeaderLen = 14
const ip6HeaderLen = 40

// innerKind selects what buildPacketWithInner appends after the outer
// IPv6 header, covering every branch of usid.c's step 7 inner-header
// parse (§4.2): a well-formed IPv6 or IPv4 inner packet, an inner header
// whose version nibble matches neither (unknownInnerVersion), one that's
// present but too short to read even its first byte (malformedInner) --
// exercising DROP_REASON_UNKNOWN_INNER_VERSION and
// DROP_REASON_MALFORMED_INNER respectively, alongside the existing
// innerNone/innerV6 coverage -- and innerExtHeaderSRH, which exercises the
// nexthdr gate that now runs before any of those: outer nexthdr names an
// extension header (Routing header/SRH) rather than IPIP/IPv6-in-IPv6, with
// an inner byte that would otherwise misparse as a valid IPv6 version
// nibble if that gate didn't reject the packet first.
type innerKind int

const (
	innerNone innerKind = iota
	innerV6
	innerV4
	innerUnknownVersion
	innerMalformedTruncated
	innerExtHeaderSRH
)

// buildPacket constructs an Ethernet+IPv6 frame whose destination address
// is dst. If withInnerV6 is true, a minimal (header-only, no payload)
// inner IPv6 packet is appended after the outer header, so a program path
// that reaches step 7 (strip) has something well-formed to decapsulate
// into. Thin wrapper over buildPacketWithInner for the two cases every
// existing test needs; new tests exercising the other inner-header
// branches call buildPacketWithInner directly.
func buildPacket(t *testing.T, dst, src netip.Addr, withInnerV6 bool) []byte {
	t.Helper()
	if withInnerV6 {
		return buildPacketWithInner(t, dst, src, innerV6)
	}
	return buildPacketWithInner(t, dst, src, innerNone)
}

// buildPacketWithInner is buildPacket's fuller sibling, selecting the
// inner packet (or lack of one) via kind. See innerKind's doc comment for
// which usid.c branch each value exercises.
func buildPacketWithInner(t *testing.T, dst, src netip.Addr, kind innerKind) []byte {
	t.Helper()

	pkt := make([]byte, 0, ethHeaderLen+ip6HeaderLen+ip6HeaderLen)

	// Ethernet header: arbitrary src/dst MACs, ethertype IPv6.
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA) // h_dest
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB) // h_source
	pkt = append(pkt, 0x86, 0xDD)                         // h_proto = ETH_P_IPV6

	// Outer IPv6 header. nexthdr must now pass usid.c's gate (IPIP=4 or
	// IPv6-in-IPv6=41) for the program to ever peek the inner byte below,
	// so it's set per kind: 4 for the inner-IPv4 case, 43 (Routing
	// header/SRH) for innerExtHeaderSRH specifically to fail that gate,
	// and 41 (the common case) otherwise.
	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00) // version=6, traffic class/flow label = 0
	pkt = append(pkt, 0x00, 0x00)             // payload_len (unchecked by usid_ingress)
	switch kind {
	case innerV4:
		pkt = append(pkt, 4) // nexthdr = IPIP
	case innerExtHeaderSRH:
		pkt = append(pkt, 43) // nexthdr = Routing header (SRH), not a direct inner AF
	default:
		pkt = append(pkt, 41) // nexthdr = IPv6-in-IPv6
	}
	pkt = append(pkt, 64) // hop_limit
	srcBytes := src.As16()
	pkt = append(pkt, srcBytes[:]...)
	dstBytes := dst.As16()
	pkt = append(pkt, dstBytes[:]...)

	switch kind {
	case innerNone:
		// no inner packet at all
	case innerV6:
		pkt = append(pkt, 0x60, 0x00, 0x00, 0x00) // inner version=6
		pkt = append(pkt, 0x00, 0x00)             // payload_len
		pkt = append(pkt, 59)                     // nexthdr = no next header
		pkt = append(pkt, 64)                     // hop_limit
		innerSrc := netip.MustParseAddr("2001:db8::1").As16()
		pkt = append(pkt, innerSrc[:]...)
		innerDst := netip.MustParseAddr("2001:db8::2").As16()
		pkt = append(pkt, innerDst[:]...)
	case innerV4:
		// struct usid_iphdr, 20 bytes packed: ver_ihl, tos, tot_len,
		// id, frag_off, ttl, protocol, check, saddr[4], daddr[4], plus a
		// payload -- bpf_skb_adjust_room (step 7's strip) needs the
		// resulting packet to clear a minimum size the kernel enforces
		// independent of anything usid_ingress itself checks; a
		// header-only inner packet (as innerV6 above effectively is,
		// with no payload) is fine at IPv6's larger 40-byte header size,
		// but a bare 20-byte IPv4 header is not -- confirmed empirically
		// against a real kernel, not a documented constraint. The
		// payload length here is arbitrary, chosen only to clear it with
		// margin; usid_ingress never reads inner payload bytes.
		const innerV4PayloadLen = 60
		pkt = append(pkt, 0x45, 0x00) // version=4, ihl=5; tos=0
		totLen := uint16(20 + innerV4PayloadLen)
		pkt = append(pkt, byte(totLen>>8), byte(totLen)) // tot_len
		pkt = append(pkt, 0x00, 0x00)                    // id
		pkt = append(pkt, 0x00, 0x00)                    // frag_off
		pkt = append(pkt, 64)                            // ttl
		pkt = append(pkt, 59)                            // protocol = no next header
		pkt = append(pkt, 0x00, 0x00)                    // checksum (unchecked by usid_ingress)
		pkt = append(pkt, 198, 51, 100, 1)               // saddr 198.51.100.1
		pkt = append(pkt, 198, 51, 100, 2)               // daddr 198.51.100.2
		pkt = append(pkt, make([]byte, innerV4PayloadLen)...)
	case innerUnknownVersion:
		// A version nibble of 5 matches neither the ==6 nor ==4 branch.
		pkt = append(pkt, 0x50, 0x00, 0x00, 0x00)
		pkt = append(pkt, 0x00, 0x00)
		pkt = append(pkt, 59)
		pkt = append(pkt, 64)
		innerSrc := netip.MustParseAddr("2001:db8::1").As16()
		pkt = append(pkt, innerSrc[:]...)
		innerDst := netip.MustParseAddr("2001:db8::2").As16()
		pkt = append(pkt, innerDst[:]...)
	case innerMalformedTruncated:
		// Present but zero bytes long: usid.c's `(void*)(inner+1) >
		// data_end` bounds check must reject this before even reading
		// the version nibble.
	case innerExtHeaderSRH:
		// A byte that looks exactly like a well-formed IPv6 inner
		// header's version nibble (6) -- proving the program rejects
		// this on outerNextHdr (43, set above) alone, before it ever
		// gets here to read this byte as a version nibble.
		pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
		pkt = append(pkt, 0x00, 0x00)
		pkt = append(pkt, 59)
		pkt = append(pkt, 64)
		innerSrc := netip.MustParseAddr("2001:db8::1").As16()
		pkt = append(pkt, innerSrc[:]...)
		innerDst := netip.MustParseAddr("2001:db8::2").As16()
		pkt = append(pkt, innerDst[:]...)
	}

	return pkt
}

// sumPerCPU reads a per-CPU counter map entry and sums every CPU's slot,
// regardless of which CPU BPF_PROG_TEST_RUN happened to execute on.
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

// assertOnlyDropReason asserts that exactly one drop_reasons index is
// non-zero (with the expected count), and every other index remains zero
// -- proving the drop was attributed to the right cause and no other path
// was also triggered.
func assertOnlyDropReason(t *testing.T, m *ebpf.Map, want uint32, wantCount uint64) {
	t.Helper()
	for i := range DropReasonCount {
		got := sumPerCPU(t, m, i)
		switch {
		case i == want && got != wantCount:
			t.Errorf("drop_reasons[%d] = %d, want %d", i, got, wantCount)
		case i != want && got != 0:
			t.Errorf("drop_reasons[%d] = %d, want 0 (unexpected drop reason triggered)", i, got)
		}
	}
}

var baseUSID = testUSID{block: 0x0102030405AA, nodeID: 0x0010, function: uformat.FunctionEndDT46, argument: 0x123}

// TestUsidIngress_LocatorMissFailsOpen covers design plan §4.2 step 2 /
// R6: traffic whose destination doesn't match any registered locator_table
// entry (i.e. not one of this node's uSID Blocks) passes through
// completely unmodified -- TC_ACT_OK, no drop counted.
func TestUsidIngress_LocatorMissFailsOpen(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	// Register some other, unrelated /64 -- proves this is a real
	// per-entry miss, not just "the map happens to be empty".
	other := testUSID{block: 0xFFEEDDCCBBAA, nodeID: 0x0002, function: uformat.FunctionEndDT46, argument: 0x001}
	if err := objs.LocatorTable.Put(other.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}

	dst := baseUSID.addr(t)
	src := netip.MustParseAddr("2001:db8:ffff::1")
	pkt := buildPacket(t, dst, src, false)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d)", ret, tcActUnspec)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet was mutated on a locator_table miss:\n in: % x\nout: % x", pkt, out)
	}
	assertOnlyDropReason(t, objs.DropReasons, 0, 0) // no drop reason should have fired at all
}

// TestUsidIngress_NonIPv6FailsOpen covers R6 for traffic that isn't IPv6
// at all -- verifies step 1's parse gate, not just step 2's lookup.
func TestUsidIngress_NonIPv6FailsOpen(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	if err := objs.LocatorTable.Put(baseUSID.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}

	pkt := buildPacket(t, baseUSID.addr(t), netip.MustParseAddr("2001:db8::1"), false)
	pkt[12], pkt[13] = 0x08, 0x00 // rewrite ethertype to ETH_P_IP

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d)", ret, tcActUnspec)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet was mutated on a non-IPv6 frame:\n in: % x\nout: % x", pkt, out)
	}
}

// TestUsidIngress_UnknownFunctionDropsCounted covers design plan §4.2 step
// 4: a locator_table hit whose Function has no function_table entry is
// dropped, not passed through (the packet was already claimed by the
// locator match), and the drop is attributed to
// DROP_REASON_UNKNOWN_FUNCTION specifically. This also exercises R2/step 3
// indirectly: reaching this drop reason (rather than a locator miss)
// proves Function was correctly read from the unmutated packet.
func TestUsidIngress_UnknownFunctionDropsCounted(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: 0x3, argument: 0x123}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	// Deliberately do not populate function_table for Function 0x3.

	pkt := buildPacket(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), false)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet was mutated on a function_table miss:\n in: % x\nout: % x", pkt, out)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnknownFunction, 1)
}

// TestUsidIngress_UnsupportedBehaviorDropsCounted covers ecv's review of
// #281: a function_table entry whose behavior isn't BEHAVIOR_END_DT46 (here,
// BEHAVIOR_END_DT2 -- reserved for a future L2 uEnd.DT2 path this program
// doesn't implement) must be dropped and counted as
// DROP_REASON_UNSUPPORTED_BEHAVIOR before step 5/6's Argument/vrf_table
// lookup ever runs, not silently decapsulated as if it were DT46. #740 makes
// Function 0xE and 0xF fully independent service universes (VRF ID + L3
// lookup vs. EVI ID + Bridge Domain MAC lookup); reaching
// DROP_REASON_UNSUPPORTED_BEHAVIOR here, rather than DROP_REASON_UNKNOWN_
// ARGUMENT, proves the behavior gate fired before any vrf_table lookup was
// attempted (vrf_table is deliberately left unpopulated for this Argument).
func TestUsidIngress_UnsupportedBehaviorDropsCounted(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT2, argument: 0x123}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	const behaviorEndDT2 = 2 // usid.c's enum function_behavior; not yet implemented by this program
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: behaviorEndDT2}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	// Deliberately do not populate vrf_table for this Argument.

	pkt := buildPacket(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), false)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet was mutated on a behavior-gate drop:\n in: % x\nout: % x", pkt, out)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnsupportedBehavior, 1)
}

// TestUsidIngress_UnknownArgumentDropsCounted covers design plan §4.2 step
// 6 and R4: a locator+function match whose Argument has no vrf_table entry
// is dropped and counted as DROP_REASON_UNKNOWN_ARGUMENT. Reaching this
// drop reason (rather than DROP_REASON_UNKNOWN_FUNCTION) proves
// function_table matched and Argument was correctly read at its fixed
// offset with no mutation of the packet -- this is this milestone's "no
// mutation" exit criterion, exercised at the latest point before any
// mutation (bpf_skb_adjust_room) could occur.
func TestUsidIngress_UnknownArgumentDropsCounted(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x123}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	// Deliberately do not populate vrf_table for this Argument.

	pkt := buildPacket(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), false)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated on a vrf_table miss (Function/Argument extraction must not mutate, R2):\n in: % x\nout: % x",
			pkt, out)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnknownArgument, 1)
}

// TestUsidIngress_ReservedArgumentZeroAlwaysMisses covers design plan R4 /
// §5.1 specifically: Argument 0x000 is reserved and must never be
// registered into vrf_table, so it always misses -- not because of a
// special-cased runtime check, but simply because nothing ever put an
// entry there. This test proves that by registering locator_table and
// function_table (so the packet gets as far as the vrf_table lookup) and
// confirming Argument 0x000 still drops as DROP_REASON_UNKNOWN_ARGUMENT.
func TestUsidIngress_ReservedArgumentZeroAlwaysMisses(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x000}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	// vrf_table intentionally has no entry at all for this Block --
	// not even at key (block<<12 | 0) -- mirroring the real system,
	// where usidmap.Register (design plan §5.1) refuses to ever accept
	// argument==0 in the first place.

	pkt := buildPacket(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), false)

	ret, _, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnknownArgument, 1)
}

// TestUsidIngress_VRFTableMatchReachesFIBLookup covers design plan §4.2
// step 6: a full locator+function+vrf_table match. There is no real route
// in the (arbitrary, almost certainly nonexistent) VRF table id used here,
// so bpf_fib_lookup() itself fails -- but reaching DROP_REASON_FIB_LOOKUP_
// FAILED, rather than DROP_REASON_UNKNOWN_ARGUMENT, is only possible if
// vrf_table's entry was found and its vrf_table_id value was read and
// passed into bpf_fib_lookup (step 8), which is exactly what "vrf_table
// match" means. Verifying an actual successful FIB resolution + redirect
// requires a real kernel route/VRF/interface and belongs at the
// integration/e2e layer (design plan §7's testing-strategy table), not
// this BPF_PROG_TEST_RUN-level unit test.
func TestUsidIngress_VRFTableMatchReachesFIBLookup(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x123}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	const bogusVRFTableID = 0x2A2A2A // astronomically unlikely to exist on the test host
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: bogusVRFTableID}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	pkt := buildPacket(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), true /* inner IPv6 header present */)

	ret, _, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d) (fib_lookup against a nonexistent VRF table must fail, not succeed)",
			ret, tcActShot)
	}

	got := sumPerCPU(t, objs.DropReasons, DropReasonFibLookupFailed)
	if got != 1 {
		t.Errorf("drop_reasons[fib_lookup_failed] = %d, want 1 (vrf_table entry must have been found and used)", got)
	}
	if unknownArg := sumPerCPU(t, objs.DropReasons, DropReasonUnknownArgument); unknownArg != 0 {
		t.Errorf("drop_reasons[unknown_argument] = %d, want 0 -- vrf_table should have matched, not missed", unknownArg)
	}

	// Confirm the hit counters in vrf_table's own value were updated
	// (design plan R8: per-Argument hit counters back the migration
	// gate's "confirmed zero hits" check).
	var vrfVal UsidVrfValue
	if err := objs.VrfTable.Lookup(usid.vrfKey(), &vrfVal); err != nil {
		t.Fatalf("lookup vrf_table entry: %v", err)
	}
	if vrfVal.Packets != 1 {
		t.Errorf("vrf_table packets = %d, want 1", vrfVal.Packets)
	}
	if vrfVal.Bytes == 0 {
		t.Errorf("vrf_table bytes = 0, want > 0 (skb->len at time of match)")
	}
	if vrfVal.LastSeenNs == 0 {
		t.Errorf("vrf_table last_seen_ns = 0, want a real bpf_ktime_get_ns() reading")
	}
}

// TestUsidIngress_NeverTouchesVPCAttributionTable proves
// vpc_attribution_table (datum-cloud/enhancements#878's byte-accounting
// attribution, populated only by userspace at CNI ADD time -- see
// internal/plumbing/ebpf/usidmap.VPCAttributionTable) is genuinely inert
// from usid_ingress's own perspective: a claimed, successfully-matched
// packet must leave a pre-seeded entry byte-for-byte unread and unwritten.
// This is the property that lets the map's schema change independently of
// vrf_table's own ErrMapIncompatible reload path -- see the map's doc
// comment in usid.c.
func TestUsidIngress_NeverTouchesVPCAttributionTable(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x123}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: 0x2A2A2A}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}
	seeded := UsidVpcAttributionValue{Vpc: 0xC0FFEE, VpcAttachment: 0x42, Generation: 1}
	if err := objs.VpcAttributionTable.Put(usid.vrfKey(), seeded); err != nil {
		t.Fatalf("populate vpc_attribution_table: %v", err)
	}

	pkt := buildPacket(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), true /* inner IPv6 header present */)

	if _, _, err := objs.UsidIngress.Test(pkt); err != nil {
		t.Fatalf("program test-run: %v", err)
	}

	var got UsidVpcAttributionValue
	if err := objs.VpcAttributionTable.Lookup(usid.vrfKey(), &got); err != nil {
		t.Fatalf("lookup vpc_attribution_table entry: %v", err)
	}
	if got != seeded {
		t.Errorf("vpc_attribution_table entry = %+v after usid_ingress ran, want unchanged %+v "+
			"(usid_ingress must never read or write this map)", got, seeded)
	}

	var count int
	var rawKey uint64
	var val UsidVpcAttributionValue
	it := objs.VpcAttributionTable.Iterate()
	for it.Next(&rawKey, &val) {
		count++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate vpc_attribution_table: %v", err)
	}
	if count != 1 {
		t.Errorf("vpc_attribution_table has %d entries after usid_ingress ran, want exactly 1 "+
			"(the pre-seeded one -- usid_ingress must never write a new entry)", count)
	}
}

// TestUsidIngress_InnerIPv4ReachesFIBLookup covers step 7's inner-IPv4
// branch (usid.c's `inner_version == 4` case), which
// TestUsidIngress_VRFTableMatchReachesFIBLookup above never exercises
// (its packets are always inner-IPv6) -- proving the v4 header actually
// parses (family/addr fields populated, h_proto rewritten) and the
// program reaches the FIB lookup, using the same bogus-VRF-table trick to
// prove that without needing real routing state.
func TestUsidIngress_InnerIPv4ReachesFIBLookup(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x124}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	const bogusVRFTableID = 0x2B2B2B
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: bogusVRFTableID}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	pkt := buildPacketWithInner(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerV4)

	ret, _, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d) (fib_lookup against a nonexistent VRF table must fail, not succeed)",
			ret, tcActShot)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonFibLookupFailed); got != 1 {
		t.Errorf("drop_reasons[fib_lookup_failed] = %d, want 1 (inner-IPv4 must parse and reach FIB lookup)", got)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonUnknownInnerVer); got != 0 {
		t.Errorf("drop_reasons[unknown_inner_version] = %d, want 0 -- a v4 header must not be misclassified", got)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonMalformedInner); got != 0 {
		t.Errorf("drop_reasons[malformed_inner] = %d, want 0 -- a well-formed v4 header must parse cleanly", got)
	}
}

// TestUsidIngress_UnknownInnerVersionDropped covers the inner-header
// version nibble matching neither 6 nor 4 (usid.c's final `else` branch
// of step 7's parse) -- a case no other test exercises.
func TestUsidIngress_UnknownInnerVersionDropped(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x125}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: 0x2C2C2C}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	pkt := buildPacketWithInner(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerUnknownVersion)

	ret, _, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnknownInnerVer, 1)
}

// TestUsidIngress_UnexpectedNextHdrDropped covers the nexthdr gate ahead of
// step 7's inner-header parse: outer ip6->nexthdr naming an extension
// header (here, a Routing header/SRH -- the shape a peer still on full
// encap, rather than uSID reduced encap, would send) must be dropped and
// counted as DROP_REASON_UNEXPECTED_NEXTHDR, distinctly from
// DROP_REASON_UNKNOWN_INNER_VERSION -- even though the byte sitting at the
// inner-header offset is a well-formed IPv6 version nibble that would
// otherwise pass the version check. Before this gate existed, this exact
// packet shape was misread as the inner packet itself and produced no
// distinguishable signal from a genuinely malformed/garbled inner header.
func TestUsidIngress_UnexpectedNextHdrDropped(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x127}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: 0x2E2E2E}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	pkt := buildPacketWithInner(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerExtHeaderSRH)

	ret, _, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnexpectedNextHdr, 1)
}

// TestUsidIngress_MalformedInnerDropped covers an inner packet present in
// name only (zero bytes after the stripped outer header) -- usid.c's
// bounds check on `inner+1 > data_end` must reject this before even
// reading the version nibble, rather than reading past the packet.
func TestUsidIngress_MalformedInnerDropped(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x126}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: 0x2D2D2D}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	pkt := buildPacketWithInner(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerMalformedTruncated)

	ret, _, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonMalformedInner, 1)
}

// TestUsidIngress_VRFTableKeyIncludesBlock covers design plan R8/§4.4's
// requirement that vrf_table's key is (Block, Argument), not Argument
// alone: two uSID Blocks sharing the same Argument value (as R8's
// make-before-break migration deliberately produces -- one live entry
// under an old Block, one under a new one) must be counted and matched
// independently. Registering vrf_table only under Block A and sending a
// packet for the *same* Argument under Block B must still miss, proving
// the program's vrf_key composition genuinely folds in the matched Block
// rather than only the Argument bits.
func TestUsidIngress_VRFTableKeyIncludesBlock(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const sharedArgument = 0x123
	blockA := testUSID{block: 0x0102030405AA, nodeID: 0x0010, function: uformat.FunctionEndDT46, argument: sharedArgument}
	blockB := testUSID{block: 0x0A0B0C0D0E0F, nodeID: 0x0011, function: uformat.FunctionEndDT46, argument: sharedArgument}

	for _, u := range []testUSID{blockA, blockB} {
		if err := objs.LocatorTable.Put(u.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
			t.Fatalf("populate locator_table for block %#x: %v", u.block, err)
		}
		if err := objs.FunctionTable.Put(u.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
			t.Fatalf("populate function_table for block %#x: %v", u.block, err)
		}
	}
	// Only Block A gets a vrf_table entry for the shared Argument.
	if err := objs.VrfTable.Put(blockA.vrfKey(), UsidVrfValue{VrfTableId: 0x2A2A2A}); err != nil {
		t.Fatalf("populate vrf_table for block A: %v", err)
	}

	pkt := buildPacket(t, blockB.addr(t), netip.MustParseAddr("2001:db8::1"), false)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d) -- Block B has no vrf_table entry for this Argument", ret, tcActShot)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated on a vrf_table miss:\n in: % x\nout: % x", pkt, out)
	}
	assertOnlyDropReason(t, objs.DropReasons, DropReasonUnknownArgument, 1)

	// Block A's entry must be completely untouched by Block B's packet.
	var vrfVal UsidVrfValue
	if err := objs.VrfTable.Lookup(blockA.vrfKey(), &vrfVal); err != nil {
		t.Fatalf("lookup vrf_table entry for block A: %v", err)
	}
	if vrfVal.Packets != 0 {
		t.Errorf("block A's vrf_table packets = %d, want 0 -- Block B's packet must not match Block A's entry",
			vrfVal.Packets)
	}
}

// buildPacketWithV6Addrs is buildPacketWithInner's sibling for tests that
// need to control the *inner* packet's own source/destination (the DSR
// redesign's NPTv6/vip_xlat tests below) -- innerV6's own hardcoded
// addresses aren't enough there.
func buildPacketWithV6Addrs(t *testing.T, outerDst, outerSrc, innerSrc, innerDst netip.Addr) []byte {
	t.Helper()

	pkt := make([]byte, 0, ethHeaderLen+ip6HeaderLen+ip6HeaderLen+4)
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x86, 0xDD)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	pkt = append(pkt, 0x00, 0x00)
	pkt = append(pkt, 41) // nexthdr = IPv6-in-IPv6
	pkt = append(pkt, 64)
	srcBytes := outerSrc.As16()
	pkt = append(pkt, srcBytes[:]...)
	dstBytes := outerDst.As16()
	pkt = append(pkt, dstBytes[:]...)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	pkt = append(pkt, 0x00, 0x00)
	pkt = append(pkt, 59) // nexthdr = no next header (plain address test, no L4)
	pkt = append(pkt, 64)
	innerSrcBytes := innerSrc.As16()
	pkt = append(pkt, innerSrcBytes[:]...)
	innerDstBytes := innerDst.As16()
	pkt = append(pkt, innerDstBytes[:]...)

	return pkt
}

// nptv6Prefix48 packs prefix's first 48 bits into a 16-byte, zero-padded
// array -- the wire layout UsidNptv6Value.UlaPrefix/PublicPrefix expect,
// matching internal/plumbing/nptv6.prefixChecksum's identical assumption.
func nptv6Prefix48(t *testing.T, prefix string) [16]byte {
	t.Helper()
	addr, err := netip.ParseAddr(prefix)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", prefix, err)
	}
	return addr.As16()
}

// TestUsidIngress_NPTv6TranslatesDestinationBeforeFIBLookup covers the DSR
// redesign's component 2 (design plan §2): an inner packet's destination
// must be translated from the tenant's PublicPrefix back to its own
// ULAPrefix *before* the FIB lookup (step 8), using the same RFC 6296 §3.6
// worked example internal/plumbing/nptv6's own test vector pins
// (FD01:0203:0405::/48 <-> 2001:0DB8:0001::/48, adjustment 0xD54F) --
// cross-validating the C and Go implementations of the identical algorithm
// against the identical published numbers. As in
// TestUsidIngress_VRFTableMatchReachesFIBLookup, the FIB lookup itself
// still fails (no real route for the bogus VRF table id), but reaching
// DROP_REASON_FIB_LOOKUP_FAILED -- and, more directly, the translated
// destination bytes actually present in the returned packet -- can only
// happen if the translation ran first.
func TestUsidIngress_NPTv6TranslatesDestinationBeforeFIBLookup(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x321}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	const bogusVRFTableID = 0x2B2B2B
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: bogusVRFTableID}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}
	if err := objs.Nptv6Table.Put(usid.vrfKey(), UsidNptv6Value{
		UlaPrefix:    nptv6Prefix48(t, "fd01:203:405::"),
		PublicPrefix: nptv6Prefix48(t, "2001:db8:1::"),
		PrefixLen:    48,
		Adjustment:   0xD54F,
	}); err != nil {
		t.Fatalf("populate nptv6_table: %v", err)
	}

	// Inner destination is the tenant's PUBLIC address -- specifically the
	// RFC 6296 §3.6 worked example's own *forward*-translated address
	// (2001:0DB8:0001:D550::1234, itself FD01:0203:0405:0001::1234's
	// public form), so this test's expected reverse-translated ULA result
	// is the RFC's own published number, not an arbitrarily chosen public
	// address whose "expected" ULA would have to be independently derived
	// (subnet words aren't equal across the translation, only offset by
	// the adjustment -- picking a public subnet word with no known-correct
	// ULA counterpart would make this test's own expectation the thing
	// that needs proving).
	innerDst := netip.MustParseAddr("2001:db8:1:d550::1234")
	innerSrc := netip.MustParseAddr("2001:db8:ffff::1")
	pkt := buildPacketWithV6Addrs(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerSrc, innerDst)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Fatalf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonFibLookupFailed); got != 1 {
		t.Errorf("drop_reasons[fib_lookup_failed] = %d, want 1 (nptv6 lookup must not have short-circuited processing)", got)
	}

	// Post-strip layout: eth(14) + inner ip6 header, daddr at bytes
	// 14+24..14+40 (vtc_flow(4)+payload_len(2)+nexthdr(1)+hop_limit(1)+
	// saddr(16) = 24 bytes precede daddr).
	const daddrOffset = ethHeaderLen + 24
	if len(out) < daddrOffset+16 {
		t.Fatalf("output packet too short (%d bytes) to contain a translated daddr", len(out))
	}
	wantDaddr := netip.MustParseAddr("fd01:203:405:1::1234").As16() // == FD01:0203:0405:0001::1234
	var gotDaddr [16]byte
	copy(gotDaddr[:], out[daddrOffset:daddrOffset+16])
	if gotDaddr != wantDaddr {
		t.Errorf("inner daddr after NPTv6 translation = %x, want %x (RFC 6296 §3.6 worked example)",
			gotDaddr, wantDaddr)
	}

	// The inner source (not covered by this VRF's translation direction)
	// must be left completely unmodified.
	const saddrOffset = ethHeaderLen + 8
	wantSaddr := innerSrc.As16()
	var gotSaddr [16]byte
	copy(gotSaddr[:], out[saddrOffset:saddrOffset+16])
	if gotSaddr != wantSaddr {
		t.Errorf("inner saddr changed unexpectedly: got %x, want %x", gotSaddr, wantSaddr)
	}
}

// udp6Checksum computes RFC 2460 §8.1's IPv6 UDP checksum from scratch
// (1's-complement sum of the pseudo-header + UDP header + payload, then
// complemented) -- an independent reference implementation used only to
// verify apply_vip_xlat's *incremental* bpf_l4_csum_replace update landed
// on the identical final value a full recompute would, not to exercise
// anything in usid.c itself.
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
	sum += uint32(17) // next header = UDP, the other 3 pseudo-header bytes are zero
	add16(udpHeaderAndPayload)
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// TestUsidIngress_VIPXlatRewritesAddrPortAndChecksum covers the DSR
// redesign's component 0.1 tap-VIP substitution (design plan §0.1): an
// inner UDP packet destined to VIPAddress:VIPPort must be rewritten to
// BackendAddress:BackendPort *and* have a checksum that verifies against
// an independent full recompute -- proving apply_vip_xlat's incremental
// bpf_l4_csum_replace calls, not just the address/port bytes themselves,
// are correct. This is the one rewrite in usid.c with no other test
// coverage anywhere in this repo (no tap/VM containerlab fixture exists
// yet -- design plan §8) and the residual-risk note in apply_vip_xlat's
// own doc comment refers to; this test is the first real evidence for it.
func TestUsidIngress_VIPXlatRewritesAddrPortAndChecksum(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x654}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	const bogusVRFTableID = 0x2C2C2C
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: bogusVRFTableID}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	vip := netip.MustParseAddr("2001:db8:5:5::100")
	backend := netip.MustParseAddr("fd20:60::5:5")
	const vipPort, backendPort = 8080, 30080

	key := UsidVipXlatKey{
		Block: usid.block, Argument: usid.argument, Proto: 17, /* UDP */
		Port: bswap16(vipPort), Addr: vip.As16(),
	}
	if err := objs.VipXlatTable.Put(key, UsidVipXlatValue{
		Addr: backend.As16(), Port: bswap16(backendPort),
	}); err != nil {
		t.Fatalf("populate vip_xlat_table: %v", err)
	}

	innerSrc := netip.MustParseAddr("2001:db8:ffff::1")
	const clientPort = 54321
	payload := []byte("hello")

	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], clientPort)
	binary.BigEndian.PutUint16(udp[2:4], vipPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	origCsum := udp6Checksum(innerSrc.As16(), vip.As16(), udp)
	binary.BigEndian.PutUint16(udp[6:8], origCsum)

	pkt := buildPacketWithUDPInner(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerSrc, vip, udp)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Fatalf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonFibLookupFailed); got != 1 {
		t.Errorf("drop_reasons[fib_lookup_failed] = %d, want 1 (vip_xlat lookup must not have short-circuited)", got)
	}

	const daddrOffset = ethHeaderLen + 24
	const udpOffset = ethHeaderLen + ip6HeaderLen
	var gotDaddr [16]byte
	copy(gotDaddr[:], out[daddrOffset:daddrOffset+16])
	if wantDaddr := backend.As16(); gotDaddr != wantDaddr {
		t.Errorf("daddr after vip_xlat = %x, want %x (backend address)", gotDaddr, wantDaddr)
	}
	gotDstPort := binary.BigEndian.Uint16(out[udpOffset+2 : udpOffset+4])
	if gotDstPort != backendPort {
		t.Errorf("UDP dest port after vip_xlat = %d, want %d", gotDstPort, backendPort)
	}

	gotUDP := out[udpOffset : udpOffset+len(udp)]
	gotCsum := binary.BigEndian.Uint16(gotUDP[6:8])
	udpZeroCsum := append([]byte{}, gotUDP...)
	udpZeroCsum[6], udpZeroCsum[7] = 0, 0
	wantCsum := udp6Checksum(innerSrc.As16(), backend.As16(), udpZeroCsum)
	if gotCsum != wantCsum {
		t.Errorf("UDP checksum after vip_xlat = %#04x, want %#04x (independent full recompute over the "+
			"post-rewrite addr/port) -- apply_vip_xlat's incremental bpf_l4_csum_replace calls produced "+
			"the wrong result", gotCsum, wantCsum)
	}
}

// TestUsidIngress_VIPXlatSurvivesIdenticalPortEgressRow is the kernel-level
// regression test for the bug found live in containerlab: a binding that
// keeps the *same* port number on both the VIP and the backend (ns60's own
// binding uses port 80 both ways) used to collapse the ingress and egress
// rows into one map entry, since (block, argument, proto, port) alone was
// the whole key -- struct vip_xlat_key's Direction field is what now keeps
// them distinct. This test populates *both* rows at the identical port (as
// vip_xlat.go's RegisterIngress/RegisterEgress genuinely would for such a
// binding) and proves usid_ingress still resolves its own (Direction =
// USID_VIP_XLAT_DIR_INGRESS) row correctly rather than reading back the
// coexisting egress row's value.
func TestUsidIngress_VIPXlatSurvivesIdenticalPortEgressRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	usid := testUSID{block: baseUSID.block, nodeID: baseUSID.nodeID, function: uformat.FunctionEndDT46, argument: 0x654}
	if err := objs.LocatorTable.Put(usid.locatorKey(t), UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(usid.functionKey(t), UsidFunctionValue{Behavior: 1}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	const bogusVRFTableID = 0x2C2C2C
	if err := objs.VrfTable.Put(usid.vrfKey(), UsidVrfValue{VrfTableId: bogusVRFTableID}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}

	vip := netip.MustParseAddr("2001:db8:6060::1")
	backend := netip.MustParseAddr("fd20:60:ff03::100:0")
	const port = 80 // deliberately identical on both sides, unlike the test above

	ingressKey := UsidVipXlatKey{
		Block: usid.block, Argument: usid.argument, Proto: 17, /* UDP */
		Direction: usidVIPXlatDirIngress, Port: bswap16(port), Addr: vip.As16(),
	}
	if err := objs.VipXlatTable.Put(ingressKey, UsidVipXlatValue{
		Addr: backend.As16(), Port: bswap16(port),
	}); err != nil {
		t.Fatalf("populate vip_xlat_table (ingress row): %v", err)
	}
	// The coexisting egress row RegisterEgress would also write for this
	// same binding -- same (block, argument, proto, port), opposite
	// direction and value. If Direction didn't distinguish them, this Put
	// would have overwritten the ingress row above.
	egressKey := UsidVipXlatKey{
		Block: usid.block, Argument: usid.argument, Proto: 17,
		Direction: usidVIPXlatDirEgress, Port: bswap16(port), Addr: backend.As16(),
	}
	if err := objs.VipXlatTable.Put(egressKey, UsidVipXlatValue{
		Addr: vip.As16(), Port: bswap16(port),
	}); err != nil {
		t.Fatalf("populate vip_xlat_table (egress row): %v", err)
	}

	innerSrc := netip.MustParseAddr("2001:db8:ffff::1")
	const clientPort = 54321
	payload := []byte("hello")

	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], clientPort)
	binary.BigEndian.PutUint16(udp[2:4], port)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	origCsum := udp6Checksum(innerSrc.As16(), vip.As16(), udp)
	binary.BigEndian.PutUint16(udp[6:8], origCsum)

	pkt := buildPacketWithUDPInner(t, usid.addr(t), netip.MustParseAddr("2001:db8::1"), innerSrc, vip, udp)

	ret, out, err := objs.UsidIngress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Fatalf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}

	const daddrOffset = ethHeaderLen + 24
	const udpOffset = ethHeaderLen + ip6HeaderLen
	var gotDaddr [16]byte
	copy(gotDaddr[:], out[daddrOffset:daddrOffset+16])
	if wantDaddr := backend.As16(); gotDaddr != wantDaddr {
		t.Errorf("daddr after vip_xlat = %x, want %x (backend address) -- got the egress row's value instead, "+
			"meaning Direction failed to keep the two rows apart", gotDaddr, wantDaddr)
	}
	gotDstPort := binary.BigEndian.Uint16(out[udpOffset+2 : udpOffset+4])
	if gotDstPort != port {
		t.Errorf("UDP dest port after vip_xlat = %d, want %d", gotDstPort, port)
	}
}

// usidVIPXlatDirIngress/usidVIPXlatDirEgress mirror usid.c's
// USID_VIP_XLAT_DIR_INGRESS/USID_VIP_XLAT_DIR_EGRESS -- bpf2go generates no
// symbol for a #define, so tests that need to populate vip_xlat_table with
// an explicit direction (anything beyond the ingress-direction default a
// zero-value UsidVipXlatKey already produces) name the raw values here
// once, rather than each hard-coding a bare 0/1.
const (
	usidVIPXlatDirIngress = 0
	usidVIPXlatDirEgress  = 1
)

// bswap16 is netip.Addr-adjacent test glue: UsidVipXlatKey/Value's Port
// fields are __be16 (network/big-endian) on the C side; bpf2go generates
// them as a plain uint16 Go field with no automatic byte-swap, so tests
// populating those maps must swap explicitly, matching what usid.c's own
// __builtin_bswap16 calls do to wire-format port values throughout.
func bswap16(v uint16) uint16 { return v<<8 | v>>8 }

// buildPacketWithUDPInner is buildPacketWithV6Addrs's sibling for the
// vip_xlat test above: same outer/inner IPv6 headers, but nexthdr=17 (UDP)
// and udp (a complete, already-checksummed UDP header+payload) appended
// after the inner IPv6 header instead of nothing.
func buildPacketWithUDPInner(t *testing.T, outerDst, outerSrc, innerSrc, innerDst netip.Addr, udp []byte) []byte {
	t.Helper()

	pkt := make([]byte, 0, ethHeaderLen+ip6HeaderLen+ip6HeaderLen+len(udp))
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x86, 0xDD)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	pkt = append(pkt, 0x00, 0x00)
	pkt = append(pkt, 41) // outer nexthdr = IPv6-in-IPv6
	pkt = append(pkt, 64)
	outerSrcBytes := outerSrc.As16()
	pkt = append(pkt, outerSrcBytes[:]...)
	outerDstBytes := outerDst.As16()
	pkt = append(pkt, outerDstBytes[:]...)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	payloadLen := uint16(len(udp))
	pkt = append(pkt, byte(payloadLen>>8), byte(payloadLen))
	pkt = append(pkt, 17) // inner nexthdr = UDP
	pkt = append(pkt, 64)
	innerSrcBytes := innerSrc.As16()
	pkt = append(pkt, innerSrcBytes[:]...)
	innerDstBytes := innerDst.As16()
	pkt = append(pkt, innerDstBytes[:]...)
	pkt = append(pkt, udp...)

	return pkt
}

// TestUsidEgress_NoMappingPassesThroughUnmodified covers usid_egress's
// common case (design plan §0.1, §2): most attachments have neither an
// NPTv6 mapping nor an active tap-VIP substitution, and this program must
// never touch their traffic -- TC_ACT_UNSPEC, byte-for-byte unmodified,
// same fail-open contract usid_ingress's own locator-miss path has.
func TestUsidEgress_NoMappingPassesThroughUnmodified(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	pkt := buildPacketWithV6Addrs(t,
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("fd20:60::1"), netip.MustParseAddr("2001:db8:ffff::1"))

	ret, out, err := objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d)", ret, tcActUnspec)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated with no ifindex_vrf_table entry:\n in: % x\nout: % x", pkt, out)
	}
}

// ipv4HeaderLen is struct usid_iphdr's fixed size (usid.c) -- this file's
// test packets never carry IPv4 options, so the header is always exactly
// this long, mirroring ip6HeaderLen's identical role for usid_ip6hdr.
const ipv4HeaderLen = 20

// buildPlainIPv4Packet builds a minimal Ethernet+IPv4 frame (header only,
// no payload) with h_proto = ETH_P_IP -- the shape usid_egress's
// egress-routing extension parses directly for an IPv4 VPC's own outbound
// traffic (dst.Egress -- unlike buildPacket/buildPacketWithV6Addrs, no
// outer/inner nesting: this program is not decapsulating anything).
func buildPlainIPv4Packet(t *testing.T, src, dst netip.Addr) []byte {
	t.Helper()
	if !src.Is4() || !dst.Is4() {
		t.Fatalf("buildPlainIPv4Packet: src=%s dst=%s must both be IPv4", src, dst)
	}

	pkt := make([]byte, 0, ethHeaderLen+ipv4HeaderLen)
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x08, 0x00) // h_proto = ETH_P_IP

	pkt = append(pkt, 0x45, 0x00) // ver_ihl=4/5, tos=0
	totLen := uint16(ipv4HeaderLen)
	pkt = append(pkt, byte(totLen>>8), byte(totLen))
	pkt = append(pkt, 0x00, 0x00) // id
	pkt = append(pkt, 0x00, 0x00) // frag_off
	pkt = append(pkt, 64)         // ttl
	pkt = append(pkt, 59)         // protocol = no next header (plain address test, no L4)
	pkt = append(pkt, 0x00, 0x00) // checksum (unvalidated by usid_egress)
	srcBytes := src.As4()
	pkt = append(pkt, srcBytes[:]...)
	dstBytes := dst.As4()
	pkt = append(pkt, dstBytes[:]...)

	return pkt
}

// buildPlainV6PacketWithL4Ports builds a minimal Ethernet+IPv6+TCP frame
// (a full 20-byte TCP header, zero payload) with h_proto = ETH_P_IPV6
// and a single (non-tunneled) IPv6 header -- the shape usid_egress's own
// vip_xlat egress-direction lookup needs (it reads the packet's own
// source port directly after the one IPv6 header it parses).
// buildPacketWithV6Addrs can't serve this: its own outer header is
// hardcoded to nexthdr=41 (IPv6-in-IPv6, matching a usid_ingress decap
// test's needs), so usid_egress's own `ip6->nexthdr == TCP || UDP`
// vip_xlat gate never fires for any packet it builds. A full 20-byte TCP
// header, not just the 4-byte source/dest port pair, is required here:
// apply_vip_xlat's own bpf_l4_csum_replace calls read/write the TCP
// checksum field at a fixed offset (USID_TCP_CSUM_OFFSET = 16) relative
// to the L4 header's start, and fail (silently, by this function's own
// design -- see usid_egress's own comment at its call site) if that
// offset falls outside the packet's bounds, which a 4-byte packet would.
func buildPlainV6PacketWithL4Ports(t *testing.T, src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	t.Helper()
	const (
		tcpProtocol  = 6
		tcpHeaderLen = 20
	)

	pkt := make([]byte, 0, ethHeaderLen+ip6HeaderLen+tcpHeaderLen)
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x86, 0xDD)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	pkt = append(pkt, byte(tcpHeaderLen>>8), byte(tcpHeaderLen))
	pkt = append(pkt, tcpProtocol)
	pkt = append(pkt, 64)
	srcBytes := src.As16()
	pkt = append(pkt, srcBytes[:]...)
	dstBytes := dst.As16()
	pkt = append(pkt, dstBytes[:]...)

	tcp := make([]byte, tcpHeaderLen)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4 // data offset: 5 32-bit words, no options
	pkt = append(pkt, tcp...)

	return pkt
}

func buildPlainV4PacketWithL4Ports(t *testing.T, src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	t.Helper()
	if !src.Is4() || !dst.Is4() {
		t.Fatalf("buildPlainV4PacketWithL4Ports: src=%s dst=%s must both be IPv4", src, dst)
	}
	const tcpHeaderLen = 20
	pkt := buildPlainIPv4Packet(t, src, dst)
	binary.BigEndian.PutUint16(pkt[ethHeaderLen+2:ethHeaderLen+4], ipv4HeaderLen+tcpHeaderLen)
	pkt[ethHeaderLen+9] = 6
	tcp := make([]byte, tcpHeaderLen)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4
	return append(pkt, tcp...)
}

func fragmentServicePacket(t *testing.T, family uint8, src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	t.Helper()
	if family == egressRouteFamilyINET4 {
		pkt := buildPlainV4PacketWithL4Ports(t, src, dst, srcPort, dstPort)
		// A later fragment, at offset 72 with more to follow, whose first
		// fragment was never seen, so its ports are unknown.
		binary.BigEndian.PutUint16(pkt[ethHeaderLen+6:ethHeaderLen+8], 0x2000|72/8)
		return pkt
	}
	pkt := buildPlainV6PacketWithL4Ports(t, src, dst, srcPort, dstPort)
	const fragmentHeaderLen = 8
	fragment := [fragmentHeaderLen]byte{6, 0, 0, 72 | 1, 0, 0, 0, 1}
	pkt[ethHeaderLen+6] = 44
	binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:ethHeaderLen+6], 20+fragmentHeaderLen)
	result := make([]byte, 0, len(pkt)+fragmentHeaderLen)
	result = append(result, pkt[:ethHeaderLen+ip6HeaderLen]...)
	result = append(result, fragment[:]...)
	return append(result, pkt[ethHeaderLen+ip6HeaderLen:]...)
}

// egressRouteFamilyINET6/egressRouteFamilyINET4 mirror usid.c's
// USID_EGRESS_ROUTE_FAMILY_INET6/USID_EGRESS_ROUTE_FAMILY_INET4 -- see
// usidVIPXlatDirIngress/usidVIPXlatDirEgress's identical comment above for
// why bpf2go generates no symbol for a #define.
const (
	egressRouteFamilyINET6 = 0
	egressRouteFamilyINET4 = 1
)

// egressRouteKey builds the LPM key usid_egress's egress-routing extension
// computes for a full (prefixlen == address width) host route -- the only
// shape these tests need, matching how egress.go's own
// RouteEgressAdd/EgressDefaultRouteAdd style callers register either a
// specific host/prefix route or, for the default, prefixlen 0 (the "no
// address bits, always matches" case a table_id+family-only key already
// models -- see hostPrefixBits' own doc comment).
// addr's own byte layout depends on family: usid.c's egress-routing
// extension memsets rkey.addr to zero, then memcpy's *only* the raw
// 4-byte IPv4 destination (ip4->daddr) into its first 4 bytes for an
// INET4 route, or the full 16-byte IPv6 destination for an INET6 one --
// never the IPv4-mapped-IPv6 (::ffff:a.b.c.d) convention netip.Addr.As16
// produces for a v4 address, which would place those same 4 bytes at
// offset 12, not 0. Found by a real test failure (an early draft of this
// helper called addr.As16() unconditionally): the IPv4 test below matched
// nothing at all -- registered under one 16-byte pattern, looked up
// against a different one -- until traced back here.
func egressRouteKey(tableID uint32, family uint8, addr netip.Addr, prefixBits int) UsidEgressRouteKey {
	var a [16]byte
	if family == egressRouteFamilyINET4 {
		v4 := addr.As4()
		copy(a[:4], v4[:])
	} else {
		a = addr.As16()
	}
	return UsidEgressRouteKey{
		Prefixlen: uint32(8*(4+1) + prefixBits),
		TableId:   tableID,
		Family:    family,
		Addr:      a,
	}
}

func serviceRouteKey(addr netip.Addr) UsidServiceRouteKey {
	return UsidServiceRouteKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Protocol: 6,
		Port: bits.ReverseBytes16(8443), Addr: addr.As16(),
	}
}

func serviceAddressMarker(ifindex uint32, addr netip.Addr) UsidServiceAccessKey {
	key := UsidServiceAccessKey{IngressIfindex: ifindex}
	if addr.Is4() {
		key.Family = egressRouteFamilyINET4
		v4 := addr.As4()
		copy(key.Addr[:4], v4[:])
	} else {
		key.Family = egressRouteFamilyINET6
		key.Addr = addr.As16()
	}
	return key
}

func setServiceIdentity(t *testing.T, objs *UsidObjects, token uint64) {
	t.Helper()
	if err := objs.ServicePolicyStateTable.Put(uint32(0), UsidServicePolicyStateValue{Enabled: 1}); err != nil {
		t.Fatalf("enable service policy: %v", err)
	}
	if err := objs.AttachmentIdentityTable.Put(uint32(1), token); err != nil {
		t.Fatalf("populate attachment identity: %v", err)
	}
}

// setUpEgressRouteAttachment registers the two per-attachment lookups
// usid_egress's egress-routing extension needs before it can ever reach
// egress_route_table at all: ifindex_vrf_table (this ifindex belongs to
// block/argument) and vrf_table (that (block, argument) resolves to
// tableID) -- mirroring what internal/cnibgp's registerEBPFDatapath and
// the CNI's own vrf_table.Register call already do together at CNI ADD
// time (usid.c's own struct egress_route_key comment explains why both
// are needed to get from an ifindex to a Linux table id).
//
// Always registers under ifindex 1 -- the default skb->ifindex value
// Program.Test leaves in place when no explicit context is supplied
// (confirmed empirically: it matches lo, not 0), the same value every
// call site below is testing against, so it's hardcoded here rather than
// taken as a parameter every caller would pass identically anyway.
func setUpEgressRouteAttachment(t *testing.T, objs *UsidObjects, block uint64, argument uint16, tableID uint32) {
	t.Helper()
	const ifindex uint32 = 1
	if err := objs.IfindexVrfTable.Put(ifindex, UsidIfindexVrfValue{Block: block, Argument: argument}); err != nil {
		t.Fatalf("populate ifindex_vrf_table: %v", err)
	}
	vrfKey, err := uformat.NewVRFKey(block, argument)
	if err != nil {
		t.Fatalf("NewVRFKey: %v", err)
	}
	if err := objs.VrfTable.Put(uint64(vrfKey), UsidVrfValue{VrfTableId: tableID}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}
}

// setUpNodeSIDBase writes this node's own End.DT46 SID base into
// node_src_addr_table and returns the SID usid_egress must stamp as the outer
// source for an attachment on argument: the base with the Argument field
// spliced into bits 69-80.
//
// Stored with a zero Argument, exactly as srv6.NodeSIDBase produces it. The
// datapath owns that field, filling it from the attachment the packet arrived
// on, which is what makes the source a SID the tenant's own node decapsulates
// into the right VRF rather than an address nothing claims (#550).
func setUpNodeSIDBase(t *testing.T, objs *UsidObjects, base netip.Addr, argument uint16) netip.Addr {
	t.Helper()
	if err := objs.NodeSrcAddrTable.Put(uint32(0), base.As16()); err != nil {
		t.Fatalf("populate node_src_addr_table: %v", err)
	}
	want := base.As16()
	want[8] = (want[8] & 0xF0) | byte(argument>>8)&0x0F
	want[9] = byte(argument)
	return netip.AddrFrom16(want)
}

// TestUsidEgress_RouteMissPassesThroughUnmodified covers the common case
// once egress_route_table exists as a concept at all: an attachment fully
// registered (ifindex_vrf_table + vrf_table both present, exactly as a
// real CNI ADD leaves them) but with no egress_route_table entry covering
// this packet's destination -- e.g. a VRF with no NAT66 default route
// configured and no intra-VPC peer route for this particular prefix
// (yet), or (design plan §5's migration-ordering note) an attachment
// still relying on the kernel-native SEG6 route this extension replaces
// during rollout. Must defer to the kernel (TC_ACT_UNSPEC, byte-for-byte
// unmodified), not drop -- there may still be a valid path via the
// still-installed netlink route, or genuinely none, either of which is
// the kernel's call to make, not this program's.
func TestUsidEgress_RouteMissPassesThroughUnmodified(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, 7)

	pkt := buildPacketWithV6Addrs(t,
		netip.MustParseAddr("2001:db8:ffff::1"), netip.MustParseAddr("fd20:70::1"),
		netip.MustParseAddr("fd20:70::1"), netip.MustParseAddr("2001:db8:ffff::1"))

	ret, out, err := objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d)", ret, tcActUnspec)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated on an egress_route_table miss:\n in: % x\nout: % x", pkt, out)
	}
}

func TestUsidEgress_ServiceRouteAllowsAuthorizedPort(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const (
		tableID     = uint32(7)
		loopback    = uint32(1)
		servicePort = uint16(8443)
	)
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, tableID)
	setServiceIdentity(t, objs, 1)

	service := netip.MustParseAddr("fd20:70::100")
	frontend := netip.MustParseAddr("fd53::53")
	if err := objs.ServiceRouteTable.Put(
		serviceRouteKey(frontend),
		UsidServiceRouteValue{
			TargetIfindex: loopback, Mode: 1, ConsumerToken: 1, ProducerToken: 1, BackendAddr: service.As16(),
		},
	); err != nil {
		t.Fatalf("populate service_route_table: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(UsidServiceAccessKey{
		IngressIfindex: loopback,
		Family:         egressRouteFamilyINET6,
		Protocol:       6,
		Port:           bits.ReverseBytes16(servicePort),
		Addr:           frontend.As16(),
	}, UsidServiceAccessValue{AttachmentToken: 1}); err != nil {
		t.Fatalf("populate service_access_table: %v", err)
	}

	pkt := buildPlainV6PacketWithL4Ports(t,
		netip.MustParseAddr("fd20:70::2"), frontend, 49152, servicePort)
	ret, out, err := objs.UsidServiceEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		t.Errorf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
	}
	const ipv6HopLimitOffset = 14 + 7
	if got, want := out[ipv6HopLimitOffset], pkt[ipv6HopLimitOffset]-1; got != want {
		t.Errorf("IPv6 hop limit = %d, want %d", got, want)
	}
	if got := netip.AddrFrom16([16]byte(out[22:38])); got != netip.MustParseAddr("fd20:70::2") {
		t.Errorf("source = %s, want original consumer fd20:70::2", got)
	}
	if got := netip.AddrFrom16([16]byte(out[38:54])); got != service {
		t.Errorf("destination = %s, want endpoint %s", got, service)
	}
	if got := sumPerCPU(t, objs.DropReasons, 40); got != 0 {
		t.Errorf("drop_reasons[service_route_denied] = %d, want 0", got)
	}
	peerKey := UsidServicePeerKey{Ifindex: loopback, Family: egressRouteFamilyINET6}
	peer := UsidServicePeerValue{Token: 99, Address: netip.MustParseAddr("fd20::4").As16()}
	if err := objs.ServicePeerTable.Put(peerKey, peer); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := objs.UsidServiceEgress.Test(pkt); err != nil || ret != tcActShot {
		t.Fatalf("stale attachment next hop verdict = %d, err = %v; want drop", ret, err)
	}
	peer.Token = 1
	if err := objs.ServicePeerTable.Put(peerKey, peer); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := objs.UsidServiceEgress.Test(pkt); err != nil || ret != tcActRedirect {
		t.Fatalf("current attachment next hop verdict = %d, err = %v; want redirect", ret, err)
	}
	// Simulate deletion and immediate kernel ifindex reuse. The stale route and
	// access keys still match ifindex 1, but their old incarnation token must
	// not authorize the replacement interface.
	setServiceIdentity(t, objs, 2)
	if ret, _, err := objs.UsidServiceEgress.Test(pkt); err != nil || ret != tcActShot {
		t.Fatalf("request after identity rotation verdict = %d, err = %v; want TC_ACT_SHOT", ret, err)
	}
}

func TestUsidEgress_ServiceRouteDropsUnauthorizedPort(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID = uint32(7)
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, tableID)
	setServiceIdentity(t, objs, 1)

	service := netip.MustParseAddr("fd20:70::100")
	if err := objs.ServiceRouteTable.Put(
		serviceRouteKey(service),
		UsidServiceRouteValue{TargetIfindex: 1, Mode: 1, ConsumerToken: 1, ProducerToken: 1, BackendAddr: service.As16()},
	); err != nil {
		t.Fatalf("populate service_route_table: %v", err)
	}

	pkt := buildPlainV6PacketWithL4Ports(t,
		netip.MustParseAddr("fd20:70::2"), service, 49152, 8443)
	ret, out, err := objs.UsidServiceEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated on denied service route:\n in: % x\nout: % x", pkt, out)
	}
	if got := sumPerCPU(t, objs.DropReasons, 40); got != 1 {
		t.Errorf("drop_reasons[service_route_denied] = %d, want 1", got)
	}
}

func TestUsidServiceEgress_RemoteRequestPreservesInnerSource(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	const servicePort = uint16(8443)
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, 7)
	setServiceIdentity(t, objs, 1)
	wantOuterSource := setUpNodeSIDBase(t, objs, netip.MustParseAddr("fd00:1:2:3::"), 0x100)
	service := netip.MustParseAddr("fd20:70::100")
	consumer := netip.MustParseAddr("fd20:70::2")
	targetSID := netip.MustParseAddr("fd00:9:8:7:e000::")
	grantID := [16]byte{1, 2, 3, 4}
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{LinkIfindex: 1}); err != nil {
		t.Fatalf("populate public uplink: %v", err)
	}
	if err := objs.ServiceRouteTable.Put(serviceRouteKey(service),
		UsidServiceRouteValue{Mode: 2, ConsumerToken: 1, GrantId: grantID, TargetSid: targetSID.As16(),
			BackendAddr: service.As16()}); err != nil {
		t.Fatalf("populate remote service route: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(UsidServiceAccessKey{IngressIfindex: 1, Family: egressRouteFamilyINET6,
		Protocol: 6, Port: bits.ReverseBytes16(servicePort), Addr: service.As16()},
		UsidServiceAccessValue{AttachmentToken: 1}); err != nil {
		t.Fatalf("populate service access: %v", err)
	}
	pkt := buildPlainV6PacketWithL4Ports(t, consumer, service, 49152, servicePort)
	ret, out, err := objs.UsidServiceEgress.Test(pkt)
	if err != nil || ret != tcActRedirect {
		t.Fatalf("remote request verdict = %d, err = %v; want TC_ACT_REDIRECT", ret, err)
	}
	if len(out) != len(pkt)+76 {
		t.Fatalf("encapsulated length = %d, want %d", len(out), len(pkt)+76)
	}
	if got := netip.AddrFrom16([16]byte(out[22:38])); got != wantOuterSource {
		t.Errorf("outer source = %s, want %s", got, wantOuterSource)
	}
	if got := netip.AddrFrom16([16]byte(out[38:54])); got != targetSID {
		t.Errorf("outer destination = %s, want %s", got, targetSID)
	}
	if out[54] != 1 || out[55] != 41 || out[56] != 1 || !bytes.Equal(out[58:74], grantID[:]) {
		t.Errorf("service shim = % x, want version=1 inner=41 request=1 grant=%x", out[54:74], grantID)
	}
	if got := netip.AddrFrom16([16]byte(out[98:114])); got != consumer {
		t.Errorf("inner source = %s, want original consumer %s", got, consumer)
	}
	if got := netip.AddrFrom16([16]byte(out[114:130])); got != service {
		t.Errorf("inner destination = %s, want endpoint %s", got, service)
	}
}

func TestUsidServiceEgress_ServiceFragmentsFailClosed(t *testing.T) {
	requireRoot(t)
	tests := []struct {
		name            string
		family          uint8
		consumer        netip.Addr
		service         netip.Addr
		requestSource   bool
		configured      bool
		wrongDirection  bool
		mismatchedToken bool
	}{
		{
			name: "IPv4 service request", family: egressRouteFamilyINET4,
			consumer: netip.MustParseAddr("10.0.0.2"), service: netip.MustParseAddr("10.0.0.100"),
			requestSource: true, configured: true,
		},
		{
			name: "IPv4 service reply", family: egressRouteFamilyINET4,
			consumer: netip.MustParseAddr("10.0.0.2"), service: netip.MustParseAddr("10.0.0.100"), configured: true,
		},
		{
			name: "IPv4 unrelated", family: egressRouteFamilyINET4,
			consumer: netip.MustParseAddr("10.0.0.2"), service: netip.MustParseAddr("10.0.0.200"), requestSource: true,
		},
		{
			name: "IPv4 request with reply-only marker", family: egressRouteFamilyINET4,
			consumer: netip.MustParseAddr("10.0.0.2"), service: netip.MustParseAddr("10.0.0.100"),
			requestSource: true, configured: true, wrongDirection: true,
		},
		{
			name: "IPv6 service request", family: egressRouteFamilyINET6,
			consumer: netip.MustParseAddr("fd20:70::2"), service: netip.MustParseAddr("fd20:70::100"),
			requestSource: true, configured: true,
		},
		{
			name: "IPv6 service reply", family: egressRouteFamilyINET6,
			consumer: netip.MustParseAddr("fd20:70::2"), service: netip.MustParseAddr("fd20:70::100"), configured: true,
		},
		{
			name: "IPv6 unrelated", family: egressRouteFamilyINET6,
			consumer: netip.MustParseAddr("fd20:70::2"), service: netip.MustParseAddr("fd20:70::200"),
			requestSource: true,
		},
		{
			name: "IPv6 reply with request-only marker", family: egressRouteFamilyINET6,
			consumer: netip.MustParseAddr("fd20:70::2"), service: netip.MustParseAddr("fd20:70::100"),
			configured: true, wrongDirection: true,
		},
		{
			name: "IPv6 service request with stale token", family: egressRouteFamilyINET6,
			consumer: netip.MustParseAddr("fd20:70::2"), service: netip.MustParseAddr("fd20:70::100"),
			requestSource: true, configured: true, mismatchedToken: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := loadObjects(t)
			setServiceIdentity(t, objs, 1)
			if tt.configured {
				direction := uint8(2)
				if tt.requestSource {
					direction = 1
				}
				if tt.wrongDirection {
					direction ^= 3
				}
				token := uint64(1)
				if tt.mismatchedToken {
					token = 2
				}
				marker := serviceAddressMarker(1, tt.service)
				if err := objs.ServiceDenyTable.Put(UsidServiceDenyKey{
					IngressIfindex: marker.IngressIfindex, Family: marker.Family, Addr: marker.Addr,
				}, UsidServiceDenyValue{AttachmentToken: token, Directions: direction}); err != nil {
					t.Fatalf("populate service address marker: %v", err)
				}
			}
			src, dst := tt.service, tt.consumer
			srcPort, dstPort := uint16(8443), uint16(49152)
			if tt.requestSource {
				src, dst = tt.consumer, tt.service
				srcPort, dstPort = dstPort, srcPort
			}
			pkt := fragmentServicePacket(t, tt.family, src, dst, srcPort, dstPort)
			ret, out, err := objs.UsidServiceEgress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			wantVerdict := tcActUnspec
			wantDrops := uint64(0)
			if tt.configured && !tt.wrongDirection {
				wantVerdict = tcActShot
				wantDrops = 1
			}
			if ret != wantVerdict {
				t.Errorf("verdict = %d, want %d", ret, wantVerdict)
			}
			if !bytes.Equal(out, pkt) {
				t.Errorf("fragment mutated before denial:\n in: % x\nout: % x", pkt, out)
			}
			if got := sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteFragment); got != wantDrops {
				t.Errorf("drop_reasons[service_route_fragment] = %d, want %d", got, wantDrops)
			}
		})
	}
}

func TestUsidServiceEgress_NeighborAdvertisementFromServicePasses(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	service := netip.MustParseAddr("fd20:70::100")
	consumer := netip.MustParseAddr("fd20:70::2")
	if err := objs.ServiceAccessTable.Put(serviceAddressMarker(1, service),
		UsidServiceAccessValue{AttachmentToken: 1, MarkerDirections: 2}); err != nil {
		t.Fatal(err)
	}
	pkt := buildPlainV6PacketWithICMPv6Type(t, service, consumer, 136)
	ret, out, err := objs.UsidServiceEgress.Test(pkt)
	if err != nil || ret != tcActUnspec {
		t.Fatalf("neighbor advertisement verdict=%d err=%v, want TC_ACT_UNSPEC", ret, err)
	}
	if !bytes.Equal(out, pkt) {
		t.Fatal("neighbor advertisement was mutated")
	}
}

func TestUsidServiceEgress_DisabledGateDeniesKnownServiceRouteMiss(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	service := netip.MustParseAddr("fd20:70::100")
	if err := objs.ServiceDenyTable.Put(UsidServiceDenyKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Addr: service.As16(),
	}, UsidServiceDenyValue{AttachmentToken: 1, Directions: 1}); err != nil {
		t.Fatal(err)
	}
	if err := objs.ServicePolicyStateTable.Put(uint32(0), UsidServicePolicyStateValue{}); err != nil {
		t.Fatal(err)
	}
	pkt := buildPlainV6PacketWithL4Ports(t, netip.MustParseAddr("fd20:70::2"), service, 49152, 8443)
	if ret, _, err := objs.UsidServiceEgress.Test(pkt); err != nil || ret != tcActShot {
		t.Fatalf("known route miss verdict=%d err=%v, want TC_ACT_SHOT", ret, err)
	}
}

func TestUsidServiceEgress_ReplyRequiresAuthorizedForwardFlow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	setServiceIdentity(t, objs, 1)

	service := netip.MustParseAddr("fd20:70::100")
	consumer := netip.MustParseAddr("fd20:70::2")
	accessKey := UsidServiceAccessKey{
		IngressIfindex: 1,
		Family:         egressRouteFamilyINET6,
		Protocol:       6,
		Port:           bits.ReverseBytes16(8443),
		Addr:           service.As16(),
	}
	if err := objs.ServiceRouteTable.Put(
		serviceRouteKey(service),
		UsidServiceRouteValue{TargetIfindex: 1, Mode: 1, ConsumerToken: 1, ProducerToken: 1, BackendAddr: service.As16()},
	); err != nil {
		t.Fatalf("populate service_route_table: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(accessKey, UsidServiceAccessValue{AttachmentToken: 1}); err != nil {
		t.Fatalf("populate service_access_table: %v", err)
	}
	if err := objs.ServiceDenyTable.Put(UsidServiceDenyKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Addr: service.As16(),
	}, UsidServiceDenyValue{AttachmentToken: 1, Directions: 2}); err != nil {
		t.Fatalf("populate reply deny marker: %v", err)
	}

	reply := buildPlainV6PacketWithL4Ports(t, service, consumer, 8443, 49152)
	if ret, _, err := objs.UsidServiceEgress.Test(reply); err != nil || ret != tcActShot {
		t.Fatalf("unsolicited reply verdict = %d, err = %v; want TC_ACT_SHOT", ret, err)
	}

	request := buildPlainV6PacketWithL4Ports(t, consumer, service, 49152, 8443)
	if ret, _, err := objs.UsidServiceEgress.Test(request); err != nil || ret != tcActRedirect {
		t.Fatalf("authorized request verdict = %d, err = %v; want TC_ACT_REDIRECT", ret, err)
	}
	if ret, _, err := objs.UsidServiceEgress.Test(reply); err != nil || ret != tcActRedirect {
		t.Fatalf("established reply verdict = %d, err = %v; want TC_ACT_REDIRECT", ret, err)
	}

	if err := objs.ServiceRouteTable.Put(
		serviceRouteKey(service),
		UsidServiceRouteValue{TargetIfindex: 2, Mode: 1, ConsumerToken: 1, ProducerToken: 1, BackendAddr: service.As16()},
	); err != nil {
		t.Fatalf("replace service route target: %v", err)
	}
	if ret, _, err := objs.UsidServiceEgress.Test(reply); err != nil || ret != tcActShot {
		t.Fatalf("reply after route target change verdict = %d, err = %v; want TC_ACT_SHOT", ret, err)
	}
	if err := objs.ServiceRouteTable.Put(
		serviceRouteKey(service),
		UsidServiceRouteValue{TargetIfindex: 1, Mode: 1, ConsumerToken: 1, ProducerToken: 1, BackendAddr: service.As16()},
	); err != nil {
		t.Fatalf("restore service route target: %v", err)
	}

	if err := objs.ServiceAccessTable.Delete(accessKey); err != nil {
		t.Fatalf("revoke service access: %v", err)
	}
	if ret, _, err := objs.UsidServiceEgress.Test(reply); err != nil || ret != tcActShot {
		t.Fatalf("reply after revocation verdict = %d, err = %v; want TC_ACT_SHOT", ret, err)
	}
}

func TestUsidServiceEgress_ReclaimsCollisionFromStaleRemoteGrant(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	const currentToken = uint64(2)
	setServiceIdentity(t, objs, currentToken)
	service := netip.MustParseAddr("fd20:70::100")
	consumer := netip.MustParseAddr("fd20:70::2")
	grantID := [16]byte{9}

	if err := objs.ServiceRouteTable.Put(serviceRouteKey(service), UsidServiceRouteValue{
		TargetIfindex: 1, Mode: 1, ConsumerToken: currentToken, ProducerToken: currentToken, BackendAddr: service.As16(),
	}); err != nil {
		t.Fatalf("populate service route: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(UsidServiceAccessKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Protocol: 6,
		Port: bits.ReverseBytes16(8443), Addr: service.As16(),
	}, UsidServiceAccessValue{AttachmentToken: currentToken}); err != nil {
		t.Fatalf("populate service access: %v", err)
	}
	reverseKey := UsidServiceReverseKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Protocol: 6,
		SourcePort: bits.ReverseBytes16(8443), DestPort: bits.ReverseBytes16(49152),
		SourceAddr: service.As16(), DestAddr: consumer.As16(),
	}
	if err := objs.ServiceReverseTable.Put(reverseKey, UsidServiceReverseValue{
		Mode: 2, ProducerToken: currentToken, GrantId: grantID, ReturnSid: [16]byte{1}, FrontendAddr: service.As16(),
	}); err != nil {
		t.Fatalf("seed stale remote reverse: %v", err)
	}
	if err := objs.ServiceRemoteGrantTable.Put(UsidServiceRemoteGrantKey{
		ProducerIfindex: 1, Family: egressRouteFamilyINET6, Protocol: 6,
		Port: bits.ReverseBytes16(8443), GrantId: grantID, Addr: service.As16(),
	}, UsidServiceRemoteGrantValue{ProducerToken: currentToken, ConsumerSid: [16]byte{2},
		FrontendAddr: service.As16()}); err != nil {
		t.Fatalf("seed stale remote grant: %v", err)
	}

	request := buildPlainV6PacketWithL4Ports(t, consumer, service, 49152, 8443)
	if ret, _, err := objs.UsidServiceEgress.Test(request); err != nil || ret != tcActRedirect {
		t.Fatalf("replacement request verdict = %d, err = %v; want TC_ACT_REDIRECT", ret, err)
	}
	var reverse UsidServiceReverseValue
	if err := objs.ServiceReverseTable.Lookup(reverseKey, &reverse); err != nil {
		t.Fatalf("lookup replacement reverse: %v", err)
	}
	if reverse.Mode != 1 || reverse.ConsumerToken != currentToken || reverse.ProducerToken != currentToken {
		t.Fatalf("replacement reverse = %#v, want current local owner", reverse)
	}
}

func TestUsidServiceEgress_ReclaimsCollisionFromStaleLocalRoute(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	const currentToken = uint64(2)
	setServiceIdentity(t, objs, currentToken)
	service := netip.MustParseAddr("fd20:70::100")
	consumer := netip.MustParseAddr("fd20:70::2")
	if err := objs.ServiceRouteTable.Put(serviceRouteKey(service), UsidServiceRouteValue{
		TargetIfindex: 1, Mode: 1, ConsumerToken: currentToken, ProducerToken: currentToken, BackendAddr: service.As16(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := objs.ServiceAccessTable.Put(UsidServiceAccessKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Protocol: 6,
		Port: bits.ReverseBytes16(8443), Addr: service.As16(),
	}, UsidServiceAccessValue{AttachmentToken: currentToken}); err != nil {
		t.Fatal(err)
	}
	reverseKey := UsidServiceReverseKey{
		IngressIfindex: 1, Family: egressRouteFamilyINET6, Protocol: 6,
		SourcePort: bits.ReverseBytes16(8443), DestPort: bits.ReverseBytes16(49152),
		SourceAddr: service.As16(), DestAddr: consumer.As16(),
	}
	if err := objs.ServiceReverseTable.Put(reverseKey, UsidServiceReverseValue{
		ConsumerIfindex: 1, Mode: 1, ConsumerToken: 1, ProducerToken: 1, FrontendAddr: service.As16(),
	}); err != nil {
		t.Fatal(err)
	}
	request := buildPlainV6PacketWithL4Ports(t, consumer, service, 49152, 8443)
	if ret, _, err := objs.UsidServiceEgress.Test(request); err != nil || ret != tcActRedirect {
		t.Fatalf("replacement request verdict=%d err=%v, want redirect", ret, err)
	}
	var reverse UsidServiceReverseValue
	if err := objs.ServiceReverseTable.Lookup(reverseKey, &reverse); err != nil {
		t.Fatal(err)
	}
	if reverse.ConsumerToken != currentToken || reverse.ProducerToken != currentToken {
		t.Fatalf("replacement reverse = %#v, want current tokens", reverse)
	}
}

// TestUsidEgress_PassThroughEntryDefersToKernel covers the local
// pass-through sentinel (egressroutemap.EgressRouteTable.RegisterPassThrough,
// struct egress_route_value's own link_ifindex==0 doc comment): unlike
// TestUsidEgress_RouteMissPassesThroughUnmodified above, this is a genuine
// LPM *hit* -- a real entry exists for this exact destination, more
// specific than the VRF's own ::/0 default also populated here -- but
// that entry carries no link_ifindex, so usid_egress must still defer to
// the kernel byte-for-byte unmodified, not encapsulate toward the
// all-zero SID a real hit would otherwise push. This is exactly the
// containerlab ns30 scenario: two attachments sharing one VRF on one
// node, where the destination is a sibling attachment's own
// kernel-connected prefix, not a NAT66 shard.
func TestUsidEgress_PassThroughEntryDefersToKernel(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID uint32 = 7
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, tableID)

	dst := netip.MustParseAddr("fd20:30:ff02::100:0")
	realSID := netip.MustParseAddr("2001:db8:ff02:9::")

	// The VRF's own ::/0 default -- a real, encapsulating entry. Present
	// specifically so this test proves the pass-through entry's longer
	// prefix wins the LPM lookup over it, not merely that an empty trie
	// defers to the kernel (TestUsidEgress_RouteMissPassesThroughUnmodified
	// already covers that simpler case).
	if err := objs.EgressRouteTable.Put(
		egressRouteKey(tableID, egressRouteFamilyINET6, netip.IPv6Unspecified(), 0),
		UsidEgressRouteValue{Sid: realSID.As16()},
	); err != nil {
		t.Fatalf("populate egress_route_table default entry: %v", err)
	}
	// The sibling attachment's own /96, registered pass-through: a zero
	// link_ifindex, with its owner (egressroutemap.PassThroughOwner) in the
	// first SID byte. Every owner's entry must defer alike: a workload's (0)
	// and an edge attachment's (1).
	for _, owner := range []byte{0, 1} {
		var value UsidEgressRouteValue
		value.Sid[0] = owner
		if err := objs.EgressRouteTable.Put(egressRouteKey(tableID, egressRouteFamilyINET6, dst, 96), value); err != nil {
			t.Fatalf("populate egress_route_table pass-through entry: %v", err)
		}

		pkt := buildPacketWithV6Addrs(t,
			netip.MustParseAddr("fd20:30:ff01::100:0"), dst,
			netip.MustParseAddr("fd20:30:ff01::100:0"), dst)

		ret, out, err := objs.UsidEgress.Test(pkt)
		if err != nil {
			t.Fatalf("program test-run: %v", err)
		}
		if ret != tcActUnspec {
			t.Errorf("owner %d: verdict = %d, want TC_ACT_UNSPEC (%d) -- a pass-through hit must defer to the kernel",
				owner, ret, tcActUnspec)
		}
		if string(out) != string(pkt) {
			t.Errorf("owner %d: packet mutated on a pass-through entry hit:\n in: % x\nout: % x", owner, pkt, out)
		}
	}
}

// TestUsidEgress_RouteHitPushesIPv6InIPv6OuterHeader covers the core new
// mechanism (docs/plans/tc-bpf-egress-srv6-encap.md): an egress_route_table
// hit must push a new 40-byte outer IPv6 header (nexthdr=41,
// IPv6-in-IPv6, matching usid_ingress's own decap-side expectation) in
// front of the original packet, addressed to the matched SID, before
// attempting delivery.
//
// The FIB lookup for that SID's own L2 next-hop still fails here, the
// same limitation TestUsidIngress_VRFTableMatchReachesFIBLookup already
// documents for the decap side: BPF_PROG_TEST_RUN has no real routing
// table to succeed against, only whatever the test host's own main table
// happens to contain, which never has a route to a fabricated SID address
// -- confirming this far (header pushed with the right bytes, main-table
// FIB lookup genuinely attempted and genuinely failing, not short-circuited
// by an earlier drop) is what a BPF_PROG_TEST_RUN-based test can prove;
// real delivery is a live-cluster (ContainerLab) concern, same as
// usid_ingress's own redirect path.
func TestUsidEgress_RouteHitPushesIPv6InIPv6OuterHeader(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID = 8
	setUpEgressRouteAttachment(t, objs, 0x123456, 0x200, tableID)

	sid := netip.MustParseAddr("2001:db8:ff09:9:e001::")
	dst := netip.MustParseAddr("2001:db8:ffff::1")
	key := egressRouteKey(tableID, egressRouteFamilyINET6, dst, 128)
	dmac := [6]byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}
	smac := [6]byte{0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB}
	const linkIfindex = 1 // loopback always exists; redirect delivery itself is a live-cluster concern, see below
	if err := objs.EgressRouteTable.Put(key, UsidEgressRouteValue{
		Sid: sid.As16(), LinkIfindex: linkIfindex, Dmac: dmac, Smac: smac,
	}); err != nil {
		t.Fatalf("populate egress_route_table: %v", err)
	}

	wantSrc := setUpNodeSIDBase(t, objs, netip.MustParseAddr("2001:db8:ff01:1:e000::"), 0x200)
	src := netip.MustParseAddr("fd20:70::1")
	pkt := buildPacketWithV6Addrs(t, dst, src, src, dst)

	// Unlike usid_ingress's own FIB-lookup-dependent step 8/9 (which
	// BPF_PROG_TEST_RUN cannot fully exercise without a real route/
	// interface), usid_egress's egress-routing extension no longer does
	// any per-packet FIB lookup at all -- dmac/smac/link_ifindex all come
	// straight from the matched egress_route_table entry (see that
	// struct's own doc comment in usid.c for why) -- so this test can
	// assert a full, real TC_ACT_REDIRECT success end to end.
	ret, out, err := objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonEgressRouteEncapFailed); got != 0 {
		t.Errorf("drop_reasons[egress_route_encap_failed] = %d, want 0 -- the header push itself must have succeeded", got)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonEgressRouteRedirectFailed); got != 0 {
		t.Errorf("drop_reasons[egress_route_redirect_failed] = %d, want 0", got)
	}

	if len(out) != len(pkt)+ip6HeaderLen {
		t.Fatalf("output packet length = %d, want %d (original %d + one pushed IPv6 header)",
			len(out), len(pkt)+ip6HeaderLen, len(pkt))
	}

	if string(out[0:6]) != string(dmac[:]) {
		t.Errorf("pushed outer h_dest = % x, want %x (egress_route_table's own dmac)", out[0:6], dmac)
	}
	if string(out[6:12]) != string(smac[:]) {
		t.Errorf("pushed outer h_source = % x, want %x (egress_route_table's own smac)", out[6:12], smac)
	}

	outer := out[ethHeaderLen : ethHeaderLen+ip6HeaderLen]
	if outer[0]>>4 != 6 {
		t.Errorf("pushed outer header version nibble = %d, want 6", outer[0]>>4)
	}
	if gotNextHdr := outer[6]; gotNextHdr != 41 {
		t.Errorf("pushed outer header nexthdr = %d, want 41 (IPv6-in-IPv6, matching usid_ingress's decap side)", gotNextHdr)
	}
	// This node's own SID for this attachment's VRF, not a bare interface
	// address: an egress shard sends a translated reply back to whatever this
	// says, and only a SID is both routable across the fabric and decapsulated
	// on arrival (#550).
	gotSrc, _ := netip.AddrFromSlice(outer[8:24])
	if gotSrc != wantSrc {
		t.Errorf("pushed outer header src = %s, want %s (this node's SID base with this VRF's Argument spliced in)",
			gotSrc, wantSrc)
	}
	gotDst, _ := netip.AddrFromSlice(outer[24:40])
	if gotDst != sid {
		t.Errorf("pushed outer header dst = %s, want %s (the matched egress_route_table SID)", gotDst, sid)
	}

	// The original packet must survive completely unmodified, immediately
	// after the new outer header.
	if string(out[ethHeaderLen+ip6HeaderLen:]) != string(pkt[ethHeaderLen:]) {
		t.Errorf("original packet content not preserved after the pushed outer header:\n want: % x\n  got: % x",
			pkt[ethHeaderLen:], out[ethHeaderLen+ip6HeaderLen:])
	}
}

// TestUsidEgress_RouteHitIPv4InnerUsesIPIPNextHeader covers the dual-stack
// half of the same mechanism: RouteEgressAdd/EgressDefaultRouteAdd have
// always supported IPv4 VPC prefixes egressing over this IPv6-only
// underlay, unlike this program's own NPTv6/vip_xlat rewrites (IPv6-only
// by design) -- so an IPv4 packet must still reach the egress-routing
// extension and get encapsulated, with nexthdr=4 (IPIP) rather than 41.
func TestUsidEgress_RouteHitIPv4InnerUsesIPIPNextHeader(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID = 9
	setUpEgressRouteAttachment(t, objs, 0x654321, 0x300, tableID)

	sid := netip.MustParseAddr("2001:db8:ff09:9:e001::")
	dst := netip.MustParseAddr("172.40.10.2")
	key := egressRouteKey(tableID, egressRouteFamilyINET4, dst, 32)
	dmac := [6]byte{0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC}
	smac := [6]byte{0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD}
	const linkIfindex = 1
	if err := objs.EgressRouteTable.Put(key, UsidEgressRouteValue{
		Sid: sid.As16(), LinkIfindex: linkIfindex, Dmac: dmac, Smac: smac,
	}); err != nil {
		t.Fatalf("populate egress_route_table: %v", err)
	}

	wantSrc := setUpNodeSIDBase(t, objs, netip.MustParseAddr("2001:db8:ff01:1:e000::"), 0x300)

	// usid_egress parses the packet's own single IPv6/IPv4 header
	// directly (it is not itself decapsulating anything, unlike
	// usid_ingress) -- build a plain Ethernet+IPv4 frame the same way
	// buildPacketWithV6Addrs builds a plain Ethernet+IPv6 one.
	v4pkt := buildPlainIPv4Packet(t, netip.MustParseAddr("10.0.0.1"), dst)

	ret, out, err := objs.UsidEgress.Test(v4pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
	}

	if len(out) != len(v4pkt)+ip6HeaderLen {
		t.Fatalf("output packet length = %d, want %d (original %d + one pushed IPv6 header)",
			len(out), len(v4pkt)+ip6HeaderLen, len(v4pkt))
	}
	if string(out[0:6]) != string(dmac[:]) {
		t.Errorf("pushed outer h_dest = % x, want %x (egress_route_table's own dmac)", out[0:6], dmac)
	}
	outer := out[ethHeaderLen : ethHeaderLen+ip6HeaderLen]
	if gotNextHdr := outer[6]; gotNextHdr != 4 {
		t.Errorf("pushed outer header nexthdr = %d, want 4 (IPIP, inner packet is IPv4)", gotNextHdr)
	}
	gotDst, _ := netip.AddrFromSlice(outer[24:40])
	if gotDst != sid {
		t.Errorf("pushed outer header dst = %s, want %s (the matched egress_route_table SID)", gotDst, sid)
	}
	// The source is this node's own SID whichever family rides inside: a
	// NAT64 reply comes back over IPv4 and is re-encapsulated toward this
	// same address, so an IPv4 tenant needs it as much as an IPv6 one (#550).
	gotSrc, _ := netip.AddrFromSlice(outer[8:24])
	if gotSrc != wantSrc {
		t.Errorf("pushed outer header src = %s, want %s (this node's SID base with this VRF's Argument spliced in)",
			gotSrc, wantSrc)
	}
}

// TestUsidEgress_EncapSourceIsPerTenantSID is the regression guard for #550.
//
// The outer source is not decoration: an egress shard reads it off a tenant's
// forward packet, keeps it as that flow's connection state, and addresses the
// translated reply to it (internal/plumbing/ebpf/natprog/nat.c). It therefore
// has to be a SID naming the tenant's own VRF on this node, and two
// attachments on one node must not share one, or one tenant's replies arrive
// at the other's VRF.
//
// This program stores the SID with a zero Argument and splices in the one from
// ifindex_vrf_table per packet, so the whole per-tenant part of the answer is
// what this asserts: same node_src_addr_table entry, two attachments, two
// distinct sources, each carrying its own Argument.
func TestUsidEgress_EncapSourceIsPerTenantSID(t *testing.T) {
	requireRoot(t)

	base := netip.MustParseAddr("2001:db8:ff01:1:e000::")
	dst := netip.MustParseAddr("2001:db8:ffff::3")
	sid := netip.MustParseAddr("2001:db8:ff09:9:e001::")

	// Two Arguments whose bits straddle the split byte, so a splice that wrote
	// only the low byte, or clobbered the Function nibble beside it, shows up
	// as a wrong address rather than passing by luck.
	tenants := []struct {
		name     string
		argument uint16
		tableID  uint32
	}{
		{"tenant A", 0x123, 21},
		{"tenant B", 0xFFF, 22},
	}

	seen := make(map[netip.Addr]string, len(tenants))
	for _, tt := range tenants {
		t.Run(tt.name, func(t *testing.T) {
			objs := loadObjects(t)
			setUpEgressRouteAttachment(t, objs, 0x123456, tt.argument, tt.tableID)
			wantSrc := setUpNodeSIDBase(t, objs, base, tt.argument)

			key := egressRouteKey(tt.tableID, egressRouteFamilyINET6, dst, 128)
			if err := objs.EgressRouteTable.Put(key, UsidEgressRouteValue{
				Sid: sid.As16(), LinkIfindex: 1,
			}); err != nil {
				t.Fatalf("populate egress_route_table: %v", err)
			}

			src := netip.MustParseAddr("fd20:70::1")
			pkt := buildPacketWithV6Addrs(t, dst, src, src, dst)

			ret, out, err := objs.UsidEgress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			if ret != tcActRedirect {
				t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
			}

			gotSrc, _ := netip.AddrFromSlice(out[ethHeaderLen+8 : ethHeaderLen+24])
			if gotSrc != wantSrc {
				t.Errorf("pushed outer header src = %s, want %s", gotSrc, wantSrc)
			}
			// The Function nibble shares a byte with the Argument's high
			// nibble. Losing it makes the SID miss function_table on arrival
			// and the reply is dropped as an unknown behavior, not delivered.
			fields, err := uformat.Decode(gotSrc)
			if err != nil {
				t.Fatalf("uformat.Decode(%s): %v", gotSrc, err)
			}
			if fields.Function != uformat.FunctionEndDT46 {
				t.Errorf("encap source Function = %#x, want %#x (End.DT46)",
					fields.Function, uint8(uformat.FunctionEndDT46))
			}
			if fields.Argument != tt.argument {
				t.Errorf("encap source Argument = %#x, want %#x", fields.Argument, tt.argument)
			}
			if prev, dup := seen[gotSrc]; dup {
				t.Errorf("encap source %s already used by %s -- two tenants sharing one source send "+
					"one tenant's replies to the other's VRF", gotSrc, prev)
			}
			seen[gotSrc] = tt.name
		})
	}
}

// TestUsidEgress_NoNodeSourceAddressFailsOpen covers node_src_addr_table
// not yet being populated (a real, expected transient state: this
// program can be attached and egress_route_table populated slightly
// before internal/cnibgp's registerEBPFDatapath gets around to writing
// this node's own source address) -- must fail open (TC_ACT_UNSPEC,
// unmodified) rather than encapsulate with a garbage all-zero source.
func TestUsidEgress_NoNodeSourceAddressFailsOpen(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID = 10
	setUpEgressRouteAttachment(t, objs, 0x789abc, 0x400, tableID)

	dst := netip.MustParseAddr("2001:db8:ffff::2")
	key := egressRouteKey(tableID, egressRouteFamilyINET6, dst, 128)
	sid := netip.MustParseAddr("2001:db8:ff09:9:e001::")
	if err := objs.EgressRouteTable.Put(key, UsidEgressRouteValue{Sid: sid.As16()}); err != nil {
		t.Fatalf("populate egress_route_table: %v", err)
	}
	// node_src_addr_table deliberately left empty.

	src := netip.MustParseAddr("fd20:70::1")
	pkt := buildPacketWithV6Addrs(t, dst, src, src, dst)

	ret, out, err := objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d)", ret, tcActUnspec)
	}
	if string(out) != string(pkt) {
		t.Errorf("packet mutated with no node_src_addr_table entry:\n in: % x\nout: % x", pkt, out)
	}
}

// TestUsidEgress_VIPSourcedReplyRedirectsToPublicUplinkNotNAT66 is the
// regression test for a real bug found live, running a genuine curl
// through a DSR-served ServiceVIPBinding: a DSR backend's reply, once
// apply_vip_xlat has rewritten its source from the backend's own real
// address to the VIP, was still falling through to egress_route_table's
// own ::/0 NAT66 default (present in any VRF with a NAT66 shard
// configured, which is every VRF on a node with EgressShardSIDs set) and
// getting wrongly re-encapsulated/SNAT'd toward a NAT66 shard instead of
// being delivered toward the real client at all -- confirmed live via
// nat_conn_table gaining a brand-new forward-flow entry keyed
// saddr=<the VIP>, exactly as if the VIP were a tenant backend
// originating a fresh outbound connection. public_uplink_table's
// existence (and usid_egress checking it immediately after a vip_xlat
// egress-row hit, before ever reaching egress_route_table) is the fix.
//
// A conflicting, real, encapsulating ::/0 entry is populated in
// egress_route_table specifically so this test proves the VIP-sourced
// redirect wins outright (the packet is never even evaluated against
// it, since it returns immediately) -- not merely that public_uplink_table
// happens to be checked first with no NAT66 default present to compete
// with at all.
func TestUsidEgress_VIPSourcedReplyRedirectsToPublicUplinkNotNAT66(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID = 13
	block, argument := uint64(0xFEEDFA), uint16(0x500)
	setUpEgressRouteAttachment(t, objs, block, argument, tableID)

	// The VRF's own ::/0 NAT66 default -- present so this test proves the
	// VIP-sourced redirect below preempts it entirely, the same
	// "conflicting real entry" methodology
	// TestUsidEgress_PassThroughEntryDefersToKernel already uses for the
	// analogous same-VRF-peer case.
	shardSID := netip.MustParseAddr("2001:db8:ff09:9:e001::")
	if err := objs.EgressRouteTable.Put(
		egressRouteKey(tableID, egressRouteFamilyINET6, netip.IPv6Unspecified(), 0),
		UsidEgressRouteValue{Sid: shardSID.As16()},
	); err != nil {
		t.Fatalf("populate egress_route_table default entry: %v", err)
	}

	backendReal := netip.MustParseAddr("fd20:60:ff03::100:0")
	vip := netip.MustParseAddr("2001:db8:6060::1")
	client := netip.MustParseAddr("2001:db8:0:13::1") // an arbitrary, real external client
	const backendPort, clientPort = 80, 43210

	vipXlatKey := UsidVipXlatKey{
		Block: block, Argument: argument, Proto: 6, // TCP
		Direction: usidVIPXlatDirEgress, Port: bswap16(backendPort), Addr: backendReal.As16(),
	}
	if err := objs.VipXlatTable.Put(vipXlatKey, UsidVipXlatValue{
		Addr: vip.As16(), Port: bswap16(backendPort),
	}); err != nil {
		t.Fatalf("populate vip_xlat_table (egress row): %v", err)
	}

	dmac := [6]byte{0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC}
	smac := [6]byte{0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD}
	const linkIfindex = 1 // loopback always exists; real delivery is a live-cluster concern
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{
		LinkIfindex: linkIfindex, Dmac: dmac, Smac: smac,
	}); err != nil {
		t.Fatalf("populate public_uplink_table: %v", err)
	}

	pkt := buildPlainV6PacketWithL4Ports(t, backendReal, client, backendPort, clientPort)

	ret, out, err := objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d) -- a VIP-sourced reply must redirect to the "+
			"public uplink, not fall through to egress_route_table", ret, tcActRedirect)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonPublicUplinkRedirectFailed); got != 0 {
		t.Errorf("drop_reasons[public_uplink_redirect_failed] = %d, want 0", got)
	}

	// No header push for this path (unlike an egress_route_table hit,
	// this is a plain L2 rewrite-and-redirect, not an SRv6 encap) --
	// length must be unchanged.
	if len(out) != len(pkt) {
		t.Fatalf("output packet length = %d, want %d (unchanged -- no encap header pushed)", len(out), len(pkt))
	}
	if string(out[0:6]) != string(dmac[:]) {
		t.Errorf("h_dest = % x, want %x (public_uplink_table's own dmac)", out[0:6], dmac)
	}
	if string(out[6:12]) != string(smac[:]) {
		t.Errorf("h_source = % x, want %x (public_uplink_table's own smac)", out[6:12], smac)
	}

	const saddrOffset = ethHeaderLen + 8
	const daddrOffset = ethHeaderLen + 24
	gotSrc, _ := netip.AddrFromSlice(out[saddrOffset : saddrOffset+16])
	if gotSrc != vip {
		t.Errorf("saddr after redirect = %s, want %s (apply_vip_xlat's own rewrite, still intact)", gotSrc, vip)
	}
	gotDst, _ := netip.AddrFromSlice(out[daddrOffset : daddrOffset+16])
	if gotDst != client {
		t.Errorf("daddr after redirect = %s, want %s (the real client, untouched)", gotDst, client)
	}
}

// TestUsidEgress_LinkLocalAndMulticastDestinationsNeverMatchEgressRoute is
// the regression test for a real bug found live: a registered ::/0
// default entry (EgressDefaultRouteAdd's own NAT66 default route) is a
// literal catch-all, and without this exclusion it also matches
// link-local and multicast destinations -- including a tenant pod's own
// Neighbor Discovery traffic for resolving its *own default gateway's*
// link-layer address. That NS packet got redirected toward a NAT66 shard
// SID instead of ever reaching the normal host-side NDP handling that
// must answer it, so the container's own gateway neighbor entry went to
// FAILED and every packet through it died silently with a
// locally-synthesized "Destination unreachable" -- confirmed live in
// containerlab, and invisible to every one of this program's own drop
// counters, since the packet was never dropped by this program at all,
// just misrouted.
func TestUsidEgress_LinkLocalAndMulticastDestinationsNeverMatchEgressRoute(t *testing.T) {
	requireRoot(t)

	const tableID = 12
	sid := netip.MustParseAddr("2001:db8:ff09:9:e001::")
	src := netip.MustParseAddr("fd20:70::1")

	tests := []struct {
		name string
		dst  netip.Addr
	}{
		{name: "link-local unicast", dst: netip.MustParseAddr("fe80::1")},
		{name: "solicited-node multicast (a real NS target)", dst: netip.MustParseAddr("ff02::1:ff00:1")},
		{name: "all-nodes multicast", dst: netip.MustParseAddr("ff02::1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := loadObjects(t)
			setUpEgressRouteAttachment(t, objs, 0xaabbcc, 0x600, tableID)

			// A ::/0 default entry -- the exact shape
			// EgressDefaultRouteAdd installs -- so this test proves the
			// exclusion, not just "no route happened to match."
			if err := objs.EgressRouteTable.Put(
				egressRouteKey(tableID, egressRouteFamilyINET6, netip.IPv6Unspecified(), 0),
				UsidEgressRouteValue{Sid: sid.As16()},
			); err != nil {
				t.Fatalf("populate egress_route_table default entry: %v", err)
			}
			if err := objs.NodeSrcAddrTable.Put(uint32(0), netip.MustParseAddr("2001:db8:1:10::2").As16()); err != nil {
				t.Fatalf("populate node_src_addr_table: %v", err)
			}

			pkt := buildPacketWithV6Addrs(t, tt.dst, src, src, tt.dst)
			ret, out, err := objs.UsidEgress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			if ret != tcActUnspec {
				t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d) -- must never be claimed by the default route", ret, tcActUnspec)
			}
			if string(out) != string(pkt) {
				t.Errorf("packet mutated for excluded destination %s:\n in: % x\nout: % x", tt.dst, pkt, out)
			}
		})
	}
}

// TestUsidEgress_NeighborDiscoveryNeverMatchesEgressRoute covers the gap
// TestUsidEgress_LinkLocalAndMulticastDestinationsNeverMatchEgressRoute's own
// carve-out left open: a solicited Neighbor Advertisement replying to this
// VRF's own gateway address is unicast to a ULA, neither multicast nor
// link-local, so that destination-scope carve-out alone does not exempt it.
// Before usid_egress also bailed on the ICMPv6 message type, such a reply hit
// this same ::/0 default and never reached the host-side NDP handling that
// must answer it -- the tenant's gateway neighbor entry went to FAILED and
// every packet through it died with a locally synthesized unreachable.
func TestUsidEgress_NeighborDiscoveryNeverMatchesEgressRoute(t *testing.T) {
	requireRoot(t)

	const tableID = 12
	sid := netip.MustParseAddr("2001:db8:ff09:9:e001::")
	// gateway is this VRF's own ULA gateway address, the shape a solicited
	// NA's destination takes -- not link-local, so the multicast/link-local
	// carve-out does not exempt it.
	gateway := netip.MustParseAddr("fd20:0:7::1")
	guest := netip.MustParseAddr("fd20:0:7::1:0:0")

	ndpTypes := []struct {
		name string
		typ  uint8
	}{
		{name: "router solicitation", typ: 133},
		{name: "router advertisement", typ: 134},
		{name: "neighbor solicitation", typ: 135},
		{name: "neighbor advertisement", typ: 136},
		{name: "redirect", typ: 137},
	}
	for _, tt := range ndpTypes {
		t.Run(tt.name, func(t *testing.T) {
			objs := loadObjects(t)
			setUpEgressRouteAttachment(t, objs, 0xaabbcc, 0x600, tableID)

			// A ::/0 default entry -- the exact shape EgressDefaultRouteAdd
			// installs -- so this test proves the exclusion, not just "no
			// route happened to match."
			if err := objs.EgressRouteTable.Put(
				egressRouteKey(tableID, egressRouteFamilyINET6, netip.IPv6Unspecified(), 0),
				UsidEgressRouteValue{Sid: sid.As16()},
			); err != nil {
				t.Fatalf("populate egress_route_table default entry: %v", err)
			}
			if err := objs.NodeSrcAddrTable.Put(uint32(0), netip.MustParseAddr("2001:db8:1:10::2").As16()); err != nil {
				t.Fatalf("populate node_src_addr_table: %v", err)
			}

			pkt := buildPlainV6PacketWithICMPv6Type(t, guest, gateway, tt.typ)
			ret, out, err := objs.UsidEgress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			if ret != tcActUnspec {
				t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d) -- must never be claimed by the default route", ret, tcActUnspec)
			}
			if string(out) != string(pkt) {
				t.Errorf("packet mutated for excluded ICMPv6 type %d:\n in: % x\nout: % x", tt.typ, pkt, out)
			}
		})
	}

	// A non-NDP ICMPv6 message to the same gateway address is ordinary
	// traffic and must still be free to match the default route, proving the
	// carve-out is scoped to Neighbor Discovery's message types and not
	// ICMPv6 wholesale.
	t.Run("echo request is not exempted", func(t *testing.T) {
		objs := loadObjects(t)
		setUpEgressRouteAttachment(t, objs, 0xaabbcc, 0x600, tableID)

		// A route entry with no link_ifindex is a local pass-through, deferring
		// to the kernel regardless of message type -- see
		// TestUsidEgress_RouteMissPassesThroughUnmodified's neighbor,
		// TestUsidEgress_PassThroughEntryDefersToKernel. Proving this packet is
		// *not* exempted needs a real redirect target, so it takes the same
		// fully-populated entry TestUsidEgress_RouteHitPushesIPv6InIPv6OuterHeader
		// uses, not the bare Sid-only entry the exclusion cases above use, which
		// would return TC_ACT_UNSPEC for this packet too, just for the
		// unrelated reason of being a pass-through entry.
		dmac := [6]byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}
		smac := [6]byte{0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB}
		// loopback always exists; redirect delivery itself is a live-cluster
		// concern, see the neighbor test above
		const linkIfindex = 1
		if err := objs.EgressRouteTable.Put(
			egressRouteKey(tableID, egressRouteFamilyINET6, netip.IPv6Unspecified(), 0),
			UsidEgressRouteValue{Sid: sid.As16(), LinkIfindex: linkIfindex, Dmac: dmac, Smac: smac},
		); err != nil {
			t.Fatalf("populate egress_route_table default entry: %v", err)
		}
		setUpNodeSIDBase(t, objs, netip.MustParseAddr("2001:db8:ff01:1:e000::"), 0x600)

		const icmpv6EchoRequest = 128
		pkt := buildPlainV6PacketWithICMPv6Type(t, guest, gateway, icmpv6EchoRequest)
		ret, _, err := objs.UsidEgress.Test(pkt)
		if err != nil {
			t.Fatalf("program test-run: %v", err)
		}
		if ret != tcActRedirect {
			t.Errorf("verdict = %d, want TC_ACT_REDIRECT (%d) -- the default route must still claim ordinary traffic",
				ret, tcActRedirect)
		}
	})
}

// buildPlainV6PacketWithICMPv6Type builds a single-level Ethernet+IPv6 packet
// whose payload is a minimal ICMPv6 header of the given type, for
// usid_egress's NDP carve-out. code and checksum are left zero; nothing under
// test reads them.
func buildPlainV6PacketWithICMPv6Type(t *testing.T, src, dst netip.Addr, icmpv6Type uint8) []byte {
	t.Helper()
	const icmpv6HeaderLen = 4
	const icmpv6NextHeader = 58

	pkt := make([]byte, 0, ethHeaderLen+ip6HeaderLen+icmpv6HeaderLen)
	pkt = append(pkt, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	pkt = append(pkt, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB)
	pkt = append(pkt, 0x86, 0xDD)

	pkt = append(pkt, 0x60, 0x00, 0x00, 0x00)
	pkt = append(pkt, byte(icmpv6HeaderLen>>8), byte(icmpv6HeaderLen))
	pkt = append(pkt, icmpv6NextHeader)
	pkt = append(pkt, 255) // hop_limit -- NDP requires 255, irrelevant to this program but kept realistic
	srcBytes := src.As16()
	pkt = append(pkt, srcBytes[:]...)
	dstBytes := dst.As16()
	pkt = append(pkt, dstBytes[:]...)

	pkt = append(pkt, icmpv6Type, 0x00, 0x00, 0x00) // type, code, checksum(2)

	return pkt
}
