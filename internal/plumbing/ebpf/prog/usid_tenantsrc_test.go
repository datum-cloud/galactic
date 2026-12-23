// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"net/netip"
	"testing"
)

var (
	tenantBlock    = netip.MustParsePrefix("fd20:0:7:a::/96")
	tenantOwnSrc   = netip.MustParseAddr("fd20:0:7:a::c000:201")
	tenantOtherSrc = netip.MustParseAddr("fd20:0:7:b::c000:201")
	tenantDst      = netip.MustParseAddr("64:ff9b::c633:6407")
)

// tenantSrcFixture is a loaded datapath with one attachment on the interface
// BPF_PROG_TEST_RUN uses, registered the way a CNI ADD leaves it, so a packet
// the check lets through is passed on unmodified by the egress route miss.
type tenantSrcFixture struct {
	objs *UsidObjects
}

func newTenantSrcFixture(t *testing.T, mode uint32, block *netip.Prefix) *tenantSrcFixture {
	t.Helper()
	requireRoot(t)
	f := &tenantSrcFixture{objs: loadObjects(t)}
	setUpEgressRouteAttachment(t, f.objs, 0xaabbcc, 0x600, 12)
	if err := f.objs.TenantSrcConfigTable.Put(uint32(0), UsidTenantSrcConfig{Mode: mode, Generation: 1}); err != nil {
		t.Fatalf("write tenant_src_config_table: %v", err)
	}
	if block != nil {
		f.setBlock(t, testRunIfindex, *block)
	}
	return f
}

func (f *tenantSrcFixture) setBlock(t *testing.T, ifindex uint32, block netip.Prefix) {
	t.Helper()
	f.setBlockFlags(t, ifindex, block, 0)
}

func (f *tenantSrcFixture) setBlockFlags(t *testing.T, ifindex uint32, block netip.Prefix, flags uint32) {
	t.Helper()
	v := UsidTenantBlockValue{Addr: block.Masked().Addr().As16(), Prefixlen: uint32(block.Bits()), Flags: flags}
	if err := f.objs.TenantBlockTable.Put(ifindex, v); err != nil {
		t.Fatalf("populate tenant_block_table[%d]: %v", ifindex, err)
	}
}

func (f *tenantSrcFixture) send(t *testing.T, src netip.Addr) (uint32, []byte, []byte) {
	t.Helper()
	pkt := buildPlainV6PacketWithL4Ports(t, src, tenantDst, 40000, 443)
	ret, out, err := f.objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	return ret, pkt, out
}

func (f *tenantSrcFixture) wantStats(t *testing.T, want map[uint32]uint64) {
	t.Helper()
	for i := range TenantSrcStatSlots {
		if got := sumPerCPU(t, f.objs.TenantSrcStats, i); got != want[i] {
			t.Errorf("tenant_src_stats[%s] = %d, want %d", TenantSrcStatNames[i], got, want[i])
		}
	}
}

func (f *tenantSrcFixture) denied(src netip.Addr) (UsidTenantSrcDeniedValue, bool) {
	var v UsidTenantSrcDeniedValue
	key := UsidTenantSrcDeniedKey{Ifindex: testRunIfindex, Src: src.As16()}
	if err := f.objs.TenantSrcDenied.Lookup(key, &v); err != nil {
		return v, false
	}
	return v, true
}

func (f *tenantSrcFixture) deniedCount(t *testing.T) int {
	t.Helper()
	n := 0
	var k UsidTenantSrcDeniedKey
	var v UsidTenantSrcDeniedValue
	it := f.objs.TenantSrcDenied.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate tenant_src_denied: %v", err)
	}
	return n
}

// TestTenantSrc_SourceInsideBlockIsAllowed: a source inside the attachment's
// block is delivered and counted as allowed, in every mode that checks.
func TestTenantSrc_SourceInsideBlockIsAllowed(t *testing.T) {
	for _, mode := range []uint32{TenantSrcModeAudit, TenantSrcModeEnforce} {
		f := newTenantSrcFixture(t, mode, &tenantBlock)
		ret, in, out := f.send(t, tenantOwnSrc)
		wantPassedUnchanged(t, ret, in, out, "source inside the block")
		f.wantStats(t, map[uint32]uint64{TenantSrcStatChecked: 1, TenantSrcStatAllowed: 1})
		if n := f.deniedCount(t); n != 0 {
			t.Errorf("mode %d: tenant_src_denied has %d rows, want 0", mode, n)
		}
	}
}

// TestTenantSrc_SourceOutsideBlockEnforceDrops: in enforce mode a source outside
// the block, including another attachment's block and a block that shares only a
// leading part of the prefix, is dropped and counted.
func TestTenantSrc_SourceOutsideBlockEnforceDrops(t *testing.T) {
	for _, src := range []netip.Addr{
		tenantOtherSrc,
		netip.MustParseAddr("fd20:0:7:a:1::1"),
		netip.MustParseAddr("2001:db8::1"),
	} {
		f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tenantBlock)
		ret, _, _ := f.send(t, src)
		if ret != tcActShot {
			t.Errorf("source %s: verdict = %d, want TC_ACT_SHOT (%d)", src, ret, tcActShot)
		}
		f.wantStats(t, map[uint32]uint64{
			TenantSrcStatChecked: 1, TenantSrcStatDenyBlock: 1, TenantSrcStatDropped: 1,
		})
	}
}

// TestTenantSrc_SourceOutsideBlockAuditDelivers: in audit mode the same source
// is delivered unmodified and counted as a would-be drop, never as dropped.
func TestTenantSrc_SourceOutsideBlockAuditDelivers(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeAudit, &tenantBlock)
	ret, in, out := f.send(t, tenantOtherSrc)
	wantPassedUnchanged(t, ret, in, out, "audit mode, source outside the block")
	f.wantStats(t, map[uint32]uint64{TenantSrcStatChecked: 1, TenantSrcStatDenyBlock: 1})
	if _, ok := f.denied(tenantOtherSrc); !ok {
		t.Error("audit mode: denied source not recorded")
	}
}

// TestTenantSrc_OffModeIsUntouched: with the check off, every source is
// delivered and nothing is counted or recorded.
func TestTenantSrc_OffModeIsUntouched(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeOff, &tenantBlock)
	for _, src := range []netip.Addr{tenantOwnSrc, tenantOtherSrc} {
		ret, in, out := f.send(t, src)
		wantPassedUnchanged(t, ret, in, out, "off mode")
	}
	f.wantStats(t, nil)
	if n := f.deniedCount(t); n != 0 {
		t.Errorf("tenant_src_denied has %d rows, want 0", n)
	}
}

// TestTenantSrc_EmptyLookupBypasses: an attachment with no block row, whether
// the table is empty or holds only other attachments, is delivered and counted
// as a bypass, in enforce mode too.
func TestTenantSrc_EmptyLookupBypasses(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeEnforce, nil)
	ret, in, out := f.send(t, tenantOtherSrc)
	wantPassedUnchanged(t, ret, in, out, "empty lookup")
	f.wantStats(t, map[uint32]uint64{TenantSrcStatChecked: 1, TenantSrcStatBypassUnpopulated: 1})

	g := newTenantSrcFixture(t, TenantSrcModeEnforce, nil)
	g.setBlock(t, testRunIfindex+100, tenantBlock)
	ret, in, out = g.send(t, tenantOtherSrc)
	wantPassedUnchanged(t, ret, in, out, "lookup without this attachment")
	g.wantStats(t, map[uint32]uint64{TenantSrcStatChecked: 1, TenantSrcStatBypassUnpopulated: 1})
}

// TestTenantSrc_AnotherAttachmentsBlockIsNotMine: a block registered for
// another interface does not admit this attachment's source.
func TestTenantSrc_AnotherAttachmentsBlockIsNotMine(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeEnforce, nil)
	f.setBlock(t, testRunIfindex, netip.MustParsePrefix("fd20:0:7:c::/96"))
	f.setBlock(t, testRunIfindex+1, tenantBlock)
	ret, _, _ := f.send(t, tenantOwnSrc)
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
}

// TestTenantSrc_NeighborDiscoverySourcesNeverDropped: link-local and unspecified
// sources, which neighbor discovery and duplicate address detection use, pass in
// enforce mode.
func TestTenantSrc_NeighborDiscoverySourcesNeverDropped(t *testing.T) {
	solicitedNode := netip.MustParseAddr("ff02::1:ff00:1")
	allNodes := netip.MustParseAddr("ff02::1")
	for _, tc := range []struct {
		name string
		src  netip.Addr
		dst  netip.Addr
		typ  uint8
	}{
		{"link-local neighbor solicitation", netip.MustParseAddr("fe80::1"), solicitedNode, icmpv6TypeNS},
		{"link-local neighbor advertisement", netip.MustParseAddr("febf::1"), allNodes, icmpv6TypeNA},
		{"duplicate address detection", netip.IPv6Unspecified(), solicitedNode, icmpv6TypeNS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tenantBlock)
			pkt := buildPlainV6PacketWithICMPv6Type(t, tc.src, tc.dst, tc.typ)
			ret, out, err := f.objs.UsidEgress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			wantPassedUnchanged(t, ret, pkt, out, tc.name)
			f.wantStats(t, map[uint32]uint64{TenantSrcStatChecked: 1, TenantSrcStatExemptLocal: 1})
			if n := f.deniedCount(t); n != 0 {
				t.Errorf("tenant_src_denied has %d rows, want 0", n)
			}
		})
	}
}

// TestTenantSrc_DeniedSourceRecorded: each denied source appears in
// tenant_src_denied with its count and reason, and an allowed source does not.
func TestTenantSrc_DeniedSourceRecorded(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tenantBlock)
	for range 3 {
		f.send(t, tenantOtherSrc)
	}
	f.send(t, tenantOwnSrc)
	other := netip.MustParseAddr("2001:db8::9")
	f.send(t, other)

	v, ok := f.denied(tenantOtherSrc)
	if !ok {
		t.Fatalf("denied source %s not recorded", tenantOtherSrc)
	}
	if v.Count != 3 || v.LastReason != TenantSrcStatDenyBlock || v.LastNs == 0 {
		t.Errorf("record = %+v, want count 3, reason %d, last_ns set", v, TenantSrcStatDenyBlock)
	}
	if v, ok := f.denied(other); !ok || v.Count != 1 {
		t.Errorf("record for %s = %+v (found %v), want count 1", other, v, ok)
	}
	if _, ok := f.denied(tenantOwnSrc); ok {
		t.Errorf("allowed source %s was recorded as denied", tenantOwnSrc)
	}
	if n := f.deniedCount(t); n != 2 {
		t.Errorf("tenant_src_denied has %d rows, want 2", n)
	}
}

// TestTenantSrc_IPv4NotChecked: only IPv6 sources are examined; an IPv4 packet
// is not counted.
func TestTenantSrc_IPv4NotChecked(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tenantBlock)
	src, dst := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("198.51.100.7")
	pkt := buildPlainV4PacketWithL4Ports(t, src, dst, 40000, 443)
	if _, _, err := f.objs.UsidEgress.Test(pkt); err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	f.wantStats(t, nil)
}

// TestTenantSrc_PrefixLengths: the block may be any length from a single host
// to a short prefix, and a block of zero length or above 128 is not a block.
func TestTenantSrc_PrefixLengths(t *testing.T) {
	host := netip.MustParsePrefix("fd20:0:7:a::5/128")
	odd := netip.MustParsePrefix("fd20:0:7:a::/109")
	for _, tc := range []struct {
		name  string
		block netip.Prefix
		src   netip.Addr
		allow bool
	}{
		{"host route, same address", host, netip.MustParseAddr("fd20:0:7:a::5"), true},
		{"host route, neighbor address", host, netip.MustParseAddr("fd20:0:7:a::6"), false},
		{"non-byte-aligned, inside", odd, netip.MustParseAddr("fd20:0:7:a::7:ffff"), true},
		{"non-byte-aligned, just outside", odd, netip.MustParseAddr("fd20:0:7:a::8:0"), false},
		{"short prefix", netip.MustParsePrefix("fd20::/16"), netip.MustParseAddr("fd20:1::1"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tc.block)
			ret, _, _ := f.send(t, tc.src)
			if shot := ret == tcActShot; shot == tc.allow {
				t.Errorf("source %s against %s: verdict %d, allowed = %v, want %v", tc.src, tc.block, ret, !shot, tc.allow)
			}
		})
	}

	for _, bits := range []uint32{0, 129} {
		f := newTenantSrcFixture(t, TenantSrcModeEnforce, nil)
		if err := f.objs.TenantBlockTable.Put(testRunIfindex, UsidTenantBlockValue{Prefixlen: bits}); err != nil {
			t.Fatalf("populate tenant_block_table: %v", err)
		}
		ret, in, out := f.send(t, tenantOtherSrc)
		wantPassedUnchanged(t, ret, in, out, "invalid prefix length")
		f.wantStats(t, map[uint32]uint64{TenantSrcStatChecked: 1, TenantSrcStatBypassUnpopulated: 1})
	}
}

// TestTenantSrc_LinkLocalAndUnspecifiedToGlobalDestinationChecked: a link-local
// or unspecified source is exempt only on-link. To a NAT64 or global
// destination it is checked like any source, so a workload cannot borrow
// another tenant's exit address by sending from fe80:: plus its low 32 bits.
func TestTenantSrc_LinkLocalAndUnspecifiedToGlobalDestinationChecked(t *testing.T) {
	for _, src := range []netip.Addr{
		netip.MustParseAddr("fe80::c000:201"),
		netip.MustParseAddr("fe80::1"),
		netip.IPv6Unspecified(),
	} {
		for _, dst := range []netip.Addr{tenantDst, netip.MustParseAddr("2001:db8::53")} {
			f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tenantBlock)
			pkt := buildPlainV6PacketWithL4Ports(t, src, dst, 40000, 443)
			ret, _, err := f.objs.UsidEgress.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			if ret != tcActShot {
				t.Errorf("%s to %s: verdict = %d, want TC_ACT_SHOT (%d)", src, dst, ret, tcActShot)
			}
			f.wantStats(t, map[uint32]uint64{
				TenantSrcStatChecked: 1, TenantSrcStatDenyBlock: 1, TenantSrcStatDropped: 1,
			})
		}
	}
}

// TestTenantSrc_NeighborDiscoveryNeedsHopLimit255: a neighbor discovery type
// that was routed (hop limit below 255) to a global destination is not exempt.
func TestTenantSrc_NeighborDiscoveryNeedsHopLimit255(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeEnforce, &tenantBlock)
	pkt := buildPlainV6PacketWithICMPv6Type(t, netip.MustParseAddr("fe80::c000:201"), tenantDst, icmpv6TypeNS)
	pkt[ethHeaderLen+7] = 64
	ret, _, err := f.objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
}

// TestTenantSrc_RowEnforceOverridesGlobalMode: a row with the enforce flag is
// checked in enforce mode whether the global mode is audit or off, and a row
// without the flag keeps following the global mode.
func TestTenantSrc_RowEnforceOverridesGlobalMode(t *testing.T) {
	for _, mode := range []uint32{TenantSrcModeAudit, TenantSrcModeOff} {
		f := newTenantSrcFixture(t, mode, nil)
		f.setBlockFlags(t, testRunIfindex, tenantBlock, TenantBlockFlagEnforce)

		ret, in, out := f.send(t, tenantOwnSrc)
		wantPassedUnchanged(t, ret, in, out, "own source, row enforce")
		ret, _, _ = f.send(t, tenantOtherSrc)
		if ret != tcActShot {
			t.Errorf("global mode %d: foreign source verdict = %d, want TC_ACT_SHOT (%d)", mode, ret, tcActShot)
		}
		f.wantStats(t, map[uint32]uint64{
			TenantSrcStatChecked: 2, TenantSrcStatAllowed: 1, TenantSrcStatDenyBlock: 1, TenantSrcStatDropped: 1,
		})
		if _, ok := f.denied(tenantOtherSrc); !ok {
			t.Errorf("global mode %d: denied source not recorded", mode)
		}

		g := newTenantSrcFixture(t, mode, &tenantBlock)
		ret, in, out = g.send(t, tenantOtherSrc)
		if mode == TenantSrcModeAudit {
			wantPassedUnchanged(t, ret, in, out, "row without flag, audit")
		} else {
			wantPassedUnchanged(t, ret, in, out, "row without flag, off")
		}
	}
}

// TestTenantSrc_RowEnforceFlagNeedsABlock: the flag on a row that is not a
// block does not turn the check on.
func TestTenantSrc_RowEnforceFlagNeedsABlock(t *testing.T) {
	f := newTenantSrcFixture(t, TenantSrcModeOff, nil)
	flagOnly := UsidTenantBlockValue{Flags: TenantBlockFlagEnforce}
	if err := f.objs.TenantBlockTable.Put(testRunIfindex, flagOnly); err != nil {
		t.Fatalf("populate tenant_block_table: %v", err)
	}
	ret, in, out := f.send(t, tenantOtherSrc)
	wantPassedUnchanged(t, ret, in, out, "flagged row with no block")
	f.wantStats(t, nil)
}
