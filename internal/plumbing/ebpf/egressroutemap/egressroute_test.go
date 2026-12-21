// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return n
}

// fakeLinkIndex/fakeDmac/fakeSmac are the fixed values
// stubResolveLinkAndL2 always returns, for tests that don't care about
// the specific resolved link/L2 content -- only that Register reaches
// the point of storing *something* for them.
const fakeLinkIndex = 42

var (
	fakeDmac = net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}
	fakeSmac = net.HardwareAddr{0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB}
)

// stubResolveLinkAndL2 replaces resolveLinkAndL2Fn for the duration of
// the calling test, so Register's tests exercise the map read/write
// logic this package owns without depending on real kernel routing
// state -- see resolveLinkAndL2Fn's own doc comment for why Register
// can't simply be tested against a fake usidmap.Table alone.
func stubResolveLinkAndL2(t *testing.T) {
	t.Helper()
	prev := resolveLinkAndL2Fn
	resolveLinkAndL2Fn = func(net.IP, defaultRoutePolicy) (int, net.HardwareAddr, net.HardwareAddr, error) {
		return fakeLinkIndex, fakeDmac, fakeSmac, nil
	}
	t.Cleanup(func() { resolveLinkAndL2Fn = prev })
}

func TestEgressRouteTable_RegisterThenLookupRoundTrips(t *testing.T) {
	stubResolveLinkAndL2(t)
	tbl := NewEgressRouteTable(newFakeTable())
	prefix := mustCIDR(t, "2001:db8:ffff::/96")
	sid := net.ParseIP("2001:db8:ff01:1:e001::")

	if err := tbl.Register(7, prefix, sid); err != nil {
		t.Fatalf("Register(%v) = %v, want success", prefix, err)
	}

	key, err := buildKey(7, prefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	var got prog.UsidEgressRouteValue
	if err := tbl.table.Lookup(key, &got); err != nil {
		t.Fatalf("lookup installed entry: %v", err)
	}
	want := sid.To16()
	for i := range want {
		if got.Sid[i] != want[i] {
			t.Fatalf("stored sid = % x, want % x", got.Sid, want)
		}
	}
	if got.LinkIfindex != fakeLinkIndex {
		t.Errorf("stored link_ifindex = %d, want %d", got.LinkIfindex, fakeLinkIndex)
	}
	if string(got.Dmac[:]) != string(fakeDmac) {
		t.Errorf("stored dmac = % x, want % x", got.Dmac, fakeDmac)
	}
	if string(got.Smac[:]) != string(fakeSmac) {
		t.Errorf("stored smac = % x, want % x", got.Smac, fakeSmac)
	}
}

// TestEgressRouteTable_RegisterPassThroughStoresAllZeroValue covers
// RegisterPassThrough's own contract: unlike Register, it needs no SID
// and performs no link/L2 resolution (resolveLinkAndL2Fn is deliberately
// left unstubbed here -- a call into it would panic against a nil real
// resolver, so this test doubles as proof RegisterPassThrough never
// reaches it), and the entry it installs must be the exact all-zero
// value usid_egress's own link_ifindex==0 sentinel check
// (struct egress_route_value's doc comment in usid.c) expects.
func TestEgressRouteTable_RegisterPassThroughStoresAllZeroValue(t *testing.T) {
	tbl := NewEgressRouteTable(newFakeTable())
	prefix := mustCIDR(t, "fd20:30:ff02::/96")

	if err := tbl.RegisterPassThrough(3, prefix); err != nil {
		t.Fatalf("RegisterPassThrough(%v) = %v, want success", prefix, err)
	}

	sid, ok, err := tbl.Lookup(3, prefix)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !ok {
		t.Fatal("Lookup after RegisterPassThrough reported no entry, want one")
	}
	if !sid.Equal(net.IPv6zero) {
		t.Errorf("stored sid = %s, want the all-zero pass-through sentinel", sid)
	}

	key, err := buildKey(3, prefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	var got prog.UsidEgressRouteValue
	if err := tbl.table.Lookup(key, &got); err != nil {
		t.Fatalf("lookup installed entry: %v", err)
	}
	if got.LinkIfindex != 0 {
		t.Errorf("stored link_ifindex = %d, want 0 (the pass-through sentinel)", got.LinkIfindex)
	}
	var zeroMAC [6]byte
	if got.Dmac != zeroMAC || got.Smac != zeroMAC {
		t.Errorf("stored dmac/smac = % x / % x, want all-zero", got.Dmac, got.Smac)
	}
}

// TestEgressRouteTable_RegisterPassThroughThenUnregisterRemovesEntry
// covers Unregister's own doc comment: it's a generic delete-by-key, so
// it must remove a pass-through entry exactly as it does any other.
func TestEgressRouteTable_RegisterPassThroughThenUnregisterRemovesEntry(t *testing.T) {
	tbl := NewEgressRouteTable(newFakeTable())
	prefix := mustCIDR(t, "fd20:30:ff02::/96")

	if err := tbl.RegisterPassThrough(3, prefix); err != nil {
		t.Fatalf("RegisterPassThrough(%v) = %v, want success", prefix, err)
	}
	if err := tbl.Unregister(3, prefix); err != nil {
		t.Fatalf("Unregister(%v) = %v, want success", prefix, err)
	}
	_, ok, err := tbl.Lookup(3, prefix)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if ok {
		t.Error("entry still present after Unregister, want removed")
	}
}

func TestEgressRouteTable_RegisterDefaultPrefixUsesZeroPrefixBits(t *testing.T) {
	stubResolveLinkAndL2(t)
	tbl := NewEgressRouteTable(newFakeTable())
	sid := net.ParseIP("2001:db8:ff01:9:e001::")

	if err := tbl.Register(1, DefaultPrefix, sid); err != nil {
		t.Fatalf("Register(default) = %v, want success", err)
	}

	key, err := buildKey(1, DefaultPrefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	if key.Prefixlen != egressRouteKeyFixedBits {
		t.Errorf("default route prefixlen = %d, want %d (fixed portion only, no address bits)",
			key.Prefixlen, egressRouteKeyFixedBits)
	}
	if key.Family != egressRouteFamilyINET6 {
		t.Errorf("default route family = %d, want %d (INET6)", key.Family, egressRouteFamilyINET6)
	}
}

func TestEgressRouteTable_IPv4PrefixStoresAddressLeftJustified(t *testing.T) {
	// usid.c's egress-routing extension memsets rkey.addr to zero, then
	// memcpy's only the raw 4-byte IPv4 destination into its first 4
	// bytes -- never the IPv4-mapped-IPv6 (::ffff:a.b.c.d) convention,
	// which would place those bytes at offset 12. buildKey must match
	// that exactly or a real CNI-configured IPv4 VPC's egress route would
	// silently never match any packet (found and fixed once already,
	// as an analogous bug in this program's own test helper -- see
	// usid_test.go's egressRouteKey comment).
	prefix := mustCIDR(t, "172.40.10.0/24")
	key, err := buildKey(9, prefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	if key.Family != egressRouteFamilyINET4 {
		t.Errorf("family = %d, want %d (INET4)", key.Family, egressRouteFamilyINET4)
	}
	want := [4]byte{172, 40, 10, 0}
	for i, b := range want {
		if key.Addr[i] != b {
			t.Errorf("Addr[%d] = %#x, want %#x", i, key.Addr[i], b)
		}
	}
	for i := 4; i < 16; i++ {
		if key.Addr[i] != 0 {
			t.Errorf("Addr[%d] = %#x, want 0 (IPv4 prefix must be zero-padded beyond its own 4 bytes)", i, key.Addr[i])
		}
	}
	if key.Prefixlen != egressRouteKeyFixedBits+24 {
		t.Errorf("prefixlen = %d, want %d (fixed + /24)", key.Prefixlen, egressRouteKeyFixedBits+24)
	}
}

func TestEgressRouteTable_RegisterRejectsUnusableSID(t *testing.T) {
	tbl := NewEgressRouteTable(newFakeTable())
	prefix := mustCIDR(t, "2001:db8:ffff::/96")

	tests := []struct {
		name string
		sid  net.IP
	}{
		{"nil sid", nil},
		{"unspecified sid", net.IPv6unspecified},
		{"IPv4 sid", net.ParseIP("10.0.0.1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tbl.Register(1, prefix, tt.sid); err == nil {
				t.Errorf("Register(sid=%v) = nil error, want an error rejecting the unusable SID", tt.sid)
			}
		})
	}
}

func TestEgressRouteTable_UnregisterAbsentEntryIsANoop(t *testing.T) {
	tbl := NewEgressRouteTable(newFakeTable())
	if err := tbl.Unregister(1, mustCIDR(t, "2001:db8:ffff::/96")); err != nil {
		t.Errorf("Unregister(never registered) = %v, want nil (idempotent)", err)
	}
}

func TestEgressRouteTable_RegisterThenUnregisterRemovesEntry(t *testing.T) {
	stubResolveLinkAndL2(t)
	tbl := NewEgressRouteTable(newFakeTable())
	prefix := mustCIDR(t, "2001:db8:ffff::/96")
	sid := net.ParseIP("2001:db8:ff01:1:e001::")

	if err := tbl.Register(1, prefix, sid); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := tbl.Unregister(1, prefix); err != nil {
		t.Fatalf("Unregister: %v", err)
	}

	key, err := buildKey(1, prefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	var got prog.UsidEgressRouteValue
	if err := tbl.table.Lookup(key, &got); err == nil {
		t.Error("entry still present after Unregister")
	}
}

func TestEgressRouteTable_SameTableIDDifferentFamilyDoNotCollide(t *testing.T) {
	// family sits inside the LPM-matched fixed portion specifically so
	// two entries can never compare equal on address bits alone once
	// table_id+family already differ -- see struct egress_route_key's
	// own doc comment in usid.c.
	stubResolveLinkAndL2(t)
	tbl := NewEgressRouteTable(newFakeTable())
	v6 := mustCIDR(t, "::/0")
	v4 := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}

	if err := tbl.Register(5, v6, net.ParseIP("2001:db8:ff01:9:e001::")); err != nil {
		t.Fatalf("register v6 default: %v", err)
	}
	if err := tbl.Register(5, v4, net.ParseIP("2001:db8:ff02:9:e001::")); err != nil {
		t.Fatalf("register v4 default: %v", err)
	}

	v6Key, _ := buildKey(5, v6)
	v4Key, _ := buildKey(5, v4)
	var v6Val, v4Val prog.UsidEgressRouteValue
	if err := tbl.table.Lookup(v6Key, &v6Val); err != nil {
		t.Fatalf("lookup v6 entry: %v", err)
	}
	if err := tbl.table.Lookup(v4Key, &v4Val); err != nil {
		t.Fatalf("lookup v4 entry: %v", err)
	}
	if v6Val == v4Val {
		t.Error("v6 and v4 default-route entries share the same value -- family must not have collided them")
	}
}

func TestNodeSourceAddress_SetThenGetRoundTrips(t *testing.T) {
	n := &NodeSourceAddress{table: newFakeTable()}
	addr := net.ParseIP("2001:db8:1:10::2")

	if err := n.Set(addr); err != nil {
		t.Fatalf("Set(%v) = %v, want success", addr, err)
	}
	got, ok, err := n.Get()
	if err != nil {
		t.Fatalf("Get() = %v, want success", err)
	}
	if !ok {
		t.Fatal("Get() ok = false, want true after Set")
	}
	gotAddr, _ := netip.AddrFromSlice(got)
	wantAddr, _ := netip.AddrFromSlice(addr.To16())
	if gotAddr != wantAddr {
		t.Errorf("Get() = %s, want %s", gotAddr, wantAddr)
	}
}

func TestNodeSourceAddress_GetBeforeSetReportsNotOK(t *testing.T) {
	n := &NodeSourceAddress{table: newFakeTable()}
	_, ok, err := n.Get()
	if err != nil {
		t.Fatalf("Get() = %v, want success", err)
	}
	if ok {
		t.Error("Get() ok = true before any Set, want false")
	}
}

func TestNodeSourceAddress_SetRejectsUnspecifiedAddress(t *testing.T) {
	n := &NodeSourceAddress{table: newFakeTable()}
	if err := n.Set(net.IPv6unspecified); err == nil {
		t.Error("Set(::) = nil error, want an error -- usid_egress treats an all-zero entry as \"not configured\"")
	}
}

func testUplinkRow(index int, b byte) UplinkRow {
	return UplinkRow{
		LinkIndex: index,
		DMAC:      net.HardwareAddr{b, b, b, b, b, b},
		SMAC:      net.HardwareAddr{0xDD, 0xDD, 0xDD, 0xDD, 0xDD, b},
	}
}

func TestPublicUplink_SetRowsThenRowsRoundTrips(t *testing.T) {
	p := NewPublicUplink(newFakeTable(), newFakeTable())
	rows := []UplinkRow{testUplinkRow(7, 0xCC), {}, testUplinkRow(9, 0xEE)}

	if err := p.SetRows(rows); err != nil {
		t.Fatalf("SetRows = %v, want success", err)
	}
	got, anyLive, err := p.Rows()
	if err != nil {
		t.Fatalf("Rows() = %v, want success", err)
	}
	if !anyLive {
		t.Fatal("Rows() anyLive = false, want true after SetRows")
	}
	if len(got) != PublicUplinkRows {
		t.Fatalf("Rows() returned %d rows, want %d", len(got), PublicUplinkRows)
	}
	for i := range got {
		want := UplinkRow{}
		if i < len(rows) {
			want = rows[i]
		}
		if !got[i].equal(want) {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want)
		}
	}
}

func TestPublicUplink_RowsBeforeSetReportsNoneLive(t *testing.T) {
	p := NewPublicUplink(newFakeTable(), newFakeTable())
	rows, anyLive, err := p.Rows()
	if err != nil {
		t.Fatalf("Rows() = %v, want success", err)
	}
	if anyLive {
		t.Error("Rows() anyLive = true before any SetRows, want false")
	}
	for i, r := range rows {
		if r.Live() {
			t.Errorf("row %d live before any write: %+v", i, r)
		}
	}
}

func TestPublicUplink_SetRowsRejectsBadRows(t *testing.T) {
	p := NewPublicUplink(newFakeTable(), newFakeTable())
	valid := net.HardwareAddr{0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC}
	short := net.HardwareAddr{0xCC, 0xCC, 0xCC}
	if err := p.SetRows([]UplinkRow{{LinkIndex: 7, DMAC: short, SMAC: valid}}); err == nil {
		t.Error("SetRows with a 3-byte dmac = nil error, want an error")
	}
	if err := p.SetRows([]UplinkRow{{LinkIndex: 7, DMAC: valid, SMAC: short}}); err == nil {
		t.Error("SetRows with a 3-byte smac = nil error, want an error")
	}
	if err := p.SetRows(make([]UplinkRow, PublicUplinkRows+1)); err == nil {
		t.Errorf("SetRows with %d rows = nil error, want an error", PublicUplinkRows+1)
	}
	// A down row needs no MACs: usid_egress never reads them.
	if err := p.SetRows([]UplinkRow{{}}); err != nil {
		t.Errorf("SetRows with a down row = %v, want success", err)
	}
}

// TestPublicUplink_UpdateRowsWritesOnlyChangedRows: an unchanged set writes
// nothing, a row going down or up rewrites only that row, and live rows are
// written before down ones.
func TestPublicUplink_UpdateRowsWritesOnlyChangedRows(t *testing.T) {
	table := newFakeTable()
	p := NewPublicUplink(table, newFakeTable())
	up0, up1 := testUplinkRow(3, 0xAA), testUplinkRow(4, 0xBB)
	if err := p.SetRows([]UplinkRow{up0, up1}); err != nil {
		t.Fatal(err)
	}

	if changed, err := p.UpdateRows([]UplinkRow{up0, up1}); changed || err != nil {
		t.Fatalf("UpdateRows(same) = %t, %v; want false, nil", changed, err)
	}

	recorder := &putRecorder{fakeTable: table}
	p.table = recorder
	if changed, err := p.UpdateRows([]UplinkRow{up0, {}}); !changed || err != nil {
		t.Fatalf("UpdateRows(row 1 down) = %t, %v; want true, nil", changed, err)
	}
	if want := []uint32{1}; !slices.Equal(recorder.keys, want) {
		t.Errorf("row 1 down wrote rows %v, want %v", recorder.keys, want)
	}

	// Row 0 moves to a new next hop while row 1 comes back: both live, and
	// both written.
	recorder.keys = nil
	moved := testUplinkRow(3, 0xCD)
	if changed, err := p.UpdateRows([]UplinkRow{moved, up1}); !changed || err != nil {
		t.Fatalf("UpdateRows(recover) = %t, %v; want true, nil", changed, err)
	}
	if want := []uint32{0, 1}; !slices.Equal(recorder.keys, want) {
		t.Errorf("recovery wrote rows %v, want %v", recorder.keys, want)
	}

	// Row 0 going down while row 1 moves: the live row is written first.
	recorder.keys = nil
	if _, err := p.UpdateRows([]UplinkRow{{}, testUplinkRow(4, 0xBC)}); err != nil {
		t.Fatal(err)
	}
	if want := []uint32{1, 0}; !slices.Equal(recorder.keys, want) {
		t.Errorf("wrote rows %v, want %v (live before down)", recorder.keys, want)
	}
}

// TestPublicUplinkRowsMatchesTheCompiledMap guards PublicUplinkRows against
// USID_PUBLIC_UPLINK_ROWS: a writer that knew fewer rows would leave a stale
// row live, and one that knew more would fail every write past the end.
func TestPublicUplinkRowsMatchesTheCompiledMap(t *testing.T) {
	spec, err := prog.LoadUsid()
	if err != nil {
		t.Fatalf("LoadUsid: %v", err)
	}
	if got := spec.Maps[prog.UsidMapPublicUplinkTable].MaxEntries; got != PublicUplinkRows {
		t.Errorf("public_uplink_table max_entries = %d, PublicUplinkRows = %d", got, PublicUplinkRows)
	}
}

// TestPublicUplink_SlotsFollowTheLiveRows covers public_uplink_slot_table: every
// slot names a live row, the live rows share the slots, a row going down moves
// only the slots it held, and the writes go live rows, then slots, then down
// rows, so no slot ever names a row that is down.
func TestPublicUplink_SlotsFollowTheLiveRows(t *testing.T) {
	var log []string
	rows := &orderRecorder{fakeTable: newFakeTable(), name: "row", log: &log}
	slots := &orderRecorder{fakeTable: newFakeTable(), name: "slot", log: &log}
	p := NewPublicUplink(rows, slots)
	readSlots := func() []uint32 {
		t.Helper()
		out := make([]uint32, prog.PublicUplinkSlots)
		for i := range out {
			if err := slots.Lookup(uint32(i), &out[i]); err != nil {
				t.Fatalf("read slot %d: %v", i, err)
			}
		}
		return out
	}

	if err := p.SetRows([]UplinkRow{testUplinkRow(3, 0xAA), testUplinkRow(4, 0xBB), testUplinkRow(5, 0xCC)}); err != nil {
		t.Fatal(err)
	}
	before := readSlots()
	held := map[uint32]int{}
	for _, row := range before {
		held[row]++
	}
	for row := range uint32(3) {
		if held[row] == 0 {
			t.Errorf("row %d holds no slot of %d: %v", row, prog.PublicUplinkSlots, held)
		}
	}
	if len(held) != 3 {
		t.Errorf("slots name rows %v, want only rows 0-2", held)
	}

	log = nil
	if _, err := p.UpdateRows([]UplinkRow{testUplinkRow(3, 0xAA), {}, testUplinkRow(5, 0xCC)}); err != nil {
		t.Fatal(err)
	}
	after := readSlots()
	for i := range after {
		switch {
		case after[i] == 1:
			t.Errorf("slot %d still names row 1, which is down", i)
		case before[i] != 1 && after[i] != before[i]:
			t.Errorf("slot %d moved from row %d to row %d; only row 1's slots may move", i, before[i], after[i])
		}
	}
	if len(log) == 0 || log[len(log)-1] != "row 1" {
		t.Errorf("writes %v, want row 1 written down last", log)
	}
	for _, w := range log[:len(log)-1] {
		if !strings.HasPrefix(w, "slot ") {
			t.Errorf("writes %v, want only slots before row 1 goes down", log)
			break
		}
	}

	log = nil
	if changed, err := p.UpdateRows([]UplinkRow{testUplinkRow(3, 0xAA), {}, testUplinkRow(5, 0xCC)}); changed ||
		err != nil || len(log) != 0 {
		t.Errorf("UpdateRows(same) = %t, %v, writes %v; want false, nil, none", changed, err, log)
	}
}

// TestPublicUplinkSlotsMatchesTheCompiledMap guards prog.PublicUplinkSlots
// against USID_PUBLIC_UPLINK_SLOTS: usid_egress masks the flow hash to the
// compiled count, so a writer that knew fewer slots would leave some at row 0.
func TestPublicUplinkSlotsMatchesTheCompiledMap(t *testing.T) {
	spec, err := prog.LoadUsid()
	if err != nil {
		t.Fatalf("LoadUsid: %v", err)
	}
	if got := spec.Maps[prog.UsidMapPublicUplinkSlotTable].MaxEntries; got != prog.PublicUplinkSlots {
		t.Errorf("public_uplink_slot_table max_entries = %d, prog.PublicUplinkSlots = %d", got,
			prog.PublicUplinkSlots)
	}
}

// orderRecorder logs each key written through it, by table name, into a log
// shared across tables.
type orderRecorder struct {
	*fakeTable
	name string
	log  *[]string
}

func (r *orderRecorder) Put(key, value any) error {
	*r.log = append(*r.log, fmt.Sprintf("%s %d", r.name, key.(uint32)))
	return r.fakeTable.Put(key, value)
}

// putRecorder records the keys written through it.
type putRecorder struct {
	*fakeTable
	keys []uint32
}

func (r *putRecorder) Put(key, value any) error {
	r.keys = append(r.keys, key.(uint32))
	return r.fakeTable.Put(key, value)
}

// TestEgressRouteTable_PrefixesListsExactEntriesByTable covers the
// existence check a repair relies on: a prefix covered by ::/0 is not
// reported unless it has an entry of its own, and each table's entries are
// kept apart.
func TestEgressRouteTable_PrefixesListsExactEntriesByTable(t *testing.T) {
	tbl := NewEgressRouteTable(newFakeTable())
	for _, p := range []string{"::/0", "fd20:30:ff01::/96", "10.1.0.5/32"} {
		if err := tbl.RegisterPassThrough(7, mustCIDR(t, p)); err != nil {
			t.Fatalf("RegisterPassThrough(7, %s): %v", p, err)
		}
	}
	if err := tbl.RegisterPassThrough(8, mustCIDR(t, "fd20:40::/96")); err != nil {
		t.Fatalf("RegisterPassThrough(8): %v", err)
	}

	all, err := tbl.Prefixes()
	if err != nil {
		t.Fatalf("Prefixes(): %v", err)
	}
	want := map[uint32]map[string]struct{}{
		7: {"::/0": {}, "fd20:30:ff01::/96": {}, "10.1.0.5/32": {}},
		8: {"fd20:40::/96": {}},
	}
	if !reflect.DeepEqual(all, want) {
		t.Errorf("Prefixes() = %v, want %v", all, want)
	}
}

// TestEgressRouteTable_PassThroughOwners: an owner's pass-through entries are
// listed with that owner and removed only by it, and an encapsulating entry
// is never removed as a pass-through.
func TestEgressRouteTable_PassThroughOwners(t *testing.T) {
	stubResolveLinkAndL2(t)
	tbl := NewEgressRouteTable(newFakeTable())
	cni, edge, encap := mustCIDR(t, "fd20::/64"), mustCIDR(t, "fd00:aa::1/128"), mustCIDR(t, "fd00:bb::/64")
	if err := tbl.RegisterPassThrough(7, cni); err != nil {
		t.Fatal(err)
	}
	if err := tbl.RegisterPassThroughAs(7, edge, PassThroughEdge); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Register(7, encap, net.ParseIP("2001:db8:ff01:9:e001::")); err != nil {
		t.Fatal(err)
	}
	if err := tbl.RegisterPassThroughAs(8, edge, PassThroughEdge); err != nil {
		t.Fatal(err)
	}

	entries, err := tbl.Entries(7)
	if err != nil {
		t.Fatal(err)
	}
	want := map[netip.Prefix]Entry{
		netip.MustParsePrefix("fd20::/64"):      {PassThrough: true, Owner: PassThroughCNI},
		netip.MustParsePrefix("fd00:aa::1/128"): {PassThrough: true, Owner: PassThroughEdge},
		netip.MustParsePrefix("fd00:bb::/64"):   {PassThrough: false},
	}
	if len(entries) != len(want) {
		t.Fatalf("Entries(7) = %v, want %d entries", entries, len(want))
	}
	for p, w := range want {
		got, ok := entries[p]
		if !ok || got.PassThrough != w.PassThrough || (w.PassThrough && got.Owner != w.Owner) {
			t.Errorf("Entries(7)[%s] = %+v (%t), want %+v", p, got, ok, w)
		}
	}

	for _, p := range []*net.IPNet{cni, encap} {
		if removed, err := tbl.UnregisterPassThroughAs(7, p, PassThroughEdge); err != nil || removed {
			t.Errorf("UnregisterPassThroughAs(7, %s, edge) = %t, %v; want another owner's entry kept", p, removed, err)
		}
	}
	if removed, err := tbl.UnregisterPassThroughAs(7, edge, PassThroughEdge); err != nil || !removed {
		t.Fatalf("UnregisterPassThroughAs(7, %s, edge) = %t, %v; want removed", edge, removed, err)
	}
	if removed, err := tbl.UnregisterPassThroughAs(7, edge, PassThroughEdge); err != nil || removed {
		t.Errorf("second UnregisterPassThroughAs = %t, %v; want nothing left to remove", removed, err)
	}
	if entries, _ = tbl.Entries(7); len(entries) != 2 {
		t.Errorf("Entries(7) after removal = %v, want the CNI and encapsulating entries", entries)
	}
	if entries, _ = tbl.Entries(8); len(entries) != 1 {
		t.Errorf("Entries(8) = %v, want the other table's entry kept", entries)
	}
}
