// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrcmap

import (
	"errors"
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/srcfiltermap"
)

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{
		"": ModeOff, " ": ModeOff, "off": ModeOff, "OFF": ModeOff, "audit": ModeAudit, " Enforce ": ModeEnforce,
	} {
		got, err := ParseMode(in)
		if err != nil || got != want {
			t.Errorf("ParseMode(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"on", "enforcing", "2", "audit,enforce"} {
		if _, err := ParseMode(in); err == nil {
			t.Errorf("ParseMode(%q) succeeded, want an error", in)
		}
	}
}

func TestConfigDefaultsToOffAndRoundTrips(t *testing.T) {
	f, _ := NewFake()
	if c, err := f.Config(); err != nil || c.Mode != ModeOff {
		t.Fatalf("never-written Config = %+v, %v; want mode off", c, err)
	}
	if err := f.SetConfig(Config{Mode: ModeEnforce, Generation: 7}); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.Config(); c != (Config{Mode: ModeEnforce, Generation: 7}) {
		t.Errorf("Config = %+v", c)
	}
	if err := f.SetConfig(Config{Mode: Mode(9)}); err == nil {
		t.Error("SetConfig accepted an unknown mode")
	}
}

func TestPutBlockMasksAndFlags(t *testing.T) {
	f, tables := NewFake()
	if err := f.PutBlock(5, Block{Prefix: netip.MustParsePrefix("fd20:0:7:a::1/96"), Enforce: true}); err != nil {
		t.Fatal(err)
	}
	var v prog.UsidTenantBlockValue
	if err := tables.Blocks.Lookup(uint32(5), &v); err != nil {
		t.Fatal(err)
	}
	if got := netip.AddrFrom16(v.Addr); got != netip.MustParseAddr("fd20:0:7:a::") || v.Prefixlen != 96 ||
		v.Flags != prog.TenantBlockFlagEnforce {
		t.Errorf("row = %s/%d flags %d", got, v.Prefixlen, v.Flags)
	}
	for _, bad := range []netip.Prefix{
		{}, netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
	} {
		if err := f.PutBlock(6, Block{Prefix: bad}); err == nil {
			t.Errorf("PutBlock accepted %v", bad)
		}
	}
}

func TestSyncBlocks(t *testing.T) {
	f, _ := NewFake()
	a := Block{Prefix: netip.MustParsePrefix("fd20:0:7:a::/96")}
	b := Block{Prefix: netip.MustParsePrefix("fd20:0:7:b::/96"), Enforce: true}
	res, err := f.SyncBlocks(map[uint32]Block{1: a, 2: b})
	if err != nil || res != (SyncResult{Added: 2}) {
		t.Fatalf("first sync = %+v, %v", res, err)
	}
	res, err = f.SyncBlocks(map[uint32]Block{1: a, 2: b})
	if err != nil || res.Changed() || res.Unchanged != 2 {
		t.Fatalf("repeat sync = %+v, %v; want no change", res, err)
	}
	// 1 changes block, 2 goes away, 3 appears.
	a2 := Block{Prefix: netip.MustParsePrefix("fd20:0:7:c::/96")}
	res, err = f.SyncBlocks(map[uint32]Block{1: a2, 3: b})
	if err != nil || res != (SyncResult{Added: 1, Updated: 1, Removed: 1}) {
		t.Fatalf("third sync = %+v, %v", res, err)
	}
	got, _ := f.ListBlocks()
	if len(got) != 2 || got[1] != a2 || got[3] != b {
		t.Errorf("ListBlocks = %v", got)
	}
}

func TestSyncBlocksFailedWriteKeepsOldRows(t *testing.T) {
	f, tables := NewFake()
	old := Block{Prefix: netip.MustParsePrefix("fd20:0:7:a::/96")}
	if _, err := f.SyncBlocks(map[uint32]Block{1: old}); err != nil {
		t.Fatal(err)
	}
	tables.Blocks.(*srcfiltermap.FakeTable).PutErr = errors.New("map full")
	next := Block{Prefix: netip.MustParsePrefix("fd20:0:7:b::/96")}
	if _, err := f.SyncBlocks(map[uint32]Block{1: next}); err == nil {
		t.Fatal("sync succeeded with a failing table")
	}
	tables.Blocks.(*srcfiltermap.FakeTable).PutErr = nil
	if got, _ := f.ListBlocks(); len(got) != 1 || got[1] != old {
		t.Errorf("rows after a failed write = %v, want the old row kept as it was", got)
	}
}

func TestStatsSumPerCPU(t *testing.T) {
	f, tables := NewFake()
	for slot, perCPU := range map[uint32][]uint64{
		prog.TenantSrcStatChecked: {4, 3}, prog.TenantSrcStatAllowed: {2, 2}, prog.TenantSrcStatDenyBlock: {1, 1},
		prog.TenantSrcStatDropped: {1, 0}, prog.TenantSrcStatBypassUnpopulated: {1, 0}, prog.TenantSrcStatExemptLocal: {0, 1},
	} {
		if err := tables.Stats.Put(slot, perCPU); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.Stats()
	want := Stats{Checked: 7, Allowed: 4, DenyBlock: 2, Dropped: 1, BypassUnpopulated: 1, ExemptLocal: 1}
	if err != nil || got != want {
		t.Errorf("Stats = %+v, %v; want %+v", got, err, want)
	}
}

func TestDeniedSourcesMostFirst(t *testing.T) {
	f, tables := NewFake()
	src := netip.MustParseAddr("fd20:0:7:b::c000:201")
	for i, n := range []uint64{2, 9} {
		k := prog.UsidTenantSrcDeniedKey{Ifindex: uint32(i + 1), Src: src.As16()}
		if err := tables.Denied.Put(k, prog.UsidTenantSrcDeniedValue{Count: n}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.DeniedSources()
	if err != nil || len(got) != 2 || got[0].Count != 9 || got[0].Ifindex != 2 || got[0].Src != src {
		t.Errorf("DeniedSources = %+v, %v", got, err)
	}
}

// opTable records the order of writes and deletes to the block table.
type opTable struct {
	*srcfiltermap.FakeTable
	ops []string
}

func (o *opTable) Put(key, value any) error {
	o.ops = append(o.ops, "put")
	return o.FakeTable.Put(key, value)
}

func (o *opTable) Delete(key any) error {
	o.ops = append(o.ops, "delete")
	return o.FakeTable.Delete(key)
}

func TestSyncBlocksWritesBeforeItRemoves(t *testing.T) {
	rec := &opTable{FakeTable: srcfiltermap.NewFakeTable()}
	f, _ := NewFake()
	f.t.Blocks = rec
	if _, err := f.SyncBlocks(map[uint32]Block{1: {Prefix: netip.MustParsePrefix("fd20:0:7:a::/96")}}); err != nil {
		t.Fatal(err)
	}
	rec.ops = nil
	// The workload moved from ifindex 1 to ifindex 2 with a new block.
	if _, err := f.SyncBlocks(map[uint32]Block{2: {Prefix: netip.MustParsePrefix("fd20:0:7:b::/96")}}); err != nil {
		t.Fatal(err)
	}
	if len(rec.ops) != 2 || rec.ops[0] != "put" || rec.ops[1] != "delete" {
		t.Errorf("operations = %v, want the put before the delete", rec.ops)
	}
}

func TestSyncBlocksRemovesVanishedRowsEvenWhenAWriteFails(t *testing.T) {
	f, tables := NewFake()
	if _, err := f.SyncBlocks(map[uint32]Block{
		1: {Prefix: netip.MustParsePrefix("fd20:0:7:a::/96")},
		2: {Prefix: netip.MustParsePrefix("fd20:0:7:b::/96")},
	}); err != nil {
		t.Fatal(err)
	}
	// Interface 1 is gone, interface 3 is new and its write fails.
	tables.Blocks.(*srcfiltermap.FakeTable).PutErr = errors.New("map full")
	res, err := f.SyncBlocks(map[uint32]Block{
		2: {Prefix: netip.MustParsePrefix("fd20:0:7:b::/96")},
		3: {Prefix: netip.MustParsePrefix("fd20:0:7:c::/96")},
	})
	if err == nil {
		t.Fatal("sync succeeded with a failing write")
	}
	if res.Removed != 1 {
		t.Errorf("result = %+v, want the vanished row removed", res)
	}
	tables.Blocks.(*srcfiltermap.FakeTable).PutErr = nil
	got, _ := f.ListBlocks()
	if _, stale := got[1]; stale || len(got) != 1 {
		t.Errorf("rows = %v, want only interface 2: a stale row would be inherited by a reused ifindex", got)
	}
}
