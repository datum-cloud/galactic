// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net/netip"
	"testing"
)

func newDedicated() (*DedicatedTable, *fakeTable, *fakeTable) {
	place, locators := newFakeTable(), newFakeTable()
	return NewDedicatedTable(place, locators), place, locators
}

func row(sid string, link uint32) DedicatedRow {
	return DedicatedRow{
		SID: netip.MustParseAddr(sid), LinkIndex: link, DMAC: [6]byte{1, 2, 3, 4, 5, 6}, SMAC: [6]byte{6, 5, 4, 3, 2, 1},
	}
}

func dkey(table uint32, block string) DedicatedKey {
	return DedicatedKey{TableID: table, Block: netip.MustParsePrefix(block)}
}

func TestDedicatedSyncWritesChangesAndRemoves(t *testing.T) {
	tab, place, locators := newDedicated()
	a, b := dkey(7, "fd00:1::/96"), dkey(7, "fd00:2::/80")
	sidA, sidB := netip.MustParseAddr("fd00:aaaa:0:1::"), netip.MustParseAddr("fd00:bbbb:0:1::")

	res, err := tab.Sync(map[DedicatedKey]DedicatedRow{a: row("fd00:aaaa:0:1::", 2), b: row("fd00:bbbb:0:1::", 3)},
		[]netip.Addr{sidA, sidB})
	if err != nil || res.Put != 2 || res.Deleted != 0 {
		t.Fatalf("first sync = %+v, %v", res, err)
	}
	if len(place.entries) != 2 || len(locators.entries) != 2 {
		t.Fatalf("maps hold %d rows and %d locators", len(place.entries), len(locators.entries))
	}

	got, err := tab.Entries()
	if err != nil || len(got) != 2 || got[a] != row("fd00:aaaa:0:1::", 2) || got[b].LinkIndex != 3 {
		t.Fatalf("Entries = %v, %v", got, err)
	}

	// The same input changes nothing.
	res, err = tab.Sync(map[DedicatedKey]DedicatedRow{a: row("fd00:aaaa:0:1::", 2), b: row("fd00:bbbb:0:1::", 3)},
		[]netip.Addr{sidA, sidB})
	if err != nil || res.Put != 0 || res.Unchanged != 2 {
		t.Fatalf("repeat sync = %+v, %v", res, err)
	}

	// b's workload moves shard, a's is gone, and a locator is retired.
	res, err = tab.Sync(map[DedicatedKey]DedicatedRow{b: row("fd00:aaaa:0:1::", 2)}, []netip.Addr{sidA})
	if err != nil || res.Put != 1 || res.Deleted != 1 {
		t.Fatalf("third sync = %+v, %v", res, err)
	}
	if len(place.entries) != 1 || len(locators.entries) != 1 {
		t.Fatalf("maps hold %d rows and %d locators", len(place.entries), len(locators.entries))
	}
}

func TestDedicatedReplacedBlockIsWrittenBeforeTheOldIsRemoved(t *testing.T) {
	tab, place, _ := newDedicated()
	sid := netip.MustParseAddr("fd00:aaaa:0:1::")
	oldKey, newKey := dkey(7, "fd00:1::/96"), dkey(7, "fd00:2::/96")
	first := map[DedicatedKey]DedicatedRow{oldKey: row("fd00:aaaa:0:1::", 2)}
	if _, err := tab.Sync(first, []netip.Addr{sid}); err != nil {
		t.Fatal(err)
	}
	var putFirst bool
	hooked := &orderTable{fakeTable: place, onDelete: func() { putFirst = len(place.entries) == 2 }}
	tab.place = hooked
	second := map[DedicatedKey]DedicatedRow{newKey: row("fd00:aaaa:0:1::", 2)}
	if _, err := tab.Sync(second, []netip.Addr{sid}); err != nil {
		t.Fatal(err)
	}
	if !putFirst {
		t.Fatal("the old block's row was removed before the new block's row was written")
	}
	got, _ := tab.Entries()
	if _, ok := got[oldKey]; ok || len(got) != 1 {
		t.Fatalf("entries = %v", got)
	}
}

type orderTable struct {
	*fakeTable
	onDelete func()
}

func (o *orderTable) Delete(key any) error {
	o.onDelete()
	return o.fakeTable.Delete(key)
}

func TestDedicatedSameBlockInTwoVRFsStaysSeparate(t *testing.T) {
	tab, place, _ := newDedicated()
	sid := netip.MustParseAddr("fd00:aaaa:0:1::")
	_, err := tab.Sync(map[DedicatedKey]DedicatedRow{
		dkey(7, "fd00::/96"): row("fd00:aaaa:0:1::", 2),
		dkey(8, "fd00::/96"): row("fd00:aaaa:0:1::", 2),
	}, []netip.Addr{sid})
	if err != nil || len(place.entries) != 2 {
		t.Fatalf("rows = %d, %v", len(place.entries), err)
	}
}

func TestDedicatedRefusesBadRows(t *testing.T) {
	tab, place, _ := newDedicated()
	_, err := tab.Sync(map[DedicatedKey]DedicatedRow{
		dkey(7, "fd00::/96"): {SID: netip.MustParseAddr("fd00::1")}, // no link
	}, nil)
	if err == nil || len(place.entries) != 0 {
		t.Fatalf("a row with no link was accepted: %v", err)
	}
	_, err = tab.Sync(map[DedicatedKey]DedicatedRow{
		{TableID: 7, Block: netip.MustParsePrefix("10.0.0.0/24")}: row("fd00::1", 2),
	}, nil)
	if err == nil {
		t.Fatal("an IPv4 block was accepted")
	}
}

func TestDedicatedKeyLayout(t *testing.T) {
	k, err := dedicatedKey(dkey(9, "fd00:1:2:3::/80"))
	if err != nil {
		t.Fatal(err)
	}
	if k.Prefixlen != 32+80 || k.TableId != 9 {
		t.Fatalf("key = %+v", k)
	}
	back, ok := dedicatedKeyOf(k)
	if !ok || back != dkey(9, "fd00:1:2:3::/80") {
		t.Fatalf("round trip = %v, %v", back, ok)
	}
}
