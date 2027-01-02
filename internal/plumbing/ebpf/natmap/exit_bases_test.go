// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

func basesRule(bases ...string) ExitRule {
	return ExitRule{
		ID:        3,
		Blocks:    []ExitBlock{{EncapSrc: encap(1), TenantArg: 5, Block: netip.MustParsePrefix("fd00:1::/96")}},
		Prefixes:  prefixes("2001:db8:e1::/96", "2001:db8:e2::/96"),
		IPv6Bases: prefixes(bases...),
	}
}

func TestExitPutWritesTheRulesIPv6BasesInOrder(t *testing.T) {
	f := newExitFixture(t)
	bases := newFakeTable()
	f.tables.Bases = bases

	if err := f.tables.Put(basesRule("2001:db8:e2::/96", "2001:db8:e1::/96"), 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
	var got natprog.NatExitBases
	if err := bases.Lookup(uint32(3), &got); err != nil {
		t.Fatalf("read bases: %v", err)
	}
	if got.Count != 2 {
		t.Fatalf("count = %d, want 2", got.Count)
	}
	first := netip.MustParseAddr("2001:db8:e2::").As16()
	second := netip.MustParseAddr("2001:db8:e1::").As16()
	if string(got.Base[0][:]) != string(first[:12]) || string(got.Base[1][:]) != string(second[:12]) {
		t.Errorf("bases = %x %x, want the rule's order %x %x", got.Base[0], got.Base[1], first[:12], second[:12])
	}

	// Replacing the rule replaces its bases; removing it clears them.
	if err := f.tables.Put(basesRule("2001:db8:e1::/96"), 0); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if err := bases.Lookup(uint32(3), &got); err != nil || got.Count != 1 {
		t.Errorf("after replace: count %d err %v, want 1", got.Count, err)
	}
	if err := f.tables.Remove(3); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := bases.Lookup(uint32(3), &got); err != nil || got.Count != 0 {
		t.Errorf("after Remove: count %d err %v, want 0", got.Count, err)
	}
}

func TestExitPutRefusesBadIPv6Bases(t *testing.T) {
	tests := []struct {
		name  string
		bases []string
	}{
		{"NotA96", []string{"2001:db8:e1::/64"}},
		{"HostBitsSet", []string{"2001:db8:e1::1/96"}},
		{"IPv4", []string{"192.0.2.0/24"}},
		{"Mapped", []string{"::ffff:0:0/96"}},
		{"Duplicate", []string{"2001:db8:e1::/96", "2001:db8:e1::/96"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExitFixture(t)
			f.tables.Bases = newFakeTable()
			if err := f.tables.Put(basesRule(tt.bases...), 0); err == nil {
				t.Fatal("Put accepted the rule")
			}
		})
	}

	t.Run("TooMany", func(t *testing.T) {
		f := newExitFixture(t)
		f.tables.Bases = newFakeTable()
		var bases []string
		for i := 0; i <= natprog.ExitMaxBases; i++ {
			a := netip.MustParseAddr("2001:db8:e1::").As16()
			a[5] = byte(i)
			bases = append(bases, netip.PrefixFrom(netip.AddrFrom16(a), 96).String())
		}
		if err := f.tables.Put(basesRule(bases...), 0); err == nil {
			t.Fatal("Put accepted more bases than the datapath holds")
		}
	})
	t.Run("NoTable", func(t *testing.T) {
		f := newExitFixture(t)
		if err := f.tables.Put(basesRule("2001:db8:e1::/96"), 0); err == nil {
			t.Fatal("Put accepted bases with nowhere to write them")
		}
	})
	t.Run("NoIPv6Prefix", func(t *testing.T) {
		f := newExitFixture(t)
		f.tables.Bases = newFakeTable()
		r := basesRule("2001:db8:e1::/96")
		r.Prefixes = prefixes("192.0.2.0/24")
		if err := f.tables.Put(r, 0); err == nil {
			t.Fatal("Put accepted IPv6 bases with no IPv6 exit prefix")
		}
	})
}
