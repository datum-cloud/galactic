// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

// lpmBits reports the prefix length and the bytes the prefix is compared over
// for the two LPM key types.
func lpmBits(key any) (uint32, []byte, bool) {
	switch k := key.(type) {
	case natprog.NatExitAddrKey:
		return k.Prefixlen, append([]byte{k.Family}, k.Addr[:]...), true
	case natprog.NatExitBlockKey:
		b := append(append(append([]byte{}, k.EncapSrc[:]...), k.TenantArg[:]...), k.Block[:]...)
		return k.Prefixlen, b, true
	}
	return 0, nil, false
}

func bitsEqual(a, b []byte, n uint32) bool {
	full := n / 8
	if !bytes.Equal(a[:full], b[:full]) {
		return false
	}
	if rem := n % 8; rem != 0 {
		mask := byte(0xff) << (8 - rem)
		return a[full]&mask == b[full]&mask
	}
	return true
}

// fakeLPM is a fakeTable whose Lookup finds the longest stored prefix that
// covers the key, as an LPM trie does, and calls onWrite after every write.
type fakeLPM struct {
	*fakeTable
	onWrite func()

	// failAt, when above zero, makes the failAt-th Put (and every later one)
	// fail, as a full map does.
	failAt int
	puts   int
}

func newFakeLPM() *fakeLPM { return &fakeLPM{fakeTable: newFakeTable()} }

func (f *fakeLPM) Put(key, value any) error {
	f.puts++
	if f.failAt > 0 && f.puts >= f.failAt {
		return errors.New("map is full")
	}
	err := f.fakeTable.Put(key, value)
	if f.onWrite != nil {
		f.onWrite()
	}
	return err
}

func (f *fakeLPM) Delete(key any) error {
	err := f.fakeTable.Delete(key)
	if f.onWrite != nil {
		f.onWrite()
	}
	return err
}

func (f *fakeLPM) Lookup(key, valueOut any) error {
	qlen, qbytes, ok := lpmBits(reflect.ValueOf(key).Interface())
	if !ok {
		return f.fakeTable.Lookup(key, valueOut)
	}
	var best any
	bestLen := -1
	for k, v := range f.entries {
		elen, ebytes, _ := lpmBits(k)
		if elen > qlen || int(elen) <= bestLen {
			continue
		}
		if bitsEqual(ebytes, qbytes, elen) {
			best, bestLen = v, int(elen)
		}
	}
	if bestLen < 0 {
		return ebpf.ErrKeyNotExist
	}
	reflect.ValueOf(valueOut).Elem().Set(reflect.ValueOf(best))
	return nil
}

type exitFixture struct {
	tables *ExitTables
	block  *fakeLPM
	addr   *fakeLPM
	rules  *fakeTable
	now    uint64
}

func newExitFixture(t *testing.T) *exitFixture {
	t.Helper()
	f := &exitFixture{block: newFakeLPM(), addr: newFakeLPM(), rules: newFakeTable(), now: 1_000}
	f.tables = &ExitTables{
		Block: f.block, Addr: f.addr, Rules: f.rules,
		Settings: DefaultExitSettings(),
		Grace:    time.Nanosecond,
		Now:      func() (uint64, error) { return f.now, nil },
	}
	return f
}

// encap returns the outer source address of tenant node n.
func encap(n uint16) netip.Addr {
	a := netip.MustParseAddr("fc00:1::").As16()
	a[14], a[15] = byte(n>>8), byte(n)
	return netip.AddrFrom16(a)
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func mustLookupExit(t *testing.T, tb *ExitTables, addr string) (ExitMatch, bool) {
	t.Helper()
	m, ok, err := tb.LookupExit(netip.MustParseAddr(addr))
	if err != nil {
		t.Fatalf("LookupExit(%s): %v", addr, err)
	}
	return m, ok
}

func TestExitBlockLookupKeyedByTenant(t *testing.T) {
	f := newExitFixture(t)
	block := netip.MustParsePrefix("fd00:1::/96")
	if err := f.tables.Put(ExitRule{ID: 1, Blocks: oneBlock(encap(100), 0, block),
		Prefixes: prefixes("192.0.2.0/24")}, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(ExitRule{ID: 2, Blocks: oneBlock(encap(200), 0, block),
		Prefixes: prefixes("198.51.100.0/24")}, 0); err != nil {
		t.Fatal(err)
	}

	src := netip.MustParseAddr("fd00:1::c000:205")
	for _, tt := range []struct {
		node uint16
		arg  uint16
		rule uint32
		ok   bool
	}{{100, 0, 1, true}, {200, 0, 2, true}, {300, 0, 0, false}, {100, 7, 0, false}} {
		got, ok, err := f.tables.LookupBlock(encap(tt.node), tt.arg, src)
		if err != nil {
			t.Fatal(err)
		}
		if ok != tt.ok || got != tt.rule {
			t.Errorf("LookupBlock(node %d, arg %d) = %d, %v; want %d, %v", tt.node, tt.arg, got, ok, tt.rule, tt.ok)
		}
	}
}

func TestExitLookupFamiliesAndHostEntries(t *testing.T) {
	f := newExitFixture(t)
	block := netip.MustParsePrefix("fd00:1::/96")
	if err := f.tables.Put(ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, block),
		Prefixes: prefixes("192.0.2.0/24", "2001:db8:1::/48")}, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, block),
		Prefixes: prefixes("198.51.100.7/32", "2001:db8:2::7/128")}, 0); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		addr string
		rule uint32
		ok   bool
	}{
		{"192.0.2.5", 1, true},
		{"2001:db8:1::5", 1, true},
		{"198.51.100.7", 2, true},
		{"2001:db8:2::7", 2, true},
		{"198.51.100.8", 0, false},
		{"2001:db8:2::8", 0, false},
		{"::ffff:192.0.2.5", 0, false},
	} {
		m, ok := mustLookupExit(t, f.tables, tt.addr)
		if ok != tt.ok || (ok && m.RuleID != tt.rule) {
			t.Errorf("LookupExit(%s) = %+v, %v; want rule %d, %v", tt.addr, m, ok, tt.rule, tt.ok)
		}
	}
}

func TestExit4096PrefixesOfOneRule(t *testing.T) {
	f := newExitFixture(t)
	ps := make([]netip.Prefix, 0, 4096)
	for i := range 2048 {
		ps = append(ps, netip.MustParsePrefix(fmt.Sprintf("203.0.%d.%d/32", i/256, i%256)))
		ps = append(ps, netip.MustParsePrefix(fmt.Sprintf("2001:db8:5::%x/128", i)))
	}
	rule := ExitRule{ID: 3, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:3::/96")), Prefixes: ps}
	if err := f.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	counts, err := f.tables.Counts(3)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Live != 4096 || counts.Blocks != 1 || counts.Draining != 0 {
		t.Fatalf("Counts = %+v, want 4096 live, 1 block", counts)
	}
	for _, p := range ps {
		if m, ok := mustLookupExit(t, f.tables, p.Addr().String()); !ok || m.RuleID != 3 {
			t.Fatalf("LookupExit(%s) = %+v, %v; want rule 3", p.Addr(), m, ok)
		}
	}
}

func TestExitDrainingEntryExpires(t *testing.T) {
	f := newExitFixture(t)
	rule := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48")}
	if err := f.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}

	// Replace the rule with one prefix fewer in each family; the removed ones
	// drain for 10 seconds.
	rule.Prefixes = prefixes("198.51.100.0/24")
	if err := f.tables.Put(rule, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	counts, _ := f.tables.Counts(1)
	if counts.Live != 1 || counts.Draining != 2 {
		t.Fatalf("Counts = %+v, want 1 live and 2 draining", counts)
	}
	for _, addr := range []string{"192.0.2.9", "2001:db8:1::9"} {
		m, ok := mustLookupExit(t, f.tables, addr)
		if !ok || !m.Draining || m.RuleID != 1 {
			t.Errorf("before the deadline LookupExit(%s) = %+v, %v; want rule 1 draining", addr, m, ok)
		}
	}

	f.now += uint64(10*time.Second) - 1
	if _, ok := mustLookupExit(t, f.tables, "192.0.2.9"); !ok {
		t.Error("one nanosecond before the deadline the entry is gone")
	}
	f.now++
	for _, addr := range []string{"192.0.2.9", "2001:db8:1::9"} {
		if _, ok := mustLookupExit(t, f.tables, addr); ok {
			t.Errorf("at the deadline LookupExit(%s) still finds the entry", addr)
		}
	}
	if m, ok := mustLookupExit(t, f.tables, "198.51.100.9"); !ok || m.Draining {
		t.Errorf("the kept prefix = %+v, %v; want live", m, ok)
	}

	n, err := f.tables.Reap()
	if err != nil || n != 2 {
		t.Fatalf("Reap() = %d, %v; want 2 removed", n, err)
	}
	counts, _ = f.tables.Counts(1)
	if counts.Draining != 0 || counts.Live != 1 {
		t.Errorf("Counts after Reap = %+v, want 1 live", counts)
	}
}

func TestExitRemoveAtOnceHasNoDrain(t *testing.T) {
	f := newExitFixture(t)
	rule := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "2001:db8:1::/48")}
	if err := f.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}

	// Cutting one prefix off at once, then the whole rule.
	if err := f.tables.RemovePrefixes(1, prefixes("192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	if _, ok := mustLookupExit(t, f.tables, "192.0.2.5"); ok {
		t.Error("a prefix removed at once is still found")
	}
	if err := f.tables.Remove(1); err != nil {
		t.Fatal(err)
	}
	counts, _ := f.tables.Counts(1)
	if counts != (ExitCounts{}) {
		t.Errorf("Counts after Remove = %+v, want empty", counts)
	}
	if _, ok := mustLookupExit(t, f.tables, "2001:db8:1::5"); ok {
		t.Error("an entry of a removed rule is still found")
	}
	var cfg natprog.NatExitRule
	if err := f.rules.Lookup(uint32(1), &cfg); err != nil || cfg.Flags&natprog.ExitRuleFlagActive != 0 {
		t.Errorf("rule config after Remove = %+v, %v; want inactive", cfg, err)
	}
}

func TestExitDrainThenRemove(t *testing.T) {
	f := newExitFixture(t)
	rule := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.1"); !ok || !m.Draining {
		t.Fatalf("after Drain: %+v, %v; want draining", m, ok)
	}
	if err := f.tables.Remove(1); err != nil {
		t.Fatal(err)
	}
	if _, ok := mustLookupExit(t, f.tables, "192.0.2.1"); ok {
		t.Error("a draining entry survives Remove")
	}
}

// TestExitReplaceNeverShowsPartialRule checks, after every single map write of
// a replacement, that the entries a lookup can see are the whole of the old
// rule or the whole of the new one.
func TestExitReplaceNeverShowsPartialRule(t *testing.T) {
	f := newExitFixture(t)
	block := netip.MustParsePrefix("fd00:1::/96")
	oldRule := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, block),
		Prefixes: prefixes("192.0.2.0/24", "2001:db8:1::/48", "203.0.113.5/32")}
	newRule := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, block),
		Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24", "2001:db8:9::/48")}
	if err := f.tables.Put(oldRule, 0); err != nil {
		t.Fatal(err)
	}

	visible := func() map[netip.Prefix]bool {
		out := map[netip.Prefix]bool{}
		for _, p := range append(append([]netip.Prefix{}, oldRule.Prefixes...), newRule.Prefixes...) {
			addr := p.Addr()
			if m, ok, _ := f.tables.LookupExit(addr); ok && m.RuleID == 1 {
				out[p] = true
			}
		}
		return out
	}
	covers := func(seen map[netip.Prefix]bool, want []netip.Prefix) bool {
		for _, p := range want {
			if !seen[p] {
				return false
			}
		}
		return true
	}

	writes := 0
	f.addr.onWrite = func() {
		writes++
		seen := visible()
		if !covers(seen, oldRule.Prefixes) && !covers(seen, newRule.Prefixes) {
			t.Errorf("after write %d the visible prefixes %v are a part of both rules", writes, seen)
		}
	}
	if err := f.tables.Put(newRule, 0); err != nil {
		t.Fatal(err)
	}
	if writes == 0 {
		t.Fatal("the replacement wrote nothing")
	}
	f.addr.onWrite = nil
	seen := visible()
	if !covers(seen, newRule.Prefixes) {
		t.Errorf("after the replacement the visible prefixes are %v, want the new rule", seen)
	}
	if _, ok := mustLookupExit(t, f.tables, "203.0.113.5"); ok {
		t.Error("a prefix dropped by the replacement is still found")
	}
}

func TestExitRemoveOnlyOwnEntries(t *testing.T) {
	f := newExitFixture(t)
	a := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "2001:db8:1::/48")}
	b := ExitRule{ID: 2, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:2::/96")),
		Prefixes: prefixes("198.51.100.0/24")}
	for _, r := range []ExitRule{a, b} {
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.tables.Remove(1); err != nil {
		t.Fatal(err)
	}
	if m, ok := mustLookupExit(t, f.tables, "198.51.100.1"); !ok || m.RuleID != 2 {
		t.Errorf("rule 2's prefix = %+v, %v; want rule 2", m, ok)
	}
	if r, ok, _ := f.tables.LookupBlock(encap(1), 0, netip.MustParseAddr("fd00:2::5")); !ok || r != 2 {
		t.Errorf("rule 2's block = %d, %v; want rule 2", r, ok)
	}
	var cfg natprog.NatExitRule
	if err := f.rules.Lookup(uint32(2), &cfg); err != nil || cfg.Flags&natprog.ExitRuleFlagActive == 0 {
		t.Errorf("rule 2's config = %+v, %v; want active", cfg, err)
	}
	// Replacing a rule leaves the other's entries alone too.
	a.Prefixes = prefixes("203.0.113.0/24")
	if err := f.tables.Put(a, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, a.Blocks[0].Block),
		Prefixes: prefixes("203.0.113.0/24")}, 0); err != nil {
		t.Fatal(err)
	}
	counts, _ := f.tables.Counts(2)
	if counts.Live != 1 || counts.Blocks != 1 {
		t.Errorf("rule 2 Counts = %+v, want 1 live, 1 block", counts)
	}
}

func TestExitConflictsAreRefusedBeforeAnyWrite(t *testing.T) {
	f := newExitFixture(t)
	a := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(a, 0); err != nil {
		t.Fatal(err)
	}
	writes := 0
	f.addr.onWrite = func() { writes++ }
	f.block.onWrite = func() { writes++ }

	samePrefix := ExitRule{ID: 2, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:2::/96")),
		Prefixes: prefixes("203.0.113.0/24", "192.0.2.0/24")}
	if err := f.tables.Put(samePrefix, 0); !errors.Is(err, ErrExitConflict) {
		t.Errorf("same prefix: error = %v, want ErrExitConflict", err)
	}
	sameBlock := ExitRule{ID: 3, Blocks: oneBlock(encap(1), 0, a.Blocks[0].Block),
		Prefixes: prefixes("203.0.113.0/24")}
	if err := f.tables.Put(sameBlock, 0); !errors.Is(err, ErrExitConflict) {
		t.Errorf("same block and tenant: error = %v, want ErrExitConflict", err)
	}
	if writes != 0 {
		t.Errorf("a refused rule wrote %d entries, want none", writes)
	}
	// The same block in another tenant is not a conflict.
	otherTenant := ExitRule{ID: 3, Blocks: oneBlock(encap(2), 0, a.Blocks[0].Block),
		Prefixes: prefixes("203.0.113.0/24")}
	if err := f.tables.Put(otherTenant, 0); err != nil {
		t.Errorf("same block in another tenant: %v", err)
	}
}

func TestExitRuleValidation(t *testing.T) {
	good := func() ExitRule {
		return ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
			Prefixes: prefixes("192.0.2.0/24")}
	}
	tests := []struct {
		name   string
		mutate func(*ExitRule)
	}{
		{"IDOutOfRange", func(r *ExitRule) { r.ID = natprog.ExitMaxRules }},
		{"BlockLongerThan96", func(r *ExitRule) { r.Blocks[0].Block = netip.MustParsePrefix("fd00:1::/112") }},
		{"BlockIPv4", func(r *ExitRule) { r.Blocks[0].Block = netip.MustParsePrefix("10.0.0.0/8") }},
		{"BlockNotMasked", func(r *ExitRule) { r.Blocks[0].Block = netip.MustParsePrefix("fd00:1::5/96") }},
		{"NoPrefixes", func(r *ExitRule) { r.Prefixes = nil }},
		{"PrefixNotMasked", func(r *ExitRule) { r.Prefixes = prefixes("192.0.2.5/24") }},
		{"PrefixMapped", func(r *ExitRule) { r.Prefixes = prefixes("::ffff:192.0.2.0/120") }},
		{"DuplicatePrefix", func(r *ExitRule) { r.Prefixes = prefixes("192.0.2.0/24", "192.0.2.0/24") }},
		{"BudgetAboveMax", func(r *ExitRule) { r.Budget = config.NATExitSessionBudgetMax + 1 }},
		{"PrefixIPv4Default", func(r *ExitRule) { r.Prefixes = prefixes("0.0.0.0/0") }},
		{"PrefixIPv6Default", func(r *ExitRule) { r.Prefixes = prefixes("::/0") }},
		{"EncapSrcIPv4", func(r *ExitRule) { r.Blocks[0].EncapSrc = netip.MustParseAddr("192.0.2.1") }},
		{"EncapSrcUnset", func(r *ExitRule) { r.Blocks[0].EncapSrc = netip.Addr{} }},
		{"NoBlocks", func(r *ExitRule) { r.Blocks = nil }},
		{"DuplicateBlock", func(r *ExitRule) { r.Blocks = append(r.Blocks, r.Blocks[0]) }},
		{"TooManyBlocks", func(r *ExitRule) {
			r.Blocks = nil
			for i := range ExitMaxBlocks + 1 {
				r.Blocks = append(r.Blocks, ExitBlock{EncapSrc: encap(1),
					Block: netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/96", i+1))})
			}
		}},
		{"TooManyPrefixes", func(r *ExitRule) {
			r.Prefixes = nil
			for i := range ExitMaxPrefixes + 1 {
				r.Prefixes = append(r.Prefixes, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/64", i)))
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExitFixture(t)
			r := good()
			tt.mutate(&r)
			if err := f.tables.Put(r, 0); err == nil {
				t.Fatal("Put() error = nil, want a validation error")
			}
			if len(f.addr.entries)+len(f.block.entries)+len(f.rules.entries) != 0 {
				t.Error("a refused rule wrote entries")
			}
		})
	}
	f := newExitFixture(t)
	if err := f.tables.Put(good(), 0); err != nil {
		t.Errorf("a good rule is refused: %v", err)
	}
}

func TestExitRuleBudgetDefaultsFromSettings(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Settings.SessionBudget = 77
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	r.ID, r.Budget, r.Blocks[0].Block, r.Prefixes = 2, 5, netip.MustParsePrefix("fd00:2::/96"), prefixes("198.51.100.0/24")
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uint32]uint32{1: 77, 2: 5} {
		var cfg natprog.NatExitRule
		if err := f.rules.Lookup(id, &cfg); err != nil || cfg.Budget != want || cfg.Flags&natprog.ExitRuleFlagActive == 0 {
			t.Errorf("rule %d config = %+v, %v; want budget %d active", id, cfg, err, want)
		}
	}
}

func TestExitDrainLimit(t *testing.T) {
	f := newExitFixture(t)
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(r, f.tables.Settings.DrainLimit+time.Second); err == nil {
		t.Error("Put with a drain above the limit succeeded")
	}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), f.tables.Settings.DrainLimit+time.Second); err == nil {
		t.Error("Drain above the limit succeeded")
	}
	if err := f.tables.Drain(1, prefixes("203.0.113.0/24"), time.Second); err == nil {
		t.Error("Drain of a prefix the rule does not hold succeeded")
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.1"); !ok || m.Draining {
		t.Errorf("a refused Drain changed the entry: %+v, %v", m, ok)
	}
}

func TestExitSettingsValidate(t *testing.T) {
	good := DefaultExitSettings()
	if err := good.Validate(); err != nil {
		t.Fatalf("defaults are refused: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*ExitSettings)
		ok     bool
	}{
		{"BudgetZero", func(s *ExitSettings) { s.SessionBudget = 0 }, false},
		{"BudgetAtMax", func(s *ExitSettings) { s.SessionBudget = config.NATExitSessionBudgetMax }, true},
		{"BudgetAboveMax", func(s *ExitSettings) { s.SessionBudget = config.NATExitSessionBudgetMax + 1 }, false},
		{"DrainZero", func(s *ExitSettings) { s.DrainLimit = 0 }, false},
		{"DrainNegative", func(s *ExitSettings) { s.DrainLimit = -time.Second }, false},
		{"DrainAtMax", func(s *ExitSettings) { s.DrainLimit = config.NATExitDrainLimitMax }, true},
		{"DrainAboveMax", func(s *ExitSettings) { s.DrainLimit = config.NATExitDrainLimitMax + time.Second }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := good
			tt.mutate(&s)
			if err := s.Validate(); (err == nil) != tt.ok {
				t.Errorf("Validate() = %v, want ok = %v", err, tt.ok)
			}
		})
	}
}

func TestExitCountsReadSessionsAndRefusals(t *testing.T) {
	f := newExitFixture(t)
	sessions := newFakeTable()
	if err := sessions.Put(uint32(1), uint32(12)); err != nil {
		t.Fatal(err)
	}
	f.tables.Sessions = sessions
	f.tables.Refused = &perCPUFake{values: map[uint32][]uint64{1: {2, 3}}}
	f.tables.RefusedFull = &perCPUFake{values: map[uint32][]uint64{1: {7, 1}}}
	c, err := f.tables.Counts(1)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sessions != 12 || c.Refused != 5 || c.RefusedFull != 8 {
		t.Errorf("Counts = %+v, want 12 sessions, 5 refused and 8 refused for a full table", c)
	}
}

// perCPUFake is a Table whose Lookup returns a per-CPU slice.
type perCPUFake struct {
	Table
	values map[uint32][]uint64
}

func (p *perCPUFake) Put(key, value any) error {
	p.values[key.(uint32)] = value.([]uint64) //nolint:forcetypeassert // test fake
	return nil
}

func (p *perCPUFake) Lookup(key, valueOut any) error {
	*valueOut.(*[]uint64) = p.values[key.(uint32)] //nolint:forcetypeassert // test fake
	return nil
}

func TestExitRemoveTakesSessionsWithTheRule(t *testing.T) {
	f := newExitFixture(t)
	conns, sessions := newFakeTable(), newFakeTable()
	f.tables.Conns, f.tables.Sessions = conns, sessions

	for _, r := range []ExitRule{
		{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")), Prefixes: prefixes("192.0.2.0/24")},
		{ID: 2, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:2::/96")), Prefixes: prefixes("198.51.100.0/24")},
	} {
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatal(err)
		}
	}
	rows := map[natprog.NatConnKey]uint32{
		{Sport: 1}: 1, {Sport: 2}: 1, {Sport: 3}: 2, {Sport: 4}: 2,
	}
	for k, id := range rows {
		if err := conns.Put(k, natprog.NatExitConnValue{RuleId: id}); err != nil {
			t.Fatal(err)
		}
	}
	for id, n := range map[uint32]uint32{1: 1, 2: 1} {
		if err := sessions.Put(id, n); err != nil {
			t.Fatal(err)
		}
	}

	if err := f.tables.Remove(1); err != nil {
		t.Fatal(err)
	}
	for k, id := range rows {
		var v natprog.NatExitConnValue
		err := conns.Lookup(k, &v)
		if id == 1 && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Errorf("row %v of the removed rule is still there: %v", k, err)
		}
		if id == 2 && err != nil {
			t.Errorf("row %v of another rule is gone: %v", k, err)
		}
	}
	var n uint32
	if err := sessions.Lookup(uint32(1), &n); err != nil || n != 0 {
		t.Errorf("sessions[1] after Remove = %d, %v; want 0", n, err)
	}
	if err := sessions.Lookup(uint32(2), &n); err != nil || n != 1 {
		t.Errorf("sessions[2] after Remove of rule 1 = %d, %v; want 1", n, err)
	}
}

func TestExitPutTakesPrefixOfExpiredDrainingEntry(t *testing.T) {
	f := newExitFixture(t)
	a := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24")}
	if err := f.tables.Put(a, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	b := ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix("fd00:2::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(b, 0); !errors.Is(err, ErrExitConflict) {
		t.Fatalf("a draining prefix is free before its deadline: error = %v", err)
	}
	f.now += uint64(10 * time.Second)
	if err := f.tables.Put(b, 0); err != nil {
		t.Fatalf("a prefix whose drain has ended is refused: %v", err)
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.5"); !ok || m.RuleID != 2 || m.Draining {
		t.Errorf("lookup = %+v, %v; want live rule 2", m, ok)
	}
	// A live prefix of another rule is still refused.
	b.Prefixes = prefixes("198.51.100.0/24")
	if err := f.tables.Put(b, 0); !errors.Is(err, ErrExitConflict) {
		t.Errorf("a live prefix of another rule: error = %v, want ErrExitConflict", err)
	}
}

func TestExitDrainNeverMovesADeadlineLater(t *testing.T) {
	f := newExitFixture(t)
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24")}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	deadlineOf := func(p string) uint64 {
		var v natprog.NatExitAddrValue
		if err := f.addr.fakeTable.Lookup(addrKey(netip.MustParsePrefix(p)), &v); err != nil {
			t.Fatal(err)
		}
		return v.DeadlineNs
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	first := deadlineOf("192.0.2.0/24")

	f.now += uint64(time.Second)
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := deadlineOf("192.0.2.0/24"); got != first {
		t.Errorf("a second Drain moved the deadline from %d to %d", first, got)
	}
	f.now += uint64(time.Second)
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), time.Second); err != nil {
		t.Fatal(err)
	}
	if got := deadlineOf("192.0.2.0/24"); got >= first {
		t.Errorf("a shorter Drain did not bring the deadline in: %d, was %d", got, first)
	}

	// An entry whose deadline has passed is not revived by a new Drain.
	expired := deadlineOf("192.0.2.0/24")
	f.now = expired + uint64(time.Minute)
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := deadlineOf("192.0.2.0/24"); got != expired {
		t.Errorf("Drain revived an expired entry: deadline %d, was %d", got, expired)
	}
	if _, ok := mustLookupExit(t, f.tables, "192.0.2.5"); ok {
		t.Error("an expired entry is found after Drain")
	}
}

func TestExitClockFailureIsAnError(t *testing.T) {
	f := newExitFixture(t)
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), time.Second); err != nil {
		t.Fatal(err)
	}
	clockErr := errors.New("clock unavailable")
	f.tables.Now = func() (uint64, error) { return 0, clockErr }

	if err := f.tables.Put(r, 0); !errors.Is(err, clockErr) {
		t.Errorf("Put: error = %v, want the clock error", err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), time.Second); !errors.Is(err, clockErr) {
		t.Errorf("Drain: error = %v, want the clock error", err)
	}
	if _, err := f.tables.Reap(); !errors.Is(err, clockErr) {
		t.Errorf("Reap: error = %v, want the clock error", err)
	}
	if _, _, err := f.tables.LookupExit(netip.MustParseAddr("192.0.2.5")); !errors.Is(err, clockErr) {
		t.Errorf("LookupExit of a draining entry: error = %v, want the clock error", err)
	}
}

func TestExitPutRefusesOverlapInEitherDirection(t *testing.T) {
	f := newExitFixture(t)
	held := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "2001:db8:1::/48")}
	if err := f.tables.Put(held, 0); err != nil {
		t.Fatal(err)
	}
	other := func(ps ...string) ExitRule {
		return ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix("fd00:2::/96")), Prefixes: prefixes(ps...)}
	}

	tests := []struct {
		name string
		ps   []string
		ok   bool
	}{
		{"HostInsideHeldSubnet", []string{"192.0.2.9/32"}, false},
		{"SubnetAroundHeldSubnet", []string{"192.0.0.0/16"}, false},
		{"SameSubnet", []string{"192.0.2.0/24"}, false},
		{"V6HostInsideHeldSubnet", []string{"2001:db8:1::9/128"}, false},
		{"V6SubnetAroundHeldSubnet", []string{"2001:db8::/32"}, false},
		{"OneOverlappingAmongMany", []string{"198.51.100.0/24", "192.0.2.128/25"}, false},
		{"NextSubnet", []string{"192.0.3.0/24"}, true},
		{"V6Neighbour", []string{"2001:db8:2::/48"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(f.addr.entries)
			err := f.tables.Put(other(tt.ps...), 0)
			if tt.ok {
				if err != nil {
					t.Fatalf("Put() = %v, want ok", err)
				}
				if err := f.tables.Remove(2); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrExitConflict) {
				t.Fatalf("Put() = %v, want ErrExitConflict", err)
			}
			if len(f.addr.entries) != before {
				t.Error("a refused rule wrote entries")
			}
		})
	}
}

func TestExitPutRefusesOverlapWithDrainingEntryUntilItExpires(t *testing.T) {
	f := newExitFixture(t)
	held := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24")}
	if err := f.tables.Put(held, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	host := ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix("fd00:2::/96")),
		Prefixes: prefixes("192.0.2.9/32")}
	if err := f.tables.Put(host, 0); !errors.Is(err, ErrExitConflict) {
		t.Fatalf("a host inside a draining subnet: error = %v, want ErrExitConflict", err)
	}
	around := host
	around.Prefixes = prefixes("192.0.0.0/16")
	if err := f.tables.Put(around, 0); !errors.Is(err, ErrExitConflict) {
		t.Fatalf("a subnet around a draining subnet: error = %v, want ErrExitConflict", err)
	}
	f.now += uint64(10 * time.Second)
	if err := f.tables.Put(host, 0); err != nil {
		t.Fatalf("after the drain ended: %v", err)
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.9"); !ok || m.RuleID != 2 {
		t.Errorf("lookup = %+v, %v; want rule 2", m, ok)
	}
}

func TestExitPutRefusesTheShardsOwnAddresses(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Reserved = []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8:ff::1")}
	for _, ps := range [][]string{{"198.51.100.0/24"}, {"198.51.100.7/32"}, {"2001:db8:ff::/48"}} {
		r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")), Prefixes: prefixes(ps...)}
		if err := f.tables.Put(r, 0); err == nil {
			t.Errorf("Put(%v) containing a shared address succeeded", ps)
		}
	}
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("198.51.100.8/32", "2001:db8:ff::2/128")}
	if err := f.tables.Put(r, 0); err != nil {
		t.Errorf("prefixes next to the shared addresses are refused: %v", err)
	}
}

func TestExitFailedWriteLeavesNoHalfWrittenRule(t *testing.T) {
	f := newExitFixture(t)
	snapshot := func() (map[any]any, map[any]any, map[any]any) {
		cp := func(m map[any]any) map[any]any {
			out := map[any]any{}
			for k, v := range m {
				out[k] = v
			}
			return out
		}
		return cp(f.addr.entries), cp(f.block.entries), cp(f.rules.entries)
	}

	t.Run("NewRule", func(t *testing.T) {
		f.addr.failAt = 3
		f.addr.puts = 0
		r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
			Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/48")}
		if err := f.tables.Put(r, 0); err == nil {
			t.Fatal("Put() into a full map succeeded")
		}
		if len(f.addr.entries) != 0 || len(f.block.entries) != 0 {
			t.Errorf("a failed Put left %d exit entries and %d blocks", len(f.addr.entries), len(f.block.entries))
		}
		var cfg natprog.NatExitRule
		if err := f.rules.Lookup(uint32(1), &cfg); err == nil && cfg.Flags&natprog.ExitRuleFlagActive != 0 {
			t.Error("a failed Put left the rule active")
		}
	})

	t.Run("Replacement", func(t *testing.T) {
		f.addr.failAt = 0
		old := ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix("fd00:2::/96")),
			Budget: 7, Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24")}
		if err := f.tables.Put(old, 0); err != nil {
			t.Fatal(err)
		}
		addrs, blocks, rules := snapshot()

		f.addr.puts = 0
		f.addr.failAt = 3
		next := old
		next.Budget = 99
		next.Blocks = oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:3::/96"))
		next.Prefixes = prefixes("192.0.2.0/24", "203.0.113.0/24", "2001:db8:1::/48", "2001:db8:2::/48")
		if err := f.tables.Put(next, 0); err == nil {
			t.Fatal("Put() into a full map succeeded")
		}
		f.addr.failAt = 0
		gotAddrs, gotBlocks, gotRules := snapshot()
		if !reflect.DeepEqual(gotAddrs, addrs) || !reflect.DeepEqual(gotBlocks, blocks) ||
			!reflect.DeepEqual(gotRules, rules) {
			t.Errorf("a failed replacement changed the rule\naddrs   %v\nwant    %v", gotAddrs, addrs)
		}
		if m, ok := mustLookupExit(t, f.tables, "198.51.100.5"); !ok || m.RuleID != 2 {
			t.Errorf("the old rule no longer resolves: %+v, %v", m, ok)
		}
	})
}

// TestExitBlockIsWrittenAfterItsExitEntries checks that a rule becomes
// reachable only once its exit entries exist.
func TestExitBlockIsWrittenAfterItsExitEntries(t *testing.T) {
	f := newExitFixture(t)
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48")}
	f.block.onWrite = func() {
		if n := len(f.addr.entries); n != len(r.Prefixes) {
			t.Errorf("the block was written with %d of %d exit entries in place", n, len(r.Prefixes))
		}
	}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
}

func TestExitRemoveClearsRefusalCounts(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Refused = &perCPUFake{values: map[uint32][]uint64{1: {2, 3}, 2: {4}}}
	f.tables.RefusedFull = &perCPUFake{values: map[uint32][]uint64{1: {7, 1}, 2: {5}}}
	r := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes: prefixes("192.0.2.0/24")}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Remove(1); err != nil {
		t.Fatal(err)
	}
	c, err := f.tables.Counts(1)
	if err != nil {
		t.Fatal(err)
	}
	if c.Refused != 0 || c.RefusedFull != 0 {
		t.Errorf("a removed rule's refusal counts = %d, %d; want 0, 0", c.Refused, c.RefusedFull)
	}
	other, _ := f.tables.Counts(2)
	if other.Refused != 4 || other.RefusedFull != 5 {
		t.Errorf("another rule's refusal counts = %d, %d; want 4, 5", other.Refused, other.RefusedFull)
	}
}

// TestExitConcurrentPutsCannotBothPassTheOverlapCheck runs two rules with
// overlapping prefixes at once; exactly one is accepted.
func TestExitConcurrentPutsCannotBothPassTheOverlapCheck(t *testing.T) {
	for range 20 {
		f := newExitFixture(t)
		a := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
			Prefixes: prefixes("192.0.2.0/24")}
		b := ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix("fd00:2::/96")),
			Prefixes: prefixes("192.0.2.9/32")}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i, r := range []ExitRule{a, b} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = f.tables.Put(r, 0)
			}()
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("errors = %v, %v; want exactly one rule accepted", errs[0], errs[1])
		}
	}
}

// oneBlock is the block set of a workload with one private block.
func oneBlock(encapSrc netip.Addr, tenantArg uint16, block netip.Prefix) []ExitBlock {
	return []ExitBlock{{EncapSrc: encapSrc, TenantArg: tenantArg, Block: block}}
}
