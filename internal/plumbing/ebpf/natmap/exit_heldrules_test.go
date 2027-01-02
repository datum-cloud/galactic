// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A control plane that starts over a held rule rebuilds its blocks, live and
// suspended prefixes and bases from the table. A draining prefix is none of
// them, since Put no longer counts it as part of the rule.
func TestExitHeldRulesReadsBackWhatPutWrote(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Bases = newFakeTable()
	rule := suspendRule("192.0.2.64/26")
	rule.Blocks = []ExitBlock{
		{EncapSrc: encap(1), TenantArg: 0, Block: netip.MustParsePrefix("fd00:1::/96")},
		{EncapSrc: encap(1), TenantArg: 7, Block: netip.MustParsePrefix("fd00:1::/96")},
	}
	rule.IPv6Bases = prefixes("2001:db8:1::/96")
	if err := f.tables.Put(rule, time.Minute); err != nil {
		t.Fatal(err)
	}
	held, err := f.tables.HeldRules()
	if err != nil {
		t.Fatal(err)
	}
	got := held[1]
	if len(got.Blocks) != 2 || !slices.Contains(got.Blocks, rule.Blocks[1]) {
		t.Errorf("blocks = %v, want %v", got.Blocks, rule.Blocks)
	}
	if len(got.Live) != 2 || !slices.Equal(got.Suspended, prefixes("192.0.2.64/26")) {
		t.Errorf("live = %v, suspended = %v", got.Live, got.Suspended)
	}
	if !slices.Equal(got.Bases, prefixes("2001:db8:1::/96")) {
		t.Errorf("bases = %v", got.Bases)
	}

	// Dropping the IPv6 prefix leaves it draining, and the bases go with it.
	next := rule
	next.Prefixes, next.Suspended, next.IPv6Bases = prefixes("192.0.2.0/24"), prefixes("192.0.2.64/26"), nil
	if err := f.tables.Put(next, time.Minute); err != nil {
		t.Fatal(err)
	}
	held, err = f.tables.HeldRules()
	if err != nil {
		t.Fatal(err)
	}
	got = held[1]
	if !slices.Equal(got.Live, prefixes("192.0.2.0/24")) || len(got.Bases) != 0 {
		t.Errorf("after the drop: live = %v, bases = %v", got.Live, got.Bases)
	}
}
