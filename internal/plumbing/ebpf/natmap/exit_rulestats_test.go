// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"errors"
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

func TestExitRuleStatsReportsEachInstalledRule(t *testing.T) {
	f := newExitFixture(t)
	sessions := newFakeTable()
	f.tables.Sessions = sessions
	f.tables.Refused = &perCPUFake{values: map[uint32][]uint64{1: {2, 3}, 4: {1}}}
	f.tables.RefusedFull = &perCPUFake{values: map[uint32][]uint64{1: {7, 1}, 4: {0}}}
	for id, block := range map[uint32]string{4: "fd00:4::/96", 1: "fd00:1::/96"} {
		r := ExitRule{ID: id, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix(block)),
			Prefixes: prefixes(map[uint32]string{1: "192.0.2.0/24", 4: "198.51.100.0/24"}[id])}
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := sessions.Put(uint32(1), uint32(12)); err != nil {
		t.Fatal(err)
	}
	if err := sessions.Put(uint32(4), uint32(3)); err != nil {
		t.Fatal(err)
	}

	got, err := f.tables.RuleStats()
	if err != nil {
		t.Fatal(err)
	}
	budget := f.tables.Settings.SessionBudget
	want := []ExitRuleStat{
		{ID: 1, Budget: budget, Sessions: 12, Refused: 5, RefusedFull: 8},
		{ID: 4, Budget: budget, Sessions: 3, Refused: 1, RefusedFull: 0},
	}
	if len(got) != len(want) {
		t.Fatalf("RuleStats = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("RuleStats[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestExitRuleStatsLeavesOutARemovedRule(t *testing.T) {
	f := newExitFixture(t)
	for id, block := range map[uint32]string{1: "fd00:1::/96", 2: "fd00:2::/96"} {
		r := ExitRule{ID: id, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix(block)),
			Prefixes: prefixes(map[uint32]string{1: "192.0.2.0/24", 2: "198.51.100.0/24"}[id])}
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.tables.Remove(1); err != nil {
		t.Fatal(err)
	}
	got, err := f.tables.RuleStats()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != 2 {
		t.Errorf("RuleStats after removing rule 1 = %+v, want only rule 2", got)
	}
}

func TestExitRuleStatsKeepsTheOtherRulesWhenOneFails(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Refused = &failingPerCPU{perCPUFake: perCPUFake{values: map[uint32][]uint64{1: {2}, 2: {3}}}, failID: 2}
	for id, block := range map[uint32]string{1: "fd00:1::/96", 2: "fd00:2::/96"} {
		r := ExitRule{ID: id, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix(block)),
			Prefixes: prefixes(map[uint32]string{1: "192.0.2.0/24", 2: "198.51.100.0/24"}[id])}
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.tables.RuleStats()
	if err == nil {
		t.Error("RuleStats returned no error for a rule whose refusal count cannot be read")
	}
	if len(got) != 1 || got[0].ID != 1 || got[0].Refused != 2 {
		t.Errorf("RuleStats = %+v, want only rule 1 with 2 refusals", got)
	}
}

// failingPerCPU is a perCPUFake whose lookup of one id fails.
type failingPerCPU struct {
	perCPUFake
	failID uint32
}

func (f *failingPerCPU) Lookup(key, valueOut any) error {
	if key.(uint32) == f.failID { //nolint:forcetypeassert // test fake
		return errors.New("lookup failed")
	}
	return f.perCPUFake.Lookup(key, valueOut)
}

func TestExitStatTotalsSumsCPUs(t *testing.T) {
	r := &perCPUFake{values: map[uint32][]uint64{
		natprog.ExitStatAdmitted: {4, 6},
		natprog.ExitStatFallback: {1, 0, 2},
	}}
	got, err := ExitStatTotals(r)
	if err != nil {
		t.Fatal(err)
	}
	if got[natprog.ExitStatAdmitted] != 10 || got[natprog.ExitStatFallback] != 3 || got[natprog.ExitStatSuspended] != 0 {
		t.Errorf("ExitStatTotals = %v, want admitted 10, fallback 3, suspended 0", got)
	}
}
