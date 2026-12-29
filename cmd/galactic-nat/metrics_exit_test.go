// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

const (
	metricExitRuleSessions = "galactic_nat_exit_rule_sessions"
	metricExitRuleBudget   = "galactic_nat_exit_rule_session_budget"
	metricExitRuleRefused  = "galactic_nat_exit_rule_refused_total"
	metricExitEvents       = "galactic_nat_exit_events_total"
)

// fakeExitRules is an exitRuleSource over a fixed list.
type fakeExitRules struct {
	rules []natmap.ExitRuleStat
	err   error
}

func (f *fakeExitRules) RuleStats() ([]natmap.ExitRuleStat, error) { return f.rules, f.err }

// fakeExitStats is a natmap.CounterReader over fixed per-CPU values.
type fakeExitStats map[uint32][]uint64

func (f fakeExitStats) Lookup(key, valueOut any) error {
	*valueOut.(*[]uint64) = f[key.(uint32)]
	return nil
}

func TestNatCollectorReportsExitRulesPerRule(t *testing.T) {
	src := &fakeExitRules{rules: []natmap.ExitRuleStat{
		{ID: 3, Budget: 4096, Sessions: 4096, Refused: 17, RefusedFull: 2},
		{ID: 9, Budget: 100, Sessions: 5},
	}}
	got := gatherAll(t, &natCollector{exitRules: src})

	checks := []struct {
		name, labels string
		want         float64
	}{
		{metricExitRuleSessions, "3", 4096},
		{metricExitRuleBudget, "3", 4096},
		// Labels join in name order, so a refusal series reads reason/rule.
		{metricExitRuleRefused, "budget/3", 17},
		{metricExitRuleRefused, "table_full/3", 2},
		{metricExitRuleSessions, "9", 5},
		{metricExitRuleBudget, "9", 100},
		{metricExitRuleRefused, "budget/9", 0},
		{metricExitRuleRefused, "table_full/9", 0},
	}
	for _, c := range checks {
		if v, ok := got[c.name][c.labels]; !ok || v != c.want {
			t.Errorf("%s{%s} = %v (present %v), want %v", c.name, c.labels, v, ok, c.want)
		}
	}
	for _, name := range []string{metricExitRuleSessions, metricExitRuleBudget} {
		if n := len(got[name]); n != 2 {
			t.Errorf("%s has %d series, want 2 (one per rule): %v", name, n, got[name])
		}
	}
	if n := len(got[metricExitRuleRefused]); n != 4 {
		t.Errorf("%s has %d series, want 4 (two reasons per rule): %v", metricExitRuleRefused, n, got[metricExitRuleRefused])
	}
}

func TestNatCollectorDropsTheSeriesOfADeletedRule(t *testing.T) {
	src := &fakeExitRules{rules: []natmap.ExitRuleStat{
		{ID: 3, Budget: 10, Sessions: 1},
		{ID: 9, Budget: 10, Sessions: 2},
	}}
	c := &natCollector{exitRules: src}
	if got := gatherAll(t, c); len(got[metricExitRuleSessions]) != 2 {
		t.Fatalf("before the delete: %v, want two rules", got[metricExitRuleSessions])
	}

	src.rules = src.rules[:1]
	got := gatherAll(t, c)
	for _, name := range []string{metricExitRuleSessions, metricExitRuleBudget, metricExitRuleRefused} {
		for labels := range got[name] {
			if labels == "9" || labels == "budget/9" || labels == "table_full/9" {
				t.Errorf("%s{%s} still reported after rule 9 was deleted", name, labels)
			}
		}
	}
	if _, ok := got[metricExitRuleSessions]["3"]; !ok {
		t.Errorf("rule 3 lost its series: %v", got[metricExitRuleSessions])
	}
}

func TestNatCollectorReportsExitEventsShardWide(t *testing.T) {
	c := &natCollector{exitStats: fakeExitStats{
		natprog.ExitStatAdmitted:        {4, 6},
		natprog.ExitStatFallback:        {1, 2},
		natprog.ExitStatRefusedBudget:   {3},
		natprog.ExitStatRefusedFull:     {0},
		natprog.ExitStatSuspended:       {5},
		natprog.ExitStatAddrDrainingHit: {1},
	}}
	got := gatherAll(t, c)[metricExitEvents]
	if len(got) != int(natprog.ExitStatCount) {
		t.Errorf("%s has %d series, want one per stat (%d): %v", metricExitEvents, len(got), natprog.ExitStatCount, got)
	}
	for stat, want := range map[uint32]float64{
		natprog.ExitStatAdmitted: 10, natprog.ExitStatFallback: 3, natprog.ExitStatRefusedBudget: 3,
		natprog.ExitStatSuspended: 5, natprog.ExitStatBlockHit: 0,
	} {
		name := natprog.ExitStatNames[stat]
		if v, ok := got[name]; !ok || v != want {
			t.Errorf("%s{%s} = %v (present %v), want %v", metricExitEvents, name, v, ok, want)
		}
	}
}

func TestNatCollectorKeepsTheRulesItCouldRead(t *testing.T) {
	src := &fakeExitRules{
		rules: []natmap.ExitRuleStat{{ID: 3, Budget: 10, Sessions: 1}},
		err:   errors.New("rule 9: lookup failed"),
	}
	got := gatherAll(t, &natCollector{exitRules: src})
	if _, ok := got[metricExitRuleSessions]["3"]; !ok {
		t.Errorf("rule 3 dropped because another rule failed: %v", got[metricExitRuleSessions])
	}
}

func TestNatCollectorSkipsExitMetricsItCannotRead(t *testing.T) {
	got := gatherAll(t, &natCollector{exitRules: &fakeExitRules{err: errors.New("map gone")}})
	for _, name := range []string{metricExitRuleSessions, metricExitRuleBudget, metricExitRuleRefused, metricExitEvents} {
		if len(got[name]) != 0 {
			t.Errorf("%s reported without a readable map: %v", name, got[name])
		}
	}
	if got := gatherAll(t, &natCollector{}); len(got[metricExitEvents]) != 0 {
		t.Errorf("%s reported with no exit stats map: %v", metricExitEvents, got[metricExitEvents])
	}
}
