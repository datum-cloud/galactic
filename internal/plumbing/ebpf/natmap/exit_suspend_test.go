// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

func suspendRule(suspended ...string) ExitRule {
	return ExitRule{
		ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix("fd00:1::/96")),
		Prefixes:  prefixes("192.0.2.0/24", "2001:db8:1::/48"),
		Suspended: prefixes(suspended...),
	}
}

// TestExitSuspendedPrefixNestsInsideItsLivePrefix covers a suspended prefix
// inside a wider live prefix of the same rule: Put accepts it, the longest
// match finds it, and the rest of the live prefix still works.
func TestExitSuspendedPrefixNestsInsideItsLivePrefix(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26", "2001:db8:1:7::/64"), 0); err != nil {
		t.Fatalf("Put() = %v, want a nested suspended prefix accepted", err)
	}
	tests := []struct {
		addr      string
		suspended bool
	}{
		{"192.0.2.65", true},
		{"192.0.2.127", true},
		{"192.0.2.63", false},
		{"192.0.2.128", false},
		{"2001:db8:1:7::9", true},
		{"2001:db8:1:8::9", false},
	}
	for _, tt := range tests {
		m, ok := mustLookupExit(t, f.tables, tt.addr)
		if !ok || m.RuleID != 1 || m.Suspended != tt.suspended || m.Draining {
			t.Errorf("LookupExit(%s) = %+v, %v; want rule 1, suspended %v", tt.addr, m, ok, tt.suspended)
		}
	}
	counts, err := f.tables.Counts(1)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Live != 2 || counts.Suspended != 2 || counts.Draining != 0 {
		t.Errorf("Counts = %+v, want 2 live, 2 suspended, 0 draining", counts)
	}
}

// TestExitSuspendedSurvivesAReconcile covers the rewrite a reconcile does with
// the rule it already holds: the marker stays, and dropping it from the rule is
// what lifts the suspension.
func TestExitSuspendedSurvivesAReconcile(t *testing.T) {
	f := newExitFixture(t)
	rule := suspendRule("192.0.2.64/26")
	for range 3 {
		if err := f.tables.Put(rule, 0); err != nil {
			t.Fatal(err)
		}
		if m, _ := mustLookupExit(t, f.tables, "192.0.2.65"); !m.Suspended {
			t.Fatalf("after a reconcile LookupExit = %+v, want suspended", m)
		}
	}

	rule.Suspended = nil
	if err := f.tables.Put(rule, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	m, ok := mustLookupExit(t, f.tables, "192.0.2.65")
	if !ok || m.Suspended || m.Draining {
		t.Errorf("after the marker is dropped LookupExit = %+v, %v; want live", m, ok)
	}
	if n := f.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.64/26"))]; n != nil {
		t.Errorf("the suspended entry was kept as %+v, want it replaced by the live prefix's coverage", n)
	}
}

// TestExitSuspendedEqualToALivePrefix covers suspending a whole listed prefix:
// the one entry carries the marker.
func TestExitSuspendedEqualToALivePrefix(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.0/24"), 0); err != nil {
		t.Fatal(err)
	}
	if m, _ := mustLookupExit(t, f.tables, "192.0.2.9"); !m.Suspended {
		t.Errorf("LookupExit = %+v, want suspended", m)
	}
	if c, _ := f.tables.Counts(1); c.Live != 1 || c.Suspended != 1 {
		t.Errorf("Counts = %+v, want 1 live (the IPv6 prefix) and 1 suspended", c)
	}
}

// TestExitSuspendedIsNeverDrained covers the two ways a prefix starts to drain:
// Drain, and a Put that no longer lists it. A suspended prefix stays cut off in
// the first and goes at once in the second, and neither turns it into a
// draining entry that would serve replies again.
func TestExitSuspendedIsNeverDrained(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26"), 0); err != nil {
		t.Fatal(err)
	}

	if err := f.tables.Drain(1, prefixes("192.0.2.64/26", "192.0.2.0/24"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if m, _ := mustLookupExit(t, f.tables, "192.0.2.65"); !m.Suspended || m.Draining {
		t.Errorf("after Drain the suspended prefix = %+v, want still suspended and not draining", m)
	}
	if m, _ := mustLookupExit(t, f.tables, "192.0.2.9"); !m.Draining {
		t.Errorf("the wider prefix = %+v, want draining", m)
	}

	f = newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26"), 0); err != nil {
		t.Fatal(err)
	}
	rule := suspendRule()
	rule.Prefixes = prefixes("2001:db8:1::/48")
	if err := f.tables.Put(rule, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if e := f.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.64/26"))]; e != nil {
		t.Errorf("a suspended prefix the rule dropped is still held as %+v, want it gone at once", e)
	}
	if m, _ := mustLookupExit(t, f.tables, "192.0.2.9"); !m.Draining {
		t.Errorf("the dropped wider prefix = %+v, want draining", m)
	}
}

func TestExitSuspendedValidation(t *testing.T) {
	tests := []struct {
		name      string
		suspended []string
	}{
		{"OutsideEveryLivePrefix", []string{"198.51.100.0/25"}},
		{"WiderThanItsLivePrefix", []string{"192.0.0.0/16"}},
		{"Duplicate", []string{"192.0.2.64/26", "192.0.2.64/26"}},
		{"NotMasked", []string{"192.0.2.65/26"}},
		{"Mapped", []string{"::ffff:192.0.2.0/120"}},
		{"Default", []string{"0.0.0.0/0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExitFixture(t)
			if err := f.tables.Put(suspendRule(tt.suspended...), 0); err == nil {
				t.Fatal("Put() error = nil, want a validation error")
			}
			if len(f.addr.entries)+len(f.block.entries)+len(f.rules.entries) != 0 {
				t.Error("a refused rule wrote entries")
			}
		})
	}
	t.Run("TooMany", func(t *testing.T) {
		f := newExitFixture(t)
		r := suspendRule()
		r.Prefixes = prefixes("10.0.0.0/8")
		for i := range ExitMaxSuspended + 1 {
			r.Suspended = append(r.Suspended, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", i)))
		}
		if err := f.tables.Put(r, 0); err == nil {
			t.Error("Put() error = nil, want the limit enforced")
		}
	})
}

// TestExitSuspendedInsideAnotherRulesPrefixStillConflicts covers the overlap
// check: a nested suspended entry is the rule's own, but a prefix of another
// rule over it is still refused.
func TestExitSuspendedInsideAnotherRulesPrefixStillConflicts(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26"), 0); err != nil {
		t.Fatal(err)
	}
	other := ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix("fd00:2::/96")),
		Prefixes: prefixes("192.0.2.64/26")}
	if err := f.tables.Put(other, 0); !errors.Is(err, ErrExitConflict) {
		t.Errorf("Put() = %v, want ErrExitConflict", err)
	}
}

// TestExitSuspendedFlagIsWrittenToTheMap pins the value the datapath reads.
func TestExitSuspendedFlagIsWrittenToTheMap(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26"), 0); err != nil {
		t.Fatal(err)
	}
	v, ok := f.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.64/26"))].(natprog.NatExitAddrValue)
	if !ok || v.RuleId != 1 || v.Flags != natprog.ExitAddrFlagSuspended || v.DeadlineNs != 0 {
		t.Errorf("entry = %+v, %v; want rule 1 with only the suspended flag", v, ok)
	}
	v = f.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.0/24"))].(natprog.NatExitAddrValue)
	if v.Flags != 0 {
		t.Errorf("live entry flags = %#x, want 0", v.Flags)
	}
}
