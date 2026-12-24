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

	"github.com/cilium/ebpf"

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
	if m, _ := mustLookupExit(t, f.tables, "192.0.2.65"); !m.Suspended || m.Draining {
		t.Errorf("the suspended prefix after its parent was dropped = %+v, want still suspended and not draining", m)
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

// exitSession adds a dedicated session of rule id, as its two rows, whose
// workload sends from a source that selects the IPv4 exit address v4.
func (s sessionFixture) exitSession(t *testing.T, id uint32, port uint16, v4 string, expires uint64) {
	t.Helper()
	a := netip.MustParseAddr(v4).As4()
	val := natprog.NatConnValue{Family: natprog.ExitFamilyV4}
	copy(val.BackendAddr[12:], a[:])
	fwd := natprog.NatConnKey{Family: 4, Proto: 17, Sport: port, Dport: 443}
	rev := natprog.NatConnKey{Family: 4, Proto: 17, Sport: 443, Dport: port}
	if err := s.conns.Put(fwd, natprog.NatExitConnValue{
		Val: val, RuleId: id, Flags: natprog.ExitRowFlagForward, ExpiresNs: expires}); err != nil {
		t.Fatal(err)
	}
	if err := s.conns.Put(rev, natprog.NatExitConnValue{Val: val, RuleId: id, ExpiresNs: expires}); err != nil {
		t.Fatal(err)
	}
	var n uint32
	if err := s.sessions.Lookup(id, &n); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	if err := s.sessions.Put(id, n+1); err != nil {
		t.Fatal(err)
	}
}

func (s sessionFixture) rows(t *testing.T) int {
	t.Helper()
	n := 0
	var k natprog.NatConnKey
	var v natprog.NatExitConnValue
	it := s.conns.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	return n
}

// TestExitSuspendReleasesTheAddressesSessions covers the budget: the sessions
// of a suspended address stop counting against the rule, both rows go, and the
// workload's other addresses keep their sessions and can open new ones.
func TestExitSuspendReleasesTheAddressesSessions(t *testing.T) {
	s := newSessionFixture(t)
	rule := suspendRule()
	rule.Budget = 3
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	far := uint64(1 << 60)
	s.exitSession(t, 1, 1001, "192.0.2.65", far)
	s.exitSession(t, 1, 1002, "192.0.2.66", far)
	s.exitSession(t, 1, 1003, "192.0.2.130", far)
	if got := s.count(t, 1); got != 3 {
		t.Fatalf("sessions before = %d, want 3, at the budget", got)
	}

	rule.Suspended = prefixes("192.0.2.64/26")
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if got := s.count(t, 1); got != 1 {
		t.Errorf("sessions after the suspension = %d, want 1: the suspended address's two released", got)
	}
	if got := s.rows(t); got != 2 {
		t.Errorf("rows after the suspension = %d, want 2: only the other address's session", got)
	}
	if got := s.count(t, 1); got >= rule.Budget {
		t.Errorf("sessions = %d, still at the budget of %d, so the other addresses cannot open flows", got, rule.Budget)
	}

	// A reconcile that repeats the suspension releases nothing more.
	s.exitSession(t, 1, 1004, "192.0.2.130", far)
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if got := s.count(t, 1); got != 2 {
		t.Errorf("sessions after a repeated Put = %d, want 2", got)
	}
}

// TestExitSuspendKeepsOtherRulesSessions covers a rule that holds a session
// from the same address number: only the suspending rule's are released.
func TestExitSuspendKeepsOtherRulesSessions(t *testing.T) {
	s := newSessionFixture(t)
	rule := suspendRule()
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	far := uint64(1 << 60)
	s.exitSession(t, 1, 1001, "192.0.2.65", far)
	s.exitSession(t, 2, 2001, "192.0.2.65", far)
	rule.Suspended = prefixes("192.0.2.64/26")
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if got := s.count(t, 2); got != 1 {
		t.Errorf("another rule's sessions = %d, want 1", got)
	}
	if got := s.rows(t); got != 2 {
		t.Errorf("rows = %d, want 2: the other rule's session", got)
	}
}

// TestExitSuspendedStaysSuspendedThroughItsParentsRemoval covers removing the
// prefix around a suspended address: the address does not come back as
// draining, its sessions stay released, and the entry goes with its parent at
// the deadline.
func TestExitSuspendedStaysSuspendedThroughItsParentsRemoval(t *testing.T) {
	s := newSessionFixture(t)
	rule := suspendRule("192.0.2.64/26")
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	s.exitSession(t, 1, 1001, "192.0.2.130", uint64(1<<60))

	// The operator removes the prefix, and the suspension with it, with a drain.
	rule.Prefixes = prefixes("2001:db8:1::/48")
	rule.Suspended = nil
	if err := s.tables.Put(rule, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	deadline := s.now + uint64(10*time.Second)
	suspended := func(addr string) {
		t.Helper()
		m, ok := mustLookupExit(t, s.tables, addr)
		if !ok || !m.Suspended || m.Draining {
			t.Errorf("LookupExit(%s) = %+v, %v; want suspended and not draining", addr, m, ok)
		}
	}
	suspended("192.0.2.65")
	if m, _ := mustLookupExit(t, s.tables, "192.0.2.9"); !m.Draining {
		t.Errorf("the rest of the removed prefix = %+v, want draining", m)
	}
	v := s.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.64/26"))].(natprog.NatExitAddrValue)
	if v.Flags != natprog.ExitAddrFlagSuspended || v.DeadlineNs != deadline {
		t.Errorf("suspended entry = %+v, want only the suspended flag and the parent's deadline %d", v, deadline)
	}
	counts, _ := s.tables.Counts(1)
	if counts.Suspended != 1 || counts.Draining != 1 || counts.Live != 1 {
		t.Errorf("Counts = %+v, want 1 suspended, 1 draining, 1 live", counts)
	}

	// A reconcile in the middle of the drain changes nothing.
	s.now += uint64(5 * time.Second)
	if err := s.tables.Put(rule, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	suspended("192.0.2.65")
	if v := s.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.64/26"))].(natprog.NatExitAddrValue); v.DeadlineNs != deadline {
		t.Errorf("deadline moved to %d, want the parent's %d", v.DeadlineNs, deadline)
	}
	if n, err := s.tables.Reap(); err != nil || n != 0 {
		t.Fatalf("Reap() before the deadline = %d, %v; want 0", n, err)
	}

	// At the deadline the parent and the suspended entry are gone together.
	s.now = deadline
	if _, ok := mustLookupExit(t, s.tables, "192.0.2.65"); ok {
		t.Error("at the deadline the suspended address is still found")
	}
	n, err := s.tables.Reap()
	if err != nil || n != 2 {
		t.Fatalf("Reap() = %d, %v; want the parent and the suspended entry", n, err)
	}
	if e := s.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.64/26"))]; e != nil {
		t.Errorf("suspended entry survived the deadline: %+v", e)
	}
	if got := s.count(t, 1); got != 1 {
		t.Errorf("sessions = %d, want the other address's 1", got)
	}
}

// TestExitDrainingTheParentOfASuspendedAddress covers Drain: the suspended
// address inside takes the parent's deadline, and RemovePrefixes takes it at
// once.
func TestExitDrainingTheParentOfASuspendedAddress(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26"), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.0/24"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	m, ok := mustLookupExit(t, f.tables, "192.0.2.65")
	if !ok || !m.Suspended || m.Draining {
		t.Fatalf("after Drain = %+v, %v; want suspended", m, ok)
	}
	f.now += uint64(10 * time.Second)
	if _, ok := mustLookupExit(t, f.tables, "192.0.2.65"); ok {
		t.Error("the suspended address outlived its parent's drain")
	}

	f = newExitFixture(t)
	if err := f.tables.Put(suspendRule("192.0.2.64/26"), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.RemovePrefixes(1, prefixes("192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.65"); ok {
		t.Errorf("after RemovePrefixes the suspended address is still found: %+v", m)
	}
}

// TestExitPutRefusesAPrefixOverTheNodesOwnAddress covers the dispatcher's claim
// of every packet for an exit address: a prefix over an address of the node
// would cut off traffic to the node, so the rule is refused.
func TestExitPutRefusesAPrefixOverTheNodesOwnAddress(t *testing.T) {
	local, err := LocalAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var loopback bool
	for _, a := range local {
		loopback = loopback || a == netip.MustParseAddr("127.0.0.1")
	}
	if !loopback {
		t.Skip("the test host has no IPv4 loopback address")
	}
	f := newExitFixture(t)
	f.tables.Reserved = local

	rule := suspendRule()
	rule.Prefixes = prefixes("127.0.0.0/8")
	if err := f.tables.Put(rule, 0); err == nil {
		t.Error("a prefix over the node's own address was admitted")
	}
	if len(f.addr.entries)+len(f.rules.entries) != 0 {
		t.Error("a refused rule wrote entries")
	}
	rule.Prefixes = prefixes("192.0.2.0/24")
	if err := f.tables.Put(rule, 0); err != nil {
		t.Errorf("a prefix over no address of the node is refused: %v", err)
	}
}
