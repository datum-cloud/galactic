// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

// exitSession6 adds a dedicated IPv6 session of rule id, as its two rows. Each
// row carries the exit address the flow leaves from.
func (s sessionFixture) exitSession6(t *testing.T, id uint32, port uint16, exit string) {
	t.Helper()
	val := natprog.NatConnValue{Family: natprog.ExitFamilyV6}
	fwd := natprog.NatConnKey{Family: 6, Proto: 17, Sport: port, Dport: 443}
	rev := natprog.NatConnKey{Family: 6, Proto: 17, Sport: 443, Dport: port}
	addr := netip.MustParseAddr(exit).As16()
	if err := s.conns.Put(fwd, natprog.NatExitConnValue{
		Val: val, RuleId: id, Flags: natprog.ExitRowFlagForward, ExpiresNs: 1 << 60, ExitAddr: addr}); err != nil {
		t.Fatal(err)
	}
	if err := s.conns.Put(rev, natprog.NatExitConnValue{
		Val: val, RuleId: id, ExpiresNs: 1 << 60, ExitAddr: addr}); err != nil {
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

// TestExitSuspendReleasesTheIPv6AddressesSessions covers the budget for IPv6:
// the sessions of a suspended address stop counting against the rule, both rows
// go, and the workload's other addresses keep theirs and can open new flows.
func TestExitSuspendReleasesTheIPv6AddressesSessions(t *testing.T) {
	s := newSessionFixture(t)
	rule := suspendRule()
	rule.Budget = 3
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	s.exitSession6(t, 1, 1001, "2001:db8:1:7::1")
	s.exitSession6(t, 1, 1002, "2001:db8:1:7::2")
	s.exitSession6(t, 1, 1003, "2001:db8:1:8::1")
	if got := s.count(t, 1); got != 3 {
		t.Fatalf("sessions before = %d, want 3, at the budget", got)
	}

	rule.Suspended = prefixes("2001:db8:1:7::/64")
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
	if m, ok := mustLookupExit(t, s.tables, "2001:db8:1:8::9"); !ok || m.Suspended {
		t.Errorf("another address of the rule = %+v, %v; want live", m, ok)
	}

	// A reconcile that repeats the suspension releases nothing more.
	s.exitSession6(t, 1, 1004, "2001:db8:1:8::1")
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if got := s.count(t, 1); got != 2 {
		t.Errorf("sessions after a repeated Put = %d, want 2", got)
	}
}

// TestExitSuspendKeepsOtherRulesIPv6Sessions covers a second rule holding a
// session from the same address: only the suspending rule's are released, and
// an IPv4 session of the rule is not mistaken for the IPv6 address.
func TestExitSuspendKeepsOtherRulesIPv6Sessions(t *testing.T) {
	s := newSessionFixture(t)
	rule := suspendRule()
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	s.exitSession6(t, 1, 1001, "2001:db8:1:7::1")
	s.exitSession6(t, 2, 2001, "2001:db8:1:7::1")
	s.exitSession(t, 1, 3001, "192.0.2.65")
	rule.Suspended = prefixes("2001:db8:1:7::/64")
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if got := s.count(t, 2); got != 1 {
		t.Errorf("another rule's sessions = %d, want 1", got)
	}
	if got := s.count(t, 1); got != 1 {
		t.Errorf("the rule's IPv4 session count = %d, want 1: untouched", got)
	}
	if got := s.rows(t); got != 4 {
		t.Errorf("rows = %d, want 4: the other rule's session and the IPv4 one", got)
	}
}

// TestExitSuspendedIPv6StaysSuspendedThroughItsParentsRemoval covers removing
// the prefix around a suspended IPv6 address: it does not come back as
// draining, its sessions stay released, and it goes with its parent at the
// deadline.
func TestExitSuspendedIPv6StaysSuspendedThroughItsParentsRemoval(t *testing.T) {
	s := newSessionFixture(t)
	rule := suspendRule("2001:db8:1:7::/64")
	if err := s.tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	s.exitSession6(t, 1, 1001, "2001:db8:1:8::1")

	rule.Prefixes = prefixes("192.0.2.0/24")
	rule.Suspended = nil
	if err := s.tables.Put(rule, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	deadline := s.now + uint64(10*time.Second)
	m, ok := mustLookupExit(t, s.tables, "2001:db8:1:7::9")
	if !ok || !m.Suspended || m.Draining {
		t.Fatalf("LookupExit = %+v, %v; want suspended and not draining", m, ok)
	}
	if m, _ := mustLookupExit(t, s.tables, "2001:db8:1:9::9"); !m.Draining {
		t.Errorf("the rest of the removed prefix = %+v, want draining", m)
	}
	v := s.addr.entries[addrKey(netip.MustParsePrefix("2001:db8:1:7::/64"))].(natprog.NatExitAddrValue)
	if v.Flags != natprog.ExitAddrFlagSuspended || v.DeadlineNs != deadline {
		t.Errorf("suspended entry = %+v, want only the suspended flag and the parent's deadline %d", v, deadline)
	}

	s.now = deadline
	if _, ok := mustLookupExit(t, s.tables, "2001:db8:1:7::9"); ok {
		t.Error("at the deadline the suspended address is still found")
	}
	if n, err := s.tables.Reap(); err != nil || n != 2 {
		t.Fatalf("Reap() = %d, %v; want the parent and the suspended entry", n, err)
	}
}
