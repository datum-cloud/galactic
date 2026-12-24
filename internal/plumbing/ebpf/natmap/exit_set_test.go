// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"errors"
	"maps"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

const (
	setBlockA = "fd00:1::/96"
	setBlockB = "fd00:2::/96"
	setBlockC = "fd00:3::/96"
	setExitA  = "192.0.2.0/24"
	setExitB  = "198.51.100.0/24"
	setSrcA   = "fd00:1::1"
)

func setRule(id uint32, budget uint32, exit string, blocks ...ExitBlock) ExitRule {
	return ExitRule{ID: id, Budget: budget, Blocks: blocks, Prefixes: prefixes(exit)}
}

func blk(encapSrc netip.Addr, arg uint16, block string) ExitBlock {
	return ExitBlock{EncapSrc: encapSrc, TenantArg: arg, Block: netip.MustParsePrefix(block)}
}

func mustBlockRule(t *testing.T, tb *ExitTables, encapSrc netip.Addr, arg uint16, src string) (uint32, bool) {
	t.Helper()
	id, ok, err := tb.LookupBlock(encapSrc, arg, netip.MustParseAddr(src))
	if err != nil {
		t.Fatalf("LookupBlock(%s, %d, %s): %v", encapSrc, arg, src, err)
	}
	return id, ok
}

func TestExitBudgetSumAtCapacityIsAdmitted(t *testing.T) {
	f := newExitFixture(t)
	top := config32768()
	if err := f.tables.Put(setRule(1, top, setExitA, blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(setRule(2, top, setExitB, blk(encap(2), 0, setBlockB)), 0); err != nil {
		t.Fatalf("a sum exactly at the table's capacity is refused: %v", err)
	}
}

func TestExitBudgetSumOverCapacityIsRefused(t *testing.T) {
	f := newExitFixture(t)
	top := config32768()
	for id, r := range map[uint32]ExitRule{
		1: setRule(1, top, setExitA, blk(encap(1), 0, setBlockA)),
		2: setRule(2, top-1, setExitB, blk(encap(2), 0, setBlockB)),
	} {
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatalf("rule %d: %v", id, err)
		}
	}
	over := setRule(3, 2, "203.0.113.0/24", blk(encap(3), 0, setBlockC))
	err := f.tables.Put(over, 0)
	if !errors.Is(err, ErrExitBudgetSum) {
		t.Fatalf("Put() over capacity error = %v, want ErrExitBudgetSum", err)
	}
	if _, ok := mustBlockRule(t, f.tables, encap(3), 0, "fd00:3::1"); ok {
		t.Error("a refused rule wrote its block")
	}
	var cfg natprog.NatExitRule
	if f.rules.Lookup(uint32(3), &cfg) == nil && cfg.Flags != 0 {
		t.Error("a refused rule was made active")
	}
	over.Budget = 1
	if err := f.tables.Put(over, 0); err != nil {
		t.Errorf("a rule that brings the sum exactly to capacity is refused: %v", err)
	}
}

func TestExitBudgetSumDefaultBudgetCounts(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Settings.SessionBudget = config32768()
	if err := f.tables.Put(setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(setRule(2, 0, setExitB, blk(encap(2), 0, setBlockB)), 0); err != nil {
		t.Fatal(err)
	}
	err := f.tables.Put(setRule(3, 1, "203.0.113.0/24", blk(encap(3), 0, setBlockC)), 0)
	if !errors.Is(err, ErrExitBudgetSum) {
		t.Errorf("Put() error = %v, want ErrExitBudgetSum: rules taking the default budget count in full", err)
	}
}

func TestExitBudgetSumRemoveAndReplaceFreeBudget(t *testing.T) {
	f := newExitFixture(t)
	top := config32768()
	r1 := setRule(1, top, setExitA, blk(encap(1), 0, setBlockA))
	r2 := setRule(2, top, setExitB, blk(encap(2), 0, setBlockB))
	r3 := setRule(3, 1, "203.0.113.0/24", blk(encap(3), 0, setBlockC))
	for _, r := range []ExitRule{r1, r2} {
		if err := f.tables.Put(r, 0); err != nil {
			t.Fatal(err)
		}
	}
	// Replacing a rule counts its new budget, not its old one on top.
	if err := f.tables.Put(r1, 0); err != nil {
		t.Errorf("re-putting a rule at its own budget is refused: %v", err)
	}
	if err := f.tables.Put(r3, 0); !errors.Is(err, ErrExitBudgetSum) {
		t.Fatalf("Put() at a full table = %v, want ErrExitBudgetSum", err)
	}

	r1.Budget = top - 1
	if err := f.tables.Put(r1, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(r3, 0); err != nil {
		t.Errorf("shrinking a rule did not free budget: %v", err)
	}

	r4 := setRule(4, 1, "203.0.114.0/24", blk(encap(4), 0, "fd00:4::/96"))
	if err := f.tables.Put(r4, 0); !errors.Is(err, ErrExitBudgetSum) {
		t.Fatalf("Put() at a full table again = %v, want ErrExitBudgetSum", err)
	}
	if err := f.tables.Remove(2); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(r4, 0); err != nil {
		t.Errorf("Remove did not free budget: %v", err)
	}
}

func config32768() uint32 { return ExitSessionCapacity / 2 }

func TestExitRuleHoldsAFabricAndANATEndEntryForOneBlock(t *testing.T) {
	f := newExitFixture(t)
	const shardArg, vpcArg = 0x0010, 0x0abc
	r := setRule(1, 0, setExitA, blk(encap(1), shardArg, setBlockA), blk(encap(1), vpcArg, setBlockA))
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	for _, arg := range []uint16{shardArg, vpcArg} {
		if id, ok := mustBlockRule(t, f.tables, encap(1), arg, "fd00:1::7"); !ok || id != 1 {
			t.Errorf("block under tenant argument %#x = %d, %v; want rule 1", arg, id, ok)
		}
	}
	if _, ok := mustBlockRule(t, f.tables, encap(1), 0x0999, "fd00:1::7"); ok {
		t.Error("a tenant argument the rule does not hold found the rule")
	}
	if c, err := f.tables.Counts(1); err != nil || c.Blocks != 2 {
		t.Errorf("Counts = %+v, %v; want 2 blocks", c, err)
	}
}

func TestExitRuleHoldsSeveralPrivateBlocks(t *testing.T) {
	f := newExitFixture(t)
	r := setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA), blk(encap(1), 0, setBlockB), blk(encap(1), 0, setBlockC))
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{setSrcA, "fd00:2::1", "fd00:3::1"} {
		if id, ok := mustBlockRule(t, f.tables, encap(1), 0, src); !ok || id != 1 {
			t.Errorf("source %s = %d, %v; want rule 1", src, id, ok)
		}
	}
	// A shorter set takes the dropped blocks away and keeps the rest.
	r.Blocks = r.Blocks[:2]
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := mustBlockRule(t, f.tables, encap(1), 0, "fd00:3::1"); ok {
		t.Error("a block left out of the new set is still held")
	}
	if _, ok := mustBlockRule(t, f.tables, encap(1), 0, "fd00:2::1"); !ok {
		t.Error("a block in the new set is gone")
	}
}

func TestExitRuleHoldsBlocksOnDifferentNodes(t *testing.T) {
	f := newExitFixture(t)
	r := setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA), blk(encap(2), 0, setBlockA), blk(encap(3), 7, setBlockB))
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		node uint16
		arg  uint16
		src  string
	}{{1, 0, setSrcA}, {2, 0, setSrcA}, {3, 7, "fd00:2::1"}} {
		if id, ok := mustBlockRule(t, f.tables, encap(tc.node), tc.arg, tc.src); !ok || id != 1 {
			t.Errorf("node %d = %d, %v; want rule 1", tc.node, id, ok)
		}
	}
	if _, ok := mustBlockRule(t, f.tables, encap(4), 0, setSrcA); ok {
		t.Error("a node the rule does not hold found the rule")
	}
}

func TestExitRuleBlockMoveIsMakeBeforeBreak(t *testing.T) {
	f := newExitFixture(t)
	oldB, newB := blk(encap(1), 0, setBlockA), blk(encap(2), 0, setBlockA)
	r := setRule(1, 0, setExitA, oldB)
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}

	r.Blocks = []ExitBlock{oldB, newB}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	for _, node := range []uint16{1, 2} {
		if id, ok := mustBlockRule(t, f.tables, encap(node), 0, setSrcA); !ok || id != 1 {
			t.Errorf("node %d during the move = %d, %v; want rule 1", node, id, ok)
		}
	}

	r.Blocks = []ExitBlock{newB}
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := mustBlockRule(t, f.tables, encap(1), 0, setSrcA); ok {
		t.Error("the old node still resolves after the old block was left out")
	}
	if id, ok := mustBlockRule(t, f.tables, encap(2), 0, setSrcA); !ok || id != 1 {
		t.Errorf("the new node = %d, %v; want rule 1", id, ok)
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.9"); !ok || m.RuleID != 1 {
		t.Errorf("exit prefix after the move = %+v, %v; want rule 1", m, ok)
	}
}

func TestExitBlockOfAnotherRuleIsStillAConflict(t *testing.T) {
	f := newExitFixture(t)
	a := setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA), blk(encap(1), 0, setBlockB))
	if err := f.tables.Put(a, 0); err != nil {
		t.Fatal(err)
	}
	// Rule 2 shares one block of rule 1's set, for the same tenant.
	b := setRule(2, 0, setExitB, blk(encap(2), 0, setBlockC), blk(encap(1), 0, setBlockB))
	if err := f.tables.Put(b, 0); !errors.Is(err, ErrExitConflict) {
		t.Fatalf("Put() error = %v, want ErrExitConflict", err)
	}
	if _, ok := mustBlockRule(t, f.tables, encap(2), 0, "fd00:3::1"); ok {
		t.Error("a conflicting rule wrote the blocks that came before the conflict")
	}
	// The same exit prefixes under another ID stay a conflict as well.
	c := setRule(3, 0, setExitA, blk(encap(3), 0, setBlockC))
	if err := f.tables.Put(c, 0); !errors.Is(err, ErrExitConflict) {
		t.Errorf("Put() with held exit prefixes error = %v, want ErrExitConflict", err)
	}
}

func TestExitBlockSetRollsBackOnAFailedWrite(t *testing.T) {
	f := newExitFixture(t)
	r := setRule(1, 5, setExitA, blk(encap(1), 0, setBlockA))
	if err := f.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	blocks := maps.Clone(f.block.entries)
	addrs := maps.Clone(f.addr.entries)
	rules := maps.Clone(f.rules.entries)

	for failAt := 1; failAt <= 3; failAt++ {
		next := setRule(1, 9, setExitB, blk(encap(1), 0, setBlockA), blk(encap(2), 0, setBlockB), blk(encap(3), 0, setBlockC))
		f.block.puts, f.block.failAt = 0, failAt
		if err := f.tables.Put(next, 0); err == nil {
			t.Fatalf("failAt %d: Put() into a failing map succeeded", failAt)
		}
		f.block.failAt = 0
		if !maps.Equal(f.block.entries, blocks) || !maps.Equal(f.addr.entries, addrs) ||
			!maps.Equal(f.rules.entries, rules) {
			t.Fatalf("failAt %d: a failed Put left the tables changed:\nblocks %v\naddrs %v\nrules %v",
				failAt, f.block.entries, f.addr.entries, f.rules.entries)
		}
	}
	if id, ok := mustBlockRule(t, f.tables, encap(1), 0, setSrcA); !ok || id != 1 {
		t.Errorf("the old block after a failed replacement = %d, %v; want rule 1", id, ok)
	}
}

func TestExitPutClearsExpiredHostEntryUnderLiveSubnet(t *testing.T) {
	f := newExitFixture(t)
	host := ExitRule{ID: 1, Blocks: oneBlock(encap(1), 0, netip.MustParsePrefix(setBlockA)),
		Prefixes: prefixes("192.0.2.7/32", "198.51.100.0/24")}
	if err := f.tables.Put(host, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.7/32"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	f.now += uint64(11 * time.Second)

	subnet := setRule(2, 0, setExitA, blk(encap(2), 0, setBlockB))
	if err := f.tables.Put(subnet, 0); err != nil {
		t.Fatalf("a rule over an expired entry is refused: %v", err)
	}
	m, ok := mustLookupExit(t, f.tables, "192.0.2.7")
	if !ok || m.RuleID != 2 || m.Draining {
		t.Errorf("the address under the live /24 = %+v, %v; want rule 2, not draining", m, ok)
	}
	if c, err := f.tables.Counts(1); err != nil || c.Draining != 0 || c.Live != 1 {
		t.Errorf("rule 1 after the clear = %+v, %v; want only its live /24", c, err)
	}
}

func TestExitPutClearsExpiredSubnetUnderLiveHost(t *testing.T) {
	f := newExitFixture(t)
	subnet := setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA))
	if err := f.tables.Put(subnet, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes(setExitA), time.Second); err != nil {
		t.Fatal(err)
	}
	f.now += uint64(2 * time.Second)

	host := ExitRule{ID: 2, Blocks: oneBlock(encap(2), 0, netip.MustParsePrefix(setBlockB)),
		Prefixes: prefixes("192.0.2.7/32")}
	if err := f.tables.Put(host, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.addr.entries[addrKey(netip.MustParsePrefix(setExitA))]; ok {
		t.Error("the expired /24 is still in the map")
	}
	if m, ok := mustLookupExit(t, f.tables, "192.0.2.7"); !ok || m.RuleID != 2 {
		t.Errorf("the host = %+v, %v; want rule 2", m, ok)
	}
}

func TestExitPutKeepsUnexpiredDrainingEntries(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(setRule(1, 0, "192.0.2.7/32", blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Drain(1, prefixes("192.0.2.7/32"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(setRule(2, 0, setExitA, blk(encap(2), 0, setBlockB)), 0); !errors.Is(err, ErrExitConflict) {
		t.Errorf("Put() over a draining entry error = %v, want ErrExitConflict", err)
	}
	if _, ok := f.addr.entries[addrKey(netip.MustParsePrefix("192.0.2.7/32"))]; !ok {
		t.Error("an unexpired draining entry was cleared")
	}
}

type sessionFixture struct {
	*exitFixture
	conns, sessions *fakeTable
}

func newSessionFixture(t *testing.T) sessionFixture {
	t.Helper()
	f := newExitFixture(t)
	s := sessionFixture{exitFixture: f, conns: newFakeTable(), sessions: newFakeTable()}
	f.tables.Conns, f.tables.Sessions = s.conns, s.sessions
	return s
}

// session adds a session of rule id as its two rows, expiring at expires.
func (s sessionFixture) session(t *testing.T, id uint32, port uint16, expires uint64) {
	t.Helper()
	fwd := natprog.NatConnKey{Family: 4, Proto: 17, Sport: port, Dport: 443}
	rev := natprog.NatConnKey{Family: 4, Proto: 17, Sport: 443, Dport: port}
	fv := natprog.NatExitConnValue{RuleId: id, Flags: natprog.ExitRowFlagForward, ExpiresNs: expires}
	if err := s.conns.Put(fwd, fv); err != nil {
		t.Fatal(err)
	}
	if err := s.conns.Put(rev, natprog.NatExitConnValue{RuleId: id, ExpiresNs: expires}); err != nil {
		t.Fatal(err)
	}
}

func (s sessionFixture) count(t *testing.T, id uint32) uint32 {
	t.Helper()
	var n uint32
	if err := s.sessions.Lookup(id, &n); err != nil {
		t.Fatalf("sessions[%d]: %v", id, err)
	}
	return n
}

func TestExitReapSessionsFreesShortFlowsAtBudget(t *testing.T) {
	s := newSessionFixture(t)
	const budget = 8
	for port := range uint16(budget) {
		s.session(t, 1, 1000+port, s.now-1) // every flow has already ended
	}
	if err := s.sessions.Put(uint32(1), uint32(budget)); err != nil {
		t.Fatal(err)
	}

	freed, err := s.tables.ReapSessions()
	if err != nil || freed != budget {
		t.Fatalf("ReapSessions = %d, %v; want %d", freed, err, budget)
	}
	if n := s.count(t, 1); n != 0 {
		t.Errorf("sessions after the sweep = %d, want 0", n)
	}
	if len(s.conns.entries) != 0 {
		t.Errorf("%d rows left, want none", len(s.conns.entries))
	}
}

func TestExitReapSessionsLeavesLiveRows(t *testing.T) {
	s := newSessionFixture(t)
	s.session(t, 1, 1, s.now-1)
	s.session(t, 1, 2, s.now+1000)
	s.session(t, 2, 3, s.now+1000)
	s.session(t, 2, 4, s.now) // expires exactly now: dead
	for id, n := range map[uint32]uint32{1: 2, 2: 2} {
		if err := s.sessions.Put(id, n); err != nil {
			t.Fatal(err)
		}
	}

	freed, err := s.tables.ReapSessions()
	if err != nil || freed != 2 {
		t.Fatalf("ReapSessions = %d, %v; want 2", freed, err)
	}
	if a, b := s.count(t, 1), s.count(t, 2); a != 1 || b != 1 {
		t.Errorf("sessions = %d and %d, want 1 and 1", a, b)
	}
	if len(s.conns.entries) != 4 {
		t.Errorf("%d rows left, want the 4 live ones", len(s.conns.entries))
	}
	for _, v := range s.conns.entries {
		if v.(natprog.NatExitConnValue).ExpiresNs < s.now {
			t.Error("an expired row is left")
		}
	}
}

func TestExitReapSessionsNeverGoesNegative(t *testing.T) {
	s := newSessionFixture(t)
	for port := range uint16(3) {
		s.session(t, 1, port+1, s.now-1)
	}
	// The count is below the rows, as it is after a Remove raced a sweep.
	if err := s.sessions.Put(uint32(1), uint32(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.tables.ReapSessions(); err != nil {
		t.Fatal(err)
	}
	if n := s.count(t, 1); n != 0 {
		t.Errorf("sessions = %d, want 0 and no wrap-around", n)
	}
	// Nothing left: a second sweep changes nothing.
	if freed, err := s.tables.ReapSessions(); err != nil || freed != 0 {
		t.Errorf("second ReapSessions = %d, %v; want 0", freed, err)
	}
	if n := s.count(t, 1); n != 0 {
		t.Errorf("sessions after a second sweep = %d, want 0", n)
	}
}

func TestExitReapSessionsWithoutSessionMapsDoesNothing(t *testing.T) {
	f := newExitFixture(t)
	if freed, err := f.tables.ReapSessions(); err != nil || freed != 0 {
		t.Errorf("ReapSessions = %d, %v; want 0", freed, err)
	}
}

func TestExitPutRefusesMappedReservedAddress(t *testing.T) {
	f := newExitFixture(t)
	f.tables.Reserved = []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}
	err := f.tables.Put(setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA)), 0)
	if !errors.Is(err, ErrExitReserved) {
		t.Fatalf("a prefix that contains a mapped reserved address: err = %v, want ErrExitReserved", err)
	}
	if err := f.tables.Put(setRule(1, 0, setExitB, blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Errorf("a prefix that contains no reserved address is refused: %v", err)
	}
}

func TestExitRemoveDoesNotHoldTheLockWhileItWaits(t *testing.T) {
	s := newSessionFixture(t)
	if err := s.tables.Put(setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Fatal(err)
	}
	s.session(t, 1, 1, s.now+1000)
	if err := s.sessions.Put(uint32(1), uint32(1)); err != nil {
		t.Fatal(err)
	}

	var other error
	s.tables.sleep = func(time.Duration) {
		// Another rule is installed while Remove waits.
		other = s.tables.Put(setRule(2, 0, setExitB, blk(encap(2), 0, setBlockB)), 0)
	}
	if err := s.tables.Remove(1); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if other != nil {
		t.Errorf("Put during Remove's wait = %v; the lock is held", other)
	}
	if n := s.count(t, 1); n != 0 || len(s.conns.entries) != 0 {
		t.Errorf("after Remove: %d sessions, %d rows; want none", n, len(s.conns.entries))
	}
}

func TestExitRemoveKeepsSessionsOfARuleInstalledAgainWhileItWaits(t *testing.T) {
	s := newSessionFixture(t)
	r := setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA))
	if err := s.tables.Put(r, 0); err != nil {
		t.Fatal(err)
	}
	s.session(t, 1, 1, s.now+1000)
	if err := s.sessions.Put(uint32(1), uint32(1)); err != nil {
		t.Fatal(err)
	}

	s.tables.sleep = func(time.Duration) {
		if err := s.tables.Put(r, 0); err != nil {
			t.Errorf("Put during Remove's wait: %v", err)
		}
	}
	if err := s.tables.Remove(1); err == nil {
		t.Error("Remove() of a rule installed again meanwhile reported nothing")
	}
	if n := s.count(t, 1); n != 1 || len(s.conns.entries) != 2 {
		t.Errorf("sessions of the live rule were taken: %d sessions, %d rows", n, len(s.conns.entries))
	}
}

func TestExitHeldListsPrefixesByRule(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(setRule(2, 0, setExitB, blk(encap(2), 0, setBlockB)), 0); err != nil {
		t.Fatal(err)
	}
	held, err := f.tables.Held()
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 2 || len(held[1]) != 1 || held[1][0] != netip.MustParsePrefix(setExitA) ||
		held[2][0] != netip.MustParsePrefix(setExitB) {
		t.Errorf("Held() = %v", held)
	}
}

func TestExitDrainingReportsTheTimeLeftOfEachDrainingPrefix(t *testing.T) {
	f := newExitFixture(t)
	if err := f.tables.Put(setRule(1, 0, setExitA, blk(encap(1), 0, setBlockA)), 0); err != nil {
		t.Fatal(err)
	}
	if got, err := f.tables.Draining(); err != nil || len(got) != 0 {
		t.Fatalf("Draining() = %v, %v; want none while nothing drains", got, err)
	}
	if err := f.tables.Drain(1, prefixes(setExitA), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	f.now += uint64(4 * time.Second)
	got, err := f.tables.Draining()
	if err != nil {
		t.Fatal(err)
	}
	if left := got[netip.MustParsePrefix(setExitA)]; left != 6*time.Second {
		t.Errorf("time left = %v, want 6s", left)
	}
	f.now += uint64(7 * time.Second)
	if got, err := f.tables.Draining(); err != nil || len(got) != 0 {
		t.Errorf("Draining() after the deadline = %v, %v; want none", got, err)
	}
}
