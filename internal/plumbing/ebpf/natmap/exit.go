// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

// ExitMaxPrefixes is the most exit prefixes one rule may hold.
const ExitMaxPrefixes = 8192

// exitBlockMaxBits is the longest private block a rule may name: the 32 low
// bits of a workload's source address are left for the exit address.
const exitBlockMaxBits = 96

// DefaultExitGrace is how long Remove waits after it has made a rule inactive
// before it takes the rule's sessions away. A datapath run in flight when the
// rule went inactive finishes in microseconds; the wait is far longer.
const DefaultExitGrace = 100 * time.Millisecond

// ErrExitConflict is returned when a rule would take an address or a block
// another rule holds: an exit prefix that overlaps an unexpired prefix of
// another rule, in either direction, or the same private block of the same
// tenant.
var ErrExitConflict = errors.New("entry belongs to another exit rule")

// ErrExitReserved is returned by Put when an exit prefix contains an address in
// ExitTables.Reserved: an address of the node or the shard that a customer's
// exit rule must never claim.
var ErrExitReserved = errors.New("exit prefix contains a reserved address")

// ExitSettings are the operator settings of the dedicated session pool.
type ExitSettings struct {
	// SessionBudget is the number of dedicated sessions a rule may hold open
	// when the rule names no budget of its own.
	SessionBudget uint32

	// DrainLimit is the longest a removed prefix may keep claiming replies.
	DrainLimit time.Duration
}

// DefaultExitSettings returns the conservative defaults.
func DefaultExitSettings() ExitSettings {
	return ExitSettings{
		SessionBudget: config.DefaultNATExitSessionBudget,
		DrainLimit:    config.DefaultNATExitDrainLimit,
	}
}

// Validate refuses a zero or out-of-range setting.
func (s ExitSettings) Validate() error {
	if s.SessionBudget < 1 || s.SessionBudget > config.NATExitSessionBudgetMax {
		return fmt.Errorf("exit session budget %d must be between 1 and %d",
			s.SessionBudget, config.NATExitSessionBudgetMax)
	}
	if s.DrainLimit < time.Second || s.DrainLimit > config.NATExitDrainLimitMax {
		return fmt.Errorf("exit drain limit %s must be between 1s and %s",
			s.DrainLimit, config.NATExitDrainLimitMax)
	}
	return nil
}

// ExitMaxSuspended is the most suspended prefixes one rule may hold, the
// EgressExitRule API's own limit.
const ExitMaxSuspended = 32

// ExitMaxBlocks is the most private blocks one rule may hold.
const ExitMaxBlocks = 64

// ExitBlock is one private block of a workload as one tenant entry of the
// datapath sees it.
type ExitBlock struct {
	// EncapSrc and TenantArg name the tenant the way the datapath's session
	// key does: the source SID of the workload's packets, with the VPC's
	// Argument in it, and the tenant argument the packet carries.
	EncapSrc  netip.Addr
	TenantArg uint16

	// Block is the workload's private IPv6 block, at most a /96. Two rules of
	// different tenants may hold the same block.
	Block netip.Prefix
}

func (b ExitBlock) key() natprog.NatExitBlockKey { return blockKey(b.EncapSrc, b.TenantArg, b.Block) }

func (b ExitBlock) validate() error {
	if !b.EncapSrc.Is6() || b.EncapSrc.Is4In6() {
		return fmt.Errorf("encap source %s is not a native IPv6 address", b.EncapSrc)
	}
	if !b.Block.IsValid() || !b.Block.Addr().Is6() || b.Block.Addr().Is4In6() {
		return fmt.Errorf("block %s is not a native IPv6 prefix", b.Block)
	}
	if b.Block.Bits() < 1 || b.Block.Bits() > exitBlockMaxBits {
		return fmt.Errorf("block %s must be between a /1 and a /%d", b.Block, exitBlockMaxBits)
	}
	if b.Block.Masked() != b.Block {
		return fmt.Errorf("block %s has bits set below its prefix length", b.Block)
	}
	return nil
}

// ExitRule is one workload's dedicated egress rule as the datapath holds it.
type ExitRule struct {
	// ID is the rule's index in the datapath's per-rule maps, below
	// natprog.ExitMaxRules.
	ID uint32

	// Blocks are the tenant entries that lead to the rule: one for each
	// private block of the workload, for each tenant argument its packets
	// carry, on each node it runs on. A workload whose packets can arrive over
	// the fabric and on a pair's NAT end needs both entries for each block.
	Blocks []ExitBlock

	// Prefixes are the exit prefixes of either family: whole subnets or single
	// hosts.
	Prefixes []netip.Prefix

	// Suspended are prefixes of the allow-list that an operator has cut off.
	// Each lies inside, or is, one of Prefixes. The datapath keeps them as
	// entries of their own that the longest match finds before the wider live
	// prefix around them: a flow that selects a suspended address is dropped
	// and so is a packet addressed to it, while the rest of the allow-list keeps
	// working. A suspended prefix is cut off at once, never drained, and Put
	// does not take it for an overlap with its own live prefix.
	Suspended []netip.Prefix

	// Budget is the rule's session budget. Zero takes the settings' default.
	Budget uint32

	// IPv6Bases are the /96 bases an IPv6 flow's exit address is built from,
	// in order: a base's top 96 bits with the low 32 bits of the workload's
	// source address. The first whose address falls in one of Prefixes wins.
	// A rule with none sends every IPv6 flow of its workload from the shared
	// address.
	IPv6Bases []netip.Prefix
}

// ExitCounts is what the datapath holds for one rule.
type ExitCounts struct {
	// Blocks is the number of private-block entries.
	Blocks int

	// Live, Draining and Suspended are the exit-prefix entries by state.
	Live      int
	Draining  int
	Suspended int

	// Sessions is the number of dedicated sessions the rule has open,
	// Refused the number of new sessions its budget has refused, and
	// RefusedFull the number the full session table has refused. They are
	// zero when the table does not carry the maps to read them from.
	Sessions    uint32
	Refused     uint64
	RefusedFull uint64
}

// ExitTables is the control plane's view of the dedicated egress maps.
type ExitTables struct {
	Block Table // nat_exit_block
	Addr  Table // nat_exit_addr
	Rules Table // nat_exit_rule

	// Bases is nat_exit_bases. A rule with IPv6 bases needs it.
	Bases Table

	// Conns, Sessions, Refused and RefusedFull, all optional, are
	// nat_exit_conn_table, nat_exit_sessions and the per-CPU nat_exit_refused
	// and nat_exit_refused_full. Remove uses the first two to take a removed
	// rule's sessions with it; Counts reads the others.
	Conns       Table
	Sessions    Table
	Refused     Table
	RefusedFull Table

	Settings ExitSettings

	// Reserved are the shard's own shared masquerade addresses and the node's
	// own addresses, LocalAddrs among them. A rule whose exit prefix contains
	// one is refused: a dedicated tenant must never receive the shared address,
	// and the dispatcher claims every packet for an exit address, so a prefix
	// over an address of the node would cut off traffic to the node itself.
	// Nil refuses nothing.
	Reserved []netip.Addr

	// Grace is how long Remove waits between making a rule inactive and
	// taking its sessions away; zero means DefaultExitGrace.
	Grace time.Duration

	// mu serializes Put, Drain, RemovePrefixes, Remove, Reap and ReapSessions, each of
	// which reads the maps and then writes them.
	mu sync.Mutex

	// sleep stands in for time.Sleep in tests.
	sleep func(time.Duration)

	// Now reads the monotonic clock in nanoseconds, the datapath's own. Nil
	// reads the system clock.
	Now func() (uint64, error)
}

func (t *ExitTables) sleepFor(d time.Duration) {
	if t.sleep != nil {
		t.sleep(d)
		return
	}
	time.Sleep(d)
}

func (t *ExitTables) now() (uint64, error) {
	if t.Now != nil {
		return t.Now()
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("natmap: read the monotonic clock: %w", err)
	}
	return uint64(ts.Sec)*uint64(time.Second) + uint64(ts.Nsec), nil
}

// blockKeyBits is the length of the tenant part of a block key in bits: the
// outer source address and the Argument.
const blockKeyBits = 8 * (16 + 2)

func blockKey(encapSrc netip.Addr, tenantArg uint16, block netip.Prefix) natprog.NatExitBlockKey {
	return natprog.NatExitBlockKey{
		Prefixlen: blockKeyBits + uint32(block.Bits()),
		EncapSrc:  encapSrc.As16(),
		TenantArg: [2]byte{byte(tenantArg >> 8), byte(tenantArg)},
		Block:     block.Addr().As16(),
	}
}

func addrKey(p netip.Prefix) natprog.NatExitAddrKey {
	key := natprog.NatExitAddrKey{Prefixlen: 8 + uint32(p.Bits())}
	if p.Addr().Is4() {
		key.Family = natprog.ExitFamilyV4
		a := p.Addr().As4()
		copy(key.Addr[:], a[:])
		return key
	}
	key.Family = natprog.ExitFamilyV6
	key.Addr = p.Addr().As16()
	return key
}

func prefixOfAddrKey(key natprog.NatExitAddrKey) netip.Prefix {
	bits := int(key.Prefixlen) - 8
	if key.Family == natprog.ExitFamilyV4 {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(key.Addr[:4])), bits)
	}
	return netip.PrefixFrom(netip.AddrFrom16(key.Addr), bits)
}

// validate checks the rule on its own and returns its exit prefixes as a set
// and its block entries by key.
func (r ExitRule) validate() (map[netip.Prefix]struct{}, map[natprog.NatExitBlockKey]ExitBlock, error) {
	if r.ID >= natprog.ExitMaxRules {
		return nil, nil, fmt.Errorf("rule ID %d must be below %d", r.ID, natprog.ExitMaxRules)
	}
	if len(r.Blocks) == 0 {
		return nil, nil, errors.New("a rule needs at least one private block")
	}
	if len(r.Blocks) > ExitMaxBlocks {
		return nil, nil, fmt.Errorf("%d private blocks exceed the limit of %d", len(r.Blocks), ExitMaxBlocks)
	}
	blocks := make(map[natprog.NatExitBlockKey]ExitBlock, len(r.Blocks))
	for _, b := range r.Blocks {
		if err := b.validate(); err != nil {
			return nil, nil, err
		}
		if _, dup := blocks[b.key()]; dup {
			return nil, nil, fmt.Errorf("block %s of %s is listed twice", b.Block, b.EncapSrc)
		}
		blocks[b.key()] = b
	}
	if len(r.Prefixes) == 0 {
		return nil, nil, errors.New("a rule needs at least one exit prefix")
	}
	if len(r.Prefixes) > ExitMaxPrefixes {
		return nil, nil, fmt.Errorf("%d exit prefixes exceed the limit of %d", len(r.Prefixes), ExitMaxPrefixes)
	}
	if r.Budget > config.NATExitSessionBudgetMax {
		return nil, nil, fmt.Errorf("session budget %d exceeds %d", r.Budget, config.NATExitSessionBudgetMax)
	}
	set := make(map[netip.Prefix]struct{}, len(r.Prefixes))
	for _, p := range r.Prefixes {
		if err := validateExitPrefix(p); err != nil {
			return nil, nil, err
		}
		if _, dup := set[p]; dup {
			return nil, nil, fmt.Errorf("exit prefix %s is listed twice", p)
		}
		set[p] = struct{}{}
	}
	return set, blocks, nil
}

// validateBases checks the rule's IPv6 bases.
func (r ExitRule) validateBases() error {
	if len(r.IPv6Bases) > natprog.ExitMaxBases {
		return fmt.Errorf("%d IPv6 bases exceed the limit of %d", len(r.IPv6Bases), natprog.ExitMaxBases)
	}
	seen := make(map[netip.Prefix]struct{}, len(r.IPv6Bases))
	for _, b := range r.IPv6Bases {
		if !b.IsValid() || !b.Addr().Is6() || b.Addr().Is4In6() || b.Bits() != exitBlockMaxBits {
			return fmt.Errorf("IPv6 base %s is not a native IPv6 /%d", b, exitBlockMaxBits)
		}
		if b.Masked() != b {
			return fmt.Errorf("IPv6 base %s has bits set below its prefix length", b)
		}
		if _, dup := seen[b]; dup {
			return fmt.Errorf("IPv6 base %s is listed twice", b)
		}
		seen[b] = struct{}{}
	}
	if len(r.IPv6Bases) > 0 {
		for _, p := range r.Prefixes {
			if p.Addr().Is6() {
				return nil
			}
		}
		return errors.New("IPv6 bases need at least one IPv6 exit prefix")
	}
	return nil
}

func basesValue(bases []netip.Prefix) natprog.NatExitBases {
	v := natprog.NatExitBases{Count: uint32(len(bases))}
	for i, b := range bases {
		a := b.Addr().As16()
		copy(v.Base[i][:], a[:12])
	}
	return v
}

func validateExitPrefix(p netip.Prefix) error {
	if !p.IsValid() {
		return fmt.Errorf("exit prefix %s is not valid", p)
	}
	if p.Bits() == 0 {
		return fmt.Errorf("exit prefix %s would cover every address of its family", p)
	}
	if p.Addr().Is4In6() {
		return fmt.Errorf("exit prefix %s is an IPv4-mapped IPv6 prefix", p)
	}
	if p.Masked() != p {
		return fmt.Errorf("exit prefix %s has bits set below its prefix length", p)
	}
	return nil
}

type exitAddrEntry struct {
	value natprog.NatExitAddrValue
}

func (e exitAddrEntry) suspended() bool { return e.value.Flags&natprog.ExitAddrFlagSuspended != 0 }

// draining reports whether the entry drains. A suspended entry never does: it
// is cut off, not winding down.
func (e exitAddrEntry) draining() bool {
	return !e.suspended() && e.value.Flags&natprog.ExitAddrFlagDraining != 0
}

// expired reports whether the entry is draining and its deadline has passed:
// the datapath ignores it and its slot is free to take. A suspended entry has
// a deadline only while the prefix around it drains, and goes with that prefix;
// one with no deadline stays until the rule stops listing it.
func (e exitAddrEntry) expired(now uint64) bool {
	if e.draining() {
		return now >= e.value.DeadlineNs
	}
	return e.suspended() && e.value.DeadlineNs != 0 && now >= e.value.DeadlineNs
}

// entryFlags returns the flags the rule writes for each of its prefixes, the
// live ones and the suspended ones, a suspended prefix taking the place of the
// live entry it equals. It checks the suspended prefixes.
func (r ExitRule) entryFlags(live map[netip.Prefix]struct{}) (map[netip.Prefix]uint32, error) {
	if len(r.Suspended) > ExitMaxSuspended {
		return nil, fmt.Errorf("%d suspended prefixes exceed the limit of %d", len(r.Suspended), ExitMaxSuspended)
	}
	entries := make(map[netip.Prefix]uint32, len(live)+len(r.Suspended))
	for p := range live {
		entries[p] = 0
	}
	seen := make(map[netip.Prefix]struct{}, len(r.Suspended))
	for _, s := range r.Suspended {
		if err := validateExitPrefix(s); err != nil {
			return nil, fmt.Errorf("suspended: %w", err)
		}
		if _, dup := seen[s]; dup {
			return nil, fmt.Errorf("suspended prefix %s is listed twice", s)
		}
		seen[s] = struct{}{}
		inside := false
		for bits := 1; bits <= s.Bits() && !inside; bits++ {
			anc, err := s.Addr().Prefix(bits)
			if err != nil {
				continue
			}
			_, inside = live[anc]
		}
		if !inside {
			return nil, fmt.Errorf("suspended prefix %s is not inside an exit prefix of the rule", s)
		}
		entries[s] = natprog.ExitAddrFlagSuspended
	}
	return entries, nil
}

type exitSnapshot struct {
	addrs  map[netip.Prefix]exitAddrEntry
	blocks map[natprog.NatExitBlockKey]uint32
}

// snapshot reads both lookup maps. An LPM lookup finds the longest match, not
// the exact key, so exact ownership is read by iterating.
func (t *ExitTables) snapshot() (exitSnapshot, error) {
	s := exitSnapshot{
		addrs:  map[netip.Prefix]exitAddrEntry{},
		blocks: map[natprog.NatExitBlockKey]uint32{},
	}
	it := t.Addr.Iterate()
	var ak natprog.NatExitAddrKey
	var av natprog.NatExitAddrValue
	for it.Next(&ak, &av) {
		s.addrs[prefixOfAddrKey(ak)] = exitAddrEntry{value: av}
	}
	if err := it.Err(); err != nil {
		return s, fmt.Errorf("natmap: nat_exit_addr: iterate: %w", err)
	}
	bit := t.Block.Iterate()
	var bk natprog.NatExitBlockKey
	var bv natprog.NatExitBlockValue
	for bit.Next(&bk, &bv) {
		s.blocks[bk] = bv.RuleId
	}
	if err := bit.Err(); err != nil {
		return s, fmt.Errorf("natmap: nat_exit_block: iterate: %w", err)
	}
	return s, nil
}

// ExitSessionCapacity is how many dedicated sessions a shard's table holds: a
// session takes two rows.
const ExitSessionCapacity = natprog.ExitConnEntries / 2

// ErrExitBudgetSum is returned by Put when the rule's budget would take the
// total of the shard's rule budgets past the session table, which would let
// one busy rule fill the table and refuse another rule that is under its own
// budget.
var ErrExitBudgetSum = errors.New("the rule budgets exceed the dedicated session table")

// Put installs rule, or replaces the rule already held under rule.ID.
//
// Every new entry is written before any stale one is removed, and the private
// blocks, which are what make a rule reachable, are written after the exit
// entries they lead to. A lookup therefore never finds a rule whose new entries
// are missing; while a replacement runs it may also still find entries of the
// old rule that are about to go. A write that fails is undone: the entries
// written so far are restored to what they were, so the rule is left as it was
// before the call. Exit prefixes and blocks the new rule no longer holds are
// removed after the new ones are in place: the prefixes drain for the given
// duration, at most the settings' DrainLimit, or go at once when it is zero;
// the blocks go at once. A move between nodes is therefore two calls: one whose
// block set holds the old and the new block, then one that holds only the new.
// A stale entry that cannot be removed or drained is reported and stays until
// the next Put.
//
// It refuses a rule whose exit prefix overlaps an unexpired prefix of another
// rule, in either direction, or contains a reserved shard address, and a rule
// whose private block another rule holds for the same tenant. It refuses a
// rule that takes the total of the rule budgets, its own included, past
// ExitSessionCapacity, with ErrExitBudgetSum: the budgets of the rules never
// add up to more than the table holds, so a rule below its budget is never
// refused for a full table by its neighbours. Expired draining entries that
// overlap the rule's prefixes are deleted, since an expired host entry would
// otherwise win the longest match over a live subnet that covers it.
func (t *ExitTables) Put(rule ExitRule, drain time.Duration) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	want, blocks, err := rule.validate()
	if err != nil {
		return fmt.Errorf("natmap: exit rule %d: %w", rule.ID, err)
	}
	entries, err := rule.entryFlags(want)
	if err != nil {
		return fmt.Errorf("natmap: exit rule %d: %w", rule.ID, err)
	}
	if err := rule.validateBases(); err != nil {
		return fmt.Errorf("natmap: exit rule %d: %w", rule.ID, err)
	}
	if len(rule.IPv6Bases) > 0 && t.Bases == nil {
		return fmt.Errorf("natmap: exit rule %d: the table carries no nat_exit_bases", rule.ID)
	}
	if err := t.checkDrain(drain); err != nil {
		return fmt.Errorf("natmap: exit rule %d: %w", rule.ID, err)
	}
	if err := t.checkReserved(rule.ID, want); err != nil {
		return err
	}
	budget := rule.Budget
	if budget == 0 {
		budget = t.Settings.SessionBudget
	}
	if err := t.checkBudgetSum(rule.ID, budget); err != nil {
		return err
	}
	now, err := t.now()
	if err != nil {
		return err
	}
	snap, err := t.snapshot()
	if err != nil {
		return err
	}

	if p, other, ok := overlapping(rule.ID, want, snap, now); ok {
		return fmt.Errorf("natmap: exit rule %d: prefix %s overlaps %s of another rule: %w",
			rule.ID, p, other, ErrExitConflict)
	}
	for k, b := range blocks {
		if owner, ok := snap.blocks[k]; ok && owner != rule.ID {
			return fmt.Errorf("natmap: exit rule %d: block %s of %s: %w", rule.ID, b.Block, b.EncapSrc, ErrExitConflict)
		}
	}
	if err := t.clearExpiredOverlaps(want, &snap, now); err != nil {
		return fmt.Errorf("natmap: exit rule %d: %w", rule.ID, err)
	}

	var undo []func() error
	if err := t.writeRule(rule, budget, blocks, entries, snap, &undo); err != nil {
		var errs []error
		errs = append(errs, err)
		for i := len(undo) - 1; i >= 0; i-- {
			errs = append(errs, undo[i]())
		}
		return errors.Join(errs...)
	}

	deadline := now + uint64(drain)
	var errs []error
	for k, owner := range snap.blocks {
		if _, keep := blocks[k]; owner == rule.ID && !keep {
			errs = append(errs, t.deleteBlock(k))
		}
	}
	for p, e := range snap.addrs {
		if e.value.RuleId != rule.ID {
			continue
		}
		if _, keep := entries[p]; keep {
			continue
		}
		// A suspended prefix is cut off, not drained. It stays cut off until
		// the prefix around it, if that is going, has drained.
		if e.suspended() {
			errs = append(errs, t.settleSuspended(p, e, rule.ID, drain, deadline, now, snap, entries))
			continue
		}
		if deletesAtOnce(p, drain, entries) {
			// A prefix inside one the rule keeps has nothing to drain: the kept
			// prefix claims its replies, and a draining entry, being the longer
			// match, would send its new flows to the shared address.
			errs = append(errs, t.deleteAddr(p))
			continue
		}
		if e.value.Flags&natprog.ExitAddrFlagDraining != 0 && e.value.DeadlineNs <= deadline {
			continue
		}
		errs = append(errs, t.markDraining(p, rule.ID, deadline))
	}
	// An address cut off now holds no session: its packets are dropped, so
	// none would refresh, and each would keep a place of the rule's budget until
	// it timed out.
	cut := newlySuspended(entries, snap)
	if _, err := t.releaseSessions(rule.ID, cut); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkReserved refuses a rule whose prefixes contain an address of Reserved,
// IPv4 or IPv6.
func (t *ExitTables) checkReserved(id uint32, want map[netip.Prefix]struct{}) error {
	for p := range want {
		for _, a := range t.Reserved {
			// A mapped address is the IPv4 address it carries.
			if p.Contains(a.Unmap()) {
				return fmt.Errorf("natmap: exit rule %d: prefix %s contains the shard's own address %s: %w",
					id, p, a, ErrExitReserved)
			}
		}
	}
	return nil
}

// settleSuspended decides what a suspended entry the rule no longer lists
// becomes. Lifting a suspension, with the prefix around it still live, deletes
// the entry. When the prefix around it is being removed, the entry stays
// suspended until that prefix's drain ends and goes with it, so removing the
// prefix does not bring the address back; its deadline is the one the datapath
// ignores while the entry is not draining, and Reap takes it at the deadline.
// With no drain the prefix goes at once and the entry with it.
func (t *ExitTables) settleSuspended(p netip.Prefix, e exitAddrEntry, id uint32, drain time.Duration,
	newDeadline, now uint64, snap exitSnapshot, entries map[netip.Prefix]uint32) error {
	if e.expired(now) {
		return t.deleteAddr(p)
	}
	for q, qe := range snap.addrs {
		if qe.value.RuleId != id || qe.suspended() || q == p || q.Bits() > p.Bits() || !q.Contains(p.Addr()) {
			continue
		}
		if _, kept := entries[q]; kept {
			continue
		}
		deadline := newDeadline
		switch {
		case qe.draining():
			if qe.expired(now) {
				continue
			}
			deadline = min(qe.value.DeadlineNs, newDeadline)
		case drain == 0:
			continue
		}
		if e.value.DeadlineNs == deadline {
			return nil
		}
		return t.Addr.Put(addrKey(p), natprog.NatExitAddrValue{
			RuleId: id, Flags: natprog.ExitAddrFlagSuspended, DeadlineNs: deadline})
	}
	return t.deleteAddr(p)
}

// releaseSessions deletes the dedicated sessions, both rows, that rule id holds
// from an exit address inside one of prefixes, and gives the rule the places of
// the forward rows removed, never below zero. An IPv4 session names its exit
// address through the source of its workload, whose low 32 bits are the
// address; an IPv6 session carries its exit address in the row. It does nothing
// when the table carries no session maps.
func (t *ExitTables) releaseSessions(id uint32, prefixes []netip.Prefix) (int, error) {
	if t.Conns == nil || t.Sessions == nil || len(prefixes) == 0 {
		return 0, nil
	}
	var dead []natprog.NatConnKey
	var fwd []bool
	it := t.Conns.Iterate()
	var k natprog.NatConnKey
	var v natprog.NatExitConnValue
	for it.Next(&k, &v) {
		var a netip.Addr
		switch {
		case v.RuleId != id:
			continue
		case v.Val.Family == natprog.ExitFamilyV4:
			a = netip.AddrFrom4([4]byte(v.Val.BackendAddr[12:16]))
		case v.Val.Family == natprog.ExitFamilyV6:
			a = netip.AddrFrom16(v.ExitAddr)
		default:
			continue
		}
		for _, p := range prefixes {
			if p.Addr().Is4() == a.Is4() && p.Contains(a) {
				dead = append(dead, k)
				fwd = append(fwd, v.Flags&natprog.ExitRowFlagForward != 0)
				break
			}
		}
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("natmap: nat_exit_conn_table: iterate: %w", err)
	}
	var errs []error
	freed := uint32(0)
	for i, key := range dead {
		if err := t.Conns.Delete(key); err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("natmap: nat_exit_conn_table: delete: %w", err))
			}
			continue
		}
		if fwd[i] {
			freed++
		}
	}
	if freed > 0 {
		if err := t.syncSessions(id); err != nil {
			errs = append(errs, err)
		}
	}
	return int(freed), errors.Join(errs...)
}

// syncSessions writes the count of places each rule in ids holds as the number
// of forward rows the table has for it, then counts again once and corrects any
// rule whose rows changed in between. The datapath adds and gives back places
// atomically, which a write from here cannot do, so this narrows the window in
// which a place it takes is lost and does not close it. Two limits remain. The
// datapath takes a place before it inserts the rows, so a write can undercount
// a session still being admitted by that place, which holds until a later sync
// of the rule. A sweep syncs only the rules it freed rows for, so a lost place
// of a rule with no row to reap stays until one is. A scan that the datapath
// deletes rows under can count a row twice, and the count is then too high for
// the same time. Remove resets the count in every case.
func (t *ExitTables) syncSessions(ids ...uint32) error {
	if len(ids) == 0 {
		return nil
	}
	var errs []error
	rows, err := t.forwardRows()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := t.Sessions.Put(id, rows[id]); err != nil {
			errs = append(errs, fmt.Errorf("natmap: nat_exit_sessions: put %d: %w", id, err))
		}
	}
	again, err := t.forwardRows()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, id := range ids {
		if again[id] == rows[id] {
			continue
		}
		if err := t.Sessions.Put(id, again[id]); err != nil {
			errs = append(errs, fmt.Errorf("natmap: nat_exit_sessions: put %d: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// forwardRows counts the forward rows of every rule in the dedicated session
// table in one scan.
func (t *ExitTables) forwardRows() (map[uint32]uint32, error) {
	n := map[uint32]uint32{}
	it := t.Conns.Iterate()
	var k natprog.NatConnKey
	var v natprog.NatExitConnValue
	for it.Next(&k, &v) {
		if v.Flags&natprog.ExitRowFlagForward != 0 {
			n[v.RuleId]++
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("natmap: nat_exit_conn_table: iterate: %w", err)
	}
	return n, nil
}

// checkBudgetSum refuses a budget for rule id that takes the sum of the active
// rules' budgets past the session table.
func (t *ExitTables) checkBudgetSum(id, budget uint32) error {
	total := uint64(budget)
	it := t.Rules.Iterate()
	var k uint32
	var r natprog.NatExitRule
	for it.Next(&k, &r) {
		if k != id && r.Flags&natprog.ExitRuleFlagActive != 0 {
			total += uint64(r.Budget)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("natmap: nat_exit_rule: iterate: %w", err)
	}
	if total > uint64(ExitSessionCapacity) {
		return fmt.Errorf("natmap: exit rule %d: budget %d takes the total to %d, over the %d the table holds: %w",
			id, budget, total, ExitSessionCapacity, ErrExitBudgetSum)
	}
	return nil
}

// clearExpiredOverlaps deletes the expired draining entries, of any rule, that
// overlap one of the prefixes in want without being one of them (those are
// overwritten), and drops them from snap.
func (t *ExitTables) clearExpiredOverlaps(want map[netip.Prefix]struct{}, snap *exitSnapshot, now uint64) error {
	var errs []error
	for q, e := range snap.addrs {
		if !e.expired(now) {
			continue
		}
		if _, same := want[q]; same {
			continue
		}
		for p := range want {
			if p.Overlaps(q) {
				if err := t.deleteAddr(q); err != nil {
					errs = append(errs, err)
				} else {
					delete(snap.addrs, q)
				}
				break
			}
		}
	}
	return errors.Join(errs...)
}

// writeRule writes a rule's configuration, its exit entries and its blocks, in
// that order, appending to undo a function that restores each thing written.
func (t *ExitTables) writeRule(rule ExitRule, budget uint32, blocks map[natprog.NatExitBlockKey]ExitBlock,
	entries map[netip.Prefix]uint32, snap exitSnapshot, undo *[]func() error) error {
	var prev natprog.NatExitRule
	if err := t.Rules.Lookup(rule.ID, &prev); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("natmap: nat_exit_rule: read %d: %w", rule.ID, err)
	}
	if err := t.Rules.Put(rule.ID, natprog.NatExitRule{Budget: budget, Flags: natprog.ExitRuleFlagActive}); err != nil {
		return fmt.Errorf("natmap: nat_exit_rule: put %d: %w", rule.ID, err)
	}
	*undo = append(*undo, func() error { return t.Rules.Put(rule.ID, prev) })

	// The bases go in before the exit entries and blocks that make the rule
	// reachable, so a flow never finds a rule without them.
	if t.Bases != nil {
		var prevBases natprog.NatExitBases
		if err := t.Bases.Lookup(rule.ID, &prevBases); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("natmap: nat_exit_bases: read %d: %w", rule.ID, err)
		}
		if err := t.Bases.Put(rule.ID, basesValue(rule.IPv6Bases)); err != nil {
			return fmt.Errorf("natmap: nat_exit_bases: put %d: %w", rule.ID, err)
		}
		*undo = append(*undo, func() error { return t.Bases.Put(rule.ID, prevBases) })
	}

	for p, flags := range entries {
		old, existed := snap.addrs[p]
		if err := t.Addr.Put(addrKey(p), natprog.NatExitAddrValue{RuleId: rule.ID, Flags: flags}); err != nil {
			return fmt.Errorf("natmap: nat_exit_addr: put %s: %w", p, err)
		}
		*undo = append(*undo, func() error {
			if existed {
				return t.Addr.Put(addrKey(p), old.value)
			}
			return t.deleteAddr(p)
		})
	}

	for bk, b := range blocks {
		_, hadBlock := snap.blocks[bk]
		if err := t.Block.Put(bk, natprog.NatExitBlockValue{RuleId: rule.ID}); err != nil {
			return fmt.Errorf("natmap: nat_exit_block: put %s of %s: %w", b.Block, b.EncapSrc, err)
		}
		if !hadBlock {
			*undo = append(*undo, func() error { return t.deleteBlock(bk) })
		}
	}
	return nil
}

// overlapping reports an exit prefix of the rule id that overlaps an unexpired
// prefix another rule holds, in either direction, and the prefix it overlaps.
func overlapping(id uint32, want map[netip.Prefix]struct{}, snap exitSnapshot,
	now uint64) (netip.Prefix, netip.Prefix, bool) {
	held := make(map[netip.Prefix]struct{}, len(snap.addrs))
	sorted := make([]netip.Prefix, 0, len(snap.addrs))
	for p, e := range snap.addrs {
		if e.value.RuleId == id || e.expired(now) {
			continue
		}
		held[p] = struct{}{}
		sorted = append(sorted, p)
	}
	sort.Slice(sorted, func(i, j int) bool {
		if c := sorted[i].Addr().Compare(sorted[j].Addr()); c != 0 {
			return c < 0
		}
		return sorted[i].Bits() < sorted[j].Bits()
	})
	for p := range want {
		// Held prefixes that contain p, p itself included.
		for bits := 0; bits <= p.Bits(); bits++ {
			anc, err := p.Addr().Prefix(bits)
			if err != nil {
				continue
			}
			if _, ok := held[anc]; ok {
				return p, anc, true
			}
		}
		// Held prefixes inside p start at an address inside p.
		i := sort.Search(len(sorted), func(i int) bool { return sorted[i].Addr().Compare(p.Addr()) >= 0 })
		if i < len(sorted) && p.Contains(sorted[i].Addr()) {
			return p, sorted[i], true
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}

func (t *ExitTables) checkDrain(drain time.Duration) error {
	if drain < 0 || drain > t.Settings.DrainLimit {
		return fmt.Errorf("drain %s must be between 0 and the limit %s", drain, t.Settings.DrainLimit)
	}
	return nil
}

func (t *ExitTables) markDraining(p netip.Prefix, id uint32, deadline uint64) error {
	v := natprog.NatExitAddrValue{RuleId: id, Flags: natprog.ExitAddrFlagDraining, DeadlineNs: deadline}
	if err := t.Addr.Put(addrKey(p), v); err != nil {
		return fmt.Errorf("natmap: nat_exit_addr: drain %s: %w", p, err)
	}
	return nil
}

func (t *ExitTables) deleteAddr(p netip.Prefix) error {
	if err := t.Addr.Delete(addrKey(p)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("natmap: nat_exit_addr: delete %s: %w", p, err)
	}
	return nil
}

func (t *ExitTables) deleteBlock(k natprog.NatExitBlockKey) error {
	if err := t.Block.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("natmap: nat_exit_block: delete: %w", err)
	}
	return nil
}

// Drain marks the given prefixes of rule id as draining for the given duration,
// at most the settings' DrainLimit: they keep claiming replies until then. A
// prefix the rule does not hold is an error and nothing is changed. Drain never
// moves a deadline later, and an entry whose deadline has passed stays expired.
func (t *ExitTables) Drain(id uint32, prefixes []netip.Prefix, drain time.Duration) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.checkDrain(drain); err != nil {
		return fmt.Errorf("natmap: exit rule %d: %w", id, err)
	}
	now, err := t.now()
	if err != nil {
		return err
	}
	snap, err := t.snapshot()
	if err != nil {
		return err
	}
	for _, p := range prefixes {
		if e, ok := snap.addrs[p]; !ok || e.value.RuleId != id {
			return fmt.Errorf("natmap: exit rule %d: prefix %s is not held by the rule", id, p)
		}
	}
	deadline := now + uint64(drain)
	var errs []error
	for _, p := range prefixes {
		e := snap.addrs[p]
		// A suspended prefix stays cut off; draining it would let it serve
		// replies again.
		if e.suspended() || (e.draining() && e.value.DeadlineNs <= deadline) {
			continue
		}
		errs = append(errs, t.markDraining(p, id, deadline))
	}
	// A suspended address inside a prefix that drains stays suspended until
	// that prefix's deadline, and goes with it.
	for sp, se := range snap.addrs {
		if se.value.RuleId != id || !se.suspended() {
			continue
		}
		for _, p := range prefixes {
			if p == sp || p.Bits() > sp.Bits() || !p.Contains(sp.Addr()) {
				continue
			}
			d := deadline
			if cur := se.value.DeadlineNs; cur != 0 && cur < d {
				d = cur
			}
			if d != se.value.DeadlineNs {
				errs = append(errs, t.Addr.Put(addrKey(sp), natprog.NatExitAddrValue{
					RuleId: id, Flags: natprog.ExitAddrFlagSuspended, DeadlineNs: d}))
			}
			break
		}
	}
	return errors.Join(errs...)
}

// RemovePrefixes removes the given prefixes of rule id at once, with no drain.
// A prefix the rule does not hold is an error and nothing is changed.
func (t *ExitTables) RemovePrefixes(id uint32, prefixes []netip.Prefix) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	snap, err := t.snapshot()
	if err != nil {
		return err
	}
	for _, p := range prefixes {
		if e, ok := snap.addrs[p]; !ok || e.value.RuleId != id {
			return fmt.Errorf("natmap: exit rule %d: prefix %s is not held by the rule", id, p)
		}
	}
	var errs []error
	for _, p := range prefixes {
		errs = append(errs, t.deleteAddr(p))
	}
	// The suspended addresses inside a prefix removed at once go with it.
	for sp, se := range snap.addrs {
		if se.value.RuleId != id || !se.suspended() {
			continue
		}
		for _, p := range prefixes {
			if p != sp && p.Bits() <= sp.Bits() && p.Contains(sp.Addr()) {
				errs = append(errs, t.deleteAddr(sp))
				break
			}
		}
	}
	return errors.Join(errs...)
}

// Remove removes every entry of rule id at once, with no drain, marks the rule
// inactive so it admits no new session, and takes the rule's dedicated sessions
// with it: after a short grace for any admission already past the active check,
// their rows are deleted and the rule's session count and refusal counts are
// set to zero, so the identifier can be given to another rule that inherits
// nothing. Only the rule's own entries are touched. Removing a rule that is not
// held is not an error.
func (t *ExitTables) Remove(id uint32) error {
	t.mu.Lock()
	snap, err := t.snapshot()
	if err != nil {
		t.mu.Unlock()
		return err
	}
	// The rule goes inactive first, so no new admission starts while its rows
	// are removed.
	if err := t.Rules.Put(id, natprog.NatExitRule{}); err != nil {
		t.mu.Unlock()
		return fmt.Errorf("natmap: nat_exit_rule: clear %d: %w", id, err)
	}
	var errs []error
	for p, e := range snap.addrs {
		if e.value.RuleId == id {
			errs = append(errs, t.deleteAddr(p))
		}
	}
	for k, owner := range snap.blocks {
		if owner == id {
			errs = append(errs, t.deleteBlock(k))
		}
	}
	if t.Bases != nil {
		if err := t.Bases.Put(id, natprog.NatExitBases{}); err != nil {
			errs = append(errs, fmt.Errorf("natmap: nat_exit_bases: clear %d: %w", id, err))
		}
	}
	// An admission that read the rule as active just before it was cleared
	// finishes within microseconds. Waiting past that, before the rows and
	// counts are taken away, means none of its writes can land after them.
	//
	// The wait does not hold the lock, so it does not stall other rules. A Put
	// that gives the identifier to a rule meanwhile makes the rule active
	// again, and then its sessions are not ours to take.
	grace := t.Grace
	if grace == 0 {
		grace = DefaultExitGrace
	}
	t.mu.Unlock()
	t.sleepFor(grace)
	t.mu.Lock()
	defer t.mu.Unlock()
	var cur natprog.NatExitRule
	if err := t.Rules.Lookup(id, &cur); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		errs = append(errs, fmt.Errorf("natmap: nat_exit_rule: read %d: %w", id, err))
		return errors.Join(errs...)
	}
	if cur.Flags&natprog.ExitRuleFlagActive != 0 {
		errs = append(errs, fmt.Errorf("natmap: exit rule %d: installed again while it was removed; "+
			"its sessions are kept", id))
		return errors.Join(errs...)
	}
	errs = append(errs, t.dropSessions(id))
	return errors.Join(errs...)
}

// dropSessions deletes the dedicated session rows of rule id and resets the
// rule's session count and refusal counts. It does nothing when the table carries no session maps.
func (t *ExitTables) dropSessions(id uint32) error {
	var errs []error
	if t.Conns != nil {
		var stale []natprog.NatConnKey
		it := t.Conns.Iterate()
		var k natprog.NatConnKey
		var v natprog.NatExitConnValue
		for it.Next(&k, &v) {
			if v.RuleId == id {
				stale = append(stale, k)
			}
		}
		if err := it.Err(); err != nil {
			return fmt.Errorf("natmap: nat_exit_conn_table: iterate: %w", err)
		}
		for _, k := range stale {
			if err := t.Conns.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("natmap: nat_exit_conn_table: delete: %w", err))
			}
		}
	}
	if t.Sessions != nil {
		if err := t.Sessions.Put(id, uint32(0)); err != nil {
			errs = append(errs, fmt.Errorf("natmap: nat_exit_sessions: reset %d: %w", id, err))
		}
	}
	for name, table := range map[string]Table{"nat_exit_refused": t.Refused, "nat_exit_refused_full": t.RefusedFull} {
		if table == nil {
			continue
		}
		cpus, err := ebpf.PossibleCPU()
		if err != nil {
			errs = append(errs, fmt.Errorf("natmap: %s: count the CPUs: %w", name, err))
			continue
		}
		if err := table.Put(id, make([]uint64, cpus)); err != nil {
			errs = append(errs, fmt.Errorf("natmap: %s: reset %d: %w", name, id, err))
		}
	}
	return errors.Join(errs...)
}

// Reap deletes every draining entry whose deadline has passed. The datapath
// already ignores them; this frees their slots. It returns how many it removed.
func (t *ExitTables) Reap() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	snap, err := t.snapshot()
	if err != nil {
		return 0, err
	}
	now, err := t.now()
	if err != nil {
		return 0, err
	}
	var errs []error
	n := 0
	for p, e := range snap.addrs {
		if e.expired(now) {
			if err := t.deleteAddr(p); err != nil {
				errs = append(errs, err)
				continue
			}
			n++
		}
	}
	return n, errors.Join(errs...)
}

// ReapSessions deletes the dedicated session rows that have expired and gives
// each rule the places of its expired sessions back: the rule's session count
// goes down by one for each forward row removed, and never below zero. The
// datapath removes an expired row itself only when the same key comes back, so
// without this a rule whose flows use new source ports, DNS for one, would stay
// at its budget with every session dead. It returns how many sessions it freed.
//
// The caller runs it periodically; nothing in this package does. The count is
// written from the rows the table holds; syncSessions says what that does and
// does not close, and Remove resets the count.
// It does nothing when the table carries no session maps.
func (t *ExitTables) ReapSessions() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.Conns == nil || t.Sessions == nil {
		return 0, nil
	}
	now, err := t.now()
	if err != nil {
		return 0, err
	}
	var dead []natprog.NatConnKey
	var fwd []bool
	var rules []uint32
	it := t.Conns.Iterate()
	var k natprog.NatConnKey
	var v natprog.NatExitConnValue
	for it.Next(&k, &v) {
		if now >= v.ExpiresNs {
			dead = append(dead, k)
			fwd = append(fwd, v.Flags&natprog.ExitRowFlagForward != 0)
			rules = append(rules, v.RuleId)
		}
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("natmap: nat_exit_conn_table: iterate: %w", err)
	}
	var errs []error
	freed := map[uint32]struct{}{}
	n := 0
	for i, key := range dead {
		// A flow that expired and opened again since the scan has a live row
		// under the same key, which must stay.
		var cur natprog.NatExitConnValue
		if err := t.Conns.Lookup(key, &cur); err != nil {
			// A row the datapath removed meanwhile has given its place back.
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("natmap: nat_exit_conn_table: lookup: %w", err))
			}
			continue
		}
		if now < cur.ExpiresNs {
			continue
		}
		if err := t.Conns.Delete(key); err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("natmap: nat_exit_conn_table: delete: %w", err))
			}
			continue
		}
		if fwd[i] {
			freed[rules[i]] = struct{}{}
			n++
		}
	}
	ids := make([]uint32, 0, len(freed))
	for id := range freed {
		ids = append(ids, id)
	}
	if err := t.syncSessions(ids...); err != nil {
		errs = append(errs, err)
	}
	return n, errors.Join(errs...)
}

// LookupBlock returns the rule held by the workload that sends from the private
// address src, as the tenant named by encapSrc and tenantArg, and whether there
// is one.
func (t *ExitTables) LookupBlock(encapSrc netip.Addr, tenantArg uint16, src netip.Addr) (uint32, bool, error) {
	var v natprog.NatExitBlockValue
	key := blockKey(encapSrc, tenantArg, netip.PrefixFrom(src, 128))
	if err := t.Block.Lookup(key, &v); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("natmap: nat_exit_block: lookup: %w", err)
	}
	return v.RuleId, true, nil
}

// ExitMatch is what an exit-address lookup found.
type ExitMatch struct {
	RuleID    uint32
	Draining  bool
	Suspended bool
}

// LookupExit returns the rule that owns the exit address addr, and whether
// there is one. A draining entry is found until its deadline. An IPv4-mapped
// IPv6 address is an IPv6 address and never matches an IPv4 entry.
func (t *ExitTables) LookupExit(addr netip.Addr) (ExitMatch, bool, error) {
	var v natprog.NatExitAddrValue
	key := addrKey(netip.PrefixFrom(addr, addr.BitLen()))
	if err := t.Addr.Lookup(key, &v); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return ExitMatch{}, false, nil
		}
		return ExitMatch{}, false, fmt.Errorf("natmap: nat_exit_addr: lookup: %w", err)
	}
	if v.Flags&natprog.ExitAddrFlagSuspended != 0 {
		if v.DeadlineNs != 0 {
			now, err := t.now()
			if err != nil {
				return ExitMatch{}, false, err
			}
			if now >= v.DeadlineNs {
				return ExitMatch{}, false, nil
			}
		}
		return ExitMatch{RuleID: v.RuleId, Suspended: true}, true, nil
	}
	draining := v.Flags&natprog.ExitAddrFlagDraining != 0
	if draining {
		now, err := t.now()
		if err != nil {
			return ExitMatch{}, false, err
		}
		if now >= v.DeadlineNs {
			return ExitMatch{}, false, nil
		}
	}
	return ExitMatch{RuleID: v.RuleId, Draining: draining}, true, nil
}

// Counts reports what the datapath holds for rule id.
func (t *ExitTables) Counts(id uint32) (ExitCounts, error) {
	snap, err := t.snapshot()
	if err != nil {
		return ExitCounts{}, err
	}
	var c ExitCounts
	for _, e := range snap.addrs {
		if e.value.RuleId != id {
			continue
		}
		switch {
		case e.suspended():
			c.Suspended++
		case e.draining():
			c.Draining++
		default:
			c.Live++
		}
	}
	for _, owner := range snap.blocks {
		if owner == id {
			c.Blocks++
		}
	}
	if t.Sessions != nil {
		if err := t.Sessions.Lookup(id, &c.Sessions); err != nil {
			return c, fmt.Errorf("natmap: nat_exit_sessions: lookup %d: %w", id, err)
		}
	}
	if t.Refused != nil {
		n, err := sumPerCPU(t.Refused, id)
		if err != nil {
			return c, fmt.Errorf("natmap: nat_exit_refused: lookup %d: %w", id, err)
		}
		c.Refused = n
	}
	if t.RefusedFull != nil {
		n, err := sumPerCPU(t.RefusedFull, id)
		if err != nil {
			return c, fmt.Errorf("natmap: nat_exit_refused_full: lookup %d: %w", id, err)
		}
		c.RefusedFull = n
	}
	return c, nil
}

// ExitRuleStat is the session accounting of one installed rule.
type ExitRuleStat struct {
	// ID is the rule's identifier, below natprog.ExitMaxRules.
	ID uint32

	// Budget is the most sessions the rule may hold open.
	Budget uint32

	// Sessions is the number of dedicated sessions the rule has open,
	// Refused the number its budget has refused, and RefusedFull the number the
	// full session table has refused.
	Sessions    uint32
	Refused     uint64
	RefusedFull uint64
}

// RuleStats reports the session accounting of every installed rule, in
// identifier order. A slot that holds no rule, because it was never written or
// Remove cleared it, is left out, so a removed rule has no entry. A slot that
// is reused starts from zero counts. A rule whose counts cannot be read is left
// out and named in the returned error, which does not hide the other rules. It
// reads the rule, session and refusal maps only; it does not take the table's
// lock.
func (t *ExitTables) RuleStats() ([]ExitRuleStat, error) {
	var out []ExitRuleStat
	it := t.Rules.Iterate()
	var id uint32
	var rule natprog.NatExitRule
	for it.Next(&id, &rule) {
		if rule.Budget == 0 && rule.Flags == 0 {
			continue
		}
		out = append(out, ExitRuleStat{ID: id, Budget: rule.Budget})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("natmap: nat_exit_rule: iterate: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	var errs []error
	kept := out[:0]
	for _, s := range out {
		if err := t.readRuleCounts(&s); err != nil {
			errs = append(errs, err)
			continue
		}
		kept = append(kept, s)
	}
	return kept, errors.Join(errs...)
}

// readRuleCounts fills the session and refusal counts of s.
func (t *ExitTables) readRuleCounts(s *ExitRuleStat) error {
	if t.Sessions != nil {
		if err := t.Sessions.Lookup(s.ID, &s.Sessions); err != nil {
			return fmt.Errorf("natmap: nat_exit_sessions: lookup %d: %w", s.ID, err)
		}
	}
	var err error
	if t.Refused != nil {
		if s.Refused, err = sumPerCPU(t.Refused, s.ID); err != nil {
			return fmt.Errorf("natmap: nat_exit_refused: lookup %d: %w", s.ID, err)
		}
	}
	if t.RefusedFull != nil {
		if s.RefusedFull, err = sumPerCPU(t.RefusedFull, s.ID); err != nil {
			return fmt.Errorf("natmap: nat_exit_refused_full: lookup %d: %w", s.ID, err)
		}
	}
	return nil
}

// sumPerCPU reads a per-CPU counter and adds its CPUs.
func sumPerCPU(table Table, id uint32) (uint64, error) {
	var perCPU []uint64
	if err := table.Lookup(id, &perCPU); err != nil {
		return 0, err
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total, nil
}

// LocalAddrs returns the addresses configured on the node's interfaces, for
// ExitTables.Reserved: an exit prefix that contains one is refused.
func LocalAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("natmap: list the node's addresses: %w", err)
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}

// Held returns the exit prefixes each rule identifier holds, draining ones
// included. A control plane that starts over a datapath whose maps outlived
// its predecessor uses it to adopt the rules already programmed.
func (t *ExitTables) Held() (map[uint32][]netip.Prefix, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	snap, err := t.snapshot()
	if err != nil {
		return nil, err
	}
	out := map[uint32][]netip.Prefix{}
	for p, e := range snap.addrs {
		out[e.value.RuleId] = append(out[e.value.RuleId], p)
	}
	for _, owner := range snap.blocks {
		if _, ok := out[owner]; !ok {
			out[owner] = nil
		}
	}
	return out, nil
}

// HeldRule is what the table holds for one rule beyond its identifier, as Put
// wrote it: the private blocks that lead to the rule, its live and suspended
// exit prefixes and its IPv6 bases. A draining prefix is in none of them, since
// Put no longer counts it as part of the rule.
type HeldRule struct {
	Blocks    []ExitBlock
	Live      []netip.Prefix
	Suspended []netip.Prefix
	Bases     []netip.Prefix
}

// HeldRules returns what the table holds for each rule identifier. A control
// plane that starts over a datapath whose maps outlived its predecessor uses it
// to rebuild the rule's blocks, suspensions and bases, which a later write of
// only part of the rule needs to leave as they are.
func (t *ExitTables) HeldRules() (map[uint32]HeldRule, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	snap, err := t.snapshot()
	if err != nil {
		return nil, err
	}
	out := map[uint32]HeldRule{}
	for p, e := range snap.addrs {
		h := out[e.value.RuleId]
		switch {
		case e.draining():
			continue
		case e.suspended():
			h.Suspended = append(h.Suspended, p)
		default:
			h.Live = append(h.Live, p)
		}
		out[e.value.RuleId] = h
	}
	for k, owner := range snap.blocks {
		h := out[owner]
		h.Blocks = append(h.Blocks, ExitBlock{
			EncapSrc:  netip.AddrFrom16(k.EncapSrc),
			TenantArg: uint16(k.TenantArg[0])<<8 | uint16(k.TenantArg[1]),
			Block:     netip.PrefixFrom(netip.AddrFrom16(k.Block), int(k.Prefixlen-blockKeyBits)),
		})
		out[owner] = h
	}
	if t.Bases == nil {
		return out, nil
	}
	for id, h := range out {
		var v natprog.NatExitBases
		if err := t.Bases.Lookup(id, &v); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return nil, fmt.Errorf("natmap: nat_exit_bases: read %d: %w", id, err)
		}
		for i := range int(min(v.Count, natprog.ExitMaxBases)) {
			var a [16]byte
			copy(a[:12], v.Base[i][:])
			h.Bases = append(h.Bases, netip.PrefixFrom(netip.AddrFrom16(a), 96))
		}
		out[id] = h
	}
	return out, nil
}

// Draining returns, for each exit prefix that is draining and has not expired,
// how long it has left to claim replies. A control plane that starts over
// maps that outlived its predecessor uses it to resume the advertisement of a
// draining prefix from the table's own deadline, so the advertisement never
// outlives the claim.
func (t *ExitTables) Draining() (map[netip.Prefix]time.Duration, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now, err := t.now()
	if err != nil {
		return nil, err
	}
	snap, err := t.snapshot()
	if err != nil {
		return nil, err
	}
	out := map[netip.Prefix]time.Duration{}
	for p, e := range snap.addrs {
		if e.draining() && !e.expired(now) {
			out[p] = time.Duration(e.value.DeadlineNs - now)
		}
	}
	return out, nil
}

// newlySuspended returns the prefixes entries suspends that the snapshot did
// not already hold as suspended.
func newlySuspended(entries map[netip.Prefix]uint32, snap exitSnapshot) []netip.Prefix {
	var cut []netip.Prefix
	for p, flags := range entries {
		if flags&natprog.ExitAddrFlagSuspended == 0 {
			continue
		}
		if old, ok := snap.addrs[p]; !ok || !old.suspended() {
			cut = append(cut, p)
		}
	}
	return cut
}

// deletesAtOnce reports whether a prefix the rule stopped listing goes with no
// drain: the drain is zero, or a prefix the rule keeps covers it.
func deletesAtOnce(p netip.Prefix, drain time.Duration, entries map[netip.Prefix]uint32) bool {
	return drain == 0 || coveredByKept(p, entries)
}

// coveredByKept reports whether a live prefix the rule keeps, other than p,
// contains p. A suspended entry does not cover: it cuts its addresses off.
func coveredByKept(p netip.Prefix, entries map[netip.Prefix]uint32) bool {
	for q, flags := range entries {
		if q != p && flags&natprog.ExitAddrFlagSuspended == 0 && q.Bits() < p.Bits() &&
			q.Addr().Is4() == p.Addr().Is4() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// ExitStatTotals reads every nat_exit_stats counter and returns its count
// summed across CPUs, indexed by the natprog.ExitStat* constants. Slots past
// natprog.ExitStatCount are not read.
func ExitStatTotals(reader CounterReader) ([natprog.ExitStatCount]uint64, error) {
	var totals [natprog.ExitStatCount]uint64
	for stat := range natprog.ExitStatCount {
		var perCPU []uint64
		if err := reader.Lookup(stat, &perCPU); err != nil {
			return totals, fmt.Errorf("natmap: nat_exit_stats: lookup[%d]: %w", stat, err)
		}
		for _, v := range perCPU {
			totals[stat] += v
		}
	}
	return totals, nil
}
