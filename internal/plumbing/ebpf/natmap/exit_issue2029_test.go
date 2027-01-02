// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

// hookTable runs a hook around the calls of the table it wraps, to put a
// datapath action at an exact point of a userspace sweep.
type hookTable struct {
	Table
	beforePut   func()
	afterIterTo func()
}

func (h *hookTable) Put(key, value any) error {
	if h.beforePut != nil {
		f := h.beforePut
		h.beforePut = nil
		f()
	}
	return h.Table.Put(key, value)
}

func (h *hookTable) Iterate() Iterator { return &hookIter{Iterator: h.Table.Iterate(), h: h} }

type hookIter struct {
	Iterator
	h *hookTable
}

func (i *hookIter) Err() error {
	if f := i.h.afterIterTo; f != nil {
		i.h.afterIterTo = nil
		f()
	}
	return i.Iterator.Err()
}

func forwardRows(t *testing.T, conns *fakeTable, id uint32) uint32 {
	t.Helper()
	var n uint32
	for _, v := range conns.entries {
		if row := v.(natprog.NatExitConnValue); row.RuleId == id && row.Flags&natprog.ExitRowFlagForward != 0 {
			n++
		}
	}
	return n
}

// A session the datapath admits while a sweep runs keeps its place in the
// budget count: the count equals the forward rows the table holds.
func TestExitReapSessionsKeepsAnAdmitMadeDuringTheSweep(t *testing.T) {
	s := newSessionFixture(t)
	for port := range uint16(4) {
		s.session(t, 1, 1000+port, s.now-1)
	}
	s.session(t, 1, 2000, s.now+1000)
	if err := s.sessions.Put(uint32(1), uint32(5)); err != nil {
		t.Fatal(err)
	}
	admitted := false
	hooked := &hookTable{Table: s.sessions}
	hooked.beforePut = func() {
		// The datapath admits a session: it takes a place, then adds its rows.
		var cur uint32
		_ = s.sessions.Lookup(uint32(1), &cur)
		_ = s.sessions.Put(uint32(1), cur+1)
		s.session(t, 1, 3000, s.now+1000)
		admitted = true
	}
	s.tables.Sessions = hooked

	if _, err := s.tables.ReapSessions(); err != nil {
		t.Fatal(err)
	}
	if !admitted {
		t.Fatal("the sweep never wrote the count, so the test did not run the race")
	}
	if got, want := s.count(t, 1), forwardRows(t, s.conns, 1); got != want {
		t.Errorf("budget count = %d, forward rows = %d; want them equal", got, want)
	}
}

// A flow that expired and opened again while the sweep ran keeps its forward
// row.
func TestExitReapSessionsKeepsAFlowReopenedDuringTheSweep(t *testing.T) {
	s := newSessionFixture(t)
	s.session(t, 1, 1000, s.now-1)
	if err := s.sessions.Put(uint32(1), uint32(1)); err != nil {
		t.Fatal(err)
	}
	hooked := &hookTable{Table: s.conns}
	hooked.afterIterTo = func() { s.session(t, 1, 1000, s.now+1000) } // the flow opens again
	s.tables.Conns = hooked

	if _, err := s.tables.ReapSessions(); err != nil {
		t.Fatal(err)
	}
	fwd := natprog.NatConnKey{Family: 4, Proto: 17, Sport: 1000, Dport: 443}
	var row natprog.NatExitConnValue
	if err := s.conns.Lookup(fwd, &row); err != nil || row.ExpiresNs != s.now+1000 {
		t.Errorf("forward row of the re-opened flow = %+v, %v; want it kept", row, err)
	}
	if got, want := s.count(t, 1), forwardRows(t, s.conns, 1); got != want {
		t.Errorf("budget count = %d, forward rows = %d; want them equal", got, want)
	}
}

// A /32 removed from a rule that keeps the /24 around it is covered by the
// /24, so it does not drain: a draining entry sends new flows to the shared
// address for the whole drain.
func TestExitRemovedPrefixInsideAKeptOneDoesNotShadowIt(t *testing.T) {
	f := newExitFixture(t)
	blocks := oneBlock(encap(1), 0, netip.MustParsePrefix(setBlockA))
	both := ExitRule{ID: 1, Blocks: blocks, Prefixes: prefixes(setExitA, "192.0.2.7/32")}
	if err := f.tables.Put(both, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.tables.Put(ExitRule{ID: 1, Blocks: blocks, Prefixes: prefixes(setExitA)}, time.Minute); err != nil {
		t.Fatal(err)
	}
	m, ok := mustLookupExit(t, f.tables, "192.0.2.7")
	if !ok || m.RuleID != 1 || m.Draining {
		t.Errorf("192.0.2.7 after removing its /32 = %+v, %v; want rule 1 through the /24, not draining", m, ok)
	}
}
