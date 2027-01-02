// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrc

import (
	"context"
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
)

// hookTable runs a hook right after the pass reads the table, where galactic-bgp
// can write a new neighbour's row.
type hookTable struct {
	*tenantsrcmap.Filter
	afterList func()
}

func (h *hookTable) ListBlocks() (map[uint32]tenantsrcmap.Block, error) {
	rows, err := h.Filter.ListBlocks()
	if h.afterList != nil {
		hook := h.afterList
		h.afterList = nil
		hook()
	}
	return rows, err
}

// A row galactic-bgp writes after a pass read the table survives that pass,
// although the pass saw the attachment without an advertisement and desired no
// row for it.
func TestRowWrittenAfterThePassReadTheTableIsNotRemoved(t *testing.T) {
	filter, _ := tenantsrcmap.NewFake()
	tbl := &hookTable{Filter: filter}
	src := &fakeSource{list: []Attachment{att("v1", "new", 20)}} // no block yet: no advertisement
	r, err := New(Options{Settings: Settings{Mode: tenantsrcmap.ModeOff}, Table: tbl, Source: src})
	if err != nil {
		t.Fatal(err)
	}
	seeded := tenantsrcmap.Block{Prefix: netip.MustParsePrefix("fd20:0:7:c::5/128"), Enforce: true}
	tbl.afterList = func() {
		if err := filter.PutBlock(20, seeded); err != nil {
			t.Error(err)
		}
	}
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := filter.ListBlocks(); got[20] != seeded {
		t.Fatalf("rows = %v, want the row written during the pass kept", got)
	}
}

// A stale row the pass read, for an attachment that is gone, is still removed.
func TestStaleRowReadByThePassIsRemoved(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeOff, nil)
	if err := e.filter.PutBlock(30, tenantsrcmap.Block{Prefix: netip.MustParsePrefix(blockA)}); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	if got := e.blocks(t); len(got) != 0 {
		t.Fatalf("rows = %v, want the stale row removed", got)
	}
}

// A row the pass read and a writer changed before the delete is left alone.
func TestRowRewrittenAfterThePassReadItIsNotRemoved(t *testing.T) {
	filter, _ := tenantsrcmap.NewFake()
	tbl := &hookTable{Filter: filter}
	old := tenantsrcmap.Block{Prefix: netip.MustParsePrefix(blockA)}
	if err := filter.PutBlock(30, old); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{Settings: Settings{Mode: tenantsrcmap.ModeOff}, Table: tbl, Source: &fakeSource{}})
	if err != nil {
		t.Fatal(err)
	}
	rewritten := tenantsrcmap.Block{Prefix: netip.MustParsePrefix(blockB), Enforce: true}
	tbl.afterList = func() {
		if err := filter.PutBlock(30, rewritten); err != nil {
			t.Error(err)
		}
	}
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := filter.ListBlocks(); got[30] != rewritten {
		t.Fatalf("rows = %v, want the rewritten row kept", got)
	}
}

// The daemon counts the enforced rows it had to write for a new attachment of
// an already enforced VPC, and no others.
func TestLateRowsCountsOnlyANewNeighbourOfAnEnforcedVPC(t *testing.T) {
	rules := vpcRules{fakeRules: fakeRules{}, vpcs: map[string]bool{"v1": true}}
	e := newEnv(t, tenantsrcmap.ModeOff, rules, att("v1", "a", 10, blockA))
	e.reconcile(t) // the rule's first pass enforces the VPC: not late
	if n := e.r.Snapshot().LateRows; n != 0 {
		t.Fatalf("LateRows = %d after the first enforcement, want 0", n)
	}

	// A neighbour whose row the plugin already wrote with the flag: not late.
	if err := e.filter.PutBlock(11, tenantsrcmap.Block{Prefix: netip.MustParsePrefix(blockB), Enforce: true}); err != nil {
		t.Fatal(err)
	}
	e.src.set(att("v1", "a", 10, blockA), att("v1", "b", 11, blockB))
	e.reconcile(t)
	if n := e.r.Snapshot().LateRows; n != 0 {
		t.Fatalf("LateRows = %d for a seeded neighbour, want 0", n)
	}

	// A neighbour with no row: the daemon writes it, late.
	e.src.set(att("v1", "a", 10, blockA), att("v1", "b", 11, blockB), att("v1", "c", 12, blockC))
	e.reconcile(t)
	e.reconcile(t)
	if n := e.r.Snapshot().LateRows; n != 1 {
		t.Fatalf("LateRows = %d, want 1 (counted once)", n)
	}
}
