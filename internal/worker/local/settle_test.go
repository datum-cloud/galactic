// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
	"go.datum.net/galactic/internal/worker/module"
)

// TestSettleWaitsForScopesPlannedBeforeLoad checks that Local ends its hold
// only once it has applied every scope. A scope that reconciled while the
// Local programs failed to load wrote no rows, so a settle that arrives after
// the load succeeds must wait until that scope has been applied.
func TestSettleWaitsForScopesPlannedBeforeLoad(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	k := &Kernel{PinDir: t.TempDir(), LocalPinDir: t.TempDir(), now: func() time.Time { return now }}
	m, err := New(Config{Kernel: k, Node: testNodeUnit})
	if err != nil {
		t.Fatal(err)
	}

	// Scope a reconciles while the programs cannot load.
	if _, err := m.Plan(t.Context(), module.Scope{VPC: "a"}, []module.Claim{{}}); err != nil {
		t.Fatal(err)
	}
	if k.Loaded() == nil {
		t.Fatal("the Kernel loaded from empty pin directories")
	}

	// The load then succeeds and the Worker, which counted scope a, settles.
	k.mu.Lock()
	k.objs = &localprog.Objects{}
	k.refill, k.holdUntil = true, now.Add(refillHoldMax)
	k.mu.Unlock()
	m.Settled()
	if !k.holding() {
		t.Fatal("Local ended its hold while scope a, planned before the load, had not been applied")
	}

	// Once scope a is applied against the loaded programs the hold ends.
	m.applied("a")
	if k.holding() {
		t.Fatal("Local kept holding after every scope was applied")
	}
}

// TestSettleWithNoSkippedScope checks that a settle with every scope planned
// against loaded programs ends the hold at once.
func TestSettleWithNoSkippedScope(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	k := &Kernel{objs: &localprog.Objects{}, refill: true, holdUntil: now.Add(refillHoldMax),
		now: func() time.Time { return now }}
	m, err := New(Config{Kernel: k, Node: testNodeUnit})
	if err != nil {
		t.Fatal(err)
	}
	m.Settled()
	if k.holding() {
		t.Fatal("Local kept holding with no scope waiting")
	}
}

// TestSettleIgnoresScopeWithoutClaims checks that a scope planned with no
// claims while the programs failed to load does not hold the settle back: it
// has no rows to lose and the Worker may drop it without planning it again.
func TestSettleIgnoresScopeWithoutClaims(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	k := &Kernel{PinDir: t.TempDir(), LocalPinDir: t.TempDir(), now: func() time.Time { return now }}
	m, err := New(Config{Kernel: k, Node: testNodeUnit})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Plan(t.Context(), module.Scope{VPC: "a"}, nil); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	k.objs = &localprog.Objects{}
	k.refill, k.holdUntil = true, now.Add(refillHoldMax)
	k.mu.Unlock()
	m.Settled()
	if k.holding() {
		t.Fatal("a scope with no claims held the settle back")
	}
}
