// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/worker/module"
)

// runningFilter returns the program ID of the Local filter on ifindex in the
// rig's node namespace.
func (r *rig) runningFilter(ifindex int) ebpf.ProgramID {
	r.t.Helper()
	var id ebpf.ProgramID
	r.in(r.node, func() error {
		_, got, ok, err := attach.LocalFilter(ifindex)
		if err == nil && !ok {
			err = errors.New("no Local filter")
		}
		id = got
		return err
	})
	return id
}

// reconcileWith is reconcile through mod.
func (r *rig) reconcileWith(mod *Module, vpc string, claims []module.Claim) {
	r.t.Helper()
	r.in(r.node, func() error {
		ctx := context.Background()
		scope := module.Scope{VPC: vpc}
		ch, err := mod.Plan(ctx, scope, claims)
		if err != nil {
			return err
		}
		if !ch.Empty() {
			return mod.Apply(ctx, scope, ch)
		}
		return nil
	})
}

// planWith plans claims for vpc through mod and returns the change's drift
// detail, which is empty for a planned change, and whether the plan is empty.
func (r *rig) planWith(mod *Module, vpc string, claims []module.Claim) (string, bool) {
	r.t.Helper()
	var detail string
	empty := false
	r.in(r.node, func() error {
		ch, err := mod.Plan(context.Background(), module.Scope{VPC: vpc}, claims)
		if err != nil {
			return err
		}
		empty = ch.Empty()
		if d, ok := ch.(module.DriftDescriber); ok {
			detail, _ = d.Drift()
		}
		return nil
	})
	return detail, empty
}

// linkRow reports whether k's lt_link holds a row for ifindex.
func linkRow(t *testing.T, k *Kernel, ifindex int) bool {
	t.Helper()
	objs, _, err := k.open()
	if err != nil {
		t.Fatal(err)
	}
	v := make([]byte, objs.Maps.Link.ValueSize())
	err = objs.Maps.Link.Lookup(uint32(ifindex), v) //nolint:gosec // an ifindex
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false
	}
	if err != nil {
		t.Fatalf("read lt_link: %v", err)
	}
	return true
}

// TestRefillKeepsRunningProgramsRoot starts a second Worker against a node
// whose first Worker left two ready VPCs, after an upgrade changed lt_link's
// layout. Reconciling one VPC must leave the programs running for both: the
// other VPC's rows are not back yet. Once the Worker settles, the next
// reconcile of each VPC swaps in this build's programs. A Worker that restarts
// before the refill is done holds the programs the same way.
func TestRefillKeepsRunningProgramsRoot(t *testing.T) {
	r := readyRig(t, "refill")
	a, b := r.vpcs[0], r.vpcs[1]
	wantA, wantB := r.runningFilter(a.tapIdx), r.runningFilter(b.tapIdx)

	// The first build's lt_link had another layout: a pin of one the
	// second build cannot use, which Load unlinks and creates again.
	linkInfo, err := r.kernel.objs.Maps.Link.Info()
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(r.pin, "local", linkInfo.Name)
	if err := os.Remove(stale); err != nil {
		t.Fatal(err)
	}
	old, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatalf("create the old layout: %v", err)
	}
	t.Cleanup(func() { _ = old.Close() })
	if err := old.Pin(stale); err != nil {
		t.Fatalf("pin the old layout: %v", err)
	}

	k := &Kernel{PinDir: r.kernel.PinDir, LocalPinDir: r.kernel.LocalPinDir, DispatchDir: r.kernel.DispatchDir,
		Pods: r.pods, NodeLocator: r.kernel.NodeLocator}
	t.Cleanup(func() { _ = k.Close() })
	mod, err := New(Config{Kernel: k, Node: testNode})
	if err != nil {
		t.Fatal(err)
	}

	r.reconcileWith(mod, a.vpc, r.claims(a))
	if !linkRow(t, k, a.tapIdx) || linkRow(t, k, b.tapIdx) {
		t.Fatal("the first VPC's lt_link row is missing, or the second VPC's is back before it reconciled")
	}
	if got := r.runningFilter(a.tapIdx); got != wantA {
		t.Fatalf("VPC %s runs program %d after its reconcile, want the running %d", a.vpc, got, wantA)
	}
	if got := r.runningFilter(b.tapIdx); got != wantB {
		t.Fatalf("VPC %s runs program %d while its rows are missing, want the running %d", b.vpc, got, wantB)
	}

	// The Worker restarts before the refill is done. The new Kernel finds
	// the same programs still running on the replaced map and holds them.
	k2 := &Kernel{PinDir: k.PinDir, LocalPinDir: k.LocalPinDir, DispatchDir: k.DispatchDir, Pods: r.pods,
		NodeLocator: k.NodeLocator}
	t.Cleanup(func() { _ = k2.Close() })
	mod2, err := New(Config{Kernel: k2, Node: testNode})
	if err != nil {
		t.Fatal(err)
	}
	r.reconcileWith(mod2, b.vpc, r.claims(b))
	for v, want := range map[*vpcRig]ebpf.ProgramID{a: wantA, b: wantB} {
		if got := r.runningFilter(v.tapIdx); got != want {
			t.Fatalf("VPC %s runs program %d after a restart mid-refill, want the running %d", v.vpc, got, want)
		}
	}

	mod2.Settled()
	// The swap follows from the refill: it is a planned change, not drift.
	for _, v := range r.vpcs {
		if detail, empty := r.planWith(mod2, v.vpc, r.claims(v)); empty || detail != "" {
			t.Fatalf("VPC %s plans %q (empty %t) after the Worker settled, want a planned change", v.vpc, detail, empty)
		}
	}
	for _, v := range r.vpcs {
		r.reconcileWith(mod2, v.vpc, r.claims(v))
	}
	want := k2.progIDs[filterLinkRx]
	for _, v := range r.vpcs {
		if got := r.runningFilter(v.tapIdx); got != want {
			t.Fatalf("VPC %s runs program %d after the Worker settled, want this build's %d", v.vpc, got, want)
		}
		if !linkRow(t, k2, v.tapIdx) {
			t.Fatalf("VPC %s has no lt_link row after the swap", v.vpc)
		}
	}
}
