// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/intf"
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

// replaceMaps leaves each of the pinned maps with a layout the current build
// cannot use, as an upgrade that changed it does: the next Load unlinks the
// pin and creates the map empty.
func (r *rig) replaceMaps(pinned ...*ebpf.Map) {
	r.t.Helper()
	for _, m := range pinned {
		info, err := m.Info()
		if err != nil {
			r.t.Fatal(err)
		}
		stale := filepath.Join(r.pin, "local", info.Name)
		if err := os.Remove(stale); err != nil {
			r.t.Fatal(err)
		}
		old, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
		if err != nil {
			r.t.Fatalf("create the old layout: %v", err)
		}
		r.t.Cleanup(func() { _ = old.Close() })
		if err := old.Pin(stale); err != nil {
			r.t.Fatalf("pin the old layout: %v", err)
		}
	}
}

// restartedWorker returns a second Worker on the rig's node, as after a
// restart: it finds the programs running and holds them while the maps refill.
func (r *rig) restartedWorker() *Module {
	r.t.Helper()
	k := &Kernel{PinDir: r.kernel.PinDir, LocalPinDir: r.kernel.LocalPinDir, DispatchDir: r.kernel.DispatchDir,
		Pods: r.pods, NodeLocator: r.kernel.NodeLocator}
	r.t.Cleanup(func() { _ = k.Close() })
	mod, err := New(Config{Kernel: k, Node: testNode})
	if err != nil {
		r.t.Fatal(err)
	}
	return mod
}

// receiverProgs returns the program ID of local_rx on each receiving device
// of the rig's node namespace, and fails the test when one has none.
func (r *rig) receiverProgs() map[string]ebpf.ProgramID {
	r.t.Helper()
	got := map[string]ebpf.ProgramID{}
	r.in(r.node, func() error {
		for _, hook := range r.hooks {
			l, err := netlink.LinkByName(hook)
			if err != nil {
				return err
			}
			name, id, ok, err := attach.LocalFilter(l.Attrs().Index)
			if err != nil {
				return err
			}
			if !ok || name != filterRx {
				return fmt.Errorf("%s runs %q (attached %t), want %s", hook, name, ok, filterRx)
			}
			got[hook] = id
		}
		return nil
	})
	return got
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

	// The first build's lt_link had another layout, so Load replaces it.
	r.replaceMaps(r.kernel.objs.Maps.Link)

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
	// The swap follows from the refill: a plan that finds the held filter
	// not current is a planned change, not drift.
	for _, v := range r.vpcs {
		r.in(r.node, func() error {
			l, err := netlink.LinkByIndex(v.tapIdx)
			if err != nil {
				return err
			}
			err = k2.ensureFilter(l, filterLinkRx, true)
			if _, planned := dirtyDetail(err); !planned {
				return fmt.Errorf("VPC %s: the held filter's dry-run swap is not a planned change: %w", v.vpc, err)
			}
			return nil
		})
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

// TestRefillKeepsShardRowRoot starts a second Worker on a node whose VPC has
// a served Local NAT shard, after an upgrade replaced lt_link. While the
// Worker holds the running programs, the VPC keeps its egress_local_shard row
// and its claims stay Ready: the held pair program still forwards. Once the
// Worker settles, the swap lands and the row stays.
func TestRefillKeepsShardRowRoot(t *testing.T) {
	r := newRig(t, "refillshard", xdpmode.Native)
	shards := &memShards{rows: map[uint32]LocalShardRow{}}
	r.kernel.Shards = shards
	if err := r.usid.NodeSrcAddrTable.Put(uint32(0), testNodeSID.As16()); err != nil {
		t.Fatal(err)
	}
	v := r.vpcs[0]
	claims := []module.Claim{shardClaim(v)}
	r.reconcile(v.vpc, claims)
	r.in(r.node, func() error {
		nat, err := netlink.LinkByName(linkName(v.vpc, v.natUID, intf.LocalRolePairNAT))
		if err != nil {
			return err
		}
		return netlink.LinkSetXdpFdWithFlags(nat, r.fix.LtfPass.FD(), xdpDrvMode)
	})
	r.reconcile(v.vpc, claims) // writes the row
	if st := r.reconcile(v.vpc, claims); !st[claims[0].Key]["shard/s"].Ready {
		t.Fatalf("VPC %s is not Ready before the upgrade: %+v", v.vpc, st[claims[0].Key]["shard/s"])
	}
	want, have, _ := shards.Get(v.table)
	if !have {
		t.Fatalf("VPC %s has no shard row before the upgrade", v.vpc)
	}

	// An upgrade changed lt_link's layout, as in TestRefillKeepsRunningProgramsRoot.
	r.replaceMaps(r.kernel.objs.Maps.Link)

	k := &Kernel{PinDir: r.kernel.PinDir, LocalPinDir: r.kernel.LocalPinDir, DispatchDir: r.kernel.DispatchDir,
		Pods: r.pods, NodeLocator: r.kernel.NodeLocator, Shards: shards}
	t.Cleanup(func() { _ = k.Close() })
	mod, err := New(Config{Kernel: k, Node: testNode})
	if err != nil {
		t.Fatal(err)
	}

	read := func() module.DestinationState {
		var st module.State
		r.in(r.node, func() error {
			var err error
			st, err = mod.Read(context.Background(), module.Scope{VPC: v.vpc})
			return err
		})
		return st[claims[0].Key]["shard/s"]
	}

	r.reconcileWith(mod, v.vpc, claims)
	if got, have, _ := shards.Get(v.table); !have || got != want {
		t.Fatalf("VPC %s shard row = %+v (%t) after a reconcile during the hold, want %+v kept", v.vpc, got, have, want)
	}
	if got := read(); !got.Ready {
		t.Fatalf("VPC %s reads %+v while the held programs still forward, want Ready", v.vpc, got)
	}

	mod.Settled()
	r.reconcileWith(mod, v.vpc, claims)
	if got, have, _ := shards.Get(v.table); !have || got != want {
		t.Fatalf("VPC %s shard row = %+v (%t) after the Worker settled, want %+v", v.vpc, got, have, want)
	}
}

// TestRefillKeepsTapReceiverRoot starts a second Worker after an upgrade
// replaced lt_tap and lt_link, so Local no longer sees which scopes have a TAP.
// A scope with no local.tap claim reconciles first and must not take local_rx
// off the receiving devices: the scopes that have a TAP have not refilled lt_tap.
func TestRefillKeepsTapReceiverRoot(t *testing.T) {
	r := readyRig(t, "refilltap")
	want := r.receiverProgs()
	r.replaceMaps(r.kernel.objs.Maps.Tap, r.kernel.objs.Maps.Link)
	mod := r.restartedWorker()

	// The scope has no claims, so no TAP: Local would detach local_rx if it
	// were not holding.
	r.reconcileWith(mod, "0000099", nil)
	if got := r.receiverProgs(); !maps.Equal(got, want) {
		t.Fatalf("local_rx runs %v after a scope with no TAP reconciled during the refill, want the running %v",
			got, want)
	}
}

// TestRefillKeepsLiveFlowsRoot starts a second Worker after an upgrade
// replaced lt_link. Reconciling one VPC applies its change, which purges the
// flows of interfaces with no lt_link row; the other VPC's row is not back
// yet, so its live flow must stay. Once every VPC has reconciled and the Worker
// settles, a flow of an interface with no row is purged and a VPC's flow stays
// with its row.
func TestRefillKeepsLiveFlowsRoot(t *testing.T) {
	r := readyRig(t, "refillflow")
	a, b := r.vpcs[0], r.vpcs[1]
	r.replaceMaps(r.kernel.objs.Maps.Link)
	mod := r.restartedWorker()

	flow := func(ifindex int) localprog.LocalLtFlowKey {
		return localprog.LocalLtFlowKey{
			LinkIfindex: uint32(ifindex), //nolint:gosec // an ifindex
			Proto:       17, LocalPort: htons(4000), PeerPort: htons(5000),
			Local: guestAddr.As16(), Peer: podAddr.As16()}
	}
	// gone is the flow of an interface no VPC has.
	gone := flow(1 << 20)
	liveB := flow(b.tapIdx)
	for _, k := range []localprog.LocalLtFlowKey{liveB, gone} {
		if err := r.kernel.objs.Maps.Flow.Put(k, localprog.LocalLtFlowValue{}); err != nil {
			t.Fatal(err)
		}
	}
	has := func(k localprog.LocalLtFlowKey) bool {
		var v localprog.LocalLtFlowValue
		err := r.kernel.objs.Maps.Flow.Lookup(k, &v)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}

	r.reconcileWith(mod, a.vpc, r.claims(a))
	if !has(liveB) || !has(gone) {
		t.Fatalf("VPC %s's flow present %t, the other interface's %t after VPC %s reconciled "+
			"during the refill, want both kept", b.vpc, has(liveB), has(gone), a.vpc)
	}

	// The Worker settles only once every scope has reconciled, and the hold
	// keeps both flows until then. The swap that follows purges only the flow
	// of the interface that has no row.
	r.reconcileWith(mod, b.vpc, r.claims(b))
	if !has(liveB) || !has(gone) {
		t.Fatalf("VPC %s's flow present %t, the other interface's %t after every VPC reconciled during the refill, "+
			"want both kept", b.vpc, has(liveB), has(gone))
	}
	mod.Settled()
	for _, v := range r.vpcs {
		r.reconcileWith(mod, v.vpc, r.claims(v))
	}
	if !has(liveB) {
		t.Fatalf("VPC %s's flow was purged although its lt_link row is back", b.vpc)
	}
	if has(gone) {
		t.Fatal("a flow of an interface with no lt_link row is still there after the Worker settled")
	}
}
