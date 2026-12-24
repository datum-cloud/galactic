// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/exitplacement"
	"go.datum.net/galactic/internal/hostconf"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/metrics"
)

// exitCaseControl names the subtest that breaks nothing.
const exitCaseControl = "control"

var exitTestNAT64 = netip.MustParsePrefix("2001:db8:64::/96")

// nat64Shards are three shards that translate NAT66 and exitTestNAT64.
func nat64Shards() []bgpv1alpha1.EgressShard {
	shards := threeShards()
	for i := range shards {
		shards[i].Status.ShardAddressIPv4 = "192.0.2.1"
		shards[i].Status.NAT64Prefix = exitTestNAT64.String()
	}
	return shards
}

// firstRanked is the index in shards of the shard the placer ranks first for
// the test workload.
func firstRanked(shards []bgpv1alpha1.EgressShard) int {
	ranked := make([]exitplacement.Shard, 0, len(shards))
	for _, s := range shards {
		ranked = append(ranked, exitplacement.Shard{Name: s.Name})
	}
	w := exitplacement.Workload{Namespace: exitTestProject, Attachment: exitTestAttachment}
	first := exitplacement.Rank(w, ranked)[0].Name
	for i := range shards {
		if shards[i].Name == first {
			return i
		}
	}
	return -1
}

func exitSnap(shards []bgpv1alpha1.EgressShard) exitSnapshot {
	return exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::/80")},
		Shards:      shards,
	}
}

// placedSID returns the SID of the one row the test workload holds, or "" with
// no row.
func placedSID(t *testing.T, h *exitHarness) string {
	t.Helper()
	switch len(h.table.desired) {
	case 0:
		return ""
	case 1:
		for _, r := range h.table.desired {
			return net.IP(r.SID.AsSlice()).String()
		}
	}
	t.Fatalf("rows = %v, want at most one", h.table.desired)
	return ""
}

func sidString(s string) string { return net.ParseIP(s).String() }

// TestExitPlacementRanksOnlyShardsThatServeEveryRoutedClass covers a ruled
// workload's NAT64 flows: a dedicated row replaces the group for all of its
// flows, so a shard ordinary placement would not use for the NAT64 class must
// not be ranked, however it ranks by name.
func TestExitPlacementRanksOnlyShardsThatServeEveryRoutedClass(t *testing.T) {
	classes := []egressroutemap.TranslationClass{egressroutemap.NAT66Class, egressroutemap.NAT64Class(exitTestNAT64)}
	for _, tc := range []struct {
		name   string
		break_ func(*bgpv1alpha1.EgressShard)
	}{
		{exitCaseControl, func(*bgpv1alpha1.EgressShard) {}},
		{"NAT66 only", func(s *bgpv1alpha1.EgressShard) { s.Status.ShardAddressIPv4 = "" }},
		{"other NAT64 prefix", func(s *bgpv1alpha1.EgressShard) { s.Status.NAT64Prefix = "2001:db8:99::/96" }},
		{"well-known prefix only", func(s *bgpv1alpha1.EgressShard) {
			s.Status.NAT64Prefix, s.Status.TranslatesWellKnownPrefix = "", true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := nat64Shards()
			idx := firstRanked(shards)
			first := shards[idx]
			tc.break_(&shards[idx])
			h := newExitHarnessFor(t, exitSnap(shards), classes...)
			if _, err := h.p.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			got := placedSID(t, h)
			if tc.name == exitCaseControl {
				if got != sidString(first.Status.ShardSID) || len(h.table.sids) != 3 {
					t.Fatalf("placed on %q with locators %v, want the first-ranked shard of three", got, h.table.sids)
				}
				return
			}
			if got == "" || got == sidString(first.Status.ShardSID) {
				t.Fatalf("placed on %q: the first-ranked shard cannot serve every class", got)
			}
			if len(h.table.sids) != 2 {
				t.Fatalf("locators %v, want only the two shards that serve every class", h.table.sids)
			}
		})
	}
}

// A NAT64 standby is ranked, but after every shard that is not a standby, and is
// used only when none of those is usable, as ordinary placement does. A site
// with one primary and one standby has a takeover when the primary is lost.
func TestExitPlacementNAT64StandbyTakesOverOnlyWhenThePrimariesAreUnusable(t *testing.T) {
	classes := []egressroutemap.TranslationClass{egressroutemap.NAT66Class, egressroutemap.NAT64Class(exitTestNAT64)}
	shards := nat64Shards()[:2]
	idx := firstRanked(shards)
	standby, primary := shards[idx], shards[1-idx]
	shards[idx].Spec.NAT64Standby = true
	h := newExitHarnessFor(t, exitSnap(shards), classes...)

	sweep := func() string {
		t.Helper()
		if _, err := h.p.sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		return placedSID(t, h)
	}
	if got := sweep(); got != sidString(primary.Status.ShardSID) {
		t.Fatalf("placed on %q, want the primary though the standby ranks first", got)
	}
	if len(h.table.sids) != 2 {
		t.Fatalf("locators %v, want both shards, the standby included", h.table.sids)
	}
	h.down[primary.Status.ShardSID] = true
	if got := sweep(); got != sidString(standby.Status.ShardSID) {
		t.Fatalf("placed on %q with the primary lost, want the standby", got)
	}
	delete(h.down, primary.Status.ShardSID)
	if got := sweep(); got != sidString(primary.Status.ShardSID) {
		t.Fatalf("placed on %q with the primary back, want it", got)
	}
}

func TestExitPlacementReportsAGapWhenNoShardServesEveryClass(t *testing.T) {
	shards := threeShards() // NAT66 only
	h := newExitHarnessFor(t, exitSnap(shards), egressroutemap.NAT66Class, egressroutemap.NAT64Class(exitTestNAT64))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("rows %v locators %v, want none so flows keep ordinary placement", h.table.desired, h.table.sids)
	}
	w := exitplacement.Workload{Namespace: exitTestProject, Attachment: exitTestAttachment}
	if h.p.last[w] != exitplacement.StateGap {
		t.Fatalf("state = %q, want the gap reported", h.p.last[w])
	}
}

// A node that routes no NAT64 class has no use for a shard's NAT64 side.
func TestExitPlacementNeedsOnlyNAT66WhereNoNAT64ClassIsRouted(t *testing.T) {
	shards := threeShards()
	idx := firstRanked(shards)
	shards[idx].Spec.NAT64Standby = true
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != sidString(shards[idx].Status.ShardSID) {
		t.Fatalf("placed on %q, want the first-ranked shard, whose NAT64 standby flag NAT66 ignores", got)
	}
}

func TestExitPlacementAcceptsAShardThatTranslatesTheWellKnownPrefix(t *testing.T) {
	shards := threeShards()
	idx := firstRanked(shards)
	// Shards other than idx have an IPv4 address but do not say they translate
	// the well-known prefix, so only the flag tells them apart from idx.
	for i := range shards {
		shards[i].Status.ShardAddressIPv4 = "192.0.2.1"
	}
	shards[idx].Status.TranslatesWellKnownPrefix = true
	h := newExitHarnessFor(t, exitSnap(shards),
		egressroutemap.NAT66Class, egressroutemap.NAT64Class(egressroutemap.WellKnownPrefix))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != sidString(shards[idx].Status.ShardSID) || len(h.table.sids) != 1 {
		t.Fatalf("placed on %q with locators %v, want the one shard that translates the well-known prefix",
			got, h.table.sids)
	}
}

// TestExitPlacementIgnoresAShardThatIsNotACandidate fails if any one of the
// candidate checks goes: Programmed, Ready, a SID that parses, not deleting.
func TestExitPlacementIgnoresAShardThatIsNotACandidate(t *testing.T) {
	setCondition := func(s *bgpv1alpha1.EgressShard, typ string, status metav1.ConditionStatus) {
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: typ, Status: status, Reason: "Test"})
	}
	now := metav1.Now()
	for _, tc := range []struct {
		name   string
		break_ func(*bgpv1alpha1.EgressShard)
	}{
		{"not Ready", func(s *bgpv1alpha1.EgressShard) {
			setCondition(s, bgpv1alpha1.ConditionTypeReady, metav1.ConditionFalse)
		}},
		{"not Programmed", func(s *bgpv1alpha1.EgressShard) {
			setCondition(s, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse)
		}},
		{"no SID", func(s *bgpv1alpha1.EgressShard) { s.Status.ShardSID = "" }},
		{"unparseable SID", func(s *bgpv1alpha1.EgressShard) { s.Status.ShardSID = "not-an-ip" }},
		{"being deleted", func(s *bgpv1alpha1.EgressShard) { s.DeletionTimestamp = &now }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := threeShards()
			idx := firstRanked(shards)
			sid := shards[idx].Status.ShardSID
			tc.break_(&shards[idx])
			h := newExitHarness(t, exitSnap(shards))
			if _, err := h.p.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := placedSID(t, h); got == "" || got == sidString(sid) {
				t.Fatalf("placed on %q, want one of the two shards that are candidates", got)
			}
			if len(h.table.sids) != 2 {
				t.Fatalf("locators %v, want two", h.table.sids)
			}
		})
	}
}

// TestExitPlacementLeavesAWorkloadWithADeletingRuleOrAttachmentUnplaced fails
// if the rule's or the attachment's deletion filter goes.
func TestExitPlacementLeavesAWorkloadWithADeletingRuleOrAttachmentUnplaced(t *testing.T) {
	now := metav1.Now()
	for _, tc := range []struct {
		name   string
		break_ func(*exitSnapshot)
		rows   int
	}{
		{exitCaseControl, func(*exitSnapshot) {}, 1},
		{"rule being deleted", func(s *exitSnapshot) { s.Rules[0].DeletionTimestamp = &now }, 0},
		{"attachment being deleted", func(s *exitSnapshot) { s.Attachments[0].DeletionTimestamp = &now }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := exitSnap(threeShards())
			tc.break_(&snap)
			h := newExitHarness(t, snap)
			if _, err := h.p.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(h.table.desired) != tc.rows {
				t.Fatalf("rows = %v, want %d", h.table.desired, tc.rows)
			}
		})
	}
}

// armedTimer reports whether p has a running timer, and stops it.
func armedTimer(p *exitPlacement) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.timer == nil {
		return false
	}
	armed := p.timer.Stop()
	p.timer = nil
	return armed
}

// TestExitPlacementPassArmsTheTimersItNeeds fails if the recheck timer or the
// error retry timer goes, and if a steady state leaves one armed.
func TestExitPlacementPassArmsTheTimersItNeeds(t *testing.T) {
	h := newExitHarness(t, exitSnap(threeShards()))
	h.p.pass(context.Background())
	if armedTimer(h.p) {
		t.Fatal("a steady state armed a timer")
	}

	// The attachment vanishes: its placement is held for a grace, so the pass
	// must come back when the grace ends.
	h.inputs.snap.Attachments = nil
	h.p.pass(context.Background())
	if !armedTimer(h.p) {
		t.Fatal("a held placement armed no recheck timer")
	}

	// A write that fails is retried, with no recheck due to cover for it.
	h.inputs.snap = exitSnap(threeShards())
	h.p.pass(context.Background())
	if armedTimer(h.p) {
		t.Fatal("the attachment's return left a timer armed")
	}
	h.table.err = errors.New("map write failed")
	h.p.pass(context.Background())
	if !armedTimer(h.p) {
		t.Fatal("a failed pass armed no retry timer")
	}
}

// lockedExitInputs is a fake placement input read by the placement's own
// goroutine while the test changes it.
type lockedExitInputs struct {
	mu   sync.Mutex
	snap exitSnapshot
}

func (l *lockedExitInputs) List(context.Context) (exitSnapshot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.snap, nil
}

func (l *lockedExitInputs) set(snap exitSnapshot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.snap = snap
}

type lockedExitTable struct {
	mu   sync.Mutex
	rows map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow
}

func (l *lockedExitTable) Sync(d map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow, _ []netip.Addr) (
	egressroutemap.DedicatedResult, error,
) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rows = d
	return egressroutemap.DedicatedResult{Put: len(d)}, nil
}

func (l *lockedExitTable) has(key egressroutemap.DedicatedKey) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.rows[key]
	return ok
}

// waitForPlacement polls cond until it holds, up to five seconds.
func waitForPlacement(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fakeStartedPlacement stands in for the watch and the maps of the placement
// startExitPlacement builds, and records the classes it was built for.
func fakeStartedPlacement(
	t *testing.T, inputs exitInputs, table exitTable, classes *[]egressroutemap.TranslationClass,
) {
	t.Helper()
	origNew, origStart := newExitPlacementFn, startExitPlacementFn
	t.Cleanup(func() { newExitPlacementFn, startExitPlacementFn = origNew, origStart })
	newExitPlacementFn = func(
		node, pinDir string, cs []egressroutemap.TranslationClass, in exitInputs, d time.Duration,
		ctl *metrics.EgressControl,
	) (*exitPlacement, error) {
		*classes = cs
		p, err := newExitPlacement(node, pinDir, cs, in, d, ctl)
		if err != nil {
			return nil, err
		}
		p.open = func() (exitTable, func(), error) { return table, func() {}, nil }
		p.vrfTable = func(string) (uint32, error) { return 7, nil }
		p.resolveRoute = func(sid net.IP) (egressroutemap.DedicatedRow, error) {
			addr, _ := netip.AddrFromSlice(sid)
			return egressroutemap.DedicatedRow{SID: addr, LinkIndex: 2}, nil
		}
		return p, nil
	}
	startExitPlacementFn = func(context.Context, string, string, func()) (exitInputs, error) { return inputs, nil }
}

// TestStartExitPlacementWiresTheSweepAndTheLocators fails if startExitPlacement
// stops hooking the egress group's sweep, stops feeding the reachability
// watch's locators in ordered mode, or does not run placement at all.
func TestStartExitPlacementWiresTheSweepAndTheLocators(t *testing.T) {
	inputs := &lockedExitInputs{snap: exitSnap(threeShards())}
	table := &lockedExitTable{}
	var classes []egressroutemap.TranslationClass
	fakeStartedPlacement(t, inputs, table, &classes)

	g := newEgressGroup(config.EgressGroupConfig{Mode: config.EgressModeOrdered}, nil, nil, t.TempDir())
	g.nodeName = exitTestNode
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startExitPlacement(ctx, g, testNamespace, nil)

	first := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa::/80")}
	waitForPlacement(t, "the first placement", func() bool { return table.has(first) })
	if got := g.locators.Load(); got == nil || len(*got) != 3 {
		t.Fatalf("locators fed to the reachability watch = %v, want the three shards' /64s", got)
	}

	// A sweep of the egress group re-places.
	if g.afterSweep == nil {
		t.Fatal("startExitPlacement did not hook the egress group's sweep")
	}
	moved := exitSnap(threeShards())
	moved.Attachments[0] = exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa:2::/80")
	inputs.set(moved)
	g.afterSweep()
	waitForPlacement(t, "a placement after a sweep", func() bool {
		return table.has(egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa:2::/80")})
	})
}

// Ordered mode has no shard group watching reachability, so placement starts
// the watch itself, once; hashed mode already runs one and placement adds none.
func TestStartExitPlacementStartsTheReachabilityWatchOnlyInOrderedMode(t *testing.T) {
	for _, tc := range []struct {
		mode config.EgressMode
		want int32
	}{{config.EgressModeOrdered, 1}, {config.EgressModeHashed, 0}} {
		t.Run(string(tc.mode), func(t *testing.T) {
			var classes []egressroutemap.TranslationClass
			fakeStartedPlacement(t, &lockedExitInputs{snap: exitSnap(threeShards())}, &lockedExitTable{}, &classes)
			var started atomic.Int32
			orig := watchShardReachabilityFn
			t.Cleanup(func() { watchShardReachabilityFn = orig })
			watchShardReachabilityFn = func(context.Context, *egressGroup) { started.Add(1) }

			g := newEgressGroup(config.EgressGroupConfig{Mode: tc.mode}, nil, nil, t.TempDir())
			g.nodeName = exitTestNode
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			startExitPlacement(ctx, g, testNamespace, nil)
			// The watch starts in a goroutine; give it the time a missing call
			// would never use.
			time.Sleep(100 * time.Millisecond)
			if got := started.Load(); got != tc.want {
				t.Fatalf("reachability watches started = %d, want %d", got, tc.want)
			}
		})
	}
}

// The egress group's loop runs the hook after each sweep, which is how a
// reachability change that moved a group member re-places the ruled workloads.
func TestEgressGroupRunCallsAfterSweepForEverySweep(t *testing.T) {
	g := newEgressGroup(config.EgressGroupConfig{Mode: config.EgressModeOrdered}, nil, nil, t.TempDir())
	var calls atomic.Int32
	g.afterSweep = func() { calls.Add(1) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.run(ctx)

	for want := int32(1); want <= 2; want++ {
		g.kick()
		waitForPlacement(t, "the hook after a sweep", func() bool { return calls.Load() >= want })
	}
}

// TestStartEBPFDatapathStartsDedicatedPlacement fails if the datapath start
// stops calling startExitPlacement, or stops passing it the classes the node
// routes.
func TestStartEBPFDatapathStartsDedicatedPlacement(t *testing.T) {
	origConflist, origEBPF := HostConflist, ebpfStartFn
	t.Cleanup(func() { HostConflist, ebpfStartFn = origConflist, origEBPF })
	HostConflist = filepath.Join(t.TempDir(), "10-galactic.conflist")
	conf := renderConflist(&hostconf.HostConf{
		NodeName: exitTestNode, Namespace: testNamespace, NAT64Prefix: exitTestNAT64.String(),
	})
	if err := os.WriteFile(HostConflist, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	ebpfStartFn = func(context.Context, string) (io.Closer, []string, *attach.Watcher, error) {
		return &fakeDatapathCloser{}, []string{exitTestUplink}, nil, nil
	}

	var classes []egressroutemap.TranslationClass
	fakeStartedPlacement(t, &lockedExitInputs{}, &lockedExitTable{}, &classes)
	var gotNamespace, gotNode string
	startExitPlacementFn = func(_ context.Context, ns, node string, _ func()) (exitInputs, error) {
		gotNamespace, gotNode = ns, node
		return nil, errors.New("not started in this test")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, closer, err := startEBPFDatapath(ctx, NewMetrics()); err != nil {
		t.Fatal(err)
	} else {
		_ = closer.Close()
	}
	if gotNamespace != testNamespace || gotNode != exitTestNode {
		t.Fatalf("placement started for namespace %q node %q, want %q and %q",
			gotNamespace, gotNode, testNamespace, exitTestNode)
	}
	want := []egressroutemap.TranslationClass{egressroutemap.NAT66Class, egressroutemap.NAT64Class(exitTestNAT64)}
	if len(classes) != 2 || classes[0] != want[0] || classes[1] != want[1] {
		t.Fatalf("classes = %v, want %v", classes, want)
	}
}

// localFirst marks the first-ranked shard as running on this node and returns
// its address.
func localFirst(shards []bgpv1alpha1.EgressShard) netip.Addr {
	idx := firstRanked(shards)
	shards[idx].Spec.TargetRef.Name = exitTestNode
	return netip.MustParseAddr(shards[idx].Status.ShardSID)
}

// A shard on this node is usable for a workload whose VRF has a ready path
// into it, the test ordinary placement applies: an egress_local_shard row for
// the table that names the shard. The row tells the datapath to hand the
// packet to the Local module instead of encapsulating it.
func TestExitPlacementUsesTheLocalShardWhenTheLocalPathIsReady(t *testing.T) {
	shards := threeShards()
	local := localFirst(shards)
	h := newExitHarness(t, exitSnap(shards))
	h.localRows = map[uint32]egressroutemap.LocalShard{7: {ShardSID: local, PairIfindex: 9}}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa::/80")}
	row, ok := h.table.desired[key]
	if !ok || len(h.table.desired) != 1 {
		t.Fatalf("rows = %v, want one for the workload", h.table.desired)
	}
	if row.SID != local || row.LinkIndex != egressroutemap.DedicatedLocalLink {
		t.Fatalf("row = %+v, want the local shard %s through the local link", row, local)
	}
	if len(h.table.sids) != 3 {
		t.Fatalf("locators %v, want all three candidates, the local one included", h.table.sids)
	}
}

// Without a ready path the local shard is not usable, so the workload moves to
// the next ranked shard it can reach, and is a gap, reported, only when it can
// reach none.
func TestExitPlacementLocalShardWithoutAReadyPathIsPassedOver(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows func(local netip.Addr) map[uint32]egressroutemap.LocalShard
	}{
		{"no row", func(netip.Addr) map[uint32]egressroutemap.LocalShard { return nil }},
		{"row for another VRF", func(l netip.Addr) map[uint32]egressroutemap.LocalShard {
			return map[uint32]egressroutemap.LocalShard{8: {ShardSID: l}}
		}},
		{"row naming another shard", func(netip.Addr) map[uint32]egressroutemap.LocalShard {
			return map[uint32]egressroutemap.LocalShard{7: {ShardSID: netip.MustParseAddr("fd00:99::")}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := threeShards()
			local := localFirst(shards)
			h := newExitHarness(t, exitSnap(shards))
			h.localRows = tc.rows(local)
			if _, err := h.p.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := placedSID(t, h); got == "" || got == sidString(local.String()) {
				t.Fatalf("placed on %q, want the next ranked shard, not the local %s", got, local)
			}
			for _, s := range shards {
				h.down[s.Status.ShardSID] = true
			}
			if _, err := h.p.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(h.table.desired) != 0 {
				t.Fatalf("rows = %v, want none: no shard is usable", h.table.desired)
			}
			w := exitplacement.Workload{Namespace: exitTestProject, Attachment: exitTestAttachment}
			if h.p.last[w] != exitplacement.StateGap {
				t.Fatalf("state = %q, want the gap reported", h.p.last[w])
			}
		})
	}
}

// A site whose only shard is local has no permanent gap.
func TestExitPlacementASiteWhoseOnlyShardIsLocalIsNotAGap(t *testing.T) {
	shards := threeShards()[:1]
	shards[0].Spec.TargetRef.Name = exitTestNode
	h := newExitHarness(t, exitSnap(shards))
	h.localRows = map[uint32]egressroutemap.LocalShard{7: {ShardSID: netip.MustParseAddr(shards[0].Status.ShardSID)}}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 1 {
		t.Fatalf("rows = %v, want the workload on the local shard", h.table.desired)
	}
}

// With no rule nothing is placed: no next hop is looked up, and the datapath's
// locator set stays empty, so no packet pays for dedicated placement.
func TestExitPlacementWithNoRulesResolvesNothingAndPublishesNoLocators(t *testing.T) {
	snap := exitSnap(threeShards())
	snap.Rules = nil
	h := newExitHarness(t, snap)
	resolved := 0
	inner := h.p.resolveRoute
	h.p.resolveRoute = func(sid net.IP) (egressroutemap.DedicatedRow, error) {
		resolved++
		return inner(sid)
	}
	var sunk [][]netip.Prefix
	h.p.locatorSink = func(l []netip.Prefix) { sunk = append(sunk, l) }
	h.table.sids = []netip.Addr{netip.MustParseAddr("fd00:1::")}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if resolved != 0 || len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("resolved %d next hops, rows %v, locators %v; want none", resolved, h.table.desired, h.table.sids)
	}
	if len(sunk) != 1 || len(sunk[0]) != 0 {
		t.Fatalf("locators fed to the reachability watch = %v, want an empty set", sunk)
	}
}

// A row's shard is the workload's for as long as its candidate status holds,
// and the datapath gets its locators before the row. Once the last row is gone
// the locators go too.
func TestExitPlacementPublishesLocatorsOnlyWhileARowNeedsThem(t *testing.T) {
	h := newExitHarness(t, exitSnap(threeShards()))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.sids) != 3 {
		t.Fatalf("locators %v with a row, want three", h.table.sids)
	}
	h.inputs.snap.Rules = nil
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("rows %v locators %v after the rule went, want none", h.table.desired, h.table.sids)
	}
}

// A planned drain keeps the workload on its shard until the limit, then moves
// it to the next ranked candidate. A shard that is draining is skipped for a
// workload not already on it.
func TestExitPlacementDrainMovesTheWorkloadAfterTheLimitNotBefore(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	clock := &testClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	placer, err := exitplacement.NewPlacer(clock, exitplacement.DefaultDrainLimit)
	if err != nil {
		t.Fatal(err)
	}
	placer.LocalReady = h.p.placer.LocalReady
	h.p.placer = placer
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	shards[firstRanked(shards)].Spec.Drain = true
	h.inputs.snap.Shards = shards
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != first {
		t.Fatalf("placed on %q while draining, want to stay on %s until the limit", got, first)
	}
	clock.now = clock.now.Add(exitplacement.DefaultDrainLimit)
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got == "" || got == first {
		t.Fatalf("placed on %q at the drain limit, want the standby", got)
	}
}

// The hold is measured from the drain start the shard publishes in its status,
// so a workload placed for the first time during the drain, as after a restart
// or a new rule, is held on the draining shard until the same deadline and
// then moves, without the node having seen the drain begin.
func TestExitPlacementHoldsAFirstPlacementOnADrainFromThePublishedStart(t *testing.T) {
	shards := threeShards()
	idx := firstRanked(shards)
	clock := &testClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	started := metav1.NewTime(clock.now.Add(-2 * time.Minute))
	shards[idx].Spec.Drain = true
	shards[idx].Status.DrainStartTime = &started

	h := newExitHarness(t, exitSnap(shards))
	placer, err := exitplacement.NewPlacer(clock, exitplacement.DefaultDrainLimit)
	if err != nil {
		t.Fatal(err)
	}
	h.p.placer = placer
	draining := sidString(shards[idx].Status.ShardSID)

	sweep := func() string {
		t.Helper()
		if _, err := h.p.sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		return placedSID(t, h)
	}
	if got := sweep(); got != draining {
		t.Fatalf("first placement on %q, want the draining shard %s held until the published deadline", got, draining)
	}
	clock.now = started.Add(exitplacement.DefaultDrainLimit - time.Second)
	if got := sweep(); got != draining {
		t.Fatalf("placed on %q 1s before the deadline, want %s", got, draining)
	}
	clock.now = started.Add(exitplacement.DefaultDrainLimit)
	if got := sweep(); got == "" || got == draining {
		t.Fatalf("placed on %q at the deadline, want the standby", got)
	}
}

// One failed solicit of the active shard's neighbor does not move the workload
// and the next good one move it back: the shard keeps its last row for the same
// grace ordinary shard groups give a lost neighbor entry, the sweep asks to run
// again before the grace ends, and past it the workload moves.
func TestExitPlacementKeepsTheShardThroughOneFailedResolveWithinTheGrace(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	underlying := h.p.resolveRoute
	var failing string
	grace := egressroutemap.NewRouteGraceWith(func(sid net.IP) (egressroutemap.DedicatedRow, error) {
		if sid.String() == failing {
			return egressroutemap.DedicatedRow{}, errors.Join(egressroutemap.ErrNeighborUnresolved)
		}
		return underlying(sid)
	}, func() time.Time { return now })
	h.p.resolveRoute, h.p.routeHolding = grace.Resolve, grace.Holding

	recheck, err := h.p.sweep(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)
	if !recheck.IsZero() {
		t.Fatalf("recheck = %v with nothing held, want none", recheck)
	}

	failing = first
	if recheck, err = h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != first {
		t.Fatalf("placed on %q after one failed resolve, want to stay on %s inside the grace", got, first)
	}
	if recheck.IsZero() {
		t.Fatal("no recheck scheduled while a shard is held on its last next hop")
	}

	now = now.Add(egressroutemap.ShardNeighborGrace)
	if _, err = h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got == "" || got == first {
		t.Fatalf("placed on %q past the grace, want the next shard", got)
	}
}

// The placement newExitPlacement builds resolves shards through the neighbor
// grace, not the bare resolver.
func TestNewExitPlacementResolvesShardsThroughTheNeighborGrace(t *testing.T) {
	orig := resolveShardRouteFn
	t.Cleanup(func() { resolveShardRouteFn = orig })
	var fail bool
	good := egressroutemap.DedicatedRow{SID: netip.MustParseAddr("fd00:1::"), LinkIndex: 2}
	resolveShardRouteFn = func(net.IP) (egressroutemap.DedicatedRow, error) {
		if fail {
			return egressroutemap.DedicatedRow{}, egressroutemap.ErrNeighborUnresolved
		}
		return good, nil
	}
	p, err := newExitPlacement(exitTestNode, t.TempDir(), nil, nil, exitplacement.DefaultDrainLimit, nil)
	if err != nil {
		t.Fatal(err)
	}
	sid := net.ParseIP("fd00:1::")
	if _, err := p.resolveRoute(sid); err != nil {
		t.Fatal(err)
	}
	fail = true
	if row, err := p.resolveRoute(sid); err != nil || row != good || !p.routeHolding() {
		t.Fatalf("after one failed resolve = %+v, %v, holding %v, want the last row held", row, err, p.routeHolding())
	}
}

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

// An egress_local_shard row names a shard by its locator, as ordinary placement
// reads it: a row whose SID differs from the shard's in the low 64 bits, such
// as another function or Argument, still names that shard. A row on another
// locator names another shard.
func TestExitPlacementLocalRowNamesTheShardByLocator(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sid   func(local netip.Addr) netip.Addr
		ready bool
	}{
		{"same locator, other function", func(l netip.Addr) netip.Addr {
			b := l.As16()
			b[15] ^= 0xff
			b[9] ^= 0x0f
			return netip.AddrFrom16(b)
		}, true},
		{"other locator", func(l netip.Addr) netip.Addr {
			b := l.As16()
			b[7] ^= 0x01
			return netip.AddrFrom16(b)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := threeShards()
			local := localFirst(shards)
			h := newExitHarness(t, exitSnap(shards))
			h.localRows = map[uint32]egressroutemap.LocalShard{7: {ShardSID: tc.sid(local)}}
			if _, err := h.p.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(h.table.desired) != 1 {
				t.Fatalf("rows = %v, want one", h.table.desired)
			}
			for _, row := range h.table.desired {
				if got := row.LinkIndex == egressroutemap.DedicatedLocalLink; got != tc.ready {
					t.Fatalf("row = %+v, want it on the local shard: %v", row, tc.ready)
				}
			}
		})
	}
}
