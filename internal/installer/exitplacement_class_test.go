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

// A ruled workload's NAT64 flows: a dedicated row replaces the group for all of
// its flows, so a local shard that ordinary placement would not use for the
// NAT64 class must not take the workload. The workload is a gap, and no shard
// of another node, which may translate the class, takes it instead.
func TestExitPlacementPlacesOnTheLocalShardOnlyWhenItServesEveryRoutedClass(t *testing.T) {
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
			tc.break_(&shards[0])
			h := newExitHarnessFor(t, exitSnap(shards), config.EgressModeOrdered, classes...)
			sweepOnce(t, h)
			got := placedSID(t, h)
			if tc.name == exitCaseControl {
				if got != sidString(exitLocalSID) || len(h.table.sids) != 1 {
					t.Fatalf("placed on %q with locators %v, want the local shard only", got, h.table.sids)
				}
				return
			}
			if got != "" || len(h.table.sids) != 0 {
				t.Fatalf("placed on %q with locators %v, want a gap: the local shard cannot serve every class",
					got, h.table.sids)
			}
			if workloadState(h) != exitplacement.StateGap {
				t.Fatalf("state = %q, want the gap reported", workloadState(h))
			}
		})
	}
}

// A node that routes no NAT64 class has no use for a shard's NAT64 side.
func TestExitPlacementNeedsOnlyNAT66WhereNoNAT64ClassIsRouted(t *testing.T) {
	shards := threeShards()
	shards[0].Spec.NAT64Standby = true
	h := newExitHarness(t, exitSnap(shards))
	sweepOnce(t, h)
	if got := placedSID(t, h); got != sidString(exitLocalSID) {
		t.Fatalf("placed on %q, want the local shard, whose NAT64 standby flag NAT66 ignores", got)
	}
}

func TestExitPlacementAcceptsALocalShardThatTranslatesTheWellKnownPrefix(t *testing.T) {
	shards := threeShards()
	for i := range shards {
		shards[i].Status.ShardAddressIPv4 = "192.0.2.1"
	}
	shards[0].Status.TranslatesWellKnownPrefix = true
	h := newExitHarnessFor(t, exitSnap(shards), config.EgressModeOrdered,
		egressroutemap.NAT66Class, egressroutemap.NAT64Class(egressroutemap.WellKnownPrefix))
	sweepOnce(t, h)
	if got := placedSID(t, h); got != sidString(exitLocalSID) {
		t.Fatalf("placed on %q, want the local shard that translates the well-known prefix", got)
	}
}

// TestExitPlacementTreatsALocalShardThatIsNotACandidateAsAGap fails if any one
// of the candidate checks goes: Programmed, Ready, a SID that parses, not
// deleting. A shard of another node is never a candidate, whatever it says.
func TestExitPlacementTreatsALocalShardThatIsNotACandidateAsAGap(t *testing.T) {
	setCondition := func(s *bgpv1alpha1.EgressShard, typ string, status metav1.ConditionStatus) {
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: typ, Status: status, Reason: "Test"})
	}
	now := metav1.Now()
	for _, tc := range []struct {
		name   string
		break_ func(*bgpv1alpha1.EgressShard)
		na     bool
	}{
		{"not Ready", func(s *bgpv1alpha1.EgressShard) {
			setCondition(s, bgpv1alpha1.ConditionTypeReady, metav1.ConditionFalse)
		}, false},
		{"not Programmed", func(s *bgpv1alpha1.EgressShard) {
			setCondition(s, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse)
		}, false},
		{"no SID", func(s *bgpv1alpha1.EgressShard) { s.Status.ShardSID = "" }, false},
		{"unparseable SID", func(s *bgpv1alpha1.EgressShard) { s.Status.ShardSID = "not-an-ip" }, false},
		{"being deleted", func(s *bgpv1alpha1.EgressShard) { s.DeletionTimestamp = &now }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := threeShards()
			tc.break_(&shards[0])
			h := newExitHarness(t, exitSnap(shards))
			sweepOnce(t, h)
			if got := placedSID(t, h); got != "" || len(h.table.sids) != 0 {
				t.Fatalf("placed on %q with locators %v, want no row: only the local shard is a candidate",
					got, h.table.sids)
			}
			want := exitplacement.StateGap
			if tc.na {
				// A shard being deleted is no longer a shard of the node.
				want = exitplacement.StateNotApplicable
			}
			if got := workloadState(h); got != want {
				t.Fatalf("state = %q, want %q", got, want)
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
			sweepOnce(t, h)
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
// startExitPlacement builds, and records the classes and mode it was built for.
func fakeStartedPlacement(
	t *testing.T, inputs exitInputs, table exitTable, classes *[]egressroutemap.TranslationClass,
) {
	t.Helper()
	origNew, origStart := newExitPlacementFn, startExitPlacementFn
	t.Cleanup(func() { newExitPlacementFn, startExitPlacementFn = origNew, origStart })
	newExitPlacementFn = func(
		node, pinDir string, mode config.EgressMode, cs []egressroutemap.TranslationClass, in exitInputs,
		ctl *metrics.EgressControl,
	) *exitPlacement {
		*classes = cs
		p := newExitPlacement(node, pinDir, mode, cs, in, ctl)
		p.open = func() (exitTable, func(), error) { return table, func() {}, nil }
		p.vrfTable = func(string) (uint32, error) { return 7, nil }
		p.readLocalShards = func() (map[uint32]egressroutemap.LocalShard, bool) {
			return map[uint32]egressroutemap.LocalShard{7: {ShardSID: netip.MustParseAddr(exitLocalSID)}}, true
		}
		return p
	}
	startExitPlacementFn = func(context.Context, string, string, func()) (exitInputs, error) { return inputs, nil }
}

// TestStartExitPlacementWiresTheSweep fails if startExitPlacement stops hooking
// the egress group's sweep, or does not run placement at all, and checks that
// it starts no reachability watch of its own: dedicated egress reads no remote
// shard, so it has no route to watch.
func TestStartExitPlacementWiresTheSweep(t *testing.T) {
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
	if got := g.locators.Load(); got != nil {
		t.Fatalf("locators fed to the reachability watch = %v, want none from dedicated placement", got)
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

// The placement is built for the egress group's mode, and in hashed mode it
// places nothing.
func TestStartExitPlacementPassesTheEgressModeAndPlacesNothingInHashedMode(t *testing.T) {
	inputs := &lockedExitInputs{snap: exitSnap(threeShards())}
	table := &lockedExitTable{}
	var classes []egressroutemap.TranslationClass
	fakeStartedPlacement(t, inputs, table, &classes)
	var gotMode atomic.Value
	build := newExitPlacementFn
	newExitPlacementFn = func(
		node, pinDir string, mode config.EgressMode, cs []egressroutemap.TranslationClass, in exitInputs,
		ctl *metrics.EgressControl,
	) *exitPlacement {
		gotMode.Store(mode)
		return build(node, pinDir, mode, cs, in, ctl)
	}

	g := newEgressGroup(config.EgressGroupConfig{Mode: config.EgressModeHashed}, nil, nil, t.TempDir())
	g.nodeName = exitTestNode
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startExitPlacement(ctx, g, testNamespace, nil)
	waitForPlacement(t, "the placement to be built", func() bool { return gotMode.Load() != nil })
	if gotMode.Load() != config.EgressModeHashed {
		t.Fatalf("mode = %v, want hashed", gotMode.Load())
	}
	time.Sleep(100 * time.Millisecond)
	if table.has(egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa::/80")}) {
		t.Fatal("a hashed-mode node placed a ruled workload")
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

// A local shard is usable for a workload whose VRF has a ready path into it,
// the test ordinary placement applies: an egress_local_shard row for the table
// that names the shard. Without one the workload is a gap, and is never sent to
// another node's shard.
func TestExitPlacementLocalShardWithoutAReadyPathIsAGap(t *testing.T) {
	local := netip.MustParseAddr(exitLocalSID)
	for _, tc := range []struct {
		name string
		rows map[uint32]egressroutemap.LocalShard
		ok   bool
	}{
		{"ready row", map[uint32]egressroutemap.LocalShard{7: {ShardSID: local, PairIfindex: 9}}, true},
		{"no row", nil, false},
		{"row for another VRF", map[uint32]egressroutemap.LocalShard{8: {ShardSID: local}}, false},
		{"row naming another shard", map[uint32]egressroutemap.LocalShard{
			7: {ShardSID: netip.MustParseAddr("fd00:99::")},
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newExitHarness(t, exitSnap(threeShards()))
			h.localRows = tc.rows
			sweepOnce(t, h)
			if !tc.ok {
				if len(h.table.desired) != 0 || workloadState(h) != exitplacement.StateGap {
					t.Fatalf("rows %v state %q, want a gap and no row", h.table.desired, workloadState(h))
				}
				return
			}
			key := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa::/80")}
			row, ok := h.table.desired[key]
			if !ok || len(h.table.desired) != 1 || row.SID != local || row.LinkIndex != egressroutemap.DedicatedLocalLink {
				t.Fatalf("rows = %v, want one on the local shard through the local link", h.table.desired)
			}
		})
	}
}

// With no rule nothing is placed and the datapath's locator set stays empty, so
// no packet pays for dedicated placement.
func TestExitPlacementWithNoRulesPublishesNoLocators(t *testing.T) {
	snap := exitSnap(threeShards())
	snap.Rules = nil
	h := newExitHarness(t, snap)
	sweepOnce(t, h)
	if len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("rows %v locators %v, want none", h.table.desired, h.table.sids)
	}
}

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
			h := newExitHarness(t, exitSnap(threeShards()))
			h.localRows = map[uint32]egressroutemap.LocalShard{7: {ShardSID: tc.sid(netip.MustParseAddr(exitLocalSID))}}
			sweepOnce(t, h)
			if got := len(h.table.desired) == 1; got != tc.ready {
				t.Fatalf("rows = %v, want a row: %v", h.table.desired, tc.ready)
			}
		})
	}
}

// A local shard whose update of a working rule the table refused keeps serving
// the entries it holds and reports them, though the rule is not applied. It
// stays a holder, so the workload does not leave it over one refused prefix.
// A shard that holds nothing of the rule, or whose rules are not synced yet, is
// judged by the same status.
func TestExitPlacementRuleHolders(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status bgpv1alpha1.EgressExitRuleShardStatus
		synced bool
		placed bool
	}{
		{"applied", bgpv1alpha1.EgressExitRuleShardStatus{Name: "s1", Applied: true}, true, true},
		{"refused update, entries still held", bgpv1alpha1.EgressExitRuleShardStatus{
			Name: "s1", Reason: "BudgetExceeded", IPv4Entries: 2,
		}, true, true},
		{"refused, nothing held", bgpv1alpha1.EgressExitRuleShardStatus{Name: "s1", Reason: "WriteFailed"}, true, false},
		{"rules not synced, entries adopted", bgpv1alpha1.EgressExitRuleShardStatus{
			Name: "s1", Applied: true,
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := threeShards()
			if !tc.synced {
				meta.SetStatusCondition(&shards[0].Status.Conditions, metav1.Condition{
					Type: bgpv1alpha1.ConditionTypeRulesSynced, Status: metav1.ConditionFalse, Reason: "Test",
				})
			}
			snap := exitSnap(shards)
			snap.Rules[0].Status.Shards = []bgpv1alpha1.EgressExitRuleShardStatus{tc.status}
			h := newExitHarness(t, snap)
			sweepOnce(t, h)
			if got := len(h.table.desired) == 1; got != tc.placed {
				t.Fatalf("rows = %v, want placed: %v", h.table.desired, tc.placed)
			}
		})
	}
}
