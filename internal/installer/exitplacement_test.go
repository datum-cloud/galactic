// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/exitplacement"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

type fakeExitInputs struct{ snap exitSnapshot }

func (f *fakeExitInputs) List(context.Context) (exitSnapshot, error) { return f.snap, nil }

type fakeExitTable struct {
	desired map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow
	sids    []netip.Addr
	err     error
}

func (f *fakeExitTable) Sync(d map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow, sids []netip.Addr) (
	egressroutemap.DedicatedResult, error,
) {
	f.desired, f.sids = d, sids
	return egressroutemap.DedicatedResult{Put: len(d)}, f.err
}

const (
	exitTestNode    = "node-1"
	exitTestProject = "proj"
	exitTestVPC     = "vpc-a"
	// exitTestAttachment is the VPCAttachment of the ruled test workload.
	exitTestAttachment = "nic-1"
	exitTestUplink     = "eth0"
	verbList           = "list"
)

func exitShard(name, sid string) bgpv1alpha1.EgressShard {
	s := bgpv1alpha1.EgressShard{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}}
	s.Status.ShardSID = sid
	s.Status.ShardAddressIPv6 = "2001:db8:ffff::1"
	for _, t := range []string{
		bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady, bgpv1alpha1.ConditionTypeRulesSynced,
	} {
		s.Status.Conditions = append(s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue})
	}
	return s
}

// exitRule is the rule for the test workload, attachment nic-1.
func exitRule() bgpv1alpha1.EgressExitRule {
	const att = exitTestAttachment
	r := bgpv1alpha1.EgressExitRule{ObjectMeta: metav1.ObjectMeta{Name: "rule-" + att, Namespace: "ops"}}
	r.Spec.WorkloadRef = bgpv1alpha1.EgressExitWorkloadRef{
		Namespace: exitTestProject, VPCRef: exitTestVPC, VPCAttachmentRef: att,
	}
	// Every test shard holds the rule unless a test says otherwise.
	for i := 1; i <= 6; i++ {
		r.Status.Shards = append(r.Status.Shards, bgpv1alpha1.EgressExitRuleShardStatus{
			Name: fmt.Sprintf("s%d", i), Applied: true,
		})
	}
	return r
}

func exitAttachment(name, node, subnet string) cloudv1alpha1.VPCAttachment {
	a := cloudv1alpha1.VPCAttachment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: exitTestProject}}
	a.Spec.VPC.Name = exitTestVPC
	a.Status.Node, a.Status.PodSubnet, a.Status.VRFInterface = node, subnet, "G000000010V"
	return a
}

type exitHarness struct {
	p      *exitPlacement
	inputs *fakeExitInputs
	table  *fakeExitTable
	// localRows is egress_local_shard, by VRF table. It starts with a ready path
	// into the first test shard, which is the one that runs on the test node.
	localRows map[uint32]egressroutemap.LocalShard
}

// exitLocalSID is the SID of the test shard that runs on the test node.
const exitLocalSID = "fd00:1::"

// newExitHarness builds an ordered-mode placement for a node that routes only
// NAT66.
func newExitHarness(t *testing.T, snap exitSnapshot) *exitHarness {
	t.Helper()
	return newExitHarnessFor(t, snap, config.EgressModeOrdered, egressroutemap.NAT66Class)
}

// newExitHarnessFor builds a placement for a node in mode that routes classes.
func newExitHarnessFor(
	t *testing.T, snap exitSnapshot, mode config.EgressMode, classes ...egressroutemap.TranslationClass,
) *exitHarness {
	t.Helper()
	h := &exitHarness{
		inputs: &fakeExitInputs{snap: snap}, table: &fakeExitTable{},
		localRows: map[uint32]egressroutemap.LocalShard{7: {ShardSID: netip.MustParseAddr(exitLocalSID)}},
	}
	p := newExitPlacement(exitTestNode, t.TempDir(), mode, classes, h.inputs, nil)
	p.open = func() (exitTable, func(), error) { return h.table, func() {}, nil }
	p.vrfTable = func(string) (uint32, error) { return 7, nil }
	p.readLocalShards = func() (map[uint32]egressroutemap.LocalShard, bool) { return h.localRows, true }
	h.p = p
	return h
}

// threeShards are the cluster's shards: s1 runs on the test node, s2 and s3 on
// other nodes. Dedicated egress uses only s1.
func threeShards() []bgpv1alpha1.EgressShard {
	var out []bgpv1alpha1.EgressShard
	for i := 1; i <= 3; i++ {
		s := exitShard(fmt.Sprintf("s%d", i), fmt.Sprintf("fd00:%d::", i))
		s.Spec.TargetRef.Name = fmt.Sprintf("node-%d", i)
		out = append(out, s)
	}
	return out
}

// workloadState is the state the placement last reported for the test workload.
func workloadState(h *exitHarness) exitplacement.State {
	return h.p.last[exitplacement.Workload{Namespace: exitTestProject, Attachment: exitTestAttachment}]
}

func sweepOnce(t *testing.T, h *exitHarness) {
	t.Helper()
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestExitPlacementWritesOneRowOnTheLocalShardForARuledWorkloadOnThisNode(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{
		Synced: true,
		Rules:  []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{
			exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa:1:2:3::/80"),
			exitAttachment("nic-2", exitTestNode, "fd00:aaaa:1:2:4::/80"),      // no rule
			exitAttachment(exitTestAttachment, "other-node", "fd00:bbbb::/80"), // same name elsewhere is another object
		},
		Shards: threeShards(),
	})
	sweepOnce(t, h)
	if len(h.table.desired) != 1 {
		t.Fatalf("rows = %v, want exactly the ruled workload's", h.table.desired)
	}
	key := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa:1:2:3::/80")}
	row, ok := h.table.desired[key]
	if !ok {
		t.Fatalf("no row for %v: %v", key, h.table.desired)
	}
	local := netip.MustParseAddr(exitLocalSID)
	if row.SID != local || row.LinkIndex != egressroutemap.DedicatedLocalLink {
		t.Fatalf("row = %+v, want the local shard %s through the local link", row, local)
	}
	// The row is the local shard's alone, but every published shard stays in the
	// locator set: the datapath applies the row to a route toward any of them, so
	// a workload whose ordered route points at a remote shard still lands on the
	// local one.
	if len(h.table.sids) != 3 || !slices.Contains(h.table.sids, local) {
		t.Fatalf("locator SIDs = %v, want all three published shards", h.table.sids)
	}
	if got := workloadState(h); got != exitplacement.StatePinned {
		t.Fatalf("state = %q, want pinned", got)
	}

	// The same shard serves the workload after it is replaced under a new block.
	h.inputs.snap.Attachments[0] = exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa:9:9:9::/80")
	sweepOnce(t, h)
	newKey := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa:9:9:9::/80")}
	if got := h.table.desired[newKey]; got != row || len(h.table.desired) != 1 {
		t.Fatalf("after replacement rows = %v, want %v under the new block only", h.table.desired, row)
	}
}

// A drain does not touch a rule: the local shard keeps the workload's row
// however long it has been draining, past any hold a node or shard once applied.
func TestExitPlacementKeepsTheRowOnALocalShardDrainingPastItsHold(t *testing.T) {
	shards := threeShards()
	shards[0].Spec.Drain = true
	started := metav1.NewTime(time.Now().Add(-5 * time.Hour))
	shards[0].Status.DrainStartTime = &started
	shards[0].Status.DrainHold = &metav1.Duration{Duration: time.Minute}
	h := newExitHarness(t, exitSnap(shards))
	sweepOnce(t, h)
	if len(h.table.desired) != 1 || placedSID(t, h) != exitLocalSID {
		t.Fatalf("rows = %v, want the workload kept on the draining local shard", h.table.desired)
	}
	if got := workloadState(h); got != exitplacement.StatePinned {
		t.Fatalf("state = %q, want pinned", got)
	}
}

// Hashed mode never places a ruled workload on a shard, local or not: the rule
// is not applicable on the node, and no shard address is read.
func TestExitPlacementIsNotApplicableInHashedMode(t *testing.T) {
	logs := captureLogs(t)
	h := newExitHarnessFor(t, exitSnap(threeShards()), config.EgressModeHashed, egressroutemap.NAT66Class)
	sweepOnce(t, h)
	if len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("rows %v locators %v, want none", h.table.desired, h.table.sids)
	}
	if got := workloadState(h); got != exitplacement.StateNotApplicable {
		t.Fatalf("state = %q, want not_applicable", got)
	}
	if out := logs.String(); !strings.Contains(out, "state=not_applicable") || !strings.Contains(out, "hashed") ||
		strings.Contains(out, "level=WARN") {
		t.Fatalf("want one info line naming hashed mode, got:\n%s", out)
	}
	n := strings.Count(logs.String(), "state=not_applicable")
	sweepOnce(t, h)
	if got := strings.Count(logs.String(), "state=not_applicable"); got != n {
		t.Fatalf("an unchanged state was logged again: %d lines, was %d", got, n)
	}
}

// A node with no NAT shard of its own does not rank the cluster's shards for
// its workloads. Their rules are not applicable there.
func TestExitPlacementIsNotApplicableWithNoLocalShard(t *testing.T) {
	shards := threeShards()[1:] // s2 and s3 run on other nodes
	h := newExitHarness(t, exitSnap(shards))
	sweepOnce(t, h)
	if len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("rows %v locators %v, want none", h.table.desired, h.table.sids)
	}
	if got := workloadState(h); got != exitplacement.StateNotApplicable {
		t.Fatalf("state = %q, want not_applicable", got)
	}
	if reason := h.p.placer.NotApplicable; !strings.Contains(reason, "no NAT shard") {
		t.Fatalf("reason = %q, want it to say the node has no NAT shard", reason)
	}

	// A shard of this node being deleted is no shard of the node either.
	deleting := threeShards()
	now := metav1.Now()
	deleting[0].DeletionTimestamp = &now
	h.inputs.snap.Shards = deleting[:1]
	sweepOnce(t, h)
	if len(h.table.desired) != 0 || workloadState(h) != exitplacement.StateNotApplicable {
		t.Fatalf("rows %v state %q with the only local shard deleting", h.table.desired, workloadState(h))
	}
}

// A local shard that cannot serve the workload is a gap, not a reason to use
// another node's shard.
func TestExitPlacementLocalShardThatIsNotAvailableIsAGapNeverARemoteShard(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(*exitHarness, []bgpv1alpha1.EgressShard)
	}{
		{"not Ready", func(_ *exitHarness, s []bgpv1alpha1.EgressShard) { s[0].Status.Conditions = nil }},
		{"gate off", func(_ *exitHarness, s []bgpv1alpha1.EgressShard) { s[0].Spec.DisableDedicatedEgress = true }},
		{"rule not held", func(h *exitHarness, _ []bgpv1alpha1.EgressShard) {
			h.inputs.snap.Rules[0].Status.Shards = []bgpv1alpha1.EgressExitRuleShardStatus{
				{Name: "s1", Applied: false, Reason: "WriteFailed"},
				{Name: "s2", Applied: true}, {Name: "s3", Applied: true},
			}
		}},
		{"no ready path into it", func(h *exitHarness, _ []bgpv1alpha1.EgressShard) { h.localRows = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := threeShards()
			h := newExitHarness(t, exitSnap(shards))
			tc.break_(h, shards)
			h.inputs.snap.Shards = shards
			sweepOnce(t, h)
			if len(h.table.desired) != 0 {
				t.Fatalf("rows = %v, want none: the other nodes' shards must not take the workload", h.table.desired)
			}
			if got := workloadState(h); got != exitplacement.StateGap {
				t.Fatalf("state = %q, want the gap reported", got)
			}
		})
	}
}

func TestExitPlacementWaitsForTheInformersToSync(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{Synced: false})
	h.table.desired = map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow{{TableID: 1}: {}}
	sweepOnce(t, h)
	if len(h.table.desired) != 1 {
		t.Fatal("an unsynced pass rewrote the table")
	}
}

func TestExitPlacementReturnsTheNextRecheck(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::/80")},
		Shards:      threeShards(),
	})
	if recheck, err := h.p.sweep(context.Background()); err != nil || !recheck.IsZero() {
		t.Fatalf("steady state recheck = %v, %v", recheck, err)
	}
	// The workload's attachment vanishes: the previous placement is held, and
	// the pass says when the hold ends.
	h.inputs.snap.Attachments = nil
	recheck, err := h.p.sweep(context.Background())
	if err != nil || time.Until(recheck) <= 0 || time.Until(recheck) > exitplacement.AttachmentMissingGrace {
		t.Fatalf("held recheck = %v, %v", recheck, err)
	}
	if len(h.table.desired) != 1 {
		t.Fatalf("rows during the hold = %v", h.table.desired)
	}
}

// galacticVerbs returns, for galactic-cni's ClusterRole, the union of the verbs
// every rule grants on each galactic.datumapis.com resource. A rule that uses
// a wildcard group, resource or verb is reported as an error, since a wildcard
// would grant more than the lists below say.
func galacticVerbs(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("../../config/galactic-cni/rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, doc := range splitYAMLDocs(string(raw)) {
		var role struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Rules []struct {
				APIGroups []string `json:"apiGroups"`
				Resources []string `json:"resources"`
				Verbs     []string `json:"verbs"`
			} `json:"rules"`
		}
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil || role.Kind != "ClusterRole" ||
			role.Metadata.Name != "galactic-cni" {
			continue
		}
		for _, r := range role.Rules {
			if !slices.Contains(r.APIGroups, "galactic.datumapis.com") && !slices.Contains(r.APIGroups, "*") {
				continue
			}
			if slices.Contains(r.APIGroups, "*") || slices.Contains(r.Resources, "*") || slices.Contains(r.Verbs, "*") {
				t.Errorf("galactic-cni has a wildcard rule: %v %v %v", r.APIGroups, r.Resources, r.Verbs)
			}
			for _, res := range r.Resources {
				out[res] = append(out[res], r.Verbs...)
			}
		}
	}
	for res, verbs := range out {
		slices.Sort(verbs)
		out[res] = slices.Compact(verbs)
	}
	if len(out) == 0 {
		t.Fatal("found no galactic.datumapis.com rules for the galactic-cni ClusterRole")
	}
	return out
}

// TestCNIRoleGrantsExactlyWhatPlacementNeeds asserts the whole verb set, across
// every rule, for the resources dedicated egress placement uses. It reads
// rules, attachments and shards through informers and writes none of them. Its
// one write is a server-side apply of the NodeClassesServed condition on the
// node's own shard status, which is a patch of egressshards/status and nothing
// more; it never writes the rules' or attachments' status.
func TestCNIRoleGrantsExactlyWhatPlacementNeeds(t *testing.T) {
	verbs := galacticVerbs(t)
	listWatch := []string{verbList, "watch"}
	for res, want := range map[string][]string{
		"egressexitrules":     listWatch,
		"vpcattachments":      listWatch,
		"egressshards":        {"get", verbList, "watch"},
		"egressshards/status": {"patch"},
	} {
		if got := verbs[res]; !slices.Equal(got, want) {
			t.Errorf("galactic-cni verbs on %s = %v, want exactly %v", res, got, want)
		}
	}
	for _, res := range []string{"egressexitrules/status", "vpcattachments/status"} {
		if got, ok := verbs[res]; ok {
			t.Errorf("galactic-cni has a rule on %s: %v", res, got)
		}
	}
}

func splitYAMLDocs(s string) []string {
	var docs []string
	cur := ""
	for _, line := range splitLines(s) {
		if line == "---" {
			docs = append(docs, cur)
			cur = ""
			continue
		}
		cur += line + "\n"
	}
	return append(docs, cur)
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := range len(s) {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// syncedBuffer is a log sink the test goroutine may read while a goroutine
// under test writes.
type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncedBuffer) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(b)
}

func (s *syncedBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func captureLogs(t *testing.T) *syncedBuffer {
	t.Helper()
	buf := &syncedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func TestTrimVPCAttachmentKeepsOnlyWhatPlacementReads(t *testing.T) {
	full := exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::/80")
	full.Labels = map[string]string{"big": "label"}
	full.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "x"}}
	full.Status.PodName, full.Status.ContainerID = "pod", "container"
	full.Spec.Interface.Addresses = []cloudv1alpha1.IPAddress{"fd00::1/64"}

	got, err := trimVPCAttachment(exitTestNode)(&full)
	if err != nil {
		t.Fatal(err)
	}
	a := got.(*cloudv1alpha1.VPCAttachment)
	if a.Name != exitTestAttachment || a.Namespace != exitTestProject || a.Spec.VPC.Name != exitTestVPC ||
		a.Status.Node != exitTestNode || a.Status.PodSubnet != "fd00:aaaa::/80" || a.Status.VRFInterface != "G000000010V" {
		t.Fatalf("a field placement reads was lost: %+v", a)
	}
	if a.Labels != nil || a.ManagedFields != nil || a.Status.PodName != "" || a.Status.ContainerID != "" ||
		a.Spec.Interface.Addresses != nil {
		t.Fatalf("a field placement does not read was kept: %+v", a)
	}

	other := exitAttachment("nic-9", "other-node", "fd00:bbbb::/80")
	got, err = trimVPCAttachment(exitTestNode)(&other)
	if err != nil {
		t.Fatal(err)
	}
	if o := got.(*cloudv1alpha1.VPCAttachment); o.Status.Node != "other-node" || o.Status.PodSubnet != "" ||
		o.Status.VRFInterface != "" {
		t.Fatalf("another node's attachment kept its block or VRF: %+v", o)
	}
}

func TestAttachmentEventsKickOnlyForThisNode(t *testing.T) {
	kicks := 0
	h := attachmentEventHandler(exitTestNode, func() { kicks++ })
	mine, other := exitAttachment("a", exitTestNode, ""), exitAttachment("b", "other-node", "")
	h.OnAdd(&other, false)
	h.OnDelete(&other)
	h.OnUpdate(&other, &other)
	if kicks != 0 {
		t.Fatalf("another node's events kicked %d times", kicks)
	}
	h.OnAdd(&mine, false)
	h.OnUpdate(&other, &mine) // an attachment arriving on this node
	h.OnUpdate(&mine, &other) // one leaving it
	h.OnDelete(&mine)
	if kicks != 4 {
		t.Fatalf("this node's events kicked %d times, want 4", kicks)
	}
}

func TestExitWatchThatNeverSyncsIsReported(t *testing.T) {
	logs := captureLogs(t)
	h := newExitHarness(t, exitSnapshot{Synced: false})
	h.p.syncGrace = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.p.watchSync(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "has not synced") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if out := logs.String(); !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "list and watch") {
		t.Fatalf("no error naming the permission was logged:\n%s", out)
	}
}

func TestExitWatchThatSyncsStopsTheStallCheck(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{Synced: true})
	h.p.syncGrace = 10 * time.Millisecond
	done := make(chan struct{})
	go func() { h.p.watchSync(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watchSync kept running after the watch synced")
	}
}

func TestExitPlacementLogsAGapAtWarning(t *testing.T) {
	logs := captureLogs(t)
	h := newExitHarness(t, exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::/80")},
		Shards:      threeShards(),
	})
	sweepOnce(t, h)
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("a healthy placement logged a warning:\n%s", logs.String())
	}
	h.localRows = nil // the local shard has no ready path into the VPC
	sweepOnce(t, h)
	out := logs.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "state=gap") {
		t.Fatalf("the gap was not logged at warning:\n%s", out)
	}
	n := strings.Count(out, "state=gap")
	sweepOnce(t, h)
	if got := strings.Count(logs.String(), "state=gap"); got != n {
		t.Fatalf("an unchanged gap was logged again: %d lines, was %d", got, n)
	}
}

// A local shard with the dedicated egress gate off is no candidate, so the
// workload is a gap with no row, and with no row no locator is published.
func TestExitPlacementGatedLocalShardGivesNoRowAndNoLocator(t *testing.T) {
	shards := threeShards()
	shards[0].Spec.DisableDedicatedEgress = true
	h := newExitHarness(t, exitSnap(shards))
	sweepOnce(t, h)
	if len(h.table.desired) != 0 {
		t.Fatalf("rows = %v, want none with the gate off", h.table.desired)
	}
	// With no row, the locator set is empty, as before dedicated placement.
	if len(h.table.sids) != 0 {
		t.Fatalf("shard addresses = %v, want none with no row", h.table.sids)
	}
}
