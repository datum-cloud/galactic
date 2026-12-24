// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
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
	down   map[string]bool
	// localRows is egress_local_shard, by VRF table.
	localRows map[uint32]egressroutemap.LocalShard
}

// newExitHarness builds a placement for a node that routes only NAT66.
func newExitHarness(t *testing.T, snap exitSnapshot) *exitHarness {
	t.Helper()
	return newExitHarnessFor(t, snap, egressroutemap.NAT66Class)
}

// newExitHarnessFor builds a placement for a node that routes classes.
func newExitHarnessFor(t *testing.T, snap exitSnapshot, classes ...egressroutemap.TranslationClass) *exitHarness {
	t.Helper()
	h := &exitHarness{inputs: &fakeExitInputs{snap: snap}, table: &fakeExitTable{}, down: map[string]bool{}}
	p, err := newExitPlacement(exitTestNode, t.TempDir(), classes, h.inputs, exitplacement.DefaultDrainLimit, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.open = func() (exitTable, func(), error) { return h.table, func() {}, nil }
	p.vrfTable = func(string) (uint32, error) { return 7, nil }
	p.readLocalShards = func() (map[uint32]egressroutemap.LocalShard, bool) { return h.localRows, true }
	p.resolveRoute = func(sid net.IP) (egressroutemap.DedicatedRow, error) {
		if h.down[sid.String()] {
			return egressroutemap.DedicatedRow{}, errors.New("unreachable")
		}
		addr, _ := netip.AddrFromSlice(sid)
		return egressroutemap.DedicatedRow{SID: addr, LinkIndex: 2}, nil
	}
	h.p = p
	return h
}

func threeShards() []bgpv1alpha1.EgressShard {
	var out []bgpv1alpha1.EgressShard
	for i := 1; i <= 3; i++ {
		out = append(out, exitShard(fmt.Sprintf("s%d", i), fmt.Sprintf("fd00:%d::", i)))
	}
	return out
}

func TestExitPlacementWritesOneRowForARuledWorkloadOnThisNode(t *testing.T) {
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
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 1 {
		t.Fatalf("rows = %v, want exactly the ruled workload's", h.table.desired)
	}
	key := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa:1:2:3::/80")}
	row, ok := h.table.desired[key]
	if !ok {
		t.Fatalf("no row for %v: %v", key, h.table.desired)
	}
	if len(h.table.sids) != 3 {
		t.Fatalf("locator SIDs = %v, want every candidate shard's", h.table.sids)
	}

	// The same shard serves the workload after it is replaced under a new block.
	h.inputs.snap.Attachments[0] = exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa:9:9:9::/80")
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	newKey := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa:9:9:9::/80")}
	if got := h.table.desired[newKey]; got != row || len(h.table.desired) != 1 {
		t.Fatalf("after replacement rows = %v, want %v under the new block only", h.table.desired, row)
	}
}

// Failover is the shard's own status: when the active shard stops being Ready
// it leaves the candidate set and the workload takes the next ranked
// candidate, as the advertisement does from the same status.
func TestExitPlacementMovesToStandbyWhenTheActiveShardIsNoLongerReady(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	idx := firstRanked(shards)
	shards[idx].Status.Conditions = nil
	h.inputs.snap.Shards = shards
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got == "" || got == first {
		t.Fatalf("placed on %q after the active shard %s left, want the standby", got, first)
	}
}

// This node cannot reach the first ranked shard, whose node may be dead while
// its status still says Ready, so the workload moves to the next ranked shard
// the node can reach. Only when it can reach none is the workload a gap, its
// row removed and the gap reported.
func TestExitPlacementFailsOverToTheNextReachableShardAndGapsWhenNoneIs(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)
	h.down[first] = true
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	second := placedSID(t, h)
	if second == "" || second == first {
		t.Fatalf("placed on %q with %s unreachable, want the next ranked shard", second, first)
	}
	h.down[second] = true
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if third := placedSID(t, h); third == "" || third == first || third == second {
		t.Fatalf("placed on %q with two shards unreachable, want the third", third)
	}
	for _, s := range shards {
		h.down[s.Status.ShardSID] = true
	}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got != "" {
		t.Fatalf("placed on %q with no shard reachable, want a gap and no row", got)
	}
	w := exitplacement.Workload{Namespace: exitTestProject, Attachment: exitTestAttachment}
	if h.p.last[w] != exitplacement.StateGap {
		t.Fatalf("state = %q, want the gap reported", h.p.last[w])
	}
	if len(h.table.sids) != 0 {
		t.Fatalf("locators %v with no row, want none", h.table.sids)
	}
}

func TestExitPlacementDropsTheRowWhenNoShardIsUsable(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::/80")},
		Shards:      threeShards(),
	})
	for _, s := range threeShards() {
		h.down[s.Status.ShardSID] = true
	}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 0 {
		t.Fatalf("rows = %v, want none so the flows fall back to ordinary placement", h.table.desired)
	}
}

func TestExitPlacementIgnoresShardsThatAreNotReadyAndBlocksTooLong(t *testing.T) {
	shards := threeShards()
	shards[0].Status.Conditions = nil // not ready: no candidate at all
	h := newExitHarness(t, exitSnapshot{
		Synced: true,
		Rules:  []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{
			exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::1/112"), // longer than /96
		},
		Shards: shards,
	})
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 0 || len(h.table.sids) != 0 {
		t.Fatalf("rows %v locators %v, want none: no row needs a locator", h.table.desired, h.table.sids)
	}
}

func TestExitPlacementWaitsForTheInformersToSync(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{Synced: false})
	h.table.desired = map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow{{TableID: 1}: {}}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 1 {
		t.Fatal("an unsynced pass rewrote the table")
	}
}

func TestExitPlacementReturnsTheNextRecheck(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment(exitTestAttachment, exitTestNode, "fd00:aaaa::/80")},
		Shards:      shards,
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

func TestParseExitDrainLimit(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == config.EnvCNIEgressDedicatedDrain {
				return v
			}
			return ""
		}
	}
	for _, tc := range []struct {
		raw  string
		want time.Duration
		bad  bool
	}{
		{"", exitplacement.DefaultDrainLimit, false},
		{"90s", 90 * time.Second, false},
		{"0", 0, true},
		{"2h", 0, true},
		{"soon", 0, true},
	} {
		got, err := parseExitDrainLimit(env(tc.raw))
		if (err != nil) != tc.bad || (!tc.bad && got != tc.want) {
			t.Errorf("%q = %v, %v", tc.raw, got, err)
		}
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
// every rule, for the resources dedicated egress placement reads. It reads
// rules and attachments through informers and never writes either, nor the
// rules' status.
func TestCNIRoleGrantsExactlyWhatPlacementNeeds(t *testing.T) {
	verbs := galacticVerbs(t)
	listWatch := []string{verbList, "watch"}
	for res, want := range map[string][]string{
		"egressexitrules": listWatch,
		"vpcattachments":  listWatch,
		"egressshards":    {"get", verbList, "watch"},
	} {
		if got := verbs[res]; !slices.Equal(got, want) {
			t.Errorf("galactic-cni verbs on %s = %v, want exactly %v", res, got, want)
		}
	}
	for _, res := range []string{"egressexitrules/status", "vpcattachments/status", "egressshards/status"} {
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
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("a healthy placement logged a warning:\n%s", logs.String())
	}
	for _, s := range threeShards() {
		h.down[s.Status.ShardSID] = true
	}
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "state=gap") {
		t.Fatalf("the gap was not logged at warning:\n%s", out)
	}
	n := strings.Count(out, "state=gap")
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(logs.String(), "state=gap"); got != n {
		t.Fatalf("an unchanged gap was logged again: %d lines, was %d", got, n)
	}
}

// A shard with the dedicated egress gate off is no candidate, so the workload
// moves to the next ranked shard, but its address stays in the node's list of
// shard addresses. The datapath redirects a workload configured to an address
// only while it is listed, so dropping it would leave the workload on that
// shard's shared address.
func TestExitPlacementKeepsAGatedShardInTheAddressListAndMovesTheWorkload(t *testing.T) {
	shards := threeShards()
	h := newExitHarness(t, exitSnap(shards))
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := placedSID(t, h)

	idx := firstRanked(shards)
	shards[idx].Spec.DisableDedicatedEgress = true
	h.inputs.snap.Shards = shards
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := placedSID(t, h); got == "" || got == first {
		t.Fatalf("placed on %q with the gate off on %s, want the next ranked shard", got, first)
	}
	gated := netip.MustParseAddr(first)
	if !slices.Contains(h.table.sids, gated) || len(h.table.sids) != 3 {
		t.Fatalf("shard addresses = %v, want all three including the gated %s", h.table.sids, gated)
	}
}
