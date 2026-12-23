// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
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

const exitTestNode = "node-1"

func exitShard(name, sid string) bgpv1alpha1.EgressShard {
	s := bgpv1alpha1.EgressShard{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}}
	s.Status.ShardSID = sid
	for _, t := range []string{bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady} {
		s.Status.Conditions = append(s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue})
	}
	return s
}

// exitRule is the rule for the test workload, attachment nic-1.
func exitRule() bgpv1alpha1.EgressExitRule {
	const att = "nic-1"
	r := bgpv1alpha1.EgressExitRule{ObjectMeta: metav1.ObjectMeta{Name: "rule-" + att, Namespace: "ops"}}
	r.Spec.WorkloadRef = bgpv1alpha1.EgressExitWorkloadRef{Namespace: "proj", VPCRef: "vpc-a", VPCAttachmentRef: att}
	return r
}

func exitAttachment(name, node, subnet string) cloudv1alpha1.VPCAttachment {
	a := cloudv1alpha1.VPCAttachment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "proj"}}
	a.Spec.VPC.Name = "vpc-a"
	a.Status.Node, a.Status.PodSubnet, a.Status.VRFInterface = node, subnet, "G000000010V"
	return a
}

type exitHarness struct {
	p      *exitPlacement
	inputs *fakeExitInputs
	table  *fakeExitTable
	down   map[string]bool
}

func newExitHarness(t *testing.T, snap exitSnapshot) *exitHarness {
	t.Helper()
	h := &exitHarness{inputs: &fakeExitInputs{snap: snap}, table: &fakeExitTable{}, down: map[string]bool{}}
	p, err := newExitPlacement(exitTestNode, t.TempDir(), h.inputs, exitplacement.DefaultDrainLimit, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.open = func() (exitTable, func(), error) { return h.table, func() {}, nil }
	p.vrfTable = func(string) (uint32, error) { return 7, nil }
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
			exitAttachment("nic-1", exitTestNode, "fd00:aaaa:1:2:3::/80"),
			exitAttachment("nic-2", exitTestNode, "fd00:aaaa:1:2:4::/80"), // no rule
			exitAttachment("nic-1", "other-node", "fd00:bbbb::/80"),       // same name elsewhere is another object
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
	h.inputs.snap.Attachments[0] = exitAttachment("nic-1", exitTestNode, "fd00:aaaa:9:9:9::/80")
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	newKey := egressroutemap.DedicatedKey{TableID: 7, Block: netip.MustParsePrefix("fd00:aaaa:9:9:9::/80")}
	if got := h.table.desired[newKey]; got != row || len(h.table.desired) != 1 {
		t.Fatalf("after replacement rows = %v, want %v under the new block only", h.table.desired, row)
	}
}

func TestExitPlacementMovesToStandbyWhenTheActiveShardIsUnreachable(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment("nic-1", exitTestNode, "fd00:aaaa::/80")},
		Shards:      threeShards(),
	})
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	var first egressroutemap.DedicatedRow
	for _, r := range h.table.desired {
		first = r
	}
	h.down[net.IP(first.SID.AsSlice()).String()] = true
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.table.desired {
		if r.SID == first.SID {
			t.Fatalf("still on the unreachable shard %s", first.SID)
		}
	}
	if len(h.table.desired) != 1 {
		t.Fatalf("rows = %v", h.table.desired)
	}
}

func TestExitPlacementDropsTheRowWhenNoShardIsUsable(t *testing.T) {
	h := newExitHarness(t, exitSnapshot{
		Synced:      true,
		Rules:       []bgpv1alpha1.EgressExitRule{exitRule()},
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment("nic-1", exitTestNode, "fd00:aaaa::/80")},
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
			exitAttachment("nic-1", exitTestNode, "fd00:aaaa::1/112"), // longer than /96
		},
		Shards: shards,
	})
	if _, err := h.p.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.table.desired) != 0 || len(h.table.sids) != 2 {
		t.Fatalf("rows %v locators %v", h.table.desired, h.table.sids)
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
		Attachments: []cloudv1alpha1.VPCAttachment{exitAttachment("nic-1", exitTestNode, "fd00:aaaa::/80")},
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

// TestCNIRoleGrantsOnlyListAndWatchOnExitRules keeps the node's access to
// rules to what an informer needs.
func TestCNIRoleGrantsOnlyListAndWatchOnExitRules(t *testing.T) {
	raw, err := os.ReadFile("../../config/galactic-cni/rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, doc := range splitYAMLDocs(string(raw)) {
		var role struct {
			Kind  string `json:"kind"`
			Rules []struct {
				Resources []string `json:"resources"`
				Verbs     []string `json:"verbs"`
			} `json:"rules"`
		}
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil || role.Kind != "ClusterRole" {
			continue
		}
		for _, r := range role.Rules {
			if slices.Contains(r.Resources, "egressexitrules") {
				found = true
				if want := []string{"list", "watch"}; !slices.Equal(r.Verbs, want) || len(r.Resources) != 1 {
					t.Errorf("egressexitrules rule = %v %v, want only %v", r.Resources, r.Verbs, want)
				}
			}
			if slices.Contains(r.Resources, "vpcattachments") && slices.Contains(r.Verbs, "create") {
				t.Errorf("vpcattachments must stay read-only: %v", r.Verbs)
			}
		}
	}
	if !found {
		t.Fatal("galactic-cni has no rule for egressexitrules")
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
