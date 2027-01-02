// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/exitplacement"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

var (
	siteANAT64 = netip.MustParsePrefix("2001:db8:a:4000::/96")
	siteBNAT64 = netip.MustParsePrefix("2001:db8:b:4000::/96")
)

// classesOf builds the translation classes a node routes from the environment,
// as galactic-cni init and run do: init resolves the node's list into the
// conflist, run parses it into the egress group.
func classesOf(t *testing.T, node string) []egressroutemap.TranslationClass {
	t.Helper()
	raw, err := resolveNAT64Prefix(node)
	if err != nil {
		t.Fatal(err)
	}
	prefixes, err := egressNAT64Prefixes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return newEgressGroup(config.EgressGroupConfig{Mode: config.EgressModeOrdered}, nil, prefixes, t.TempDir()).classes
}

func nat64Classes(prefixes ...netip.Prefix) []egressroutemap.TranslationClass {
	out := make([]egressroutemap.TranslationClass, 1, 1+len(prefixes))
	out[0] = egressroutemap.NAT66Class
	for _, p := range prefixes {
		out = append(out, egressroutemap.NAT64Class(p))
	}
	return out
}

// A node with a per-node entry builds its classes from it, and a node without
// one keeps the cell-wide list.
func TestNodeBuildsItsNAT64ClassesFromItsOwnList(t *testing.T) {
	t.Setenv(config.EnvCNINAT64Prefix, siteANAT64.String())
	t.Setenv(config.EnvCNINAT64PrefixByNode, "site-b-node="+siteBNAT64.String())

	for _, tc := range []struct {
		node string
		want []egressroutemap.TranslationClass
	}{
		{"site-a-node", nat64Classes(siteANAT64)},
		{"site-b-node", nat64Classes(siteBNAT64)},
	} {
		got := classesOf(t, tc.node)
		if len(got) != len(tc.want) {
			t.Fatalf("%s classes = %v, want %v", tc.node, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s class %d = %v, want %v", tc.node, i, got[i], tc.want[i])
			}
		}
	}
}

func siteBShards() []bgpv1alpha1.EgressShard {
	shards := nat64Shards()
	shards[0].Status.NAT64Prefix = siteBNAT64.String()
	return shards
}

// A site B node whose list names its own shard's prefix serves every class and
// pins the workload; with the cell value it routes the site A class, the shard
// is refused and the placement is a gap.
func TestPerNodeNAT64ListLetsDedicatedEgressPinOnADifferentSite(t *testing.T) {
	servesLocal := func(classes []egressroutemap.TranslationClass) bool {
		shards := siteBShards()
		return servesEveryClass(&shards[0], classes)
	}
	if !servesLocal(nat64Classes(siteBNAT64)) {
		t.Fatal("servesEveryClass = false for a node whose list matches its shard's prefix")
	}
	if servesLocal(nat64Classes(siteANAT64)) {
		t.Fatal("servesEveryClass = true for a node routing the other site's prefix")
	}

	t.Setenv(config.EnvCNINAT64Prefix, siteANAT64.String())
	t.Setenv(config.EnvCNINAT64PrefixByNode, "site-b-node="+siteBNAT64.String())
	for _, tc := range []struct {
		name  string
		node  string
		state exitplacement.State
	}{
		{"own list", "site-b-node", exitplacement.StatePinned},
		{"cell value", "site-c-node", exitplacement.StateGap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newExitHarnessFor(t, exitSnap(siteBShards()), config.EgressModeOrdered, classesOf(t, tc.node)...)
			sweepOnce(t, h)
			if got := workloadState(h); got != tc.state {
				t.Fatalf("state = %q, want %q", got, tc.state)
			}
		})
	}
}

// writingExitInputs records the conditions placement writes to the node's shard.
type writingExitInputs struct {
	fakeExitInputs
	written []metav1.Condition
}

func (w *writingExitInputs) SetShardCondition(_ context.Context, _ *bgpv1alpha1.EgressShard, c metav1.Condition) error {
	w.written = append(w.written, c)
	return nil
}

// The node records on its own shard whether it translates every class the node
// routes, and writes again only when that changes.
func TestPlacementRecordsTheNodeClassGapOnItsShard(t *testing.T) {
	run := func(t *testing.T, classes []egressroutemap.TranslationClass, shards []bgpv1alpha1.EgressShard,
	) *writingExitInputs {
		h := newExitHarnessFor(t, exitSnap(shards), config.EgressModeOrdered, classes...)
		w := &writingExitInputs{fakeExitInputs: fakeExitInputs{snap: exitSnap(shards)}}
		h.p.inputs = w
		sweepOnce(t, h)
		return w
	}

	t.Run("gap", func(t *testing.T) {
		w := run(t, nat64Classes(siteANAT64), siteBShards())
		if len(w.written) != 1 {
			t.Fatalf("wrote %d conditions, want 1: %v", len(w.written), w.written)
		}
		c := w.written[0]
		if c.Type != bgpv1alpha1.ConditionTypeNodeClassesServed || c.Status != metav1.ConditionFalse ||
			c.Reason != bgpv1alpha1.NodeClassesServedReasonClassNotServed || !strings.Contains(c.Message, siteANAT64.String()) {
			t.Fatalf("condition = %+v, want False ClassNotServed naming %s", c, siteANAT64)
		}
	})

	t.Run("served", func(t *testing.T) {
		w := run(t, nat64Classes(siteBNAT64), siteBShards())
		if len(w.written) != 1 || w.written[0].Status != metav1.ConditionTrue ||
			w.written[0].Reason != bgpv1alpha1.NodeClassesServedReasonServed {
			t.Fatalf("written = %+v, want one True Served", w.written)
		}
	})

	t.Run("unchanged condition is not written again", func(t *testing.T) {
		shards := siteBShards()
		meta.SetStatusCondition(&shards[0].Status.Conditions, metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeNodeClassesServed, Status: metav1.ConditionTrue,
			Reason:  bgpv1alpha1.NodeClassesServedReasonServed,
			Message: "the shard translates every class its node routes",
		})
		if w := run(t, nat64Classes(siteBNAT64), shards); len(w.written) != 0 {
			t.Fatalf("wrote %v, want nothing", w.written)
		}
	})

	// A gap recorded while placement applied is withdrawn once the node no
	// longer places anything, so a rule does not keep reading PlacementGap.
	t.Run("recorded gap is withdrawn where placement does not apply", func(t *testing.T) {
		shards := siteBShards()
		meta.SetStatusCondition(&shards[0].Status.Conditions, metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeNodeClassesServed, Status: metav1.ConditionFalse,
			Reason: bgpv1alpha1.NodeClassesServedReasonClassNotServed, Message: "gap",
		})
		h := newExitHarnessFor(t, exitSnap(shards), config.EgressModeHashed, nat64Classes(siteANAT64)...)
		w := &writingExitInputs{fakeExitInputs: fakeExitInputs{snap: exitSnap(shards)}}
		h.p.inputs = w
		sweepOnce(t, h)
		if len(w.written) != 1 || w.written[0].Status != metav1.ConditionUnknown ||
			w.written[0].Reason != bgpv1alpha1.NodeClassesServedReasonNotApplicable {
			t.Fatalf("written = %+v, want one Unknown NotApplicable", w.written)
		}
	})

	t.Run("nothing to withdraw where no gap was recorded", func(t *testing.T) {
		shards := siteBShards()
		h := newExitHarnessFor(t, exitSnap(shards), config.EgressModeHashed, nat64Classes(siteANAT64)...)
		w := &writingExitInputs{fakeExitInputs: fakeExitInputs{snap: exitSnap(shards)}}
		h.p.inputs = w
		sweepOnce(t, h)
		if len(w.written) != 0 {
			t.Fatalf("wrote %v, want nothing", w.written)
		}
	})

	t.Run("shard without a published identity is not reported", func(t *testing.T) {
		shards := siteBShards()
		shards[0].Status.ShardSID = ""
		if w := run(t, nat64Classes(siteANAT64), shards); len(w.written) != 0 {
			t.Fatalf("wrote %v, want nothing before the shard publishes its SID", w.written)
		}
	})
}
