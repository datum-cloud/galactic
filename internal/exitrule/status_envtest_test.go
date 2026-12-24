// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	envtestNS = "exit-status"
	nameX     = "shard-x"
	nameY     = "shard-y"
)

// realAPI starts an API server with the EgressExitRule CRD installed. The fake
// client cannot tell whether server-side apply of this status really removes a
// shard's fields, so this test asks a real server.
func realAPI(t *testing.T) client.Client {
	c, _ := realAPIConfig(t)
	return c
}

// realAPIConfig is realAPI that also returns the server's client configuration.
func realAPIConfig(t *testing.T) (client.Client, *rest.Config) {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS to run the status tests against a real API server")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "galactic.datumapis.com_egressexitrules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := yaml.Unmarshal(data, crd); err != nil {
		t.Fatal(err)
	}
	environment := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{crd}}
	cfg, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Errorf("stop API: %v", err)
		}
	})
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = bgpv1alpha1.AddToScheme(scheme)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: envtestNS}}
	if err := c.Create(context.Background(), ns); err != nil {
		t.Fatal(err)
	}
	return c, cfg
}

func realRule() *bgpv1alpha1.EgressExitRule {
	return &bgpv1alpha1.EgressExitRule{
		ObjectMeta: metav1.ObjectMeta{Name: "r1", Namespace: envtestNS},
		Spec: bgpv1alpha1.EgressExitRuleSpec{
			WorkloadRef:   bgpv1alpha1.EgressExitWorkloadRef{Namespace: "project-a", VPCRef: "vpc-a", VPCAttachmentRef: "att-a"},
			TenantRef:     bgpv1alpha1.EgressExitTenantRef{Name: "tenant-a"},
			IPv4Prefixes:  []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix},
			ShardSelector: metav1.LabelSelector{MatchLabels: map[string]string{poolLabel: "a"}},
		},
	}
}

func resolvedOutcome() outcome {
	return outcome{
		selected: true, applied: true, reason: ReasonApplied, generation: 1, v4: 1,
		resolved: &bgpv1alpha1.EgressExitRuleResolved{VPC: "vpc-id", Block: block1},
		conds: []metav1.Condition{
			cond(bgpv1alpha1.EgressExitRuleConditionWorkloadResolved, metav1.ConditionTrue, "Resolved", "found"),
			cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced, metav1.ConditionTrue, "Enforced", "checked"),
			cond(bgpv1alpha1.EgressExitRuleConditionConflicting, metav1.ConditionFalse, "NoConflict", "none"),
		},
	}
}

func TestStatusServerSideApplyAcrossShards(t *testing.T) {
	c := realAPI(t)
	ctx := context.Background()
	rule := realRule()
	if err := c.Create(ctx, rule); err != nil {
		t.Fatal(err)
	}
	newCtl := func() *Controller { return New(Options{Client: c}) }
	ctl := newCtl()
	shardX, shardY := shardFor(nameX, "a"), shardFor(nameY, "a")
	live := map[string]bool{nameX: true, nameY: true}
	both := []string{nameX, nameY}
	get := func() *bgpv1alpha1.EgressExitRule {
		t.Helper()
		var r bgpv1alpha1.EgressExitRule
		if err := c.Get(ctx, client.ObjectKeyFromObject(rule), &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	write := func(sh Shard, selected []string, out outcome) {
		t.Helper()
		if err := ctl.writeStatus(ctx, get(), sh, live, selected, out); err != nil {
			t.Fatalf("writeStatus(%s): %v", sh.Name, err)
		}
	}
	names := func(r *bgpv1alpha1.EgressExitRule) []string {
		n := make([]string, 0, len(r.Status.Shards))
		for _, s := range r.Status.Shards {
			n = append(n, s.Name)
		}
		return n
	}
	appliedStatus := func(r *bgpv1alpha1.EgressExitRule) metav1.ConditionStatus {
		cd := meta.FindStatusCondition(r.Status.Conditions, bgpv1alpha1.EgressExitRuleConditionApplied)
		if cd == nil {
			return "absent"
		}
		return cd.Status
	}

	// Two shards select the rule. Applied waits for the second to report.
	write(shardX, both, resolvedOutcome())
	if r := get(); !slices.Equal(names(r), []string{nameX}) || appliedStatus(r) != metav1.ConditionFalse {
		t.Fatalf("after shard-x: shards=%v applied=%s", names(r), appliedStatus(r))
	}
	write(shardY, both, resolvedOutcome())
	r := get()
	if !slices.Equal(names(r), []string{nameX, nameY}) || appliedStatus(r) != metav1.ConditionTrue {
		t.Fatalf("after both: shards=%v applied=%s", names(r), appliedStatus(r))
	}
	if r.Status.Resolved == nil || len(r.Status.Conditions) < 5 {
		t.Fatalf("resolved=%v conditions=%v", r.Status.Resolved, r.Status.Conditions)
	}

	// The field managers are per shard.
	managers := map[string]bool{}
	for _, mf := range r.ManagedFields {
		managers[mf.Manager] = true
	}
	for _, sh := range both {
		if !managers[fieldManager(sh)] {
			t.Errorf("no managed fields for %s in %v", fieldManager(sh), managers)
		}
	}

	// A write that changes nothing is skipped, so identical writes never move the
	// resource version and two shards cannot wake each other.
	rv := get().ResourceVersion
	write(shardX, both, resolvedOutcome())
	write(shardY, both, resolvedOutcome())
	if got := get().ResourceVersion; got != rv {
		t.Errorf("identical writes moved the resource version %s -> %s", rv, got)
	}

	// A failed pass that resolved nothing keeps the workload and the conditions
	// the shard owns.
	write(shardX, both, outcome{selected: true, reason: ReasonWriteFailed, message: "transient", generation: 1, v4: 1})
	r = get()
	if r.Status.Resolved == nil {
		t.Error("a failed pass removed status.resolved")
	}
	for _, typ := range []string{
		bgpv1alpha1.EgressExitRuleConditionWorkloadResolved, bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
		bgpv1alpha1.EgressExitRuleConditionConflicting,
	} {
		if meta.FindStatusCondition(r.Status.Conditions, typ) == nil {
			t.Errorf("a failed pass removed condition %s", typ)
		}
	}

	// shard-y stops selecting the rule: only its entry goes. The derived
	// conditions stay, since shard-x still sends them.
	write(shardX, []string{nameX}, resolvedOutcome())
	write(shardY, []string{nameX}, outcome{})
	r = get()
	if !slices.Equal(names(r), []string{nameX}) {
		t.Fatalf("after shard-y left: shards=%v", names(r))
	}
	if appliedStatus(r) != metav1.ConditionTrue || r.Status.Resolved == nil {
		t.Errorf("shard-y leaving removed what shard-x owns: applied=%s resolved=%v", appliedStatus(r), r.Status.Resolved)
	}
	// A shard that never wrote has nothing to release and does not write.
	rv = get().ResourceVersion
	write(shardY, []string{nameX}, outcome{})
	if got := get().ResourceVersion; got != rv {
		t.Errorf("a deselected shard with no entry wrote: %s -> %s", rv, got)
	}

	// The last shard leaves: its entry and every condition it owned go.
	write(shardX, nil, outcome{})
	r = get()
	if len(r.Status.Shards) != 0 || len(r.Status.Conditions) != 0 || r.Status.Resolved != nil {
		t.Errorf("after the last shard left: shards=%v conditions=%v resolved=%v",
			r.Status.Shards, r.Status.Conditions, r.Status.Resolved)
	}

	// A rule deleted since the read is not an error.
	stale := get()
	if err := c.Delete(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if err := ctl.writeStatus(ctx, stale, shardX, live, both, resolvedOutcome()); err != nil {
		t.Errorf("writeStatus of a deleted rule: %v", err)
	}
}

// Three different changes of one rule reach a real API server as three events,
// each naming its own prefixes. With the action the same for all, client-go
// folds them into one series that keeps the first note.
func TestEventsOfDifferentChangesStaySeparateOnARealAPI(t *testing.T) {
	c, cfg := realAPIConfig(t)
	ctx := context.Background()
	rule := realRule()
	if err := c.Create(ctx, rule); err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	_ = bgpv1alpha1.AddToScheme(scheme)
	broadcaster := events.NewBroadcaster(&events.EventSinkImpl{Interface: cs.EventsV1()})
	if err := broadcaster.StartRecordingToSinkWithContext(ctx); err != nil {
		t.Fatal(err)
	}
	ctl := New(Options{Client: c, Recorder: broadcaster.NewRecorder(scheme, "galactic-nat-test")})
	for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		ctl.event(rule, EventAddressApplied, []netip.Prefix{netip.MustParsePrefix(p)})
	}
	t.Cleanup(broadcaster.Shutdown)

	// The broadcaster delivers in the background, so wait for the events.
	var notes []string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		list, err := cs.EventsV1().Events(envtestNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		notes = nil
		for _, ev := range list.Items {
			if ev.Reason == EventAddressApplied {
				notes = append(notes, ev.Note)
			}
		}
		if len(notes) >= 3 {
			break
		}
	}
	if len(notes) != 3 {
		t.Fatalf("the API server holds %d applied events, want 3: %q", len(notes), notes)
	}
	for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		if !slices.ContainsFunc(notes, func(n string) bool { return strings.HasSuffix(n, "prefixes="+p) }) {
			t.Errorf("no event names %s: %q", p, notes)
		}
	}
}
