// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/rbaccheck"
)

const (
	cniPolicyPath = "../../config/galactic-cni/status-policy.yaml"
	cniRBACPath   = "../../config/galactic-cni/rbac.yaml"
	cniNode       = "node-a"
	cniOtherNode  = "node-b"
)

// TestCNIStatusPolicyListsEveryShardStatusField fails when EgressShardStatus
// gains a field the galactic-cni status policy does not compare, which would
// leave that field writable by any node.
func TestCNIStatusPolicyListsEveryShardStatusField(t *testing.T) {
	raw, err := os.ReadFile(cniPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	policy := string(raw)
	typ := reflect.TypeOf(bgpv1alpha1.EgressShardStatus{})
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "conditions" {
			continue
		}
		if !strings.Contains(policy, "object.?status."+name+".orValue(") {
			t.Errorf("status field %q is not compared by %s", name, cniPolicyPath)
		}
	}
}

// TestCNIStatusPolicy runs the shipped RBAC and policy on a real API server and
// holds galactic-cni to its own shard's NodeClassesServed condition, written the
// way the placement writes it.
func TestCNIStatusPolicy(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS for the status policy envtest")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "galactic.datumapis.com_egressshards.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := yaml.Unmarshal(data, crd); err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{crd}}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop API: %v", err)
		}
	})
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = bgpv1alpha1.AddToScheme(scheme)
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	shard := &bgpv1alpha1.EgressShard{ObjectMeta: metav1.ObjectMeta{Name: "shard-a", Namespace: "default"}}
	shard.Spec.TargetRef = bgpv1alpha1.TargetRef{Kind: "Node", Name: cniNode}
	if err := admin.Create(ctx, shard); err != nil {
		t.Fatal(err)
	}
	shard.Status.ShardSID = "2001:db8:ff01::1"
	shard.Status.ShardAddressIPv6 = "2001:db8:ffff::1"
	meta.SetStatusCondition(&shard.Status.Conditions, metav1.Condition{
		Type: bgpv1alpha1.ConditionTypeReady, Status: metav1.ConditionTrue, Reason: "Ready",
	})
	if err := admin.Status().Update(ctx, shard); err != nil {
		t.Fatal(err)
	}

	rbac, err := os.ReadFile(cniRBACPath)
	if err != nil {
		t.Fatal(err)
	}
	rbaccheck.ApplyYAML(t, admin, rbac, "ClusterRole", "ClusterRoleBinding")
	policy, err := os.ReadFile(cniPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	rbaccheck.ApplyYAML(t, admin, policy)

	cniAs := func(node string) client.Client {
		t.Helper()
		as := rest.CopyConfig(cfg)
		user, groups := rbaccheck.ServiceAccount("galactic-system", "galactic-cni")
		as.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: groups}
		if node != "" {
			as.Impersonate.Extra = map[string][]string{"authentication.kubernetes.io/node-name": {node}}
		}
		c, err := client.New(as, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cond := func(status metav1.ConditionStatus, reason string) metav1.Condition {
		return metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeNodeClassesServed, Status: status, Reason: reason, Message: "test",
		}
	}
	write := func(c client.Client, cd metav1.Condition) error {
		cur := &bgpv1alpha1.EgressShard{}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(shard), cur); err != nil {
			t.Fatal(err)
		}
		return (&cacheExitInputs{writer: c}).SetShardCondition(ctx, cur, cd)
	}
	patch := func(c client.Client, body string) error {
		return c.Status().Patch(ctx, shard.DeepCopy(), client.RawPatch(types.MergePatchType, []byte(body)))
	}

	// The policy takes a moment to start denying; wait until it does.
	deadline := time.Now().Add(30 * time.Second)
	for write(cniAs(cniOtherNode), cond(metav1.ConditionFalse, "ClassNotServed")) == nil {
		if time.Now().After(deadline) {
			t.Fatal("the policy never refused a write from another node")
		}
		time.Sleep(200 * time.Millisecond)
	}

	gap := cond(metav1.ConditionFalse, bgpv1alpha1.NodeClassesServedReasonClassNotServed)
	if err := write(cniAs(cniNode), gap); err != nil {
		t.Fatalf("galactic-cni on the shard's own node was refused: %v", err)
	}
	got := &bgpv1alpha1.EgressShard{}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(shard), got); err != nil {
		t.Fatal(err)
	}
	cd := meta.FindStatusCondition(got.Status.Conditions, bgpv1alpha1.ConditionTypeNodeClassesServed)
	if cd == nil || cd.Status != metav1.ConditionFalse {
		t.Fatalf("NodeClassesServed = %+v, want False", cd)
	}
	withdrawn := cond(metav1.ConditionUnknown, bgpv1alpha1.NodeClassesServedReasonNotApplicable)
	if err := write(cniAs(cniNode), withdrawn); err != nil {
		t.Fatalf("withdrawing the condition was refused: %v", err)
	}

	for _, tc := range []struct {
		name string
		do   func() error
	}{
		{"another node's shard", func() error {
			return write(cniAs(cniOtherNode), cond(metav1.ConditionTrue, bgpv1alpha1.NodeClassesServedReasonServed))
		}},
		{"a token with no node", func() error {
			return write(cniAs(""), cond(metav1.ConditionTrue, bgpv1alpha1.NodeClassesServedReasonServed))
		}},
		{"the shard SID", func() error {
			return patch(cniAs(cniNode), `{"status":{"shardSID":"2001:db8:ff01::2"}}`)
		}},
		{"an address", func() error {
			return patch(cniAs(cniNode), `{"status":{"shardAddressIPv4":"192.0.2.9"}}`)
		}},
		{"a timestamp", func() error {
			return patch(cniAs(cniNode), `{"status":{"activeSince":"2026-01-01T00:00:00Z"}}`)
		}},
		{"the NAT64 prefix", func() error {
			return patch(cniAs(cniNode), `{"status":{"nat64Prefix":"2001:db8:9::/96"}}`)
		}},
		{"another condition", func() error {
			return patch(cniAs(cniNode), `{"status":{"conditions":[`+
				`{"type":"Ready","status":"False","reason":"Test","lastTransitionTime":"2026-01-01T00:00:00Z"}]}}`)
		}},
		{"dropping another condition", func() error {
			return patch(cniAs(cniNode), `{"status":{"conditions":[`+
				`{"type":"NodeClassesServed","status":"True","reason":"Served","message":"x",`+
				`"lastTransitionTime":"2026-01-01T00:00:00Z"}]}}`)
		}},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			if err := tc.do(); err == nil {
				t.Fatal("the write was allowed")
			}
		})
	}
}
