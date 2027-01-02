// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const exitRuleNamespace = "exit-rule-admission"

func exitRuleClient(t *testing.T) client.Client {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS for isolated API admission tests")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "crd", "galactic.datumapis.com_egressexitrules.yaml"))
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
	_ = networkv1alpha1.AddToScheme(scheme)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: exitRuleNamespace}}); err != nil {
		t.Fatal(err)
	}
	return c
}

func exitRule(name string) *networkv1alpha1.EgressExitRule {
	return &networkv1alpha1.EgressExitRule{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: exitRuleNamespace},
		Spec: networkv1alpha1.EgressExitRuleSpec{
			WorkloadRef:   networkv1alpha1.EgressExitWorkloadRef{Namespace: "project-a", VPCRef: "vpc-a", VPCAttachmentRef: "attachment-a"},
			TenantRef:     networkv1alpha1.EgressExitTenantRef{Name: "tenant-a"},
			IPv4Prefixes:  []networkv1alpha1.EgressExitIPv4CIDR{"203.0.113.0/24", "198.51.100.7/32"},
			IPv6Prefixes:  []networkv1alpha1.EgressExitIPv6CIDR{"2001:db8:1::/64", "2001:db8:2::1/128"},
			IPv6Bases:     []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1::/96"},
			ShardSelector: metav1.LabelSelector{MatchLabels: map[string]string{"galactic.datumapis.com/egress-pool": "default"}},
		},
	}
}

// TestEgressExitRuleCreateValidation covers what the CRD alone admits and
// refuses on create.
func TestEgressExitRuleCreateValidation(t *testing.T) {
	c := exitRuleClient(t)
	ctx := context.Background()
	type rule = *networkv1alpha1.EgressExitRule
	v4 := func(p string) []networkv1alpha1.EgressExitIPv4CIDR {
		return []networkv1alpha1.EgressExitIPv4CIDR{networkv1alpha1.EgressExitIPv4CIDR(p)}
	}
	v6 := func(p string) []networkv1alpha1.EgressExitIPv6CIDR {
		return []networkv1alpha1.EgressExitIPv6CIDR{networkv1alpha1.EgressExitIPv6CIDR(p)}
	}
	manyV4 := func(n int) []networkv1alpha1.EgressExitIPv4CIDR {
		out := make([]networkv1alpha1.EgressExitIPv4CIDR, n)
		for i := range out {
			out[i] = networkv1alpha1.EgressExitIPv4CIDR(fmt.Sprintf("10.%d.%d.1/32", i/256, i%256))
		}
		return out
	}
	manyV6 := func(n int) []networkv1alpha1.EgressExitIPv6CIDR {
		out := make([]networkv1alpha1.EgressExitIPv6CIDR, n)
		for i := range out {
			out[i] = networkv1alpha1.EgressExitIPv6CIDR(fmt.Sprintf("2001:db8:%x::1/128", i))
		}
		return out
	}
	for i, tt := range []struct {
		name    string
		mutate  func(rule)
		wantErr string
	}{
		{"BothFamilies", func(rule) {}, ""},
		{"HostV6WithContainingBase", func(r rule) {
			r.Spec.IPv6Prefixes = []networkv1alpha1.EgressExitIPv6CIDR{"2001:db8:2::1/128"}
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:2::/96"}
		}, ""},
		{"HostV4", func(r rule) {
			r.Spec.IPv4Prefixes = []networkv1alpha1.EgressExitIPv4CIDR{"192.0.2.9/32"}
		}, ""},
		{"IPv4Only", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = nil, nil }, ""},
		{"BaseInDisjointSubnet", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:9::/96"}
		}, "ipv6Bases entry must overlap"},
		{"SuspendedInsideV4", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"203.0.113.128/25", "198.51.100.7/32"}
		}, ""},
		{"SuspendedInsideV6", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"2001:db8:1:0:1::/80"}
		}, ""},
		{"V6PrefixInV4Position", func(r rule) {
			r.Spec.IPv4Prefixes = []networkv1alpha1.EgressExitIPv4CIDR{"2001:db8::/32"}
		}, "must be a masked IPv4 CIDR"},
		{"V4PrefixInV6Position", func(r rule) {
			r.Spec.IPv6Prefixes = []networkv1alpha1.EgressExitIPv6CIDR{"203.0.113.0/24"}
		}, "must be a masked IPv6 CIDR"},
		{"V4BaseInV6BasePosition", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"203.0.113.0/24"}
		}, "must be a masked IPv6 /96"},
		{"BaseNot96", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1::/64"}
		}, "must be a masked IPv6 /96"},
		{"BaseLongerThan96", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1::/112"}
		}, "must be a masked IPv6 /96"},
		{"BaseOverlapsNothing", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1::/96", "2001:db8:7::/96"}
		}, "ipv6Bases entry must overlap"},
		{"BaseWithoutIPv6Prefixes", func(r rule) { r.Spec.IPv6Prefixes = nil }, "ipv6Bases entry must overlap"},
		{"PrefixHostBits", func(r rule) {
			r.Spec.IPv4Prefixes = []networkv1alpha1.EgressExitIPv4CIDR{"203.0.113.1/24"}
		}, "must be a masked IPv4 CIDR"},
		{"SuspendedOutsideAllowList", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"192.0.2.0/24"}
		}, "suspendedPrefixes entry must lie inside"},
		{"SuspendedWiderThanEntry", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"203.0.0.0/16"}
		}, "suspendedPrefixes entry must lie inside"},
		{"SuspendedV6OutsideAllowList", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"2001:db8:5::/64"}
		}, "suspendedPrefixes entry must lie inside"},
		{"EmptyAllowList", func(r rule) {
			r.Spec.IPv4Prefixes, r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = nil, nil, nil
		}, "at least one of ipv4Prefixes and ipv6Prefixes"},
		{"EmptyShardSelector", func(r rule) { r.Spec.ShardSelector = metav1.LabelSelector{} }, "shardSelector must not be empty"},
		{"NoWorkloadAttachment", func(r rule) { r.Spec.WorkloadRef.VPCAttachmentRef = "" }, "vpcAttachmentRef"},
		{"NoWorkloadNamespace", func(r rule) { r.Spec.WorkloadRef.Namespace = "" }, "namespace"},
		{"NoBasesWithIPv6Prefixes", func(r rule) { r.Spec.IPv6Bases = nil }, "ipv6Bases must be set when ipv6Prefixes is set"},
		{"EmptyBasesWithIPv6Prefixes", func(r rule) { r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{} }, "ipv6Bases must be set when ipv6Prefixes is set"},
		{"TwoBasesBothInAllowList", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:2::/96", "2001:db8:1::/96"}
		}, ""},
		{"NoTenant", func(r rule) { r.Spec.TenantRef.Name = "" }, "tenantRef"},
		{"DuplicatePrefix", func(r rule) {
			r.Spec.IPv4Prefixes = []networkv1alpha1.EgressExitIPv4CIDR{"203.0.113.0/24", "203.0.113.0/24"}
		}, "Duplicate value"},
		{"FullIPv4List", func(r rule) {
			r.Spec.IPv4Prefixes = manyV4(networkv1alpha1.MaxEgressExitRulePrefixes)
		}, ""},
		{"FullIPv6ListWithBase", func(r rule) {
			r.Spec.IPv6Prefixes = manyV6(networkv1alpha1.MaxEgressExitRulePrefixes)
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:fff::/96"}
		}, ""},
		{"FullListsWithSuspended", func(r rule) {
			r.Spec.IPv4Prefixes = manyV4(networkv1alpha1.MaxEgressExitRulePrefixes)
			r.Spec.IPv6Prefixes = manyV6(networkv1alpha1.MaxEgressExitRulePrefixes)
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:fff::/96"}
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"10.0.0.1/32", "2001:db8:fff::1/128"}
		}, ""},
		{"IPv4ListOverBound", func(r rule) {
			r.Spec.IPv4Prefixes = manyV4(networkv1alpha1.MaxEgressExitRulePrefixes + 1)
		}, "must have at most 4096 items"},
		{"IPv6ListOverBound", func(r rule) {
			r.Spec.IPv6Prefixes = manyV6(networkv1alpha1.MaxEgressExitRulePrefixes + 1)
		}, "must have at most 4096 items"},
		{"BasesOverBound", func(r rule) {
			bases := make([]networkv1alpha1.EgressExitIPv6Base, networkv1alpha1.MaxEgressExitRuleBases+1)
			for i := range bases {
				bases[i] = networkv1alpha1.EgressExitIPv6Base(fmt.Sprintf("2001:db8:1:%x::/96", i))
			}
			r.Spec.IPv6Prefixes = []networkv1alpha1.EgressExitIPv6CIDR{"2001:db8:1::/48"}
			r.Spec.IPv6Bases = bases
		}, "must have at most 16 items"},
		{"SuspendedV6WithOnlyIPv4Prefixes", func(r rule) {
			r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = nil, nil
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"2001:db8:1::/80"}
		}, "suspendedPrefixes entry must lie inside"},
		{"SuspendedV4WithOnlyIPv6Prefixes", func(r rule) {
			r.Spec.IPv4Prefixes = nil
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"203.0.113.0/25"}
		}, "suspendedPrefixes entry must lie inside"},
		{"DuplicateBase", func(r rule) {
			r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1::/96", "2001:db8:1::/96"}
		}, "ipv6Bases entries must be unique"},
		{"DuplicateSuspended", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"203.0.113.0/25", "203.0.113.0/25"}
		}, "Duplicate value"},
		{"SuspendedHostBits", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"203.0.113.1/25"}
		}, "must be a masked CIDR"},
		{"SuspendedHostBitsV6", func(r rule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"2001:db8:1::1/80"}
		}, "must be a masked CIDR"},
		{"IPv4Default", func(r rule) { r.Spec.IPv4Prefixes = v4("0.0.0.0/0") }, "must not be 0.0.0.0/0"},
		{"IPv4Multicast", func(r rule) { r.Spec.IPv4Prefixes = v4("224.0.0.0/4") }, "must not overlap the IPv4 multicast"},
		{"IPv4MulticastHost", func(r rule) { r.Spec.IPv4Prefixes = v4("239.1.1.1/32") }, "must not overlap the IPv4 multicast"},
		{"IPv4CoversMulticast", func(r rule) { r.Spec.IPv4Prefixes = v4("192.0.0.0/2") }, "must not overlap the IPv4 multicast"},
		{"IPv4LinkLocal", func(r rule) { r.Spec.IPv4Prefixes = v4("169.254.0.0/16") }, "must not overlap the IPv4 link-local"},
		{"IPv4LinkLocalHost", func(r rule) { r.Spec.IPv4Prefixes = v4("169.254.7.7/32") }, "must not overlap the IPv4 link-local"},
		{"IPv4CoversLinkLocal", func(r rule) { r.Spec.IPv4Prefixes = v4("169.254.0.0/15") }, "must not overlap the IPv4 link-local"},
		{"IPv6Default", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("::/0"), nil }, "must not be ::/0"},
		{"IPv6Multicast", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("ff00::/8"), nil }, "must not overlap the IPv6 multicast"},
		{"IPv6MulticastHost", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("ff02::1/128"), nil }, "must not overlap the IPv6 multicast"},
		{"IPv6LinkLocal", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("fe80::/10"), nil }, "must not overlap the IPv6 link-local"},
		{"IPv6LinkLocalHost", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("fe80::1/128"), nil }, "must not overlap the IPv6 link-local"},
		{"IPv6Nat64", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("64:ff9b::/96"), nil }, "must not overlap the NAT64 prefix"},
		{"IPv6Nat64Host", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("64:ff9b::c000:201/128"), nil }, "must not overlap the NAT64 prefix"},
		{"IPv6CoversNat64", func(r rule) { r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("64:ff9b::/32"), nil }, "must not overlap the NAT64 prefix"},
		{"IPv6NearNat64Admitted", func(r rule) {
			r.Spec.IPv6Prefixes, r.Spec.IPv6Bases = v6("64:ff9c::/96"), []networkv1alpha1.EgressExitIPv6Base{"64:ff9c::/96"}
		}, ""},
		{"IPv4NearMulticastAdmitted", func(r rule) { r.Spec.IPv4Prefixes = v4("223.255.255.0/24") }, ""},
		{"SuspendedOverBound", func(r rule) {
			s := make([]networkv1alpha1.EgressExitSuspendedCIDR, networkv1alpha1.MaxEgressExitRuleSuspended+1)
			for i := range s {
				s[i] = networkv1alpha1.EgressExitSuspendedCIDR(fmt.Sprintf("203.0.113.%d/32", i))
			}
			r.Spec.SuspendedPrefixes = s
		}, "must have at most 32 items"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := exitRule(fmt.Sprintf("create-%d", i))
			tt.mutate(r)
			err := c.Create(ctx, r)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("create refused: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("create admitted, want error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestEgressExitRuleUpdateValidation covers the immutable workload reference,
// the mutable rest of the spec, and the status shape.
func TestEgressExitRuleUpdateValidation(t *testing.T) {
	c := exitRuleClient(t)
	ctx := context.Background()
	r := exitRule("update")
	if err := c.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		mutate  func(*networkv1alpha1.EgressExitRule)
		wantErr string
	}{
		{"WorkloadVPCChange", func(r *networkv1alpha1.EgressExitRule) { r.Spec.WorkloadRef.VPCRef = "vpc-b" }, "workloadRef is immutable"},
		{"WorkloadNamespaceChange", func(r *networkv1alpha1.EgressExitRule) { r.Spec.WorkloadRef.Namespace = "project-b" }, "workloadRef is immutable"},
		{"WorkloadAttachmentChange", func(r *networkv1alpha1.EgressExitRule) {
			r.Spec.WorkloadRef.VPCAttachmentRef = "attachment-b"
		}, "workloadRef is immutable"},
		{"SuspendPrefix", func(r *networkv1alpha1.EgressExitRule) {
			r.Spec.SuspendedPrefixes = []networkv1alpha1.EgressExitSuspendedCIDR{"198.51.100.7/32"}
		}, ""},
		{"RemoveAllowedPrefixUnderSuspension", func(r *networkv1alpha1.EgressExitRule) {
			r.Spec.IPv4Prefixes = []networkv1alpha1.EgressExitIPv4CIDR{"203.0.113.0/24"}
		}, "suspendedPrefixes entry must lie inside"},
		{"TenantChange", func(r *networkv1alpha1.EgressExitRule) { r.Spec.TenantRef.Name = "tenant-b" }, "tenantRef is immutable"},
		{"ChangePrefixes", func(r *networkv1alpha1.EgressExitRule) {
			r.Spec.IPv4Prefixes = []networkv1alpha1.EgressExitIPv4CIDR{"203.0.113.0/24", "198.51.100.0/24"}
		}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cur := &networkv1alpha1.EgressExitRule{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(r), cur); err != nil {
				t.Fatal(err)
			}
			tt.mutate(cur)
			err := c.Update(ctx, cur)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("update refused: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("update admitted, want error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}

	t.Run("StatusShape", func(t *testing.T) {
		cur := &networkv1alpha1.EgressExitRule{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(r), cur); err != nil {
			t.Fatal(err)
		}
		now := metav1.Now()
		cur.Status = networkv1alpha1.EgressExitRuleStatus{
			ObservedGeneration: cur.Generation,
			Resolved:           &networkv1alpha1.EgressExitRuleResolved{VPC: "vpc-a", Block: "fd00:1::/64"},
			Shards: []networkv1alpha1.EgressExitRuleShardStatus{
				{Name: "shard-a", Applied: true, ObservedGeneration: cur.Generation, IPv4Entries: 2, IPv6Entries: 2, SuspendedEntries: 1},
				{Name: "shard-b"},
			},
		}
		for _, ct := range []string{
			networkv1alpha1.EgressExitRuleConditionApplied,
			networkv1alpha1.EgressExitRuleConditionConflicting,
			networkv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			networkv1alpha1.EgressExitRuleConditionPlacementPinned,
			networkv1alpha1.EgressExitRuleConditionWorkloadResolved,
			networkv1alpha1.EgressExitRuleConditionAttachmentInVPC,
		} {
			cur.Status.Conditions = append(cur.Status.Conditions, metav1.Condition{
				Type: ct, Status: metav1.ConditionTrue, Reason: "Test", LastTransitionTime: now,
			})
		}
		if err := c.Status().Update(ctx, cur); err != nil {
			t.Fatalf("status update refused: %v", err)
		}
		got := &networkv1alpha1.EgressExitRule{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(r), got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Resolved == nil || got.Status.Resolved.Block != "fd00:1::/64" ||
			len(got.Status.Shards) != 2 || got.Status.Shards[0].IPv4Entries != 2 || len(got.Status.Conditions) != 6 {
			t.Fatalf("status did not round trip: %+v", got.Status)
		}
	})
}

// TestEgressExitRuleBaseOrder checks that the IPv6 bases keep the order they
// were written in, on create and on update, because the first base whose exit
// address is allowed is the one used.
func TestEgressExitRuleBaseOrder(t *testing.T) {
	c := exitRuleClient(t)
	ctx := context.Background()
	order := func(r *networkv1alpha1.EgressExitRule) string {
		out := make([]string, len(r.Spec.IPv6Bases))
		for i, b := range r.Spec.IPv6Bases {
			out[i] = string(b)
		}
		return strings.Join(out, ",")
	}
	r := exitRule("order")
	r.Spec.IPv6Prefixes = []networkv1alpha1.EgressExitIPv6CIDR{"2001:db8:1::/48"}
	r.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1:3::/96", "2001:db8:1:1::/96", "2001:db8:1:2::/96"}
	if err := c.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	got := &networkv1alpha1.EgressExitRule{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(r), got); err != nil {
		t.Fatal(err)
	}
	if want := "2001:db8:1:3::/96,2001:db8:1:1::/96,2001:db8:1:2::/96"; order(got) != want {
		t.Fatalf("bases after create = %s, want %s", order(got), want)
	}
	got.Spec.IPv6Bases = []networkv1alpha1.EgressExitIPv6Base{"2001:db8:1:2::/96", "2001:db8:1:3::/96", "2001:db8:1:1::/96"}
	if err := c.Update(ctx, got); err != nil {
		t.Fatalf("reordering the bases was refused: %v", err)
	}
	again := &networkv1alpha1.EgressExitRule{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(r), again); err != nil {
		t.Fatal(err)
	}
	if want := "2001:db8:1:2::/96,2001:db8:1:3::/96,2001:db8:1:1::/96"; order(again) != want {
		t.Fatalf("bases after update = %s, want %s", order(again), want)
	}
}
