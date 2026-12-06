// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"fmt"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	externalTailnetPrefix = "2001:db8:120:10::/64"
	errAdvertisedForm     = "masked IPv6 CIDR in canonical form"
	errAdvertisedOverlap  = "must not overlap the tailnet prefix"
	errAddressModeRouted  = "addressMode must be Routed"
	errControlURL         = "controlURL must be https://controlplane.tailscale.com"
	errVPCRefImmutable    = "vpcRef is immutable"
	fieldTags             = "spec.tags"
	fieldPrefixes         = "spec.advertisedPrefixes"
)

func externalTailnet(name string) *galacticv1alpha1.ExternalTailnet {
	return &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: "vpc", UID: "00000000-0000-0000-0000-000000000001"},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: "tailnet-key", Key: "authkey"},
			Tags:               []string{"tag:datum-test"},
			AdvertisedPrefixes: []string{externalTailnetPrefix},
		},
	}
}

// TestExternalTailnetSchema covers the control server, address mode,
// advertised prefix and tag rules, the bounds and the immutable fields.
func TestExternalTailnetSchema(t *testing.T) {
	c, _ := startAPIServer(t)
	type et = *galacticv1alpha1.ExternalTailnet

	prefixes := make([]string, galacticv1alpha1.ExternalTailnetMaxAdvertisedPrefixes+1)
	for i := range prefixes {
		// Start at 0x10: a zero group would print as "0::", not canonical.
		prefixes[i] = fmt.Sprintf("2001:db8:120:%x::/64", i+0x10)
	}
	maxPrefixes := galacticv1alpha1.ExternalTailnetMaxAdvertisedPrefixes
	advertise := func(p ...string) func(et) {
		return func(n et) { n.Spec.AdvertisedPrefixes = p }
	}
	creates := []schemaCase[et]{
		{"ValidExternalTailnet", func(et) {}, ""},
		{"ExplicitDefaults", func(n et) {
			n.Spec.ControlURL = galacticv1alpha1.ExternalTailnetControlURL
			n.Spec.AddressMode = galacticv1alpha1.ExternalTailnetRouted
		}, ""},
		{"BothPolicies", func(n et) {
			n.Spec.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{
				IngressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: "ingress"},
				EgressPolicyRef:  &galacticv1alpha1.LocalPolicyReference{Name: "egress"},
			}
		}, ""},
		{"Translated", func(n et) { n.Spec.AddressMode = galacticv1alpha1.ExternalTailnetTranslated }, errAddressModeRouted},
		{"UnknownMode", func(n et) { n.Spec.AddressMode = "Masquerade" }, "spec.addressMode"},
		{"ControlURLHeadscale", func(n et) { n.Spec.ControlURL = "https://headscale.example.com" }, errControlURL},
		{"ControlURLHTTP", func(n et) { n.Spec.ControlURL = "http://controlplane.tailscale.com" }, errControlURL},
		{"ControlURLTrailingSlash", func(n et) {
			n.Spec.ControlURL = galacticv1alpha1.ExternalTailnetControlURL + "/"
		}, errControlURL},
		{"NoAuthKeyName", func(n et) { n.Spec.AuthKeySecretRef.Name = "" }, "spec.authKeySecretRef.name"},
		{"NoAuthKeyKey", func(n et) { n.Spec.AuthKeySecretRef.Key = "" }, "spec.authKeySecretRef.key"},
		{"NoTags", func(n et) { n.Spec.Tags = nil }, fieldTags},
		{"TagNoPrefix", func(n et) { n.Spec.Tags = []string{"datum-test"} }, fieldTags},
		{"TagDigitFirst", func(n et) { n.Spec.Tags = []string{"tag:1datum"} }, fieldTags},
		{"NoPrefixes", advertise(), fieldPrefixes},
		{"MaxPrefixes", advertise(prefixes[:maxPrefixes]...), ""},
		{"TooManyPrefixes", advertise(prefixes...), fieldPrefixes},
		{"PrefixIPv4", advertise(ipv4Prefix), errAdvertisedForm},
		{"PrefixMalformed", advertise("2001:db8:120:10::/129"), errAdvertisedForm},
		{"PrefixNotCIDR", advertise("2001:db8:120:10::1"), errAdvertisedForm},
		{"PrefixUnmasked", advertise("2001:db8:120:10::1/64"), errAdvertisedForm},
		{"PrefixNotCanonical", advertise("2001:0db8:120:10::/64"), errAdvertisedForm},
		{"PrefixInsideTailnet", advertise("fd7a:115c:a1e0:1::/64"), errAdvertisedOverlap},
		{"PrefixIsTailnet", advertise(galacticv1alpha1.TailscaleTailnetPrefix), errAdvertisedOverlap},
		{"PrefixCoversTailnet", advertise("fd00::/8"), errAdvertisedOverlap},
	}
	updates := []schemaCase[et]{
		{"AdvertisedPrefixes", advertise("2001:db8:120:11::/64"), ""},
		{"Tags", func(n et) { n.Spec.Tags = []string{"tag:datum-test", "tag:datum-prod"} }, ""},
		{"AuthKeySecretRef", func(n et) { n.Spec.AuthKeySecretRef.Name = otherValue }, ""},
		{"VPCName", func(n et) { n.Spec.VPCRef.Name = otherValue }, errVPCRefImmutable},
		{"VPCUID", func(n et) { n.Spec.VPCRef.UID = "00000000-0000-0000-0000-000000000002" }, errVPCRefImmutable},
		{"AddressMode", func(n et) {
			n.Spec.AddressMode = galacticv1alpha1.ExternalTailnetTranslated
		}, "addressMode is immutable"},
	}
	runSchemaCases(t, c, "externaltailnet", externalTailnet, creates, updates)

	t.Run("Defaults", func(t *testing.T) {
		n := externalTailnet("defaults")
		if err := c.Create(context.Background(), n); err != nil {
			t.Fatal(err)
		}
		if n.Spec.ControlURL != galacticv1alpha1.ExternalTailnetControlURL {
			t.Errorf("controlURL = %q, want %q", n.Spec.ControlURL, galacticv1alpha1.ExternalTailnetControlURL)
		}
		if n.Spec.AddressMode != galacticv1alpha1.ExternalTailnetRouted {
			t.Errorf("addressMode = %q, want %q", n.Spec.AddressMode, galacticv1alpha1.ExternalTailnetRouted)
		}
	})

	// The reconciler writes status through the subresource, so a spec write
	// cannot change it, and status keeps its own validation.
	t.Run("StatusSubresource", func(t *testing.T) {
		ctx := context.Background()
		n := externalTailnet("status")
		if err := c.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		n.Status = galacticv1alpha1.ExternalTailnetStatus{
			ObservedGeneration: n.Generation,
			TailnetPrefix:      galacticv1alpha1.TailscaleTailnetPrefix,
			Instances: []galacticv1alpha1.ExternalTailnetInstanceStatus{{
				Name:             "ei-0",
				Node:             "edge-1",
				TailnetAddresses: []string{"fd7a:115c:a1e0::1", "100.64.0.1"},
				Registered:       true,
				RoutesApproved:   true,
				Primary:          true,
				RouteHolder:      true,
			}},
		}
		meta.SetStatusCondition(&n.Status.Conditions, metav1.Condition{
			Type:   galacticv1alpha1.ExternalTailnetRegistered,
			Status: metav1.ConditionFalse,
			Reason: galacticv1alpha1.ExternalTailnetReasonCredentialsRejected,
		})
		if err := c.Status().Update(ctx, n); err != nil {
			t.Fatalf("status update: %v", err)
		}
		n.Status = galacticv1alpha1.ExternalTailnetStatus{}
		n.Spec.Tags = []string{"tag:datum-other"}
		if err := c.Update(ctx, n); err != nil {
			t.Fatal(err)
		}
		var got galacticv1alpha1.ExternalTailnet
		if err := c.Get(ctx, client.ObjectKeyFromObject(n), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.TailnetPrefix != galacticv1alpha1.TailscaleTailnetPrefix || len(got.Status.Instances) != 1 {
			t.Errorf("status = %+v after a spec write, want it unchanged", got.Status)
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, galacticv1alpha1.ExternalTailnetRegistered)
		if cond == nil || cond.Reason != galacticv1alpha1.ExternalTailnetReasonCredentialsRejected {
			t.Errorf("Registered = %+v, want reason %s", cond, galacticv1alpha1.ExternalTailnetReasonCredentialsRejected)
		}

		got.Status.TailnetPrefix = "100.64.0.0/10"
		checkWrite(t, "status update", c.Status().Update(ctx, &got), "tailnetPrefix must be a masked IPv6 CIDR")
		got.Status.TailnetPrefix = galacticv1alpha1.TailscaleTailnetPrefix
		got.Status.Instances[0].TailnetAddresses = []string{"not-an-address"}
		checkWrite(t, "status update", c.Status().Update(ctx, &got), "each tailnet address must be an IP address")
	})
}
