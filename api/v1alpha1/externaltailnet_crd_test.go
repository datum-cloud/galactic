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
		{"Translated", func(n et) { n.Spec.AddressMode = galacticv1alpha1.ExternalTailnetTranslated }, ""},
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

	// A Translated link's /96 is fixed once set and its peer counter never
	// goes back, so no peer address is issued twice.
	t.Run("TranslatedStatus", func(t *testing.T) {
		ctx := context.Background()
		n := externalTailnet("translated-status")
		n.Spec.AddressMode = galacticv1alpha1.ExternalTailnetTranslated
		if err := c.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		n.Status.TranslatedPrefix = "2001:db8:120:10::/64"
		checkWrite(t, "status update", c.Status().Update(ctx, n), "translatedPrefix must be a masked IPv6 /96")
		n.Status.TranslatedPrefix = "2001:db8:120:ff::/96"
		n.Status.NextPeerIndex = 5
		n.Status.PeerCount = 1
		n.Status.Peers = []galacticv1alpha1.ExternalTailnetPeerMapping{{
			NodeID: "nPEER1", TailnetAddress: "fd7a:115c:a1e0::a", Address: "2001:db8:120:ff::5",
		}}
		if err := c.Status().Update(ctx, n); err != nil {
			t.Fatalf("status update: %v", err)
		}
		n.Status.TranslatedPrefix = "2001:db8:120:fe::/96"
		checkWrite(t, "status update", c.Status().Update(ctx, n), "translatedPrefix is immutable once set")
		n.Status.TranslatedPrefix = "2001:db8:120:ff::/96"
		n.Status.NextPeerIndex = 4
		checkWrite(t, "status update", c.Status().Update(ctx, n), "nextPeerIndex never goes back")
	})
}

func externalTailnetPeer(name string) *galacticv1alpha1.ExternalTailnetPeer {
	return &galacticv1alpha1.ExternalTailnetPeer{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: galacticv1alpha1.ExternalTailnetPeerSpec{
			ExternalTailnetRef: galacticv1alpha1.ExternalTailnetReference{
				Namespace: "tenant", Name: tailnetName, UID: "00000000-0000-0000-0000-000000000003",
			},
			NodeID:         "nPEER1",
			TailnetAddress: "fd7a:115c:a1e0::a",
		},
	}
}

// TestExternalTailnetPeerSchema covers a peer's identity, which never
// changes, its tailnet address, and its gVPC address, fixed once issued.
func TestExternalTailnetPeerSchema(t *testing.T) {
	c, _ := startAPIServer(t)
	type pe = *galacticv1alpha1.ExternalTailnetPeer
	creates := []schemaCase[pe]{
		{"ValidPeer", func(pe) {}, ""},
		{"NoNodeID", func(n pe) { n.Spec.NodeID = "" }, "spec.nodeID"},
		{"NoTailnetRefUID", func(n pe) { n.Spec.ExternalTailnetRef.UID = "" }, "spec.externalTailnetRef.uid"},
		{"TailnetAddressIPv4", func(n pe) { n.Spec.TailnetAddress = "100.64.0.1" }, "tailnetAddress must be an IPv6 address"},
	}
	updates := []schemaCase[pe]{
		{"TailnetAddress", func(n pe) { n.Spec.TailnetAddress = "fd7a:115c:a1e0::b" }, ""},
		{"NodeID", func(n pe) { n.Spec.NodeID = "nPEER2" }, "nodeID is immutable"},
		{"ExternalTailnetRef", func(n pe) { n.Spec.ExternalTailnetRef.Name = otherValue }, "externalTailnetRef is immutable"},
	}
	runSchemaCases(t, c, "externaltailnetpeer", externalTailnetPeer, creates, updates)

	t.Run("AddressFixedOnceIssued", func(t *testing.T) {
		ctx := context.Background()
		n := externalTailnetPeer("address")
		if err := c.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		n.Status.Address = "2001:db8:120:ff::1"
		if err := c.Status().Update(ctx, n); err != nil {
			t.Fatalf("status update: %v", err)
		}
		n.Status.Address = "2001:db8:120:ff::2"
		checkWrite(t, "status update", c.Status().Update(ctx, n), "address is immutable once set")
	})
}
