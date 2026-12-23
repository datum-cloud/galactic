// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gc

import (
	"context"
	"slices"
	"testing"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/plumbing/vrf"
)

const testTenantNamespace = "ns-tenant"

// remotePodSlice is the EndpointSlice galactic-bgp publishes for a pod of vpc
// running on another node.
func remotePodSlice(vpc string) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "remote-pod",
			Namespace: testTenantNamespace,
			Labels:    map[string]string{crdnames.LabelTenantID: crdnames.TenantIdentifier(vpc, "att")},
		},
		AddressType: discoveryv1.AddressTypeIPv6,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"fd00::1"}}},
	}
}

// TestRemotePodDoesNotKeepVRF leaves a pod of VPC b on another node as the
// only user of b anywhere: this node holds b's VRF with no attachment, no
// advertisement and no edge use, so b's VRF is collected.
func TestRemotePodDoesNotKeepVRF(t *testing.T) {
	withFakeLinks(t, vrfLinks("a", "b"), nil)
	k8s := edgeTestClient(t, "a", "b")
	if err := k8s.Create(context.Background(), remotePodSlice("b")); err != nil {
		t.Fatal(err)
	}

	got, err := CollectOrphanedVRFs(context.Background(), k8s, edgeTestNamespace, edgeTestNode, using())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{intf.GenerateInterfaceNameVRF("b")}; !slices.Equal(got, want) {
		t.Fatalf("orphaned VRFs = %v, want %v", got, want)
	}
}

// TestIngressSidecarOnNodeKeepsVRF publishes the advertisement Worker writes
// for the ingress sidecar's claim in VPC c, named for the proxy's own
// VPCAttachment, on this node's router. c's host VRF carries the sidecar's
// return path, so it is kept, while b's, which nothing on this node uses, is
// collected.
func TestIngressSidecarOnNodeKeepsVRF(t *testing.T) {
	withFakeLinks(t, vrfLinks("a", "b", "c"), nil)
	k8s := edgeTestClient(t, "a", "b", "c")
	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Name:      crdnames.BGPAdvertisementName("c", "ingress-proxy", edgeTestNode),
			Namespace: edgeTestNamespace,
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{RouterRef: bgpv1alpha1.RouterRef{Name: edgeTestRouter}},
	}
	if err := k8s.Create(context.Background(), adv); err != nil {
		t.Fatal(err)
	}

	got, err := CollectOrphanedVRFs(context.Background(), k8s, edgeTestNamespace, edgeTestNode, using())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{intf.GenerateInterfaceNameVRF("b")}; !slices.Equal(got, want) {
		t.Fatalf("orphaned VRFs = %v, want %v", got, want)
	}
}

// TestSidecarTableVRFIsNotCollected puts a VRF with a table in the ingress
// sidecar's range in the namespace GC reads, as a sidecar sharing it would
// leave. GC never collects it: the sidecar owns it, and no host object
// vouches for it.
func TestSidecarTableVRFIsNotCollected(t *testing.T) {
	links := vrfLinks("a", "b")
	links[1].Table = vrf.SidecarTableIDBase + 1
	withFakeLinks(t, links, nil)
	k8s := edgeTestClient(t, "a", "b")

	got, err := CollectOrphanedVRFs(context.Background(), k8s, edgeTestNamespace, edgeTestNode, using())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("orphaned VRFs = %v, want none", got)
	}
}
