// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package cnibgp

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/containernetworking/cni/pkg/skel"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"go.datum.net/galactic/internal/cniipam"
	"go.datum.net/galactic/internal/crdnames"
)

// startValidatingAPI starts a real API server holding the repository's CRDs,
// so every write is checked against their schemas and validation rules, and
// returns a client for it with relNS already created.
func startValidatingAPI(t *testing.T) client.Client {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KUBEBUILDER_ASSETS not set in CI")
		}
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop API: %v", err)
		}
	})
	k8s, err := client.New(cfg, client.Options{Scheme: testScheme})
	if err != nil {
		t.Fatal(err)
	}
	if err := k8s.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: relNS}}); err != nil {
		t.Fatal(err)
	}
	return k8s
}

// TestNoAddressingLifecycleAdmitted runs the ADD and DEL sequence of an
// attachment whose config has no ipam block against an API server enforcing
// the BGPAdvertisement CRD: the first ADD creates an advertisement with no
// prefixes, a sibling's ADD updates it, the first DEL leaves it with no
// prefixes, and the last DEL deletes it.
func TestNoAddressingLifecycleAdmitted(t *testing.T) {
	withoutDatapath(t)
	k8s := startValidatingAPI(t)
	if err := k8s.Create(context.Background(), routerForNode(testRouterName, relNode, relNS, 65000)); err != nil {
		t.Fatal(err)
	}
	const guestA, guestB = "guest-a", "guest-b"
	withLiveNetNS(t, "/var/run/netns/"+guestA, "/var/run/netns/"+guestB)
	cfg := publishConfig{vpc: relVPC, vpcAttachment: relAtt, ifaceType: ifaceTypeTap}

	for _, id := range []string{guestA, guestB} {
		args := &skel.CmdArgs{ContainerID: id, Netns: "/var/run/netns/" + id}
		if _, err := publishBGPState(args, cfg, relNode, relNS, nil, testVPCHex1234, k8s); err != nil {
			t.Fatalf("ADD %s: %v", id, err)
		}
	}
	adv, ok := getAdvertisement(t, k8s, relNode)
	if !ok {
		t.Fatal("ADD wrote no advertisement")
	}
	if len(adv.Spec.Prefixes) != 0 {
		t.Errorf("prefixes = %v, want none", adv.Spec.Prefixes)
	}
	if adv.Annotations[crdnames.AnnotationNoAddressing] != crdnames.AnnotationNoAddressingValue {
		t.Errorf("annotations = %v, want %s set", adv.Annotations, crdnames.AnnotationNoAddressing)
	}

	if err := releaseAdvertisement(context.Background(), k8s, relNS, relVPC, relAtt, relNode, guestA); err != nil {
		t.Fatalf("DEL %s: %v", guestA, err)
	}
	adv, ok = getAdvertisement(t, k8s, relNode)
	if !ok {
		t.Fatal("first DEL deleted the advertisement its sibling still needs")
	}
	if _, ok := adv.Annotations[crdnames.NetNSKey(guestB)]; !ok {
		t.Errorf("annotations = %v, want %s still recorded", adv.Annotations, guestB)
	}

	if err := releaseAdvertisement(context.Background(), k8s, relNS, relVPC, relAtt, relNode, guestB); err != nil {
		t.Fatalf("DEL %s: %v", guestB, err)
	}
	if _, ok := getAdvertisement(t, k8s, relNode); ok {
		t.Fatal("advertisement kept after the last DEL")
	}
}

// TestNoAddressingThenAllocationAdmitted: an ADD that carries an allocation,
// after a no-ipam ADD whose container has since died, advertises its prefix
// and clears the no-addressing marker, against an API server enforcing the
// BGPAdvertisement CRD.
func TestNoAddressingThenAllocationAdmitted(t *testing.T) {
	withoutDatapath(t)
	k8s := startValidatingAPI(t)
	if err := k8s.Create(context.Background(), routerForNode(testRouterName, relNode, relNS, 65000)); err != nil {
		t.Fatal(err)
	}
	const guest = "addressed-guest"
	withLiveNetNS(t, "/var/run/netns/"+guest)
	cfg := publishConfig{vpc: relVPC, vpcAttachment: relAtt, ifaceType: ifaceTypeTap}

	dead := &skel.CmdArgs{ContainerID: "dead-guest", Netns: "/var/run/netns/dead-guest"}
	if _, err := publishBGPState(dead, cfg, relNode, relNS, nil, testVPCHex1234, k8s); err != nil {
		t.Fatalf("no-ipam ADD: %v", err)
	}

	subnet := mustParseCIDR(t, "fd20::100:0/96")
	args := &skel.CmdArgs{ContainerID: guest, Netns: "/var/run/netns/" + guest}
	ipam := &cniipam.IPAMResult{IPv6Subnet: subnet}
	if _, err := publishBGPState(args, cfg, relNode, relNS, ipam, testVPCHex1234, k8s); err != nil {
		t.Fatalf("ADD with allocation: %v", err)
	}
	adv, ok := getAdvertisement(t, k8s, relNode)
	if !ok {
		t.Fatal("advertisement missing after the ADD with an allocation")
	}
	if len(adv.Spec.Prefixes) != 1 || string(adv.Spec.Prefixes[0]) != subnet.String() {
		t.Errorf("prefixes = %v, want only %s", adv.Spec.Prefixes, subnet)
	}
	if _, ok := adv.Annotations[crdnames.AnnotationNoAddressing]; ok {
		t.Errorf("annotations = %v, want %s cleared", adv.Annotations, crdnames.AnnotationNoAddressing)
	}
}
