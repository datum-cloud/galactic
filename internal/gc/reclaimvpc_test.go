// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/vrf"
)

// reclaimHost fakes the node's VRFs for ReclaimVPC: removeVRFFn deletes from
// links, and refuse, when set, makes it fail instead.
type reclaimHost struct {
	links   []*netlink.Vrf
	removed []string
	refuse  error
}

func newReclaimHost(t *testing.T, vpcs ...string) *reclaimHost {
	t.Helper()
	h := &reclaimHost{links: vrfLinks(vpcs...)}
	withFakeLinks(t, nil, nil) // restores listVRFLinksFn and listAllLinksFn
	prevRemove := removeVRFFn
	t.Cleanup(func() { removeVRFFn = prevRemove })
	listVRFLinksFn = func() ([]*netlink.Vrf, error) { return slices.Clone(h.links), nil }
	removeVRFFn = func(name string) (bool, error) {
		if h.refuse != nil {
			return false, h.refuse
		}
		n := len(h.links)
		h.links = slices.DeleteFunc(h.links, func(l *netlink.Vrf) bool { return l.Name == name })
		if len(h.links) == n {
			return false, nil
		}
		h.removed = append(h.removed, name)
		return true, nil
	}
	return h
}

// reclaimTestVPC is the VPC the ReclaimVPC tests reclaim. edgeTestClient
// leaves a dead workload's advertisement for its first VPC, which keeps that
// VPC's VRF from being collected, so the tests reclaim the second.
const reclaimTestVPC = "b"

// reclaimClient is edgeTestClient for "a" and reclaimTestVPC, whose
// EndpointSlice list fails with listErr and whose BGPVRFInstance delete fails
// with deleteErr while they are set, as for a caller missing the RBAC.
type reclaimClient struct {
	client.Client
	listErr, deleteErr error
}

func newReclaimClient(t *testing.T) *reclaimClient {
	t.Helper()
	c := &reclaimClient{}
	c.Client = interceptor.NewClient(edgeTestClient(t, "a", reclaimTestVPC).(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*discoveryv1.EndpointSliceList); ok && c.listErr != nil {
				return c.listErr
			}
			return cl.List(ctx, list, opts...)
		},
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*bgpv1alpha1.BGPVRFInstance); ok && c.deleteErr != nil {
				return c.deleteErr
			}
			return cl.Delete(ctx, obj, opts...)
		},
	})
	return c
}

func (c *reclaimClient) hasInstance(t *testing.T) bool {
	t.Helper()
	var inst bgpv1alpha1.BGPVRFInstance
	err := c.Get(context.Background(), types.NamespacedName{
		Namespace: edgeTestNamespace, Name: crdnames.BGPVRFInstanceName(reclaimTestVPC, edgeTestNode)}, &inst)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

var errForbiddenSlices = apierrors.NewForbidden(
	schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"}, "",
	errors.New("galactic-worker cannot list endpointslices"))

// TestReclaimVPCListFailureDeletesNothing is #1749: a reclaim whose
// EndpointSlice list fails must fail before deleting anything, so the VPC
// keeps both its VRF and its BGPVRFInstance and the next reclaim starts from
// whole state. Once the list succeeds, the reclaim removes both.
func TestReclaimVPCListFailureDeletesNothing(t *testing.T) {
	ctx := context.Background()
	h := newReclaimHost(t, reclaimTestVPC)
	k8s := newReclaimClient(t)
	k8s.listErr = errForbiddenSlices

	if _, err := ReclaimVPC(ctx, k8s, edgeTestNamespace, edgeTestNode, reclaimTestVPC, using()); err == nil {
		t.Fatal("ReclaimVPC with a forbidden EndpointSlice list = nil, want an error")
	}
	if len(h.removed) != 0 || !k8s.hasInstance(t) {
		t.Fatalf("after a failed reclaim: VRFs removed %v, instance kept %t; want nothing deleted",
			h.removed, k8s.hasInstance(t))
	}

	k8s.listErr = nil
	res, err := ReclaimVPC(ctx, k8s, edgeTestNamespace, edgeTestNode, reclaimTestVPC, using())
	if err != nil {
		t.Fatalf("retried ReclaimVPC = %v", err)
	}
	if len(h.links) != 0 || k8s.hasInstance(t) {
		t.Fatalf("after the retry: VRFs %d, instance kept %t; want both gone", len(h.links), k8s.hasInstance(t))
	}
	if res.OrphanedVRFsRemoved != 1 || res.OrphanedCRDsRemoved != 1 {
		t.Fatalf("retried ReclaimVPC = %+v, want one VRF and one instance removed", res)
	}
}

// TestReclaimVPCKeepsInstanceOfStandingVRF covers a VRF a link joined after
// collection: the removal keeps it, so its BGPVRFInstance, which carries the
// SID Argument its routes use, stays too.
func TestReclaimVPCKeepsInstanceOfStandingVRF(t *testing.T) {
	ctx := context.Background()
	h := newReclaimHost(t, reclaimTestVPC)
	h.refuse = fmt.Errorf("VRF holds a link: %w", vrf.ErrInUse)
	k8s := newReclaimClient(t)

	if _, err := ReclaimVPC(ctx, k8s, edgeTestNamespace, edgeTestNode, reclaimTestVPC, using()); err != nil {
		t.Fatalf("ReclaimVPC = %v", err)
	}
	if len(h.links) != 1 || !k8s.hasInstance(t) {
		t.Fatalf("VRFs %d, instance kept %t; want both kept", len(h.links), k8s.hasInstance(t))
	}
}

// TestReclaimVPCKeepsInstanceOfSidecarVRF covers a VRF an ingress sidecar
// claims through a tenant EndpointSlice: the VRF is not collected, so it
// stands, and its BGPVRFInstance is kept with it.
func TestReclaimVPCKeepsInstanceOfSidecarVRF(t *testing.T) {
	ctx := context.Background()
	h := newReclaimHost(t, reclaimTestVPC)
	k8s := newReclaimClient(t)
	if err := k8s.Create(ctx, &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-slice", Namespace: "tenant",
			Labels: map[string]string{crdnames.LabelTenantID: reclaimTestVPC + "-att"}},
		AddressType: discoveryv1.AddressTypeIPv6,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := ReclaimVPC(ctx, k8s, edgeTestNamespace, edgeTestNode, reclaimTestVPC, using()); err != nil {
		t.Fatalf("ReclaimVPC = %v", err)
	}
	if len(h.links) != 1 || !k8s.hasInstance(t) {
		t.Fatalf("VRFs %d, instance kept %t; want both kept for the sidecar", len(h.links), k8s.hasInstance(t))
	}
}

// TestReclaimVPCFinishesInstanceLeftWithoutVRF covers a reclaim that removed
// the VRF and then failed to delete the BGPVRFInstance: it reports the
// failure, and the next reclaim, which finds no VRF, removes the instance.
func TestReclaimVPCFinishesInstanceLeftWithoutVRF(t *testing.T) {
	ctx := context.Background()
	h := newReclaimHost(t, reclaimTestVPC)
	k8s := newReclaimClient(t)
	k8s.deleteErr = apierrors.NewServiceUnavailable("simulated")

	if _, err := ReclaimVPC(ctx, k8s, edgeTestNamespace, edgeTestNode, reclaimTestVPC, using()); err == nil {
		t.Fatal("ReclaimVPC with a failing instance delete = nil, want an error")
	}
	if len(h.links) != 0 || !k8s.hasInstance(t) {
		t.Fatalf("VRFs %d, instance kept %t; want the VRF gone and the instance left", len(h.links),
			k8s.hasInstance(t))
	}

	k8s.deleteErr = nil
	if _, err := ReclaimVPC(ctx, k8s, edgeTestNamespace, edgeTestNode, reclaimTestVPC, using()); err != nil {
		t.Fatalf("retried ReclaimVPC = %v", err)
	}
	if k8s.hasInstance(t) {
		t.Fatal("the retry left the BGPVRFInstance")
	}
}
