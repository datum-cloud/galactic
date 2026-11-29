// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// routeTarget is the export route target of every fixture VRF.
const routeTarget = "64496:171"

// vrf creates vpc's BGPVRFInstance on node, as the node agent does.
func (f *fixture) vrf(vpc *cloudv1alpha1.VPC, node, router string, vrfID int32) {
	f.t.Helper()
	rt := []bgpv1alpha1.RouteTarget{{Value: routeTarget}}
	f.create(&bgpv1alpha1.BGPVRFInstance{
		ObjectMeta: metav1.ObjectMeta{Name: crdnames.BGPVRFInstanceName(vpc.Status.VPC, node), Namespace: gatewayNS},
		Spec: bgpv1alpha1.BGPVRFInstanceSpec{
			RouterTarget: bgpv1alpha1.RouterTarget{RouterRef: &bgpv1alpha1.RouterRef{Name: router}},
			VRFID:        vrfID, ImportRouteTargets: rt, ExportRouteTargets: rt,
		},
	})
}

// advertisement reads b's /128 advertisement, or nil.
func (f *fixture) advertisement(b *listenerBackend) *bgpv1alpha1.BGPAdvertisement {
	f.t.Helper()
	var adv bgpv1alpha1.BGPAdvertisement
	if !f.get(client.ObjectKey{Namespace: gatewayNS, Name: crdnames.EdgeListenerAdvertisementName(string(b.att.UID))},
		&adv) {
		return nil
	}
	return &adv
}

func (f *fixture) expectPublished(b *listenerBackend, published bool) {
	f.t.Helper()
	what := "the /128 of " + b.att.Name + " to be withdrawn"
	if published {
		what = "the /128 of " + b.att.Name + " to be published"
	}
	eventually(f.t, what, func() bool { return (f.advertisement(b) != nil) == published })
}

// TestListenerPublication checks that core publishes the /128 of each
// serving backend into the ingress gVPC's VRF on the backend's node, with no
// edge route label, and withdraws it when the provider clears Ready, when
// the drain deadline passes and when the listener is deleted; that a backend
// whose VRF is missing does not serve, and leaves the listener not
// Programmed, until its VRF exists; and that an advertisement of a listener
// that is gone is withdrawn.
func TestListenerPublication(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	programmed := galacticv1alpha1.EdgeListenerProgrammed
	vpc, svc := f.acceptedListener()
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	eventually(t, "the backend to be listed", func() bool { _, ok := f.serving()[a.att.Name]; return ok })
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends)
	never(t, "served or published a backend whose VRF is missing", func() bool {
		return f.serving()[a.att.Name] || f.advertisement(a) != nil
	})
	f.vrf(vpc, nodeA, "router-a", 5)
	f.expectPublished(a, true)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)

	l := f.listener(publicListener)
	adv := f.advertisement(a)
	s := adv.Spec
	if s.RouterRef.Name != "router-a" || s.VRFID == nil || *s.VRFID != 5 || s.Function == nil ||
		*s.Function != bgpv1alpha1.SRv6FunctionEndDT46 || s.AddressFamily.AFI != bgpv1alpha1.AFIL2VPN ||
		s.AddressFamily.SAFI != bgpv1alpha1.SAFIEVPN || len(s.Prefixes) != 1 ||
		string(s.Prefixes[0]) != a.att.Status.Address+"/128" || len(s.Communities) != 1 ||
		string(s.Communities[0]) != routeTarget {
		t.Errorf("advertisement spec = %+v", s)
	}
	if _, gated := adv.Labels[crdnames.LabelEdgeRoute]; gated ||
		adv.Labels[crdnames.LabelEdgeListener] != string(l.UID) ||
		adv.Labels[crdnames.LabelEdgeListenerAttachment] != string(a.att.UID) ||
		adv.Labels[crdnames.LabelEdgeListenerKey] != crdnames.EdgeListenerKey(gatewayNS, publicListener) ||
		adv.Labels[crdnames.LabelEdgeListenerVPC] != vpc.Status.VPC ||
		adv.Annotations[crdnames.AnnotationEdgeListener] != gatewayNS+"/"+publicListener ||
		adv.Annotations[crdnames.AnnotationEdgeListenerAttachment] != providerNS+"/"+a.att.Name {
		t.Errorf("advertisement labels %v, annotations %v", adv.Labels, adv.Annotations)
	}

	// The provider clears Ready, then sets it again.
	f.setReady(a, metav1.ConditionFalse)
	f.expectPublished(a, false)
	f.setReady(a, metav1.ConditionTrue)
	f.expectPublished(a, true)

	// A second backend whose VRF does not exist yet serves only once it
	// does.
	b := f.newBackend("b", svc, vpc, nodeB, 2)
	eventually(t, "the second backend to be listed", func() bool { _, ok := f.serving()[b.att.Name]; return ok })
	never(t, "served or published into a missing VRF", func() bool {
		return f.serving()[b.att.Name] || f.advertisement(b) != nil
	})
	f.vrf(vpc, nodeB, "router-b", 7)
	f.expectPublished(b, true)
	eventually(t, "the second backend to serve", func() bool { return f.serving()[b.att.Name] })

	// A draining backend is withdrawn once its drain deadline passes.
	deadline := time.Now().Add(6 * time.Second).Truncate(time.Second)
	f.startDrain(a, deadline)
	never(t, "withdrew before the drain deadline", func() bool { return f.advertisement(a) == nil })
	f.expectPublished(a, false)
	if time.Now().Before(deadline) {
		t.Errorf("withdrawn before the drain deadline %s", deadline)
	}

	// An advertisement of a listener that is gone is withdrawn.
	stale := f.advertisement(b).DeepCopy()
	stale.ObjectMeta = metav1.ObjectMeta{Name: "edge-listener-stale", Namespace: gatewayNS,
		Labels: map[string]string{crdnames.LabelEdgeListener: "uid-gone",
			crdnames.LabelEdgeListenerKey: crdnames.EdgeListenerKey(gatewayNS, "gone")},
		Annotations: map[string]string{crdnames.AnnotationEdgeListener: gatewayNS + "/gone"}}
	stale.Status = bgpv1alpha1.BGPAdvertisementStatus{}
	f.create(stale)
	eventually(t, "the gone listener's advertisement to be withdrawn", func() bool {
		var adv bgpv1alpha1.BGPAdvertisement
		return !f.get(client.ObjectKeyFromObject(stale), &adv)
	})

	// Deleting the listener withdraws every /128.
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	f.expectPublished(b, false)
}

// TestIngressVPCHeldByAdvertisement checks that a listener /128 published in
// an ingress gVPC holds it from being reclaimed.
func TestIngressVPCHeldByAdvertisement(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	f.start(f.config())
	vpc := f.readyVPC()
	function := bgpv1alpha1.SRv6FunctionEndDT46
	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Name: "edge-listener-held", Namespace: gatewayNS,
			Labels: map[string]string{crdnames.LabelEdgeListener: "uid-held",
				crdnames.LabelEdgeListenerVPC: vpc.Status.VPC}},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: "router-a"},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{"fd00:e1::101/128"},
			Function:      &function,
		},
	}
	f.create(adv)
	f.setApproved(providerName, false)
	never(t, "reclaimed a gVPC a listener /128 is published in", func() bool {
		return f.ingressVPC(providerName) == nil
	})
	if err := f.admin.Delete(ctx, adv); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the unused gVPC to be reclaimed", func() bool { return f.ingressVPC(providerName) == nil })
}

// TestListenerUnpublishable checks that Programmed names why a backend's
// /128 cannot be published: its VRF when the VRF is missing, and its
// address, not the VRF, when the address is not a plain IPv6 address.
func TestListenerUnpublishable(t *testing.T) {
	f := startAPI(t)
	programmed := galacticv1alpha1.EdgeListenerProgrammed
	vpc, svc := f.acceptedListener()
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	message := func() string {
		c := meta.FindStatusCondition(f.listener(publicListener).Status.Conditions, programmed)
		if c == nil {
			return ""
		}
		return c.Message
	}
	eventually(t, "Programmed to name the missing VRF", func() bool {
		return strings.Contains(message(), "BGPVRFInstance") && strings.Contains(message(), "does not exist")
	})
	f.vrf(vpc, nodeA, "router-a", 5)
	f.expectPublished(a, true)
	f.attachmentStatus(a, func(s *galacticv1alpha1.EdgeAttachmentStatus) { s.Address = "192.0.2.50" })
	f.expectPublished(a, false)
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends)
	eventually(t, "Programmed to name the address", func() bool {
		m := message()
		return strings.Contains(m, "plain IPv6") && !strings.Contains(m, "BGPVRFInstance")
	})
}
