// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"strings"
	"testing"

	eventsv1 "k8s.io/api/events/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/cloud/identifier"
	"go.datum.net/galactic/internal/crdnames"
)

// programmedMessage reads the listener publicListener's Programmed message.
func (f *fixture) programmedMessage() string {
	f.t.Helper()
	c := meta.FindStatusCondition(f.listener(publicListener).Status.Conditions, galacticv1alpha1.EdgeListenerProgrammed)
	if c == nil {
		return ""
	}
	return c.Message
}

// TestListenerOtherGVPC checks that an attachment against the listener's
// EdgeService that is in another gVPC than the listener's ingress gVPC
// never serves and is never published, even where its own gVPC has a VRF
// it could be published into, and that Programmed names the cause.
func TestListenerOtherGVPC(t *testing.T) {
	f := startAPI(t)
	vpc, svc := f.acceptedListener()
	other, err := identifier.VPCBase62(ingressIdentity + 9)
	if err != nil {
		t.Fatal(err)
	}
	// Both gVPCs have a VRF on the node, so only the gVPC check stands
	// between the attachment and publication.
	f.vrf(vpc, nodeA, "router-a", 5)
	f.vrf(&cloudv1alpha1.VPC{Status: cloudv1alpha1.VPCStatus{VPC: other}}, nodeA, "router-a", 6)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectPublished(a, true)
	f.attachmentStatus(a, func(s *galacticv1alpha1.EdgeAttachmentStatus) { s.VPC = other })
	f.expectPublished(a, false)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerProgrammed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonNoBackends)
	eventually(t, "Programmed to name the other gVPC", func() bool {
		return strings.Contains(f.programmedMessage(), "is in gVPC "+other)
	})
	never(t, "served or published an attachment in another gVPC", func() bool {
		return f.serving()[a.att.Name] || f.advertisement(a) != nil
	})
}

// TestListenerUnlabelledAdvertisementKept checks that core withdraws only
// an advertisement it would update: one of the listener's whose
// LabelEdgeListener is removed is neither withdrawn when its backend stops
// serving nor when the listener is deleted.
func TestListenerUnlabelledAdvertisementKept(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	vpc, svc := f.acceptedListener()
	f.vrf(vpc, nodeA, "router-a", 5)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectPublished(a, true)
	adv := f.advertisement(a)
	delete(adv.Labels, crdnames.LabelEdgeListener)
	if err := f.admin.Update(ctx, adv); err != nil {
		t.Fatal(err)
	}
	unchanged := func() bool {
		cur := f.advertisement(a)
		return cur != nil && cur.ResourceVersion == adv.ResourceVersion
	}

	// The backend stops serving, which withdraws an advertisement core owns.
	f.setReady(a, metav1.ConditionFalse)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerProgrammed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonNoBackends)
	never(t, "withdrew or rewrote an advertisement core does not own", func() bool { return !unchanged() })

	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the listener to be gone", func() bool { return f.listener(publicListener) == nil })
	never(t, "withdrew an advertisement core does not own with its listener", func() bool { return !unchanged() })
}

// TestListenerAdvertisementNameTaken checks that core neither updates nor
// adopts an object at a backend's advertisement name that is not one of the
// listener's, does not count that backend as serving, names it in
// Programmed and records an Event.
func TestListenerAdvertisementNameTaken(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	vpc, svc := f.acceptedListener()
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	function := bgpv1alpha1.SRv6FunctionEndDT46
	foreign := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Name: crdnames.EdgeListenerAdvertisementName(string(a.att.UID)),
			Namespace: gatewayNS},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: "router-z"},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{"fd00:e1::999/128"},
			Function:      &function,
		},
	}
	f.create(foreign)
	f.vrf(vpc, nodeA, "router-a", 5)
	eventually(t, "Programmed to name the advertisement", func() bool {
		return strings.Contains(f.programmedMessage(), "is not this listener's")
	})
	never(t, "served the backend or wrote the foreign advertisement", func() bool {
		var cur bgpv1alpha1.BGPAdvertisement
		f.get(client.ObjectKeyFromObject(foreign), &cur)
		return f.serving()[a.att.Name] || cur.ResourceVersion != foreign.ResourceVersion
	})
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerProgrammed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonNoBackends)
	eventually(t, "a BGPAdvertisementNameTaken Event", func() bool {
		var list eventsv1.EventList
		if err := f.admin.List(ctx, &list, client.InNamespace(gatewayNS)); err != nil {
			t.Fatal(err)
		}
		for _, e := range list.Items {
			if e.Reason == ReasonAdvertisementNameTaken && e.Regarding.Name == publicListener {
				return true
			}
		}
		return false
	})
}
