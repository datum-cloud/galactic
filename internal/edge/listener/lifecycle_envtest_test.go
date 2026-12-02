// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"strings"
	"testing"
	"time"

	eventsv1 "k8s.io/api/events/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// acceptance reads the listener's Accepted status and reason.
func (f *fixture) acceptance(name string) (metav1.ConditionStatus, string) {
	f.t.Helper()
	l := f.listener(name)
	if l == nil {
		return "", ""
	}
	c := meta.FindStatusCondition(l.Status.Conditions, galacticv1alpha1.EdgeListenerAccepted)
	if c == nil || c.ObservedGeneration != l.Generation {
		return "", ""
	}
	return c.Status, c.Reason
}

// TestListenerTakeover checks that an older listener that becomes
// admissible takes its address back from a younger accepted one, while the
// gateways still hold the younger listener's services: the older ends
// Accepted and the younger AddressClaimed, neither flaps, and once the
// younger reports AddressClaimed none of its services is live beside the
// older's.
func TestListenerTakeover(t *testing.T) {
	f := startAPI(t)
	f.start(f.listenerConfig())
	vpc := f.readyVPC()
	grants := []string{SocketAccess, PublicListener}
	f.newListener("older", "older-grant", vip6)
	f.expectCondition("older", galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonCapabilityNotGranted)
	nextSecond()
	f.newService("younger-grant", vpc, grants, nil)
	f.newListener("younger", "younger-grant", vip6)
	f.expectCondition("younger", galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAccepted)
	young := []string{ServiceName("younger", galacticv1alpha1.EdgeListenerProtocolUDP, 443),
		ServiceName("younger", galacticv1alpha1.EdgeListenerProtocolTCP, 443)}
	old := []string{ServiceName("older", galacticv1alpha1.EdgeListenerProtocolUDP, 443),
		ServiceName("older", galacticv1alpha1.EdgeListenerProtocolTCP, 443)}
	eventually(t, "the younger listener's services", func() bool {
		return f.netsvc(young[0]) != nil && f.netsvc(young[1]) != nil
	})
	for _, n := range young {
		f.holdService(n, true)
	}

	// The older listener becomes admissible.
	f.newService("older-grant", vpc, grants, nil)
	f.expectCondition("older", galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAccepted)
	f.expectCondition("younger", galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonAddressClaimed)
	eventually(t, "the younger listener's services to be torn down", func() bool {
		for _, n := range young {
			if s := f.netsvc(n); s == nil || s.DeletionTimestamp.IsZero() {
				return false
			}
		}
		return true
	})
	settled := func() bool {
		os, _ := f.acceptance("older")
		ys, yr := f.acceptance("younger")
		if os != metav1.ConditionTrue || ys != metav1.ConditionFalse ||
			yr != galacticv1alpha1.EdgeListenerReasonAddressClaimed {
			return false
		}
		for _, n := range young {
			if s := f.netsvc(n); s != nil && s.DeletionTimestamp.IsZero() {
				return false
			}
		}
		return f.netsvc(old[0]) != nil && f.netsvc(old[1]) != nil
	}
	eventually(t, "the older listener's services", settled)
	never(t, "flapped while the gateways hold the younger services", func() bool { return !settled() })
	for _, n := range young {
		f.holdService(n, false)
	}
	eventually(t, "the younger listener's services to go", func() bool {
		return f.netsvc(young[0]) == nil && f.netsvc(young[1]) == nil
	})
	never(t, "flapped once the younger services are gone", func() bool { return !settled() })
}

// TestListenerGoneWithServices checks that the /128 of a listener removed
// without its finalizer is withdrawn only once its NetworkServices are gone.
func TestListenerGoneWithServices(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	f.start(f.listenerConfig())
	vpc := f.readyVPC()
	svc := &bgpv1alpha1.NetworkService{
		ObjectMeta: metav1.ObjectMeta{Name: "removed-udp-443", Namespace: gatewayNS,
			Labels: map[string]string{crdnames.LabelEdgeListener: "uid-removed"}},
		Spec: bgpv1alpha1.NetworkServiceSpec{
			VPCRef: vpc.Status.VPC, VIPAddresses: []string{vip6}, Protocol: bgpv1alpha1.NetworkServiceProtocolUDP,
			Port: 443, BackendPort: 8443, EdgeListenerRef: &bgpv1alpha1.NetworkServiceEdgeListenerReference{Name: "removed"},
			HealthCheck: &bgpv1alpha1.NetworkServiceHealthCheck{Port: 8443, IntervalSeconds: 5, TimeoutSeconds: 2,
				UnhealthyThreshold: 3, HealthyThreshold: 3},
		},
	}
	f.create(svc)
	function := bgpv1alpha1.SRv6FunctionEndDT46
	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Name: "edge-listener-removed", Namespace: gatewayNS,
			Labels: map[string]string{crdnames.LabelEdgeListener: "uid-removed",
				crdnames.LabelEdgeListenerKey: crdnames.EdgeListenerKey(gatewayNS, "removed")},
			Annotations: map[string]string{crdnames.AnnotationEdgeListener: gatewayNS + "/removed"}},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: "router-c"},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{"fd00:e1::101/128"},
			Function:      &function,
		},
	}
	f.create(adv)
	exists := func() bool {
		var cur bgpv1alpha1.BGPAdvertisement
		return f.get(client.ObjectKeyFromObject(adv), &cur)
	}
	never(t, "withdrew a gone listener's /128 while its service exists", func() bool { return !exists() })
	if err := f.admin.Delete(ctx, svc); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the gone listener's /128 to be withdrawn", func() bool { return !exists() })
}

// TestListenerIdempotent checks that passes over an unchanged listener write
// nothing: not its status, its services, its /128 nor its ingress gVPC.
func TestListenerIdempotent(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	vpc, svc := f.acceptedListener()
	f.vrf(vpc, nodeA, "router-c", 5)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectPublished(a, true)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerProgrammed, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonBackendsReady)
	eventually(t, "a NetworkService per port", func() bool {
		return f.netsvc(udp443) != nil && f.netsvc(tcp443) != nil
	})
	time.Sleep(time.Second)
	versions := func() []string {
		return []string{f.listener(publicListener).ResourceVersion, f.netsvc(udp443).ResourceVersion,
			f.netsvc(tcp443).ResourceVersion, f.advertisement(a).ResourceVersion,
			f.ingressVPC(providerName).ResourceVersion}
	}
	before := versions()
	// Touching the provider and the attachment makes the controllers decide
	// the listener and the gVPC again.
	for i := range 3 {
		var p galacticv1alpha1.EdgeProvider
		f.get(client.ObjectKey{Name: providerName}, &p)
		p.Annotations = map[string]string{"example.com/touch": strings.Repeat("x", i+1)}
		if err := f.admin.Update(ctx, &p); err != nil {
			t.Fatal(err)
		}
		f.attachmentStatus(a, func(s *galacticv1alpha1.EdgeAttachmentStatus) {
			s.PodVRF = "vrf" + strings.Repeat("x", i+1)
		})
		time.Sleep(500 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	if after := versions(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("an unchanged listener's objects were written: resourceVersions %v, then %v", before, after)
	}
}

// TestListenerServiceNameTaken checks that a NetworkService of one of a
// listener's names that the listener does not control is left alone, named
// in Programmed's message and recorded in an Event, while the listener's
// other services are written.
func TestListenerServiceNameTaken(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	foreign := netService(gatewayNS, udp443, "2001:db8:100::77", bgpv1alpha1.NetworkServiceProtocolUDP, 443)
	foreign.Spec.VPCRef = "othervpc"
	foreign.Spec.BackendSelector = webSelector
	f.create(&foreign)
	f.acceptedListener()
	eventually(t, "the listener's other service", func() bool { return f.netsvc(tcp443) != nil })
	eventually(t, "Programmed to name the foreign service", func() bool {
		c := meta.FindStatusCondition(f.listener(publicListener).Status.Conditions,
			galacticv1alpha1.EdgeListenerProgrammed)
		return c != nil && strings.Contains(c.Message, udp443)
	})
	if s := f.netsvc(udp443); s.Spec.EdgeListenerRef != nil || len(s.OwnerReferences) > 0 {
		t.Errorf("the foreign NetworkService was written: %+v", s)
	}
	eventually(t, "a NetworkServiceNameTaken Event", func() bool {
		var list eventsv1.EventList
		if err := f.admin.List(ctx, &list, client.InNamespace(gatewayNS)); err != nil {
			t.Fatal(err)
		}
		for _, e := range list.Items {
			if e.Reason == ReasonServiceNameTaken && e.Regarding.Name == publicListener {
				return true
			}
		}
		return false
	})
}
