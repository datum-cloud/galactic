// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// gatewayFinalizer is the finalizer the gateway holds a NetworkService with
// until it has withdrawn the service's addresses.
const gatewayFinalizer = "galactic.datum.net/networkservice-teardown"

var (
	udp443 = ServiceName(publicListener, galacticv1alpha1.EdgeListenerProtocolUDP, 443)
	tcp443 = ServiceName(publicListener, galacticv1alpha1.EdgeListenerProtocolTCP, 443)
)

// netsvc reads the named NetworkService in the gateway namespace, or nil.
func (f *fixture) netsvc(name string) *bgpv1alpha1.NetworkService {
	f.t.Helper()
	var s bgpv1alpha1.NetworkService
	if !f.get(client.ObjectKey{Namespace: gatewayNS, Name: name}, &s) {
		return nil
	}
	return &s
}

// updateListener changes the listener named name with mutate.
func (f *fixture) updateListener(name string, mutate func(*galacticv1alpha1.EdgeListener)) {
	f.t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		l := f.listener(name)
		mutate(l)
		return f.admin.Update(context.Background(), l)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// holdService adds or removes the gateway's finalizer on the named
// NetworkService, as galactic-gateway does.
func (f *fixture) holdService(name string, hold bool) {
	f.t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		s := f.netsvc(name)
		if s == nil {
			return nil
		}
		if hold {
			controllerutil.AddFinalizer(s, gatewayFinalizer)
		} else {
			controllerutil.RemoveFinalizer(s, gatewayFinalizer)
		}
		return f.admin.Update(context.Background(), s)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// TestListenerServices checks that core writes one NetworkService per port
// of an accepted listener, with the listener's addresses, ports, affinity
// and health check in the ingress gVPC, follows the listener's changes,
// deletes the service of a port no longer listed, and deletes every service
// of a listener no longer accepted.
func TestListenerServices(t *testing.T) {
	f := startAPI(t)
	vpc, _ := f.acceptedListener()
	l := f.listener(publicListener)
	eventually(t, "a NetworkService per port", func() bool {
		return f.netsvc(udp443) != nil && f.netsvc(tcp443) != nil
	})
	if !controllerutil.ContainsFinalizer(l, Finalizer) {
		t.Errorf("listener finalizers = %v, want %s", l.Finalizers, Finalizer)
	}
	for name, port := range map[string]galacticv1alpha1.EdgeListenerPort{
		udp443: {Protocol: galacticv1alpha1.EdgeListenerProtocolUDP, Port: 443, BackendPort: 8443},
		tcp443: {Protocol: galacticv1alpha1.EdgeListenerProtocolTCP, Port: 443, BackendPort: 8443},
	} {
		s := f.netsvc(name)
		sp := s.Spec
		if sp.VPCRef != vpc.Status.VPC || !slices.Equal(sp.VIPAddresses, []string{vip6, vip4}) ||
			string(sp.Protocol) != string(port.Protocol) || sp.Port != port.Port ||
			sp.BackendPort != port.BackendPort ||
			sp.SessionAffinity != bgpv1alpha1.NetworkServiceSessionAffinityClientIPAndProtocol ||
			sp.EdgeListenerRef == nil || sp.EdgeListenerRef.Name != publicListener || len(sp.BackendSelector.MatchLabels) > 0 {
			t.Errorf("NetworkService %s spec = %+v", name, sp)
		}
		hc := sp.HealthCheck
		if hc == nil || hc.Port != 8443 || hc.FailurePolicy != bgpv1alpha1.NetworkServiceHealthFailOpen {
			t.Errorf("NetworkService %s health check = %+v", name, sp.HealthCheck)
		}
		if !metav1.IsControlledBy(s, l) {
			t.Errorf("NetworkService %s owners = %+v", name, s.OwnerReferences)
		}
	}

	// A port removed, and the health check and affinity changed.
	f.updateListener(publicListener, func(l *galacticv1alpha1.EdgeListener) {
		l.Spec.Ports = l.Spec.Ports[1:]
		l.Spec.HealthPort = ptr.To[int32](9000)
		l.Spec.FailurePolicy = galacticv1alpha1.EdgeListenerFailClosed
		l.Spec.SessionAffinity = galacticv1alpha1.EdgeListenerSessionAffinityClientIP
	})
	eventually(t, "the removed port's NetworkService to go and the other to follow", func() bool {
		s := f.netsvc(tcp443)
		return f.netsvc(udp443) == nil && s != nil && s.Spec.HealthCheck.Port == 9000 &&
			s.Spec.HealthCheck.FailurePolicy == bgpv1alpha1.NetworkServiceHealthFailClosed &&
			s.Spec.SessionAffinity == bgpv1alpha1.NetworkServiceSessionAffinityClientIP
	})

	// A listener no longer accepted loses its services, and gets them back
	// once accepted again.
	f.setApproved(providerName, false)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonProviderNotApproved)
	eventually(t, "a refused listener's NetworkService to go", func() bool { return f.netsvc(tcp443) == nil })
	f.setApproved(providerName, true)
	eventually(t, "the NetworkService to return", func() bool { return f.netsvc(tcp443) != nil })
}

// TestListenerDeletionOrder checks that a listener's /128s outlive its
// NetworkServices, which the gateway holds until it has withdrawn their
// addresses: when the listener is refused, and when it is deleted, in which
// case its finalizer goes only once both are gone.
func TestListenerDeletionOrder(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	vpc, svc := f.acceptedListener()
	f.vrf(vpc, nodeA, "router-a", 5)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectPublished(a, true)
	eventually(t, "a NetworkService per port", func() bool {
		return f.netsvc(udp443) != nil && f.netsvc(tcp443) != nil
	})
	hold := func(on bool) {
		for _, n := range []string{udp443, tcp443} {
			f.holdService(n, on)
		}
	}

	// Refused: the services go first, then the /128.
	hold(true)
	f.setApproved(providerName, false)
	eventually(t, "the services to be deleting", func() bool {
		s := f.netsvc(udp443)
		return s != nil && !s.DeletionTimestamp.IsZero()
	})
	never(t, "withdrew the /128 while the services exist", func() bool { return f.advertisement(a) == nil })
	hold(false)
	f.expectPublished(a, false)

	// Deleted: the same order, and the finalizer last.
	f.setApproved(providerName, true)
	f.expectPublished(a, true)
	eventually(t, "the services to return", func() bool {
		s, u := f.netsvc(tcp443), f.netsvc(udp443)
		return s != nil && u != nil && s.DeletionTimestamp.IsZero() && u.DeletionTimestamp.IsZero()
	})
	hold(true)
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the services to be deleting", func() bool {
		s := f.netsvc(tcp443)
		return s != nil && !s.DeletionTimestamp.IsZero()
	})
	never(t, "withdrew the /128 or released the listener while the services exist", func() bool {
		return f.advertisement(a) == nil || f.listener(publicListener) == nil
	})
	hold(false)
	eventually(t, "the listener to be released", func() bool {
		gone := f.listener(publicListener) == nil
		if gone && (f.advertisement(a) != nil || f.netsvc(udp443) != nil || f.netsvc(tcp443) != nil) {
			t.Fatal("the listener's finalizer went before its services and /128s")
		}
		return gone
	})
}
