// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
)

// TestListenerAdmission checks every Accepted reason: a provider that is
// missing, unapproved or lacks PublicListener; a service that is missing,
// lacks a capability, grants another VPC, has expired or already serves an
// older listener; an address outside the gateway VIP prefixes; and an
// address another service or an older listener already serves.
func TestListenerAdmission(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	f.newProvider("sockets-only")
	f.newProvider("unapproved", PublicListener)
	f.setApproved("unapproved", false)
	f.start(f.listenerConfig())
	vpc := f.readyVPC()
	accepted, programmed := galacticv1alpha1.EdgeListenerAccepted, galacticv1alpha1.EdgeListenerProgrammed
	expectRefused := func(name, reason string) {
		t.Helper()
		f.expectCondition(name, accepted, metav1.ConditionFalse, reason)
		f.expectCondition(name, programmed, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends)
	}

	// The provider.
	for i, p := range []string{"missing", "sockets-only", "unapproved"} {
		l := listenerObject("by-"+p, ingressSvc, addrIn(vipPool[0], uint64(0x200+i)).String())
		l.Spec.ProviderRef.Name = p
		f.create(l)
		expectRefused(l.Name, galacticv1alpha1.EdgeListenerReasonProviderNotApproved)
	}

	// The service.
	notGranted := galacticv1alpha1.EdgeListenerReasonCapabilityNotGranted
	f.newListener("no-service", "missing", "2001:db8:100::301")
	expectRefused("no-service", notGranted)
	f.newService("sockets", vpc, []string{SocketAccess}, nil)
	f.newListener("no-capability", "sockets", "2001:db8:100::302")
	expectRefused("no-capability", notGranted)
	other := f.ingressVPC(providerName).DeepCopy()
	other.UID = "00000000-0000-0000-0000-000000000000"
	f.newService("other-vpc", other, []string{SocketAccess, PublicListener}, nil)
	f.newListener("wrong-vpc", "other-vpc", "2001:db8:100::303")
	expectRefused("wrong-vpc", notGranted)
	f.newService("expired", vpc, []string{SocketAccess, PublicListener}, func(s *galacticv1alpha1.EdgeService) {
		s.Spec.ValidUntil = &metav1.Time{Time: time.Now().Add(time.Second)}
	})
	f.newListener("expired", "expired", "2001:db8:100::304")
	expectRefused("expired", notGranted)

	// The service's own Admitted condition: False, then True, then stale
	// once the service's generation moves.
	unadmitted := f.newService("unadmitted", vpc, []string{SocketAccess, PublicListener}, nil)
	f.admitService(unadmitted, metav1.ConditionFalse)
	f.newListener("unadmitted", "unadmitted", "2001:db8:100::305")
	expectRefused("unadmitted", notGranted)
	f.admitService(unadmitted, metav1.ConditionTrue)
	f.expectCondition("unadmitted", accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAccepted)
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		f.get(client.ObjectKeyFromObject(unadmitted), unadmitted)
		unadmitted.Spec.DrainSeconds = ptr.To[int32](10)
		return f.admin.Update(ctx, unadmitted)
	}); err != nil {
		t.Fatal(err)
	}
	// An accepted listener keeps its services while the condition catches up,
	// and says it is waiting.
	f.expectCondition("unadmitted", accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAwaitingAdmission)
	udp := ServiceName("unadmitted", galacticv1alpha1.EdgeListenerProtocolUDP, 443)
	tcp := ServiceName("unadmitted", galacticv1alpha1.EdgeListenerProtocolTCP, 443)
	for _, n := range []string{udp, tcp} {
		if f.netsvc(n) == nil {
			t.Fatalf("NetworkService %s was deleted while the EdgeService's admission was a generation behind", n)
		}
	}
	f.admitService(unadmitted, metav1.ConditionTrue)
	f.expectCondition("unadmitted", accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAccepted)
	// A current Admitted False withdraws the services.
	f.admitService(unadmitted, metav1.ConditionFalse)
	expectRefused("unadmitted", notGranted)
	if err := f.admin.Delete(ctx, f.listener("unadmitted")); err != nil {
		t.Fatal(err)
	}

	// The addresses.
	f.newService(ingressSvc, vpc, []string{SocketAccess, PublicListener}, nil)
	f.newListener("outside", ingressSvc, "2001:db8:200::10")
	expectRefused("outside", galacticv1alpha1.EdgeListenerReasonAddressOutsidePool)
	if err := f.admin.Delete(ctx, f.listener("outside")); err != nil {
		t.Fatal(err)
	}

	// Only an older gateway-namespace service the gateway serves claims the
	// address, as the gateway decides: not a project-namespace service,
	// which always loses to a gateway one, and not one the gateway refused.
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tenantNS}})
	service := func(namespace, name string) *bgpv1alpha1.NetworkService {
		s := netService(namespace, name, vip4, bgpv1alpha1.NetworkServiceProtocolTCP, 443)
		s.Spec.VPCRef = "tenantvpc"
		s.Spec.BackendSelector = webSelector
		f.create(&s)
		return &s
	}
	service(tenantNS, "web")
	refusedSvc := service(gatewayNS, "refused")
	refusedSvc.Status.Conditions = []metav1.Condition{{Type: bgpv1alpha1.ConditionTypeAccepted,
		Status: metav1.ConditionFalse, Reason: "VIPClaimed", Message: "refused", LastTransitionTime: metav1.Now()}}
	if err := f.admin.Status().Update(ctx, refusedSvc); err != nil {
		t.Fatal(err)
	}
	platform := service(gatewayNS, "platform")
	f.newListener(publicListener, ingressSvc, vip6, vip4)
	expectRefused(publicListener, galacticv1alpha1.EdgeListenerReasonAddressClaimed)
	if c := meta.FindStatusCondition(f.listener(publicListener).Status.Conditions, accepted); !strings.Contains(c.Message,
		gatewayNS+"/platform") {
		t.Errorf("AddressClaimed message = %q, want the gateway-namespace service", c.Message)
	}
	if err := f.admin.Delete(ctx, platform); err != nil {
		t.Fatal(err)
	}
	f.expectCondition(publicListener, accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAccepted)

	// A service created after the listener does not evict it.
	nextSecond()
	late := service(gatewayNS, "late")
	never(t, "a newer NetworkService evicted an accepted listener", func() bool {
		c := meta.FindStatusCondition(f.listener(publicListener).Status.Conditions, accepted)
		return c == nil || c.Status != metav1.ConditionTrue
	})
	if err := f.admin.Delete(ctx, late); err != nil {
		t.Fatal(err)
	}

	// The older listener keeps its address against a newer one, and its
	// service against a newer listener of the same service.
	f.newService("second", vpc, []string{SocketAccess, PublicListener}, nil)
	nextSecond()
	f.newListener("newer", "second", vip6)
	expectRefused("newer", galacticv1alpha1.EdgeListenerReasonAddressClaimed)
	f.newListener("same-service", ingressSvc, "2001:db8:100::99")
	expectRefused("same-service", notGranted)
	f.expectCondition(publicListener, accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAccepted)
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	f.expectCondition("newer", accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAccepted)
	f.expectCondition("same-service", accepted, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonAccepted)
}

// TestListenerBackends checks each listener attachment's serving and the
// Programmed reasons: no backends, backends ready, and only backends on a
// gateway node; and that a backend leaves the set when its provider clears
// Ready, when its drain deadline passes and when its lease is released.
func TestListenerBackends(t *testing.T) {
	f := startAPI(t)
	programmed := galacticv1alpha1.EdgeListenerProgrammed
	vpc, svc := f.acceptedListener()
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends)
	// A backend serves only once its address can be published.
	f.vrf(vpc, nodeA, "router-a", 5)

	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)
	l := f.listener(publicListener)
	if len(l.Status.Backends) != 1 {
		t.Fatalf("backends = %+v, want one", l.Status.Backends)
	}
	if b := l.Status.Backends[0]; b.Attachment != providerNS+"/"+a.att.Name || b.Node != nodeA ||
		b.Address != a.att.Status.Address || !b.Serving {
		t.Errorf("backend = %+v, want %s on %s at %s serving", b, a.att.Name, nodeA, a.att.Status.Address)
	}

	// The provider clears Ready.
	f.setReady(a, metav1.ConditionFalse)
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends)
	if f.serving()[a.att.Name] {
		t.Error("a backend that is not Ready is serving")
	}
	f.setReady(a, metav1.ConditionTrue)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)

	// A backend on a gateway node is excluded.
	f.gateway(nodeB)
	b := f.newBackend("b", svc, vpc, nodeB, 2)
	eventually(t, "the gateway node's backend to be listed", func() bool {
		s, ok := f.serving()[b.att.Name]
		return ok && !s
	})
	f.setReady(a, metav1.ConditionFalse)
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonLocalBackendsExcluded)
	f.setReady(a, metav1.ConditionTrue)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)

	// Once the gateway on that node delivers locally, its backend serves,
	// and it is excluded again when the gateway stops reporting it.
	f.vrf(vpc, nodeB, "router-b", 6)
	f.setLocalDelivery(nodeB, true)
	eventually(t, "the local-delivery gateway node's backend to serve", func() bool {
		return f.serving()[b.att.Name]
	})
	f.setLocalDelivery(nodeB, false)
	eventually(t, "the gateway node's backend to be excluded again", func() bool {
		s, ok := f.serving()[b.att.Name]
		return ok && !s
	})

	// A draining backend serves until its drain deadline.
	f.startDrain(a, time.Now().Add(6*time.Second).Truncate(time.Second))
	never(t, "stopped serving before the drain deadline", func() bool { return !f.serving()[a.att.Name] })
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonLocalBackendsExcluded)

	// A released lease stops a backend at once.
	c := f.newBackend("c", svc, vpc, nodeA, 3)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)
	f.releaseLease(c)
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonLocalBackendsExcluded)
	if f.serving()[c.att.Name] {
		t.Error("a backend whose lease is released is serving")
	}
}

// TestListenerLeaseExpiry checks that a backend whose provider stops
// renewing its lease stops serving when the lease expires by the wall clock
// less the cell's maximum skew, not at the expiry itself, and Programmed
// follows; and that a renewal brings it back.
func TestListenerLeaseExpiry(t *testing.T) {
	f := startAPI(t)
	programmed := galacticv1alpha1.EdgeListenerProgrammed
	cfg := f.listenerConfig()
	cfg.LeaseDuration = 8 * time.Second
	f.start(cfg)
	vpc := f.readyVPC()
	f.vrf(vpc, nodeA, "router-a", 5)
	svc := f.newService(ingressSvc, vpc, []string{SocketAccess, PublicListener}, nil)
	f.newListener(publicListener, ingressSvc, vip6, vip4)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)
	expiry, held, err := provider.LeaseExpiry(context.Background(), f.admin, a.inst, cfg.LeaseDuration)
	if err != nil || !held {
		t.Fatalf("lease expiry: held %t, %v", held, err)
	}
	// The backend must stop at expiry less MaxSkew. Serving until the
	// expiry itself is MaxSkew late, which this bound rejects.
	want := expiry.Add(-cfg.MaxSkew)
	var stopped time.Time
	eventually(t, "the backend to stop serving", func() bool {
		if !f.serving()[a.att.Name] {
			stopped = time.Now()
			return true
		}
		return false
	})
	if stopped.Before(want) || stopped.After(want.Add(cfg.MaxSkew/2)) {
		t.Errorf("the backend stopped serving at %s relative to its lease expiry, want %s plus at most %s",
			stopped.Sub(expiry), -cfg.MaxSkew, cfg.MaxSkew/2)
	}
	f.expectCondition(publicListener, programmed, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends)
	f.renewLease(a)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)
}

// TestListenerBackendInstance checks that an attachment serves only on a
// lease its own pod holds on its own node: an attachment behind an instance
// of another pod, one whose node is not its instance's, and one of another
// provider never serve, while the instance's own attachment does.
func TestListenerBackendInstance(t *testing.T) {
	f := startAPI(t)
	programmed := galacticv1alpha1.EdgeListenerProgrammed
	vpc, svc := f.acceptedListener()
	// Both nodes can publish a backend, so only the instance checks stand
	// between these attachments and serving.
	f.vrf(vpc, nodeA, "router-a", 5)
	f.vrf(vpc, "edge-3", "router-c", 7)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectCondition(publicListener, programmed, metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady)

	// A replaced pod's attachment names its successor's instance.
	stale := f.newAttachment("stale", a.inst, svc, vpc, nodeA, 2, func(att *galacticv1alpha1.EdgeAttachment) {
		att.Spec.PodUID = "pod-replaced"
	})
	// An attachment of the instance's pod reported on another node.
	moved := f.newAttachment("moved", a.inst, svc, vpc, "edge-3", 3, nil)
	// An attachment of another provider on the instance's lease.
	foreign := f.newAttachment("foreign", a.inst, svc, vpc, nodeA, 4, func(att *galacticv1alpha1.EdgeAttachment) {
		att.Spec.ProviderRef.Name = "other"
	})
	eventually(t, "every attachment to be listed", func() bool { return len(f.serving()) == 4 })
	never(t, "an attachment served on a lease its pod and node do not hold", func() bool {
		s := f.serving()
		return !s[a.att.Name] || s[stale.att.Name] || s[moved.att.Name] || s[foreign.att.Name]
	})

	// Back on its instance's node, the attachment serves.
	f.attachmentStatus(moved, func(s *galacticv1alpha1.EdgeAttachmentStatus) { s.NodeName = nodeA })
	eventually(t, "the attachment on its instance's node to serve", func() bool { return f.serving()[moved.att.Name] })
}
