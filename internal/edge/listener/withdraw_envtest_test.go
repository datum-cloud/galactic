// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"net/netip"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/cloud/identifier"
)

// servedListener starts the controllers with cfg and makes the accepted
// listener publicListener with one published backend on nodeA, returning
// the backend and the controllers' stop function.
func (f *fixture) servedListener(cfg Config) (*listenerBackend, func()) {
	f.t.Helper()
	stop := f.start(cfg)
	vpc := f.readyVPC()
	svc := f.newService(ingressSvc, vpc, []string{SocketAccess, PublicListener}, nil)
	f.newListener(publicListener, ingressSvc, vip6, vip4)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAccepted)
	f.vrf(vpc, nodeA, "router-a", 5)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectPublished(a, true)
	eventually(f.t, "a NetworkService per port", func() bool {
		return f.netsvc(udp443) != nil && f.netsvc(tcp443) != nil
	})
	return a, stop
}

// servicesGoneAt waits for the listener's AnnotationServicesGone and
// returns it.
func (f *fixture) servicesGoneAt() time.Time {
	f.t.Helper()
	var at time.Time
	eventually(f.t, "the services-gone instant to be recorded", func() bool {
		l := f.listener(publicListener)
		if l == nil {
			return false
		}
		t, err := time.Parse(time.RFC3339Nano, l.Annotations[AnnotationServicesGone])
		at = t
		return err == nil
	})
	return at
}

// TestListenerWithdrawDelay checks that a deleted listener's /128s stay for
// the withdraw delay after its NetworkServices are gone, while the gateways
// drain them, and only then go with the listener.
func TestListenerWithdrawDelay(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	cfg := f.listenerConfig()
	cfg.WithdrawDelay = 6 * time.Second
	a, _ := f.servedListener(cfg)
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the services to go", func() bool { return f.netsvc(udp443) == nil && f.netsvc(tcp443) == nil })
	gone := f.servicesGoneAt()
	never(t, "withdrew the /128 or released the listener within the delay", func() bool {
		return f.advertisement(a) == nil || f.listener(publicListener) == nil
	})
	f.expectPublished(a, false)
	if withdrawn := time.Now(); withdrawn.Before(gone.Add(cfg.WithdrawDelay)) {
		t.Errorf("withdrawn at %s, before the services-gone instant %s plus the delay", withdrawn, gone)
	}
	eventually(t, "the listener to be released", func() bool { return f.listener(publicListener) == nil })
}

// TestListenerWithdrawDelayRestart checks that a restart of core during the
// hold does not shorten it: the instant the services went is read back.
func TestListenerWithdrawDelayRestart(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	cfg := f.listenerConfig()
	cfg.WithdrawDelay = 10 * time.Second
	a, stop := f.servedListener(cfg)
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	gone := f.servicesGoneAt()
	stop()
	time.Sleep(3 * time.Second)
	f.start(cfg)
	// The restarted controller reads the recorded instant back rather than
	// starting the hold again.
	if got := f.servicesGoneAt(); !got.Equal(gone) {
		t.Errorf("the restart moved the services-gone instant from %s to %s", gone, got)
	}
	f.expectPublished(a, false)
	if withdrawn := time.Now(); withdrawn.Before(gone.Add(cfg.WithdrawDelay)) {
		t.Errorf("withdrawn at %s after a restart, before the services-gone instant %s plus the delay", withdrawn, gone)
	}
}

// TestListenerHeldWithdrawsNonServing checks that while a deleted
// listener's NetworkServices are held by the gateway, a backend whose
// attachment goes, or whose provider clears Ready, loses its /128, and one
// that still serves keeps it.
func TestListenerHeldWithdrawsNonServing(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	a, _ := f.servedListener(f.listenerConfig())
	vpc, svc := f.ingressVPC(providerName), &galacticv1alpha1.EdgeService{}
	f.get(client.ObjectKey{Namespace: gatewayNS, Name: ingressSvc}, svc)
	b := f.newBackend("b", svc, vpc, nodeA, 2)
	c := f.newBackend("c", svc, vpc, nodeA, 3)
	f.expectPublished(b, true)
	f.expectPublished(c, true)
	for _, n := range []string{udp443, tcp443} {
		f.holdService(n, true)
	}
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the services to be deleting", func() bool {
		s := f.netsvc(udp443)
		return s != nil && !s.DeletionTimestamp.IsZero()
	})
	if err := f.admin.Delete(ctx, a.att); err != nil {
		t.Fatal(err)
	}
	f.expectPublished(a, false)
	f.setReady(b, metav1.ConditionFalse)
	f.expectPublished(b, false)
	never(t, "withdrew a backend that still serves while the services exist", func() bool {
		return f.advertisement(c) == nil || f.netsvc(udp443) == nil
	})
}

// TestListenerHeldWithdrawsMoved checks that while a deleted listener's
// NetworkServices drain, a backend whose attachment changes address or
// moves to another gVPC loses its old /128, though it is still ready and
// leased, and a backend that did not move keeps its /128.
func TestListenerHeldWithdrawsMoved(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	a, _ := f.servedListener(f.listenerConfig())
	vpc, svc := f.ingressVPC(providerName), &galacticv1alpha1.EdgeService{}
	f.get(client.ObjectKey{Namespace: gatewayNS, Name: ingressSvc}, svc)
	readdressed := f.newBackend("b", svc, vpc, nodeA, 2)
	moved := f.newBackend("c", svc, vpc, nodeA, 3)
	f.expectPublished(readdressed, true)
	f.expectPublished(moved, true)
	for _, n := range []string{udp443, tcp443} {
		f.holdService(n, true)
	}
	if err := f.admin.Delete(ctx, f.listener(publicListener)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the services to be deleting", func() bool {
		s := f.netsvc(udp443)
		return s != nil && !s.DeletionTimestamp.IsZero()
	})
	network := netip.MustParsePrefix(string(vpc.Spec.Networks[0]))
	f.attachmentStatus(readdressed, func(s *galacticv1alpha1.EdgeAttachmentStatus) {
		s.Address = addrIn(network, 0x1ff).String()
	})
	other, err := identifier.VPCBase62(ingressIdentity + 9)
	if err != nil {
		t.Fatal(err)
	}
	f.attachmentStatus(moved, func(s *galacticv1alpha1.EdgeAttachmentStatus) { s.VPC = other })
	f.expectPublished(readdressed, false)
	f.expectPublished(moved, false)
	never(t, "withdrew a backend that did not move while the services exist", func() bool {
		return f.advertisement(a) == nil || f.netsvc(udp443) == nil
	})
}
