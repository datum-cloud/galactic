// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
)

// acceptedOnly is the status core gives a route it accepts, before the node has
// opened its gate and routed its prefix.
func (h *harness) acceptedOnly(rt *galacticv1alpha1.EdgeRoute) {
	h.accepted(rt)
	meta.SetStatusCondition(&rt.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeRoutePublished,
		Status: metav1.ConditionFalse, Reason: "AwaitingRouter"})
}

func (h *harness) publish(credential string) {
	h.t.Helper()
	h.coreMu.Lock()
	defer h.coreMu.Unlock()
	rt := h.route(credential)
	meta.SetStatusCondition(&rt.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeRoutePublished,
		Status: metav1.ConditionTrue, Reason: "Published"})
	if err := h.c.Status().Update(context.Background(), rt); err != nil {
		h.t.Fatal(err)
	}
}

// unpublished admits credential on a route that core accepts and does not
// publish, and opens its packet path. It returns the host end of its device.
func (h *harness) unpublished(credential string) (connectip.Lease, connectip.BackendSession, *os.File) {
	h.t.Helper()
	h.setCore(h.programmed, h.acceptedOnly)
	began := time.Now()
	l := h.admit(credential)
	if d := time.Since(began); d > h.a.cfg.Hold/2 {
		h.t.Fatalf("admitted after %v: the request waited for its route to be published", d)
	}
	s, err := h.a.Open(context.Background(), l.Info())
	if err != nil {
		h.t.Fatal(err)
	}
	return l, s, h.host(deviceName(h.attachment(svcA)))
}

// received reads the next client packet the device's host end got, or returns
// "" when there is none within d.
func received(t *testing.T, host *os.File, d time.Duration) string {
	t.Helper()
	if err := host.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := host.Read(buf)
	if err != nil {
		return ""
	}
	return string(buf[n-1 : n])
}

func numbered(i byte) []byte {
	p := packet("fd00:10::9")
	p[len(p)-1] = '0' + i
	return p
}

// unpublishedInTime is how many requests' first packets were let go before
// their route was published.
func unpublishedInTime(t *testing.T) uint64 {
	t.Helper()
	var pb dto.Metric
	if err := publicationDuration.WithLabelValues(publicationTimedOut).(prometheus.Metric).Write(&pb); err != nil {
		t.Fatal(err)
	}
	return pb.GetHistogram().GetSampleCount()
}

// TestFirstPacketsWaitForPublishedRoute: a request is admitted without waiting
// for its route to be published, and its first packets are forwarded, all and in
// order, once it is.
func TestFirstPacketsWaitForPublishedRoute(t *testing.T) {
	for _, credential := range []string{credA1, credToken} {
		t.Run(credential, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			h.a.cfg.Hold = 30 * time.Second
			l, s, host := h.unpublished(credential)
			defer func() { _ = l.Close() }()
			written := make(chan error, 1)
			go func() {
				for i := range byte(3) {
					if err := s.WritePacket(numbered(i)); err != nil {
						written <- err
						return
					}
				}
				written <- nil
			}()
			if got := received(t, host, 50*time.Millisecond); got != "" {
				t.Fatalf("packet %s was forwarded before the route was published", got)
			}
			h.publish(credential)
			for _, want := range []string{"0", "1", "2"} {
				if got := received(t, host, 2*time.Second); got != want {
					t.Fatalf("got packet %q, want %q", got, want)
				}
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
			expectLive(t, l, "its first packets being held")
		})
	}
}

// TestFirstPacketsWithoutPublishedRoute: a route that is never published, as
// without the node's router, holds the first packet for Config.Hold and no later
// one.
func TestFirstPacketsWithoutPublishedRoute(t *testing.T) {
	h := newHarness(t)
	h.start()
	h.a.cfg.Hold = 200 * time.Millisecond
	before := unpublishedInTime(t)
	l, s, host := h.unpublished(credA1)
	defer func() { _ = l.Close() }()
	began := time.Now()
	for i := range byte(2) {
		if err := s.WritePacket(numbered(i)); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(began); d < 100*time.Millisecond || d > time.Second {
		t.Fatalf("held for %v, want about %v", d, h.a.cfg.Hold)
	}
	if got := received(t, host, time.Second); got != "0" {
		t.Fatalf("got packet %q, want the first", got)
	}
	if got := unpublishedInTime(t) - before; got != 1 {
		t.Fatalf("counted %v times, want once", got)
	}
}

// TestEndUnblocksHeldPacket: a request that ends while its first packet is held
// neither forwards it nor keeps its writer waiting.
func TestEndUnblocksHeldPacket(t *testing.T) {
	h := newHarness(t)
	h.start()
	h.a.cfg.Hold = 30 * time.Second
	before := unpublishedInTime(t)
	l, s, host := h.unpublished(credA1)
	written := make(chan error, 1)
	go func() { written <- s.WritePacket(numbered(0)) }()
	h.a.Revoke("a1")
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("the packet was forwarded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the writer still waits")
	}
	if got := received(t, host, 50*time.Millisecond); got != "" {
		t.Fatalf("packet %s of an ended request was forwarded", got)
	}
	_ = l.Close()
	if got := unpublishedInTime(t) - before; got != 0 {
		t.Fatal("an ended request counts as not published in time")
	}
}

// TestCloseUnblocksHeldPacket: the server closes a request's packet path when
// its client leaves, and waits for the writer before it ends the request. A held
// packet does not keep the request's place meanwhile, nor count against its
// route.
func TestCloseUnblocksHeldPacket(t *testing.T) {
	h := newHarness(t)
	h.start()
	h.a.cfg.Hold = 30 * time.Second
	before := unpublishedInTime(t)
	l, s, host := h.unpublished(credA1)
	written := make(chan error, 1)
	go func() { written <- s.WritePacket(numbered(0)) }()
	time.Sleep(20 * time.Millisecond)
	for range 2 {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("the packet was forwarded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the writer still waits")
	}
	_ = l.Close()
	if got := received(t, host, 50*time.Millisecond); got != "" {
		t.Fatalf("packet %s was forwarded after the packet path closed", got)
	}
	<-l.(*session).routed
	if got := unpublishedInTime(t) - before; got != 0 {
		t.Fatal("a client that left counts as a route not published in time")
	}
}

// TestPublishedNamesItsClaim: a published route whose accepted holder is not the
// request's says nothing about the request's path.
func TestPublishedNamesItsClaim(t *testing.T) {
	for name, change := range map[string]func(*galacticv1alpha1.EdgeRouteHolder){
		"another epoch":      func(a *galacticv1alpha1.EdgeRouteHolder) { a.Epoch++ },
		"another attachment": func(a *galacticv1alpha1.EdgeRouteHolder) { a.AttachmentUID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			h.a.cfg.Hold = 30 * time.Second
			l, s, host := h.unpublished(credA1)
			defer func() { _ = l.Close() }()
			h.setCore(h.programmed, nil)
			rt := h.route(credA1)
			change(rt.Status.Accepted)
			if err := h.c.Status().Update(context.Background(), rt); err != nil {
				t.Fatal(err)
			}
			h.publish(credA1)
			go func() { _ = s.WritePacket(numbered(0)) }()
			if got := received(t, host, 50*time.Millisecond); got != "" {
				t.Fatal("forwarded on another claim's publication")
			}
			_ = s.Close()
		})
	}
}
