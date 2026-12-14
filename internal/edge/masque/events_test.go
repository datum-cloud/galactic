// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
)

// hourRetry is a retry so long that whatever the adapter does within a test it
// does on a watch event.
const hourRetry = time.Hour

// run runs the adapter's loops until the test ends, once its watches are up.
func (h *harness) run() {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan error, 1)
	go func() { ran <- h.a.Run(ctx) }()
	h.t.Cleanup(func() {
		cancel()
		if err := <-ran; err != nil {
			h.t.Errorf("Run: %v", err)
		}
	})
	waitFor(h.t, "the adapter's watches", h.a.watching)
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPreparationWakesOnProgrammedAttachment holds an attachment unprogrammed
// while a request waits for it. With no retry in reach, only the watch can
// end the wait, and it does when the attachment is programmed.
func TestPreparationWakesOnProgrammedAttachment(t *testing.T) {
	h := newHarness(t)
	h.retry = hourRetry
	h.start()
	h.run()
	h.setCore(nil, h.accepted)
	type result struct {
		l   connectip.Lease
		err error
	}
	done := make(chan result, 1)
	go func() {
		l, err := h.a.Admit(context.Background(), credA1, testVPCName)
		done <- result{l, err}
	}()
	var att galacticv1alpha1.EdgeAttachment
	name := provider.AttachmentName(grants[credA1].Service.UID, testPod)
	waitUntil(t, "the attachment to be requested", func() bool {
		return h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: name}, &att) == nil
	})
	select {
	case r := <-done:
		t.Fatalf("admitted before the attachment was programmed: %v", r.err)
	case <-time.After(100 * time.Millisecond):
	}
	h.setCore(h.programmed, h.accepted)
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("admission after the attachment was programmed: %v", r.err)
		}
		_ = r.l.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not wake when its attachment was programmed")
	}
}

// TestAttachmentDeletionEndsRequestOnItsEvent deletes the attachment of an
// open request. The check that ends the request runs on the watch event.
func TestAttachmentDeletionEndsRequestOnItsEvent(t *testing.T) {
	h := newHarness(t)
	h.retry = hourRetry
	h.start()
	h.run()
	l := h.admit(credA1)
	att := h.attachment(grants[credA1].Service)
	if err := h.c.Delete(context.Background(), att); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the request outlived its attachment")
	}
	_ = l.Close()
}

// TestRouteRevocationEndsRequestOnItsEvent has core stop accepting a route:
// the request ends on the route's event.
func TestRouteRevocationEndsRequestOnItsEvent(t *testing.T) {
	h := newHarness(t)
	h.retry = hourRetry
	h.start()
	h.run()
	l := h.admit(credA1)
	// The harness's core accepts every route it sees; it stops, so the
	// revocation below is the last word on the route.
	h.setCore(nil, nil)
	rt := h.route(credA1)
	rt.Status.Accepted = nil
	if err := h.c.Status().Update(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the request outlived its route's acceptance")
	}
	_ = l.Close()
}

// TestIdleAttachmentDeletedAtItsDeadline checks the one wait the adapter
// makes without a watch event: an attachment no request holds is deleted
// when its idle time ends, which a timer set for that deadline brings about.
func TestIdleAttachmentDeletedAtItsDeadline(t *testing.T) {
	h := newHarness(t)
	h.retry = hourRetry
	h.beforeStart = func(a *Adapter) { a.cfg.Idle = 50 * time.Millisecond }
	h.start()
	h.run()
	l := h.admit(credA1)
	svc := grants[credA1].Service
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	h.clock.advance(time.Second)
	waitUntil(t, "the idle attachment to be deleted", func() bool {
		var att galacticv1alpha1.EdgeAttachment
		err := h.c.Get(context.Background(),
			client.ObjectKey{Namespace: testNS, Name: provider.AttachmentName(svc.UID, testPod)}, &att)
		return apierrors.IsNotFound(err)
	})
}

func TestRunNeedsAClientThatWatches(t *testing.T) {
	h := newHarness(t)
	h.start()
	h.a.cfg.Client = readOnly{h.c}
	if err := h.a.Run(context.Background()); err == nil {
		t.Fatal("Run started with a client that cannot watch")
	}
}

// readOnly hides its client's Watch.
type readOnly struct{ client.Client }

// TestListenerServesOnWatchEvents runs the listener's loop with no retry in
// reach. It requests its attachment, binds when the attachment is programmed
// and reports it Ready, each on the event the step before it caused.
func TestListenerServesOnWatchEvents(t *testing.T) {
	lh := newListenerHarnessRetrying(t, nil, loopback4, hourRetry)
	lh.run()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		lh.l.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitUntil(t, "the listener to serve", lh.l.Serving)
	waitUntil(t, "the listener attachment to be Ready", func() bool {
		att := lh.listenerAttachment()
		return att != nil && meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady)
	})
	// A lease change reaches the listener without a retry too: losing the
	// lease takes the listener off Ready.
	lh.a.setLease(nil)
	waitUntil(t, "the listener attachment to leave Ready", func() bool {
		att := lh.listenerAttachment()
		c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady)
		return c != nil && c.Status == metav1.ConditionFalse && c.Reason == "AwaitingLease"
	})
}

// TestListenerBindingPokesWhatReadsServing: the listener tells its owner each
// time it binds, which is when Serving becomes true, and not when a pass
// leaves the binding as it was.
func TestListenerBindingPokesWhatReadsServing(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	if got := lh.bound.Load(); got != 1 {
		t.Fatalf("Bound ran %d times after the first binding, want 1", got)
	}
	if err := lh.l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := lh.bound.Load(); got != 1 {
		t.Fatalf("Bound ran %d times with the binding unchanged, want 1", got)
	}
}

// TestListenerAttachmentReadPokesItsOwner: the listener tells its owner when
// it creates its attachment, which is when the attachment exists to be
// compared with an acknowledgment, and names it once the service resolves.
func TestListenerAttachmentReadPokesItsOwner(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	if got := lh.attached.Load(); got != 1 {
		t.Fatalf("Attached ran %d times after the attachment was created, want 1", got)
	}
	if lh.l.AttachmentName() == "" {
		t.Fatal("the listener names no attachment once it resolved its service")
	}
	if err := lh.l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := lh.attached.Load(); got != 1 {
		t.Fatalf("Attached ran %d times with the attachment unchanged, want 1", got)
	}
}

// TestListenerReplacedAttachmentPokesItsOwner: an attachment deleted and
// recreated under its name has another UID, and its creation is after what
// was acknowledged, so the owner is told again.
func TestListenerReplacedAttachmentPokesItsOwner(t *testing.T) {
	lh := newListenerHarness(t)
	old := lh.settle("Serving")
	before := lh.attached.Load()
	replacement := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: old.Namespace,
		Name: old.Name, UID: "replacement"}, Spec: old.Spec}
	if err := lh.c.Delete(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if err := lh.c.Create(context.Background(), replacement); err != nil {
		t.Fatal(err)
	}
	_ = lh.l.reconcile(context.Background())
	if got := lh.attached.Load() - before; got != 1 {
		t.Fatalf("Attached ran %d times for a replaced attachment, want 1", got)
	}
	_ = lh.l.reconcile(context.Background())
	if got := lh.attached.Load() - before; got != 1 {
		t.Fatalf("Attached ran %d times with the replacement unchanged, want 1", got)
	}
}

// TestLeaseChangesPokeTheirOwner: Config.LeaseChanged runs when the lease is
// gained or changed, which is when Ready changes, and not when it renews
// unchanged.
func TestLeaseChangesPokeTheirOwner(t *testing.T) {
	h := newHarness(t)
	var changed atomic.Int64
	h.beforeStart = func(a *Adapter) { a.cfg.LeaseChanged = func() { changed.Add(1) } }
	h.start()
	if got := changed.Load(); got != 1 {
		t.Fatalf("LeaseChanged ran %d times when the lease was first held, want 1", got)
	}
	l, ok := h.a.heldLease()
	if !ok {
		t.Fatal("no lease held")
	}
	renewed := l
	renewed.Deadline += time.Minute
	h.a.setLease(&renewed)
	if got := changed.Load(); got != 1 {
		t.Fatalf("LeaseChanged ran for a renewal of the same lease: %d times", got)
	}
	next := l
	next.Epoch++
	h.a.setLease(&next)
	if got := changed.Load(); got != 2 {
		t.Fatalf("LeaseChanged ran %d times after a new epoch, want 2", got)
	}
	h.a.setLease(nil)
	if got := changed.Load(); got != 3 {
		t.Fatalf("LeaseChanged ran %d times after the lease was lost, want 3", got)
	}
}
