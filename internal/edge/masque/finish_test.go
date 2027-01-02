// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
)

var errLost = errors.New("the reply was lost")

const (
	verbUpdate = "update"
	verbDelete = "delete"
	otherPod   = "pod-other"
)

// tokenRoute is the name of credToken's route.
func tokenRoute() string { return provider.RouteName(testVPCUID, grants[credToken].Prefix) }

// sessionGrants adds n workload sessions' grants and returns their
// credentials.
func sessionGrants(t *testing.T, n int) []string {
	t.Helper()
	creds := make([]string, n)
	for i := range creds {
		creds[i] = fmt.Sprintf("cred-session-%d", i)
		g := grants[credToken]
		g.Connector = fmt.Sprintf("session-%d", i)
		g.Principal = g.Connector
		g.Prefix = netip.MustParsePrefix(fmt.Sprintf("fd00:10:0:1:5:%x::/112", i+1))
		grants[creds[i]] = g
	}
	t.Cleanup(func() {
		for _, c := range creds {
			delete(grants, c)
		}
	})
	return creds
}

// object reads the EdgeRoute named name, or returns nil.
func (h *harness) object(name string) *galacticv1alpha1.EdgeRoute {
	h.t.Helper()
	var rt galacticv1alpha1.EdgeRoute
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: name}, &rt)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return &rt
}

// closeGates records every accepted epoch whose claim was released, or that
// force names, closed, as galactic-edge does.
func (h *harness) closeGates(force ...string) {
	h.t.Helper()
	h.coreMu.Lock()
	defer h.coreMu.Unlock()
	var list galacticv1alpha1.EdgeRouteList
	if err := h.c.List(context.Background(), &list); err != nil {
		h.t.Fatal(err)
	}
	for i := range list.Items {
		rt := &list.Items[i]
		acc := rt.Status.Accepted
		if acc == nil || rt.Status.ClosedEpoch >= acc.Epoch || !rt.Spec.Claim.Released &&
			(len(force) == 0 || force[0] != rt.Name) {
			continue
		}
		rt.Status.ClosedEpoch = acc.Epoch
		if err := h.c.Status().Update(context.Background(), rt); err != nil {
			h.t.Fatal(err)
		}
	}
}

// pass advances the clock by d and runs one finish pass.
func (h *harness) pass(d time.Duration) {
	h.t.Helper()
	h.clock.advance(d)
	if err := h.a.finishPass(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) taken(r *route) bool {
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	return r.refs > 0
}

func (h *harness) held(name string) *route {
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	return h.a.routes[name]
}

// TestEndedSessionRouteDeleted ends a workload's session beside a live one and
// a connector's: its claim is released at once, and its EdgeRoute deleted once
// its gate is recorded closed and the grace has passed. The connector's stays,
// for its reconnect.
func TestEndedSessionRouteDeleted(t *testing.T) {
	h := newHarness(t)
	h.start()
	live := h.admit(sessionGrants(t, 1)[0])
	defer func() { _ = live.Close() }()
	connector := h.admit(credA1)
	l := h.admit(credToken)
	_ = l.Close()
	_ = connector.Close()
	if !h.route(credToken).Spec.Claim.Released {
		t.Fatal("the claim waits for the finish loop to be released")
	}
	h.pass(0)
	if h.object(tokenRoute()) == nil {
		t.Fatal("deleted before the node recorded the gate closed")
	}
	h.closeGates()
	h.pass(finishRetry)
	h.pass(finishGrace - time.Millisecond)
	if h.object(tokenRoute()) == nil {
		t.Fatal("deleted before the grace passed")
	}
	h.pass(time.Millisecond)
	if h.object(tokenRoute()) != nil || h.held(tokenRoute()) != nil {
		t.Fatal("the ended session's route is still there")
	}
	h.pass(time.Hour)
	if h.route(credA1).Spec.Claim.Epoch != 1 {
		t.Fatal("the connector's route changed")
	}
	expectLive(t, live, "another session's route being deleted")
}

// TestFinishTimer checks that time alone brings the loop back while no watch is
// up: at once, by retries while the gate is open, and once the grace is over.
func TestFinishTimer(t *testing.T) {
	h := newHarness(t)
	h.start()
	until := func() time.Duration {
		at := h.a.nextFinish()
		if at.IsZero() {
			return 0
		}
		return time.Until(at).Round(100 * time.Millisecond)
	}
	l := h.admit(credToken)
	if d := until(); d != 0 {
		t.Fatalf("a live session's route is due in %v", d)
	}
	_ = l.Close()
	if h.a.nextFinish().IsZero() || until() > 0 {
		t.Fatalf("due in %v after the session ended, want now", until())
	}
	h.pass(0)
	if d := until(); d != finishRetry {
		t.Fatalf("due in %v with the gate open and no watch, want %v", d, finishRetry)
	}
	h.closeGates()
	h.pass(finishRetry)
	if d := until(); d != finishGrace {
		t.Fatalf("due in %v once closed, want %v", d, finishGrace)
	}
	h.pass(finishGrace)
	if h.object(tokenRoute()) != nil {
		t.Fatal("not deleted when due")
	}
	if d := until(); d != 0 {
		t.Fatalf("due in %v with nothing left to finish", d)
	}
}

// TestFinishKeepsOpenGate: without the node's word that the gate is closed,
// the route stays however long that takes. With no watch up, it is looked at
// every few seconds.
func TestFinishKeepsOpenGate(t *testing.T) {
	h := newHarness(t)
	h.start()
	_ = h.admit(credToken).Close()
	for range 100 {
		h.pass(finishRetry)
	}
	if h.object(tokenRoute()) == nil {
		t.Fatal("deleted while its gate may be open")
	}
	if d := time.Until(h.a.nextFinish()); d > finishRetry || d < finishRetry-time.Second {
		t.Fatalf("next look in %v, want about %v", d, finishRetry)
	}
}

// readClient counts the reads of EdgeRoutes. It runs then after each one that
// finds a released claim, until then reports true: such a read is the finish
// loop's.
type readClient struct {
	client.WithWatch
	reads atomic.Int64
	done  atomic.Bool
	then  func() bool
}

func (c *readClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	err := c.WithWatch.Get(ctx, key, obj, opts...)
	if rt, ok := obj.(*galacticv1alpha1.EdgeRoute); ok && err == nil {
		c.reads.Add(1)
		if c.then != nil && !c.done.Load() && rt.Spec.Claim != nil && rt.Spec.Claim.Released {
			c.done.Store(c.then())
		}
	}
	return err
}

// watched is a harness whose adapter runs with its watches up and reads through
// the readClient returned.
func watched(t *testing.T, then func(h *harness) bool) (*harness, *readClient) {
	t.Helper()
	h := newHarness(t)
	h.start()
	c := &readClient{WithWatch: h.a.cfg.Client.(client.WithWatch)}
	if then != nil {
		c.then = func() bool { return then(h) }
	}
	h.a.cfg.Client = c
	h.run()
	return h, c
}

// waits waits until the finish loop waits for an event of credToken's route.
func (h *harness) waits() {
	h.t.Helper()
	waitUntil(h.t, "the finish loop to wait for an event", func() bool {
		h.a.mu.Lock()
		defer h.a.mu.Unlock()
		r := h.a.routes[tokenRoute()]
		return r != nil && r.finish.waiting
	})
}

// finishes waits until only the grace is left of credToken's route, and then
// until it is deleted once that is over.
func (h *harness) finishes(why string) {
	h.t.Helper()
	waitUntil(h.t, "the grace to start on "+why, func() bool {
		h.a.mu.Lock()
		defer h.a.mu.Unlock()
		r := h.a.routes[tokenRoute()]
		return r != nil && r.finish.uid != "" && !r.finish.waiting
	})
	// The adapter's own finish loop can hold the route while a pass runs, and
	// the pass then skips it and looks again after a wait; the clock is moved
	// on so that each pass is a look once the grace is over.
	waitUntil(h.t, "the route to be deleted once the grace was over", func() bool {
		h.pass(finishGrace)
		return h.object(tokenRoute()) == nil && h.held(tokenRoute()) == nil
	})
}

// TestFinishOnEvent: with the watches up no timer runs while the gate is open,
// and the node recording it closed starts the grace.
func TestFinishOnEvent(t *testing.T) {
	h, c := watched(t, nil)
	_ = h.admit(credToken).Close()
	h.waits()
	time.Sleep(50 * time.Millisecond) // the release's own event brings a look too
	h.waits()
	reads := c.reads.Load()
	if at := h.a.nextFinish(); !at.IsZero() {
		t.Fatalf("due in %v while waiting for an event", time.Until(at))
	}
	h.pass(10 * time.Minute)
	if n := c.reads.Load() - reads; n != 0 {
		t.Fatalf("%d reads with no event", n)
	}
	h.closeGates()
	h.finishes("the gate's event")
}

// TestFinishEventDuringRead: the gate is recorded closed, and its event
// arrives, while the finish loop holds an older read of the route. The event is
// not lost.
func TestFinishEventDuringRead(t *testing.T) {
	h, _ := watched(t, func(h *harness) bool {
		waiting := func() bool {
			h.a.mu.Lock()
			defer h.a.mu.Unlock()
			r := h.a.routes[tokenRoute()]
			return r != nil && r.finish.waiting
		}
		if !waiting() {
			return false // the release's own event came, and brings another read
		}
		h.closeGates()
		for deadline := time.Now().Add(5 * time.Second); waiting(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the event did not arrive")
				break
			}
		}
		return true
	})
	l := h.admit(credToken)
	<-l.(*session).routed // the only reader left is the finish loop
	_ = l.Close()
	h.finishes("an event during a read")
}

// TestFinishDeletedByAnother: a route deleted by someone else while its gate is
// open is no longer waited for.
func TestFinishDeletedByAnother(t *testing.T) {
	h, _ := watched(t, nil)
	_ = h.admit(credToken).Close()
	h.waits()
	if err := h.c.Delete(context.Background(), h.route(credToken)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the route to be forgotten", func() bool { return h.held(tokenRoute()) == nil })
}

// TestFinishAfterWatchChange: a watch that went down or came back may have
// missed an event, so the routes that wait for one are looked at.
func TestFinishAfterWatchChange(t *testing.T) {
	h, c := watched(t, nil)
	_ = h.admit(credToken).Close()
	h.waits()
	time.Sleep(50 * time.Millisecond)
	h.waits()
	reads := c.reads.Load()
	h.a.watches.Load().Changed()
	waitUntil(t, "another look", func() bool { return c.reads.Load() > reads })
	h.waits()
}

// TestFinishNeverAccepted: sessions that give up before core accepts their
// claim leave no holder whose gate a node could close. They are deleted all
// the same, beside a session that stays.
func TestFinishNeverAccepted(t *testing.T) {
	h := newHarness(t)
	h.start()
	live := h.admit(credToken)
	defer func() { _ = live.Close() }()
	h.setCore(h.programmed, nil)
	creds := sessionGrants(t, 20)
	for _, c := range creds {
		name := provider.RouteName(testVPCUID, grants[c].Prefix)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := h.a.Admit(ctx, c, testVPCName)
			done <- err
		}()
		waitFor(t, "the claim to be written", func() bool { return h.object(name) != nil })
		cancel()
		if err := <-done; err == nil {
			t.Fatal("admitted without core's acceptance")
		}
	}
	for range 2 * len(creds) / finishBatch {
		h.pass(0)
	}
	for range 2 * len(creds) / finishBatch {
		h.pass(finishGrace)
	}
	for _, c := range creds {
		if name := provider.RouteName(testVPCUID, grants[c].Prefix); h.object(name) != nil || h.held(name) != nil {
			t.Fatalf("the route of %s is still there", c)
		}
	}
	expectLive(t, live, "other sessions giving up")
}

// settle runs passes until credToken's route is gone, closing released gates
// as the node would.
func (h *harness) settle(what string) {
	h.t.Helper()
	for range 40 {
		h.closeGates()
		h.pass(finishRetry)
		if h.object(tokenRoute()) == nil && h.held(tokenRoute()) == nil {
			return
		}
	}
	h.t.Fatalf("%s: the route was never deleted", what)
}

// TestFinishAfterLostCalls loses a call at each step of a session's end. The
// claim is released and the route deleted in the end.
func TestFinishAfterLostCalls(t *testing.T) {
	// once fails the first call of verb: after making it when stored is set.
	once := func(h *harness, verb string, stored bool) {
		done := false
		h.setOnRoute(func(v, _ string, call func() error) error {
			h.mu.Lock()
			hit := v == verb && !done
			done = done || hit
			h.mu.Unlock()
			if !hit {
				return call()
			}
			if stored {
				_ = call()
			}
			return errLost
		})
	}
	for name, c := range map[string]struct {
		verb   string
		stored bool
	}{
		"release refused": {verbUpdate, false}, "release's reply lost": {verbUpdate, true},
		"delete refused": {verbDelete, false}, "delete's reply lost": {verbDelete, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			l := h.admit(credToken)
			once(h, c.verb, c.stored)
			_ = l.Close()
			h.settle(name)
		})
	}
	// The create is stored, or lands only later, and the client is gone.
	for name, late := range map[string]time.Duration{
		"create's reply lost": 0, "create lands late": lateWrite - 2*finishRetry,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			h.setCore(h.programmed, nil)
			ctx, cancel := context.WithCancel(context.Background())
			var land func() error
			h.setOnRoute(func(v, _ string, call func() error) error {
				if v != "create" {
					return call()
				}
				h.mu.Lock()
				land = call
				h.mu.Unlock()
				if late == 0 {
					_ = call()
				}
				cancel()
				return errLost
			})
			if _, err := h.a.Admit(ctx, credToken, testVPCName); err == nil {
				t.Fatal("admitted without a claim")
			}
			h.setOnRoute(nil)
			if late > 0 {
				for d := time.Duration(0); d < late; d += finishRetry {
					h.pass(finishRetry)
				}
				if h.held(tokenRoute()) == nil {
					t.Fatal("forgotten while the create may still land")
				}
				if err := land(); err != nil {
					t.Fatal(err)
				}
			}
			h.settle(name)
		})
	}
	t.Run("create never lands", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		ctx, cancel := context.WithCancel(context.Background())
		h.setOnRoute(func(v, _ string, call func() error) error {
			if v != "create" {
				return call()
			}
			cancel()
			return errLost
		})
		if _, err := h.a.Admit(ctx, credToken, testVPCName); err == nil {
			t.Fatal("admitted without a claim")
		}
		h.pass(lateWrite)
		h.pass(finishRetry)
		if h.held(tokenRoute()) != nil {
			t.Fatal("a route that was never stored is kept for good")
		}
	})
}

// TestFinishLateClaim: a session's route is seen ended, and then a claim write
// that got no answer lands on it. However that claim ends, its object is kept for
// a grace of its own.
func TestFinishLateClaim(t *testing.T) {
	for name, change := range map[string]func(*galacticv1alpha1.EdgeRoute){
		"to be released":   func(*galacticv1alpha1.EdgeRoute) {},
		"released already": func(rt *galacticv1alpha1.EdgeRoute) { rt.Spec.Claim.Released = true },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			_ = h.admit(credToken).Close()
			h.closeGates()
			h.pass(0)
			h.setCore(h.programmed, nil)
			rt := h.route(credToken)
			rt.Spec.Claim.Epoch, rt.Spec.Claim.Released = 2, false
			change(rt)
			if err := h.c.Update(context.Background(), rt); err != nil {
				t.Fatal(err)
			}
			h.pass(finishGrace)
			if rt := h.object(tokenRoute()); rt == nil || !rt.Spec.Claim.Released {
				t.Fatalf("the late claim's route is %+v, want it released and kept", rt)
			}
			h.pass(finishGrace - time.Millisecond)
			if h.object(tokenRoute()) == nil {
				t.Fatal("deleted before the late claim's own grace passed")
			}
			h.pass(time.Millisecond)
			if h.object(tokenRoute()) != nil {
				t.Fatal("the late claim's route was not deleted")
			}
		})
	}
}

// TestFinishClaimOfEarlierLease: a claim is written under one lease epoch and
// its release fails; the lease is lost and taken again, and the next session's
// claim at the new epoch fails. The claim to release is the one on the object,
// not the one the adapter tried last.
func TestFinishClaimOfEarlierLease(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credToken)
	fail := func(v, _ string, call func() error) error {
		if v == verbUpdate {
			return errLost
		}
		return call()
	}
	h.setOnRoute(fail)
	_ = l.Close()
	h.a.loseLease(errors.New("test"))
	if !h.a.nextFinish().IsZero() {
		t.Fatal("the loop has work without a lease")
	}
	h.pass(time.Minute)
	h.a.setLease(&claim.Lease{Key: provider.InstanceName(testPod), Holder: testHolder, Epoch: 4,
		Incarnation: testIncarnation, Deadline: h.clock.read() + 24*time.Hour})
	if h.a.nextFinish().IsZero() {
		t.Fatal("the loop is not armed again with the lease")
	}
	h.issueSuccessor("token")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.a.Admit(ctx, credToken, testVPCName); err == nil {
		t.Fatal("admitted without a claim at the new epoch")
	}
	h.setOnRoute(nil)
	if c := h.route(credToken).Spec.Claim; c.Released || c.InstanceEpoch != 3 {
		t.Fatalf("claim %+v, want the unreleased one of lease epoch 3", c)
	}
	h.settle("a claim of an earlier lease epoch")
}

// TestFinishSparesSuccessor starts a session on an ended session's address
// before each write of the finish loop. The write never touches it, and one
// route stands for the object throughout.
func TestFinishSparesSuccessor(t *testing.T) {
	succeed := func(h *harness) connectip.Lease {
		h.issueSuccessor("token")
		return h.admit(credToken)
	}
	check := func(t *testing.T, h *harness, l connectip.Lease) {
		t.Helper()
		if !h.a.nextFinish().IsZero() {
			t.Fatal("a route in use is still to be finished")
		}
		for range 10 {
			h.pass(finishRetry)
		}
		expectLive(t, l, "the previous session's route being finished")
		if rt := h.route(credToken); rt.Spec.Claim.Released {
			t.Fatal("the successor's claim was released")
		}
		if h.held(tokenRoute()) != l.(*session).rt {
			t.Fatal("two routes stand for one EdgeRoute")
		}
	}
	t.Run("before the retried release", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		l1 := h.admit(credToken)
		h.setOnRoute(func(v, _ string, call func() error) error {
			if v == verbUpdate {
				return errLost
			}
			return call()
		})
		_ = l1.Close()
		h.setOnRoute(nil)
		// The successor finds the claim still its own instance's, and
		// writes nothing.
		l2 := succeed(h)
		defer func() { _ = l2.Close() }()
		check(t, h, l2)
	})
	t.Run("before the delete", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		_ = h.admit(credToken).Close()
		h.closeGates()
		h.pass(0)
		l2 := succeed(h)
		defer func() { _ = l2.Close() }()
		check(t, h, l2)
	})
	t.Run("during the delete", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		_ = h.admit(credToken).Close()
		h.closeGates()
		h.pass(0)
		h.issueSuccessor("token")
		admitted := make(chan connectip.Lease, 1)
		old := h.held(tokenRoute())
		h.setOnRoute(func(v, _ string, call func() error) error {
			if v == verbDelete {
				go func() {
					l, err := h.a.Admit(context.Background(), credToken, testVPCName)
					if err != nil {
						t.Error(err)
					}
					admitted <- l
				}()
				waitFor(t, "the successor to take the route", func() bool { return h.taken(old) })
			}
			return call()
		})
		h.pass(finishGrace)
		h.setOnRoute(nil)
		l2 := <-admitted
		defer func() { _ = l2.Close() }()
		check(t, h, l2)
	})
	// The loop chose the route before the successor took it, and gets to it
	// only once the successor is live.
	t.Run("live before the loop's step", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		_ = h.admit(credToken).Close()
		r := h.held(tokenRoute())
		l2 := succeed(h)
		defer func() { _ = l2.Close() }()
		lease, _ := h.a.heldLease()
		h.a.finishRoute(context.Background(), r, lease)
		check(t, h, l2)
	})
	// The successor takes the route between the loop's read and its delete, and
	// waits. It keeps the object, whose replacement would first wait for the
	// old one's index entry to go.
	t.Run("waiting before the delete", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		_ = h.admit(credToken).Close()
		h.closeGates()
		h.pass(0)
		before := h.route(credToken)
		h.issueSuccessor("token")
		admitted := make(chan connectip.Lease, 1)
		old := h.held(tokenRoute())
		h.a.cfg.Client = &afterRead{WithWatch: h.a.cfg.Client.(client.WithWatch), then: func() {
			go func() {
				l, err := h.a.Admit(context.Background(), credToken, testVPCName)
				if err != nil {
					t.Error(err)
				}
				admitted <- l
			}()
			waitFor(t, "the successor to take the route", func() bool { return h.taken(old) })
		}}
		h.pass(finishGrace)
		l2 := <-admitted
		defer func() { _ = l2.Close() }()
		if h.route(credToken).UID != before.UID {
			t.Fatal("deleted the object a session was waiting for")
		}
		check(t, h, l2)
	})
	t.Run("a new claim starts a new grace", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		_ = h.admit(credToken).Close()
		h.closeGates()
		h.pass(0)
		_ = succeed(h).Close()
		h.closeGates()
		h.pass(0)
		h.pass(finishGrace - time.Millisecond)
		if h.object(tokenRoute()) == nil {
			t.Fatal("the second claim's route was deleted on the first one's grace")
		}
		h.pass(time.Millisecond)
		if h.object(tokenRoute()) != nil {
			t.Fatal("the second claim's route was not deleted")
		}
	})
}

// TestCloseBehindBlockedDelete: a session that ends while the finish loop is
// stuck on another route releases its claim at once.
func TestCloseBehindBlockedDelete(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(sessionGrants(t, 1)[0])
	_ = h.admit(credToken).Close()
	h.closeGates()
	h.pass(0)
	blocked, unblock := make(chan struct{}), make(chan struct{})
	h.setOnRoute(func(v, _ string, call func() error) error {
		if v == verbDelete {
			close(blocked)
			<-unblock
		}
		return call()
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.pass(finishGrace)
	}()
	<-blocked
	_ = l.Close()
	if !h.route("cred-session-0").Spec.Claim.Released {
		t.Error("the release waited for another route's delete")
	}
	checked := make(chan error, 1)
	go func() { checked <- h.a.check(context.Background()) }()
	select {
	case err := <-checked:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		t.Error("the checks waited for another route's delete")
	}
	close(unblock)
	<-done
}

// TestFinishBatch: a pass looks at no more than finishBatch routes, and only
// at those that are due.
func TestFinishBatch(t *testing.T) {
	h := newHarness(t)
	h.start()
	for _, c := range sessionGrants(t, 2*finishBatch+1) {
		l := h.admit(c)
		_ = l.Close()
		<-l.(*session).routed
	}
	reads := 0
	h.a.cfg.Client = countingClient{Client: h.a.cfg.Client, reads: &reads}
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{0, finishBatch}, {0, 2 * finishBatch}, {0, 2*finishBatch + 1}, {0, 2*finishBatch + 1}} {
		h.pass(c.after)
		if reads != c.want {
			t.Fatalf("%d reads, want %d", reads, c.want)
		}
	}
}

// countingClient counts the reads made through it.
type countingClient struct {
	client.Client
	reads *int
}

func (c countingClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	*c.reads++
	return c.Client.Get(ctx, key, obj, opts...)
}

// afterRead runs then once, after the first read through it of an EdgeRoute, or
// of the one named name.
type afterRead struct {
	client.WithWatch
	name string
	once sync.Once
	then func()
}

func (c *afterRead) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	err := c.WithWatch.Get(ctx, key, obj, opts...)
	if _, ok := obj.(*galacticv1alpha1.EdgeRoute); ok && (c.name == "" || c.name == key.Name) {
		c.once.Do(c.then)
	}
	return err
}

// TestAdoptRoutes restarts a provider in its pod: it finishes the workload
// sessions' routes of the earlier process, once it holds the lease, and
// touches no other.
func TestAdoptRoutes(t *testing.T) {
	h := newHarness(t)
	h.setCore(h.programmed, nil)
	add := func(prefix string, change func(*galacticv1alpha1.EdgeRoute)) string {
		rt := provider.NewRoute(testNS, coreProvider, testVPCUID, netip.MustParsePrefix(prefix))
		rt.Spec.Claim = &galacticv1alpha1.EdgeRouteClaim{Attachment: "ea-old", HolderPodUID: testPod,
			HolderInstance: provider.InstanceName(testPod), InstanceEpoch: 2, Epoch: 1}
		status := galacticv1alpha1.EdgeRouteStatus{Accepted: &galacticv1alpha1.EdgeRouteHolder{Epoch: 1,
			Attachment: "ea-old", Instance: provider.InstanceName(testPod), InstanceEpoch: 2, Node: testNode}}
		rt.Status = status
		if change != nil {
			change(rt)
		}
		status = rt.Status
		if err := h.c.Create(context.Background(), rt); err != nil {
			t.Fatal(err)
		}
		rt.Status = status
		if err := h.c.Status().Update(context.Background(), rt); err != nil {
			t.Fatal(err)
		}
		return rt.Name
	}
	gone := map[string]string{
		"accepted": add("fd00:10:0:1:6:1::/112", nil),
		"never accepted": add("fd00:10:0:1:6:2::/112", func(rt *galacticv1alpha1.EdgeRoute) {
			rt.Status.Accepted = nil
		}),
		"released": add("fd00:10:0:1:6:3::/112", func(rt *galacticv1alpha1.EdgeRoute) { rt.Spec.Claim.Released = true }),
	}
	kept := map[string]string{
		"a connector's": add("fd00:10:0:1:7::/96", nil),
		"another pod's": add("fd00:10:0:1:6:4::/112", func(rt *galacticv1alpha1.EdgeRoute) {
			rt.Spec.Claim.HolderPodUID = otherPod
		}),
		"another provider's": add("fd00:10:0:1:6:5::/112", func(rt *galacticv1alpha1.EdgeRoute) {
			rt.Spec.ProviderRef.Name = "another"
		}),
		"an unclaimed": add("fd00:10:0:1:6:6::/112", func(rt *galacticv1alpha1.EdgeRoute) {
			rt.Spec.Claim, rt.Status.Accepted = nil, nil
		}),
	}
	h.beforeStart = func(a *Adapter) { h.a = a }
	h.start()
	h.a.lease.Store(nil)
	h.pass(time.Minute)
	if h.object(gone["accepted"]).Spec.Claim.Released {
		t.Fatal("released without holding the lease")
	}
	h.a.setLease(&claim.Lease{Key: provider.InstanceName(testPod), Holder: testHolder, Epoch: 3,
		Incarnation: testIncarnation, Deadline: h.clock.read() + 24*time.Hour})
	h.pass(0)
	if !h.object(gone["accepted"]).Spec.Claim.Released {
		t.Fatal("an earlier process's claim not released")
	}
	for range 4 {
		h.pass(finishRetry)
	}
	if h.object(gone["accepted"]) == nil {
		t.Fatal("deleted before the earlier process's gate was recorded closed")
	}
	for range 4 {
		h.closeGates()
		h.pass(finishRetry)
	}
	for what, name := range gone {
		if h.object(name) != nil {
			t.Errorf("the route left %s is still there", what)
		}
	}
	for what, name := range kept {
		if rt := h.object(name); rt == nil || rt.Spec.Claim != nil && rt.Spec.Claim.Released {
			t.Errorf("%s route was touched", what)
		}
	}
}

// TestFinishForeignRoute: by the time the loop gets to an ended session's
// route, the object is another pod's, or not the session's at all.
func TestFinishForeignRoute(t *testing.T) {
	for name, change := range map[string]func(*galacticv1alpha1.EdgeRoute){
		"another pod's claim": func(rt *galacticv1alpha1.EdgeRoute) {
			rt.Spec.Claim = &galacticv1alpha1.EdgeRouteClaim{Attachment: "ea-other", HolderPodUID: otherPod,
				HolderInstance: "ei-other", InstanceEpoch: 1, Epoch: 2, Released: true}
		},
		"another prefix": func(rt *galacticv1alpha1.EdgeRoute) { rt.Spec.Prefix = "fd00:10:0:1:4:2::/112" },
		"another VPC":    func(rt *galacticv1alpha1.EdgeRoute) { rt.Spec.VPCUID = "vpc-other" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			_ = h.admit(credToken).Close()
			h.closeGates()
			h.setCore(h.programmed, nil)
			rt := h.route(credToken)
			change(rt)
			if err := h.c.Update(context.Background(), rt); err != nil {
				t.Fatal(err)
			}
			for range 5 {
				h.pass(finishRetry)
			}
			if h.object(tokenRoute()) == nil {
				t.Fatal("deleted")
			}
			if h.held(tokenRoute()) != nil {
				t.Fatal("still being finished")
			}
		})
	}
}

// TestFinishChangedBeforeDelete: the object changes between the loop's read and
// its delete, as when another pod claims the address. It is not deleted.
func TestFinishChangedBeforeDelete(t *testing.T) {
	h := newHarness(t)
	h.start()
	_ = h.admit(credToken).Close()
	h.closeGates()
	h.pass(0)
	h.setCore(h.programmed, nil)
	h.beforeDelete = func() {
		rt := h.route(credToken)
		rt.Spec.Claim.HolderPodUID, rt.Spec.Claim.Epoch, rt.Spec.Claim.Released = otherPod, 2, false
		if err := h.c.Update(context.Background(), rt); err != nil {
			t.Error(err)
		}
	}
	h.pass(finishGrace)
	if h.object(tokenRoute()) == nil {
		t.Fatal("another pod's new claim was deleted")
	}
}

// TestShutdownReleasesReusedRoute: a session on an address used before holds a
// claim of its own, which shutdown releases.
func TestShutdownReleasesReusedRoute(t *testing.T) {
	h := newHarness(t)
	h.start()
	_ = h.admit(credToken).Close()
	h.issueSuccessor("token")
	l := h.admit(credToken)
	r := l.(*session).rt
	h.a.mu.Lock()
	if r.released {
		t.Error("the new claim counts as released already")
	}
	h.a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.a.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.route(credToken).Spec.Claim.Released {
		t.Fatal("shutdown left the claim held")
	}
}

// TestShutdownWithFinishingRoutes: shutdown spends no call on the routes whose
// release is stored, however many wait to be deleted.
func TestShutdownWithFinishingRoutes(t *testing.T) {
	h := newHarness(t)
	h.start()
	creds := sessionGrants(t, 30)
	for _, c := range creds {
		l := h.admit(c)
		_ = l.Close()
		<-l.(*session).routed
	}
	live := h.admit(credToken)
	<-live.(*session).routed
	reads := 0
	h.a.cfg.Client = countingClient{Client: h.a.cfg.Client, reads: &reads}
	h.a.BeginShutdown()
	_ = live.Close()
	reads = 0
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.a.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if reads != 0 {
		t.Errorf("%d reads of routes already released", reads)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if last := h.calls[len(h.calls)-1]; last != "lease released" {
		t.Errorf("shutdown ended with %q, want the lease's release", last)
	}
}

// TestClaimEnded holds the rule a route is deleted by.
func TestClaimEnded(t *testing.T) {
	for name, c := range map[string]struct {
		claim, accepted, closed int64
		released, want          bool
	}{
		"live":                             {claim: 1, accepted: 1},
		"released, gate not closed":        {claim: 1, accepted: 1, released: true},
		"released, gate closed":            {claim: 1, accepted: 1, closed: 1, released: true, want: true},
		"not released, gate closed":        {claim: 1, accepted: 1, closed: 1, want: true},
		"never accepted, not released":     {claim: 1},
		"never accepted, released":         {claim: 1, released: true, want: true},
		"earlier holder's gate open":       {claim: 2, accepted: 1, released: true},
		"earlier holder's gate closed":     {claim: 2, accepted: 1, closed: 1, released: true, want: true},
		"a later claim after a closed one": {claim: 2, accepted: 1, closed: 1},
	} {
		rt := &galacticv1alpha1.EdgeRoute{ObjectMeta: metav1.ObjectMeta{Name: "r"}}
		rt.Spec.Claim = &galacticv1alpha1.EdgeRouteClaim{Epoch: c.claim, Released: c.released}
		if c.accepted > 0 {
			rt.Status.Accepted = &galacticv1alpha1.EdgeRouteHolder{Epoch: c.accepted}
		}
		rt.Status.ClosedEpoch = c.closed
		if got := claimEnded(rt); got != c.want {
			t.Errorf("%s: ended %t, want %t", name, got, c.want)
		}
	}
}

// TestReuseMeetsOldGate: a session gets the address of a route deleted while
// the node still kept its closed gate, as after a restart that forgot the
// address's rest. The node takes the new claim, at the same epoch, for the old
// one and records it closed. The session ends rather than forward, and the next
// one works.
func TestReuseMeetsOldGate(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credToken)
	h.closeGates(tokenRoute())
	if err := h.a.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectDone(t, l, "the node closing its claim's gate")
	if l.(*session).forwarding() {
		t.Fatal("the session still forwards")
	}
	_ = l.Close()
	h.issueSuccessor("token")
	l2 := h.admit(credToken)
	defer func() { _ = l2.Close() }()
	if rt := h.route(credToken); rt.Spec.Claim.Epoch <= rt.Status.ClosedEpoch {
		t.Fatalf("the next session's claim epoch %d is recorded closed already", rt.Spec.Claim.Epoch)
	}
	for range 10 {
		h.pass(finishRetry)
	}
	expectLive(t, l2, "the cut session's route being finished")
}
