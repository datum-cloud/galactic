// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

const eventWithin = 10 * time.Second

func awaitEvent(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(eventWithin)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// An hour of backoff means a sync that runs again within the test ran on an
// event, not on a retry.
var neverRetry = wake.Backoff{Min: time.Hour, Max: time.Hour}

func TestRunSessionsWritesWhenDue(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.a.RunSessions(ctx)

	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	awaitEvent(t, "the admission's session to be written", func() bool { return e.read().Status.Session != nil })

	// A renewal that is not due is not written, and one that is due is.
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	time.Sleep(100 * time.Millisecond)
	if got := e.read().Status.Session; !got.LastHeartbeatTime.Time.Equal(sessionStart) {
		t.Fatalf("a renewal that is not due was written: %v", got.LastHeartbeatTime)
	}
	e.now = sessionStart.Add(sessionHeartbeatWrite)
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	awaitEvent(t, "the due heartbeat to be written", func() bool {
		return e.read().Status.Session.LastHeartbeatTime.Time.Equal(e.now)
	})

	e.a.endSession(sessionKeyUID, session{instance: instanceA})
	awaitEvent(t, "the retired session to be removed", func() bool { return e.read().Status.Session == nil })
}

// TestRunSessionsRetriesAFailedWrite makes the write fail once: the session
// is written after the backoff, not left until the next decision.
func TestRunSessionsRetriesAFailedWrite(t *testing.T) {
	failed := false
	e := newSessionEnv(t, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client,
		subResource string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
		if !failed {
			failed = true
			return context.DeadlineExceeded
		}
		return c.SubResource(subResource).Patch(ctx, obj, patch, opts...)
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.a.RunSessions(ctx)
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	awaitEvent(t, "the session to be written after the failure", func() bool { return e.read().Status.Session != nil })
}

func runKeys(t *testing.T, e *keyEnv, retry wake.Backoff) {
	t.Helper()
	e.ctl.Retry = retry
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go e.ctl.Run(ctx)
}

func TestAuthorizedKeyIsReconciledOnItsEvent(t *testing.T) {
	e := newKeyEnv(t)
	runKeys(t, e, neverRetry)
	key := authorizedKey("event-key", "eeeeeeee-0000-4000-8000-0000000000a1", publicHex(vectorKey()))
	e.create(key)
	awaitEvent(t, "the key to be authorized", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
	if e.record(key.Spec.PublicKey) == nil {
		t.Fatal("an authorized key has no grant record")
	}
	// The sync's own writes wake it again, and it must settle: nothing is
	// written once the key is authorized.
	settled := e.read(key).ResourceVersion
	time.Sleep(300 * time.Millisecond)
	if now := e.read(key).ResourceVersion; now != settled {
		t.Fatalf("the key was written again with nothing changed: resource version %s, then %s", settled, now)
	}
	e.update(key, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
	awaitEvent(t, "the disabled key's record to be removed", func() bool { return e.record(key.Spec.PublicKey) == nil })
}

// TestKeyWaitsForEndpointFence has the key before the fence of its endpoint.
// The key is refused without an error, so no retry would find the fence: the
// fence's ConfigMap does.
func TestKeyWaitsForEndpointFence(t *testing.T) {
	e := newKeyEnv(t)
	fence := &corev1.ConfigMap{}
	fenceKey := client.ObjectKey{Namespace: testNS, Name: endpoints.FenceName(e.endpoint.Spec.Hostname)}
	if err := e.c.Get(context.Background(), fenceKey, fence); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Delete(context.Background(), fence); err != nil {
		t.Fatal(err)
	}
	runKeys(t, e, neverRetry)
	key := authorizedKey("fence-key", "eeeeeeee-0000-4000-8000-0000000000a2", publicHex(vectorKey()))
	e.create(key)
	awaitEvent(t, "the key to be refused for its endpoint", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonEndpointUnavailable
	})
	putFence(t, e.c, e.endpoint, 0)
	awaitEvent(t, "the key to be authorized once the fence exists", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
}

// TestKeyWaitsForVPCOnItsEvent has the key before its VPC. The VPC is
// watched in its namespace, so creating it wakes the controller with no retry.
func TestKeyWaitsForVPCOnItsEvent(t *testing.T) {
	e := newKeyEnv(t)
	vpc := testVPC()
	if err := e.c.Delete(context.Background(), vpc); err != nil {
		t.Fatal(err)
	}
	runKeys(t, e, neverRetry)
	key := authorizedKey("vpc-key", "eeeeeeee-0000-4000-8000-0000000000a3", publicHex(vectorKey()))
	e.create(key)
	awaitEvent(t, "the key to be refused for its VPC", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonVPCNotFound
	})
	vpc.ResourceVersion = ""
	if err := e.c.Create(context.Background(), vpc); err != nil {
		t.Fatal(err)
	}
	awaitEvent(t, "the key to be authorized once the VPC exists", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
}

// TestReadyKeyIsRereadWhenItsVPCIsDeleted: a key that is Ready has nothing
// failing to retry, so only the VPC's own event brings it back.
func TestReadyKeyIsRereadWhenItsVPCIsDeleted(t *testing.T) {
	e := newKeyEnv(t)
	runKeys(t, e, neverRetry)
	key := authorizedKey("ready-key", "eeeeeeee-0000-4000-8000-0000000000a4", publicHex(vectorKey()))
	e.create(key)
	awaitEvent(t, "the key to be authorized", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
	if err := e.c.Delete(context.Background(), testVPC()); err != nil {
		t.Fatal(err)
	}
	awaitEvent(t, "the key to be refused once its VPC is gone", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonVPCNotFound
	})
}

// TestKeyControllerSyncsByBackoffWhileAWatchIsDown: a watch that is down
// reports nothing, so the controller reads everything after each backoff until
// it is back, instead of waiting for events that cannot come.
func TestKeyControllerSyncsByBackoffWhileAWatchIsDown(t *testing.T) {
	e := newKeyEnv(t)
	var down atomic.Bool
	var mu sync.Mutex
	var streams []watch.Interface
	e.ctl.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		Watch: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
			opts ...client.ListOption) (watch.Interface, error) {
			if down.Load() {
				return nil, apierrors.NewServiceUnavailable("watch refused")
			}
			w, err := c.Watch(ctx, list, opts...)
			if err == nil {
				mu.Lock()
				streams = append(streams, w)
				mu.Unlock()
			}
			return w, err
		}})
	runKeys(t, e, wake.Backoff{Min: 20 * time.Millisecond, Max: 20 * time.Millisecond})
	key := authorizedKey("down-key", "eeeeeeee-0000-4000-8000-0000000000a5", publicHex(vectorKey()))
	e.create(key)
	awaitEvent(t, "the key to be authorized", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
	// Let the authorization event and every Sync caused by its writes settle.
	// The subsequent watch closure must start the retry without an object event.
	time.Sleep(500 * time.Millisecond)
	down.Store(true)
	mu.Lock()
	for _, w := range streams {
		w.Stop()
	}
	mu.Unlock()
	// With the watches down and refusing to open, a change reaches the
	// controller only through the backoff.
	e.update(key, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
	awaitEvent(t, "the disabled key's record to be removed while the watches are down",
		func() bool { return e.record(key.Spec.PublicKey) == nil })
}

// awaitWithin is awaitEvent with a bound far under the two seconds the old
// polls took: with backoff off, only an event can meet it.
func awaitWithin(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s took longer than %v; the controller runs on events only", what, d)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestKeyEventsAreHandledInUnderASecond(t *testing.T) {
	e := newKeyEnv(t)
	runKeys(t, e, neverRetry)
	// The first key starts the controller's watches; the rest is event for
	// event.
	first := authorizedKey("first-key", "eeeeeeee-0000-4000-8000-0000000000aa", publicHex(vectorKey()))
	e.create(first)
	awaitEvent(t, "the first key to be authorized", func() bool {
		c := e.ready(first)
		return c != nil && c.Reason == ReasonAuthorized
	})
	key := authorizedKey("fast-key", "eeeeeeee-0000-4000-8000-0000000000a6", publicHex(otherKey()))
	e.create(key)
	awaitWithin(t, time.Second, "authorizing a new key", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
	e.update(key, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
	awaitWithin(t, time.Second, "removing the record of a disabled key",
		func() bool { return e.record(key.Spec.PublicKey) == nil })
}

// TestKeyControllerIsQuietWithNothingToDo counts the controller's reads over
// a window longer than any poll it once had: with nothing changing and
// nothing waiting, it makes none.
func TestKeyControllerIsQuietWithNothingToDo(t *testing.T) {
	e := newKeyEnv(t)
	var reads atomic.Int64
	e.ctl.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			reads.Add(1)
			return c.List(ctx, list, opts...)
		}})
	runKeys(t, e, neverRetry)
	key := authorizedKey("quiet-key", "eeeeeeee-0000-4000-8000-0000000000a7", publicHex(vectorKey()))
	e.create(key)
	awaitEvent(t, "the key to be authorized", func() bool {
		c := e.ready(key)
		return c != nil && c.Reason == ReasonAuthorized
	})
	time.Sleep(500 * time.Millisecond)
	before := reads.Load()
	time.Sleep(3 * time.Second)
	if n := reads.Load() - before; n != 0 {
		t.Fatalf("the controller listed %d times in 3s with nothing changing", n)
	}
}

// TestTenantWatchesStopAndRestart: a tenant namespace is watched while a key
// names a VPC in it, survives a sync that did not complete, stops when a
// complete sync shows no key needs it, and starts again with the next key.
// The controller is driven by hand, so nothing else runs beside the test.
func TestTenantWatchesStopAndRestart(t *testing.T) {
	e := newKeyEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := e.ctl
	c.runCtx, c.wakeup, c.tenants = ctx, wake.NewTrigger(), map[string]*tenantWatch{}
	watcher := e.c.(client.WithWatch)
	step := func(ctx context.Context) {
		t.Helper()
		_ = c.Sync(ctx)
		c.watchTenants(watcher)
	}
	key := authorizedKey("tenant-key", "eeeeeeee-0000-4000-8000-0000000000a8", publicHex(vectorKey()))
	e.create(key)
	step(ctx)
	if !c.tenantWatching(tenantNS) {
		t.Fatal("the tenant namespace of a key's VPC is not watched")
	}
	// A sync that ran out of time saw no keys, and stops nothing.
	expired, stop := context.WithCancel(ctx)
	stop()
	step(expired)
	if !c.tenantWatching(tenantNS) {
		t.Fatal("an incomplete sync stopped a tenant watch")
	}
	if err := e.c.Delete(ctx, e.read(key)); err != nil {
		t.Fatal(err)
	}
	step(ctx)
	if c.tenantWatching(tenantNS) {
		t.Fatal("a complete sync that found no key left the tenant watch running")
	}
	e.create(authorizedKey("tenant-key-2", "eeeeeeee-0000-4000-8000-0000000000a9", publicHex(vectorKey())))
	step(ctx)
	if !c.tenantWatching(tenantNS) {
		t.Fatal("the tenant watch did not start again with the next key")
	}
}

// TestFailedVPCReadKeepsItsTenantWatch: a key whose VPC could not be read
// this sync leaves its namespace out of what the sync saw, but the sync did
// not see every key's namespace, so it must not stop that namespace's watch.
func TestFailedVPCReadKeepsItsTenantWatch(t *testing.T) {
	e := newKeyEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := e.ctl
	c.runCtx, c.wakeup, c.tenants = ctx, wake.NewTrigger(), map[string]*tenantWatch{}
	watcher := e.c.(client.WithWatch)
	e.create(authorizedKey("tenant-key", "eeeeeeee-0000-4000-8000-0000000000b1", publicHex(vectorKey())))
	_ = c.Sync(ctx)
	c.watchTenants(watcher)
	if !c.tenantWatching(tenantNS) {
		t.Fatal("the tenant namespace of a key's VPC is not watched")
	}
	c.Client = interceptor.NewClient(watcher, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if _, ok := obj.(*cloudv1alpha1.VPC); ok {
				return apierrors.NewServiceUnavailable("the API is busy")
			}
			return cl.Get(ctx, key, obj, opts...)
		}})
	if err := c.Sync(ctx); err == nil {
		t.Fatal("a sync that could not read a VPC reported success")
	}
	c.watchTenants(watcher)
	if !c.tenantWatching(tenantNS) {
		t.Fatal("a sync that failed to read a VPC stopped its tenant watch")
	}
}

// TestKeyControllerIsNotLiveWhileOnlyItsStaticWatchIsDown refuses the watch
// of the keys alone: the tenants' watches are established, yet the controller
// must not count as live, since a change to a key would go unreported.
func TestKeyControllerIsNotLiveWhileOnlyItsStaticWatchIsDown(t *testing.T) {
	e := newKeyEnv(t)
	e.ctl.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		Watch: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
			opts ...client.ListOption) (watch.Interface, error) {
			if _, keys := list.(*galacticv1alpha1.MASQUEAuthorizedKeyList); keys {
				return nil, apierrors.NewServiceUnavailable("watch refused")
			}
			return c.Watch(ctx, list, opts...)
		}})
	runKeys(t, e, wake.Backoff{Min: 20 * time.Millisecond, Max: 20 * time.Millisecond})
	key := authorizedKey("static-down-key", "eeeeeeee-0000-4000-8000-0000000000a6", publicHex(vectorKey()))
	e.create(key)
	// The keys are synced by backoff, which starts the tenant's watches.
	awaitEvent(t, "the tenant's watches to be established", func() bool {
		e.ctl.tenantsMu.Lock()
		defer e.ctl.tenantsMu.Unlock()
		if len(e.ctl.tenants) == 0 {
			return false
		}
		for _, tenant := range e.ctl.tenants {
			if !tenant.set.Live() {
				return false
			}
		}
		return true
	})
	if e.ctl.static.Live() {
		t.Fatal("the refused static watch counts as live")
	}
	if e.ctl.live() {
		t.Fatal("the controller counted as live with its static watch down")
	}
}
