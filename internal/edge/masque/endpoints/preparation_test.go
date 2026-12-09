package endpoints

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

func TestPrepareRequiresCurrentTransportAndRegistrations(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	serving := false
	controller.Ready = func() bool { return serving }
	synchronize := func() {
		t.Helper()
		if err := syncBoth(t.Context(), controller); err != nil {
			t.Fatal(err)
		}
	}
	requirePending := func() {
		t.Helper()
		if err := controller.Prepare(t.Context()); err == nil {
			t.Fatal("listener published without current endpoint synchronization")
		}
	}
	requirePending()
	synchronize()
	requirePending()
	serving = true
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !controller.Prepared() {
		t.Fatal("completed synchronization is not healthy")
	}
	controller.Invalidate()
	if controller.Prepared() {
		t.Fatal("transport invalidation retained healthy endpoint state")
	}
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	var updated galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	controller.Registry.now = func() time.Time { return time.Now().Add(MaxStaleness) }
	requirePending()
	controller.Registry.now = time.Now
	if err := controller.Client.Delete(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareRejectsUnappliedCertificate(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Delete(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("listener published with a missing certificate")
	}
}

func TestPrepareDoesNotWaitForHungEndpointDrain(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	requestCtx, releaseRequest, err := controller.Registry.Resolve(request(endpoint.Spec))
	if err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(releaseRequest) }
	defer release()
	var updated galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.Enabled = false
	updated.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	drained := make(chan error, 1)
	go func() { drained <- syncBoth(t.Context(), controller) }()
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("disable did not revoke the active request")
	}
	prepared := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		err := controller.Prepare(ctx)
		controller.Invalidate()
		prepared <- err
	}()
	select {
	case err := <-prepared:
		if err == nil {
			t.Fatal("listener published while endpoint teardown was pending")
		}
	case <-time.After(time.Second):
		t.Fatal("listener preparation or invalidation waited for a hung handler")
	}
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	if status := updated.Status.Instances[0]; status.ForwardingStopped || status.AppliedRevision != 1 {
		t.Fatalf("premature disabled acknowledgment: %+v", status)
	}
	select {
	case err := <-drained:
		t.Fatalf("disable finished before the handler released: %v", err)
	default:
	}
	release()
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	if status := updated.Status.Instances[0]; !status.ForwardingStopped || status.AppliedRevision != 2 {
		t.Fatalf("missing completed disable acknowledgment: %+v", status)
	}
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("in-flight synchronization survived transport invalidation")
	}
}

func TestPrepareDoesNotWaitForExpiredHandler(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	requestCtx, releaseRequest, err := controller.Registry.Resolve(request(endpoint.Spec))
	if err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(releaseRequest) }
	defer release()
	controller.Registry.now = func() time.Time { return time.Now().Add(MaxStaleness) }
	expired := make(chan struct{})
	go func() { controller.Registry.Expire(); close(expired) }()
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expiry did not revoke the active request")
	}
	prepared := make(chan error, 1)
	go func() { prepared <- controller.Prepare(t.Context()) }()
	select {
	case err := <-prepared:
		if err == nil {
			t.Fatal("expired certificate was ready")
		}
	case <-time.After(time.Second):
		t.Fatal("certificate readiness waited for a hung handler")
	}
	if controller.Prepared() {
		t.Fatal("health remained ready with an expired registry")
	}
	release()
	<-expired
}

func TestDisableAcknowledgesWithoutReadyTransport(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	controller.Ready = func() bool { return false }
	var updated galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.Enabled = false
	updated.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	if status := updated.Status.Instances[0]; status.State != stateDisabled || !status.ForwardingStopped {
		t.Fatalf("unready transport blocked disable: %+v", status)
	}
}

// duringPrepareList wraps the controller's client so that the next endpoint
// List runs before or after the call it intercepts, once.
func duringPrepareList(controller *Controller, before, after func()) {
	var armed sync.Once
	controller.Client = interceptor.NewClient(controller.Client.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, inner client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*galacticv1alpha1.MASQUEEndpointList); !ok {
				return inner.List(ctx, list, opts...)
			}
			fired := false
			armed.Do(func() { fired = true })
			if fired && before != nil {
				before()
			}
			err := inner.List(ctx, list, opts...)
			if fired && after != nil {
				after()
			}
			return err
		},
	})
}

// failingStatus wraps the controller's client so that endpoint status
// writes fail with the error fail returns, when it returns one.
func failingStatus(controller *Controller, fail func() error) {
	controller.Client = interceptor.NewClient(controller.Client.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			if err := fail(); err != nil {
				return err
			}
			return inner.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
}

func TestPrepareSurvivesUnchangedSyncDuringList(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	before := controller.prepared.Load()
	duringPrepareList(controller, func() {
		if err := syncBoth(t.Context(), controller); err != nil {
			t.Fatal(err)
		}
	}, nil)
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatalf("an unchanged synchronization failed listener preparation: %v", err)
	}
	if controller.prepared.Load() == before {
		t.Fatal("the synchronization during preparation did not replace the preparation")
	}
	if !controller.Prepared() {
		t.Fatal("an unchanged synchronization cleared health")
	}
}

func TestPrepareFailsOnChangeDuringList(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(t *testing.T, controller *Controller, secret client.Object)
	}{{
		name: "endpoint added",
		change: func(t *testing.T, controller *Controller, _ client.Object) {
			second, secondSecret := testEndpoint(t, "second", time.Now().Add(time.Hour))
			for _, object := range []client.Object{secondSecret, second} {
				if err := controller.Client.Create(t.Context(), object); err != nil {
					t.Fatal(err)
				}
			}
			_ = syncBoth(t.Context(), controller)
		},
	}, {
		name: "certificate removed",
		change: func(t *testing.T, controller *Controller, secret client.Object) {
			if err := controller.Client.Delete(t.Context(), secret); err != nil {
				t.Fatal(err)
			}
			_ = syncBoth(t.Context(), controller)
		},
	}} {
		t.Run(test.name, func(t *testing.T) {
			endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
			controller := testController(t, endpoint, secret)
			if err := syncBoth(t.Context(), controller); err != nil {
				t.Fatal(err)
			}
			// The change lands after Prepare listed the endpoints, so only
			// the comparison with the latest preparation can catch it.
			duringPrepareList(controller, nil, func() { test.change(t, controller, secret) })
			if err := controller.Prepare(t.Context()); err == nil {
				t.Fatal("listener published across an endpoint change")
			}
		})
	}
}

func TestTimedOutSyncKeepsFreshPreparation(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var statusErr error
	failingStatus(controller, func() error { mu.Lock(); defer mu.Unlock(); return statusErr })
	setStatusErr := func(err error) { mu.Lock(); defer mu.Unlock(); statusErr = err }
	prepared := controller.prepared.Load()
	prepared.checked = time.Now().Add(-MaxStaleness / 2)
	setStatusErr(context.DeadlineExceeded)
	if err := syncBoth(t.Context(), controller); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("synchronization did not time out: %v", err)
	}
	if controller.prepared.Load() != prepared {
		t.Fatal("a timed-out synchronization replaced or cleared the fresh preparation")
	}
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatalf("a timed-out synchronization failed listener preparation: %v", err)
	}
	if !controller.Prepared() {
		t.Fatal("a timed-out synchronization cleared health")
	}
	setStatusErr(apierrors.NewServerTimeout(schema.GroupResource{Resource: "masqueendpoints"}, "update", 1))
	_ = syncBoth(t.Context(), controller)
	if controller.prepared.Load() != prepared {
		t.Fatal("a server timeout cleared the fresh preparation")
	}
	prepared.checked = time.Now().Add(-MaxStaleness)
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("listener published from a preparation past the staleness bound")
	}
	if controller.Prepared() {
		t.Fatal("health stayed ready past the staleness bound")
	}
}

func TestTimedOutListKeepsFreshPreparation(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	prepared := controller.prepared.Load()
	inner := controller.Client.(client.WithWatch)
	controller.Client = interceptor.NewClient(inner, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return context.DeadlineExceeded
		},
	})
	_ = controller.Sync(t.Context())
	if controller.prepared.Load() != prepared {
		t.Fatal("a timed-out endpoint list cleared the fresh preparation")
	}
}

func TestFailedSyncClearsPreparation(t *testing.T) {
	for _, test := range []struct {
		name   string
		status error
		ready  bool
		change func(t *testing.T, controller *Controller, endpoint, secret client.Object)
	}{{
		name:   "endpoint changed",
		status: context.DeadlineExceeded,
		ready:  true,
		change: func(t *testing.T, controller *Controller, endpoint, _ client.Object) {
			var updated galacticv1alpha1.MASQUEEndpoint
			if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
				t.Fatal(err)
			}
			updated.Spec.Revision++
			if err := controller.Client.Update(t.Context(), &updated); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name:   "apply failed",
		status: context.DeadlineExceeded,
		ready:  true,
		change: func(t *testing.T, controller *Controller, _, secret client.Object) {
			if err := controller.Client.Delete(t.Context(), secret); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name:   "non-transient error",
		status: errors.New("acknowledgment refused"),
		ready:  true,
	}, {
		name:   "shutting down",
		status: context.DeadlineExceeded,
		ready:  false,
	}} {
		t.Run(test.name, func(t *testing.T) {
			endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
			controller := testController(t, endpoint, secret)
			var mu sync.Mutex
			ready := true
			controller.Ready = func() bool { mu.Lock(); defer mu.Unlock(); return ready }
			if err := syncBoth(t.Context(), controller); err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(t, controller, endpoint, secret)
			}
			mu.Lock()
			ready = test.ready
			mu.Unlock()
			failingStatus(controller, func() error { return test.status })
			_ = syncBoth(t.Context(), controller)
			if controller.prepared.Load() != nil {
				t.Fatal("a failed synchronization kept the previous preparation")
			}
			if err := controller.Prepare(t.Context()); err == nil {
				t.Fatal("listener published after a failed synchronization")
			}
			if controller.Prepared() {
				t.Fatal("health stayed ready after a failed synchronization")
			}
		})
	}
}
