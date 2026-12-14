package endpoints

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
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
	// A revision-only change keeps the hostname and certificate reference,
	// whose synchronized certificate is installed, so the listener stays
	// published until the next pass.
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatalf("a revision-only change withdrew the listener: %v", err)
	}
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

// staleAcknowledgment makes the recorded acknowledgment of endpoint differ
// from what the next pass reports. A pass writes status only on a change,
// so a test of a failing write needs one to be due.
func staleAcknowledgment(t *testing.T, controller *Controller, endpoint client.Object) {
	t.Helper()
	var current galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &current); err != nil {
		t.Fatal(err)
	}
	current.Status.Instances[0].State, current.Status.Instances[0].Message = stateError, "stale"
	if err := controller.Client.Status().Update(t.Context(), &current); err != nil {
		t.Fatal(err)
	}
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
	staleAcknowledgment(t, controller, endpoint)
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
			staleAcknowledgment(t, controller, endpoint)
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

// apiCall describes one API call a synchronization pass makes.
type apiCall struct {
	index int
	get   client.Object
	key   client.ObjectKey
}

// interceptCalls wraps the controller's client so that every API call is
// numbered from zero and fails with the error fail returns, when it returns
// one. It returns the wrapped client, which restore puts back.
func interceptCalls(controller *Controller, fail func(call apiCall) error) (restore func()) {
	inner := controller.Client.(client.WithWatch)
	var mu sync.Mutex
	next := 0
	check := func(get client.Object, key client.ObjectKey) error {
		mu.Lock()
		call := apiCall{index: next, get: get, key: key}
		next++
		mu.Unlock()
		return fail(call)
	}
	controller.Client = interceptor.NewClient(inner, interceptor.Funcs{
		Get: func(ctx context.Context, inner client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if err := check(obj, key); err != nil {
				return err
			}
			return inner.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, inner client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, inner client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, inner client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, inner client.WithWatch, obj client.Object, patch client.Patch,
			opts ...client.PatchOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, inner client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.Delete(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, inner client.Client, sub string, obj client.Object,
			patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if err := check(nil, client.ObjectKey{}); err != nil {
				return err
			}
			return inner.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	return func() { controller.Client = inner }
}

// expiringContext is a context whose deadline passes when expire is called.
type expiringContext struct {
	context.Context
	once sync.Once
	done chan struct{}
}

func newExpiringContext(parent context.Context) *expiringContext {
	return &expiringContext{Context: parent, done: make(chan struct{})}
}

func (ctx *expiringContext) expire() { ctx.once.Do(func() { close(ctx.done) }) }

func (ctx *expiringContext) Done() <-chan struct{} { return ctx.done }

func (ctx *expiringContext) Err() error {
	select {
	case <-ctx.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// preparedEndpoints returns a controller with three endpoints whose first
// synchronization completed.
func preparedEndpoints(t *testing.T) (*Controller, []*galacticv1alpha1.MASQUEEndpoint) {
	t.Helper()
	identities := []string{"first", "second", "third"}
	objects := make([]client.Object, 0, 2*len(identities))
	endpoints := make([]*galacticv1alpha1.MASQUEEndpoint, 0, len(identities))
	for _, identity := range identities {
		endpoint, secret := testEndpoint(t, identity, time.Now().Add(time.Hour))
		objects = append(objects, endpoint, secret)
		endpoints = append(endpoints, endpoint)
	}
	controller := testController(t, objects...)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if !controller.Prepared() {
		t.Fatal("the first synchronization did not prepare the endpoints")
	}
	return controller, endpoints
}

// passCalls returns the number of API calls a successful synchronization
// pass over the endpoints of preparedEndpoints makes.
func passCalls(t *testing.T) int {
	t.Helper()
	controller, _ := preparedEndpoints(t)
	calls := 0
	restore := interceptCalls(controller, func(call apiCall) error { calls = call.index + 1; return nil })
	defer restore()
	if err := controller.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	return calls
}

func TestExpiredSyncKeepsEveryEndpoint(t *testing.T) {
	calls := passCalls(t)
	if calls < 10 {
		t.Fatalf("a pass over three endpoints made only %d API calls", calls)
	}
	for _, expires := range []bool{false, true} {
		for k := 0; k <= calls; k++ {
			name := fmt.Sprintf("calls time out after %d of %d", k, calls)
			if expires {
				name = fmt.Sprintf("context expires after %d of %d calls", k, calls)
			}
			t.Run(name, func(t *testing.T) {
				controller, endpoints := preparedEndpoints(t)
				prepared := controller.prepared.Load()
				prepared.checked = time.Now().Add(-MaxStaleness / 2)
				ctx := newExpiringContext(t.Context())
				restore := interceptCalls(controller, func(call apiCall) error {
					if call.index < k {
						return nil
					}
					if expires {
						ctx.expire()
					}
					return context.DeadlineExceeded
				})
				err := controller.Sync(ctx)
				restore()
				if k < calls {
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("synchronization did not time out: %v", err)
					}
					if controller.prepared.Load() != prepared {
						t.Fatal("a timed-out synchronization replaced or cleared the fresh preparation")
					}
				} else if err != nil {
					t.Fatal(err)
				}
				for _, endpoint := range endpoints {
					if !controller.Registry.Applied(endpoint.Spec) {
						t.Fatalf("a timed-out synchronization removed %s", endpoint.Name)
					}
				}
				if !controller.Prepared() {
					t.Fatal("a timed-out synchronization cleared health")
				}
				if err := controller.Prepare(t.Context()); err != nil {
					t.Fatalf("a timed-out synchronization failed listener preparation: %v", err)
				}
				controller.prepared.Load().checked = time.Now().Add(-MaxStaleness)
				if controller.Prepared() {
					t.Fatal("health stayed ready past the staleness bound")
				}
				if err := controller.Prepare(t.Context()); err == nil {
					t.Fatal("listener published from a preparation past the staleness bound")
				}
			})
		}
	}
}

func TestRefusedCallClearsReadiness(t *testing.T) {
	calls := passCalls(t)
	refused := errors.New("request refused")
	for k := range calls {
		t.Run(fmt.Sprintf("call %d of %d refused", k, calls), func(t *testing.T) {
			controller, endpoints := preparedEndpoints(t)
			fenced := ""
			restore := interceptCalls(controller, func(call apiCall) error {
				if call.index != k {
					return nil
				}
				if _, ok := call.get.(*corev1.ConfigMap); ok {
					fenced = call.key.Name
				}
				return refused
			})
			// A refused fence or certificate read is reported in the
			// endpoint's status, not returned.
			_ = controller.Sync(t.Context())
			restore()
			if controller.prepared.Load() != nil {
				t.Fatal("a refused call kept the previous preparation")
			}
			if controller.Prepared() {
				t.Fatal("health stayed ready after a refused call")
			}
			for _, endpoint := range endpoints {
				removed := FenceName(endpoint.Spec.Hostname) == fenced
				if controller.Registry.Applied(endpoint.Spec) == removed {
					t.Fatalf("%s applied %v after refused fence read of %q", endpoint.Name, !removed, fenced)
				}
			}
		})
	}
}

func TestExpiredSyncStillRemovesDisabledEndpoints(t *testing.T) {
	for _, test := range []struct {
		name     string
		disabled string
	}{
		{name: "disabled endpoint whose fence read timed out", disabled: "first"},
		{name: "disabled endpoint after the context expired", disabled: "third"},
	} {
		t.Run(test.name, func(t *testing.T) {
			controller, endpoints := preparedEndpoints(t)
			var updated galacticv1alpha1.MASQUEEndpoint
			key := client.ObjectKey{Namespace: testNamespace, Name: test.disabled}
			if err := controller.Client.Get(t.Context(), key, &updated); err != nil {
				t.Fatal(err)
			}
			updated.Spec.Enabled = false
			updated.Spec.Revision++
			if err := controller.Client.Update(t.Context(), &updated); err != nil {
				t.Fatal(err)
			}
			// Every call after the List fails: the first endpoint's fence
			// read times out and the context expires.
			ctx := newExpiringContext(t.Context())
			restore := interceptCalls(controller, func(call apiCall) error {
				if call.index == 0 {
					return nil
				}
				ctx.expire()
				return context.DeadlineExceeded
			})
			_ = controller.Sync(ctx)
			restore()
			if _, ok := controller.Registry.Current(updated.Spec.Hostname); ok {
				t.Fatal("a timed-out synchronization kept serving a disabled endpoint")
			}
			for _, endpoint := range endpoints {
				if endpoint.Name != test.disabled && !controller.Registry.Applied(endpoint.Spec) {
					t.Fatalf("a timed-out synchronization removed %s", endpoint.Name)
				}
			}
			if controller.Prepared() {
				t.Fatal("health stayed ready across a disabled endpoint")
			}
		})
	}
}

func TestCancelledSyncClearsReadiness(t *testing.T) {
	calls := passCalls(t)
	// A call cut short by the cancellation may itself report a timeout or an
	// unavailable server; the cancelled context still decides.
	for _, callErr := range []error{context.Canceled, apierrors.NewServiceUnavailable("shutting down")} {
		for k := range calls {
			t.Run(fmt.Sprintf("%v after %d of %d calls", callErr, k, calls), func(t *testing.T) {
				controller, endpoints := preparedEndpoints(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				restore := interceptCalls(controller, func(call apiCall) error {
					if call.index < k {
						return nil
					}
					cancel()
					return callErr
				})
				_ = controller.Sync(ctx)
				restore()
				if controller.prepared.Load() != nil || controller.Prepared() {
					t.Fatal("a cancelled synchronization kept readiness")
				}
				for _, endpoint := range endpoints {
					if !controller.Registry.Applied(endpoint.Spec) {
						t.Fatalf("a cancelled synchronization removed %s", endpoint.Name)
					}
				}
			})
		}
	}
}

func addEndpoint(t *testing.T, controller *Controller, identity string, withCertificate bool,
) (*galacticv1alpha1.MASQUEEndpoint, *corev1.Secret) {
	t.Helper()
	endpoint, secret := testEndpoint(t, identity, time.Now().Add(time.Hour))
	objects := []client.Object{endpoint}
	if withCertificate {
		objects = []client.Object{secret, endpoint}
	}
	for _, object := range objects {
		if err := controller.Client.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	return endpoint, secret
}

func TestAddedEndpointKeepsListenerPrepared(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	second, _ := addEndpoint(t, controller, "second", true)
	// Registered but not yet synchronized: not served, listener unaffected.
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatalf("an unsynchronized new endpoint withdrew the listener: %v", err)
	}
	if controller.Registry.Applied(second.Spec) {
		t.Fatal("an unsynchronized endpoint is installed")
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Prepare(t.Context()); err != nil || !controller.Prepared() {
		t.Fatalf("the listener is not prepared after the endpoint synchronized: %v", err)
	}
	if !controller.Registry.Applied(second.Spec) {
		t.Fatal("the added endpoint was not installed")
	}
}

func TestAddedEndpointWithoutCertificateStaysUnserved(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	second, secondSecret := addEndpoint(t, controller, "second", false)
	_ = syncBoth(t.Context(), controller)
	if controller.prepared.Load() == nil {
		t.Fatal("a new endpoint without a certificate cleared the preparation")
	}
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatalf("a new endpoint without a certificate withdrew the listener: %v", err)
	}
	if !controller.Prepared() {
		t.Fatal("a new endpoint without a certificate cleared health")
	}
	if controller.Registry.Applied(second.Spec) {
		t.Fatal("an endpoint without a certificate is served")
	}
	if _, ok := controller.Registry.Current(second.Spec.Hostname); ok {
		t.Fatal("an endpoint without a certificate has a registry entry")
	}
	if !controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("the synchronized endpoint stopped being served")
	}
	// Once the certificate arrives, the endpoint is served.
	if err := controller.Client.Create(t.Context(), secondSecret); err != nil {
		t.Fatal(err)
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if !controller.Registry.Applied(second.Spec) || controller.Prepare(t.Context()) != nil {
		t.Fatal("the endpoint was not served once its certificate arrived")
	}
}

func TestChangedEndpointWithoutCertificateStillFails(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Delete(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	_ = syncBoth(t.Context(), controller)
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("listener published with a synchronized endpoint's certificate missing")
	}
}

func TestPrepareStillFailsOnEpochChangeWithAddedEndpoint(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	_, _ = addEndpoint(t, controller, "second", true)
	controller.Invalidate()
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("listener published after a transport epoch change")
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareFailsOnRevocationOfSynchronizedEndpoint(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint)
	}{{
		name: "disabled",
		change: func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Spec.Enabled, endpoint.Spec.Revision = false, endpoint.Spec.Revision+1
			if err := controller.Client.Update(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name: "deleting",
		change: func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Finalizers = []string{"test/hold"}
			if err := controller.Client.Update(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
			if err := controller.Client.Delete(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name: "hostname changed",
		change: func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Spec.Hostname, endpoint.Spec.Revision = "renamed.connect.example", endpoint.Spec.Revision+1
			if err := controller.Client.Update(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name: "certificate reference changed",
		change: func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Spec.CertificateRef.Revision, endpoint.Spec.Revision = "rotated", endpoint.Spec.Revision+1
			if err := controller.Client.Update(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name: "recreated with a new UID",
		change: func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint) {
			recreated := endpoint.DeepCopy()
			if err := controller.Client.Delete(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
			recreated.UID, recreated.ResourceVersion = "registration-recreated", ""
			if err := controller.Client.Create(t.Context(), recreated); err != nil {
				t.Fatal(err)
			}
		},
	}, {
		name: "removed",
		change: func(t *testing.T, controller *Controller, endpoint *galacticv1alpha1.MASQUEEndpoint) {
			if err := controller.Client.Delete(t.Context(), endpoint); err != nil {
				t.Fatal(err)
			}
		},
	}} {
		t.Run(test.name, func(t *testing.T) {
			endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
			other, otherSecret := testEndpoint(t, "second", time.Now().Add(time.Hour))
			controller := testController(t, endpoint, secret, other, otherSecret)
			if err := syncBoth(t.Context(), controller); err != nil {
				t.Fatal(err)
			}
			if err := controller.Prepare(t.Context()); err != nil {
				t.Fatal(err)
			}
			var current galacticv1alpha1.MASQUEEndpoint
			if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &current); err != nil {
				t.Fatal(err)
			}
			test.change(t, controller, &current)
			if err := controller.Prepare(t.Context()); err == nil {
				t.Fatal("listener stayed published while a synchronized endpoint was being revoked")
			}
		})
	}
}

// A changed revision that the fence has not accepted yet fails the whole
// pass, so the listener withdraws until the fence catches up.
func TestSyncFailsClosedWhileFenceLags(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	other, otherSecret := testEndpoint(t, "second", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret, other, otherSecret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	var current galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &current); err != nil {
		t.Fatal(err)
	}
	current.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &current); err != nil {
		t.Fatal(err)
	}
	_ = controller.Sync(t.Context())
	if controller.prepared.Load() != nil {
		t.Fatal("a pass ahead of the fence kept the preparation")
	}
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("listener published while the fence lagged behind a changed endpoint")
	}
	if controller.Prepared() {
		t.Fatal("health stayed ready while the fence lagged")
	}
}
