package endpoints

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

// An hour of backoff means a pass that runs again within the test ran on an
// event, not on a retry.
var neverRetry = wake.Backoff{Min: time.Hour, Max: time.Hour}

const (
	within          = 10 * time.Second
	secretsResource = "secrets"
	fenceKey        = "fence.json"
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func consistently(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !cond() {
			t.Fatalf("%s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// stream is a watch the test can end with an error.
type stream struct {
	mu     sync.Mutex
	closed bool
	events chan watch.Event
	inner  watch.Interface
}

func newStream(inner watch.Interface) *stream {
	s := &stream{events: make(chan watch.Event, 100), inner: inner}
	go func() {
		for ev := range inner.ResultChan() {
			if !s.send(ev) {
				return
			}
		}
		s.Stop()
	}()
	return s
}

func (s *stream) send(ev watch.Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.events <- ev
	return true
}

func (s *stream) ResultChan() <-chan watch.Event { return s.events }

func (s *stream) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.events)
		s.inner.Stop()
	}
}

// brokenWatches lets a test end the controller's watches with an error and
// have the API refuse new ones.
type brokenWatches struct {
	mu      sync.Mutex
	streams []*stream
	down    bool
}

func (b *brokenWatches) wrap(c client.WithWatch) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{Watch: func(ctx context.Context, c client.WithWatch,
		list client.ObjectList, opts ...client.ListOption) (watch.Interface, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.down {
			return nil, apierrors.NewServiceUnavailable("watch refused")
		}
		inner, err := c.Watch(ctx, list, opts...)
		if err != nil {
			return nil, err
		}
		s := newStream(inner)
		b.streams = append(b.streams, s)
		return s, nil
	}})
}

func (b *brokenWatches) breakAll() {
	b.mu.Lock()
	b.down = true
	streams := b.streams
	b.mu.Unlock()
	for _, s := range streams {
		s.send(watch.Event{Type: watch.Error, Object: &metav1.Status{Status: metav1.StatusFailure, Message: "watch broke"}})
	}
}

func (b *brokenWatches) restore() {
	b.mu.Lock()
	b.down = false
	b.mu.Unlock()
}

// runController runs the controller's watch loop on a cell client the test
// can break, with a retry too long to matter.
func runController(t *testing.T, objects ...client.Object) (*Controller, *brokenWatches) {
	t.Helper()
	return runControllerNotifying(t, nil, objects...)
}

// runControllerNotifying is runController with the controller's Changed hook.
func runControllerNotifying(t *testing.T, changed func(), objects ...client.Object) (*Controller, *brokenWatches) {
	t.Helper()
	return runControllerWith(t, neverRetry, nil, changed, objects...)
}

// runControllerWith is runController with the backoff of a pass that waits
// for another process, and a hook that sets the controller up before it runs.
func runControllerWith(t *testing.T, backoff wake.Backoff, setup func(*Controller), changed func(),
	objects ...client.Object) (*Controller, *brokenWatches) {
	t.Helper()
	controller := testController(t, objects...)
	controller.Changed = changed
	broken := &brokenWatches{}
	controller.Client = broken.wrap(controller.Client.(client.WithWatch))
	controller.Retry = backoff
	if setup != nil {
		setup(controller)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go controller.Run(ctx)
	go controller.Registry.RunExpiry(ctx)
	return controller, broken
}

func runFences(t *testing.T, controller *Controller) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&FenceController{Client: controller.Client, Namespace: controller.Namespace, Provider: controller.Provider,
		Retry: neverRetry}).Run(ctx)
}

func TestEndpointIsServedWithoutWaitingForATick(t *testing.T) {
	controller, _ := runController(t)
	runFences(t, controller)
	endpoint, secret := testEndpoint(t, "added", time.Now().Add(time.Hour))
	ctx := context.Background()
	if err := controller.Client.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := controller.Client.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the endpoint took %v to be served; the loops no longer poll", elapsed)
	}
	eventually(t, "the listener to be prepared", controller.Prepared)
	eventually(t, "the acknowledgment", func() bool {
		var observed galacticv1alpha1.MASQUEEndpoint
		return controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &observed) == nil &&
			len(observed.Status.Instances) == 1 && observed.Status.Instances[0].State == stateApplied
	})
}

// TestFenceCreatedAfterEndpointIsServed covers the ordering race of two
// processes: the provider sees the endpoint before the authority writes its
// fence. The provider cannot list or watch ConfigMaps and never retries on a
// timer for a fence, so the authority's annotation of the endpoint, which the
// endpoint watch reports, is what brings the endpoint back.
func TestFenceCreatedAfterEndpointIsServed(t *testing.T) {
	controller, _ := runController(t)
	endpoint, secret := testEndpoint(t, "late", time.Now().Add(time.Hour))
	ctx := context.Background()
	if err := controller.Client.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	consistently(t, "an endpoint without a fence was served", func() bool {
		return !controller.Registry.Applied(endpoint.Spec)
	})
	if err := (&FenceController{Client: controller.Client, Namespace: testNamespace, Provider: testProvider}).
		Sync(ctx); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "the endpoint to be served once its fence exists",
		func() bool { return controller.Registry.Applied(endpoint.Spec) })
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the endpoint took %v to be served after its fence", elapsed)
	}
}

// TestFenceAcceptingANewRevisionIsServed: a revision the fence has not
// accepted yet is refused, and the annotation that follows the fence serves it.
func TestFenceAcceptingANewRevisionIsServed(t *testing.T) {
	endpoint, secret := testEndpoint(t, "bump", time.Now().Add(time.Hour))
	controller, _ := runController(t, endpoint, secret)
	runFences(t, controller)
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	ctx := context.Background()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var current galacticv1alpha1.MASQUEEndpoint
		if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &current); err != nil {
			return err
		}
		current.Spec.Revision = 2
		return controller.Client.Update(ctx, &current)
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "the new revision to be served", func() bool {
		current, ok := controller.Registry.Current(endpoint.Spec.Hostname)
		return ok && current.Revision == 2
	})
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the new revision took %v to be served", elapsed)
	}
}

// TestCertificateSecretCreatedAfterEndpointIsServed: the Secret an endpoint
// names is watched by name, so creating it serves the endpoint on that event,
// with no retry.
func TestCertificateSecretCreatedAfterEndpointIsServed(t *testing.T) {
	controller, _ := runController(t)
	runFences(t, controller)
	endpoint, secret := testEndpoint(t, "early", time.Now().Add(time.Hour))
	ctx := context.Background()
	if err := controller.Client.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	consistently(t, "an endpoint without its Secret was served", func() bool {
		return !controller.Registry.Applied(endpoint.Spec)
	})
	eventually(t, "the Secret to be watched", func() bool { return controller.secrets.SecretLive(secret.Name) })
	if err := controller.Client.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "the endpoint to be served once its Secret exists",
		func() bool { return controller.Registry.Applied(endpoint.Spec) })
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the endpoint took %v to be served after its Secret", elapsed)
	}
}

// TestDeletedSecretStopsTheEndpoint: a served endpoint stops when the Secret
// its certificate came from is deleted, on the Secret's event.
func TestDeletedSecretStopsTheEndpoint(t *testing.T) {
	endpoint, secret := testEndpoint(t, "gone", time.Now().Add(time.Hour))
	controller, _ := runController(t, endpoint, secret)
	runFences(t, controller)
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	if err := controller.Client.Delete(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "the endpoint to stop being served", func() bool { return !controller.Registry.Applied(endpoint.Spec) })
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the endpoint took %v to stop after its Secret was deleted", elapsed)
	}
}

// TestSecretAtAnotherRevisionIsServedWhenItIsUpdated: a Secret that does not
// match the endpoint's certificate revision is refused, and updating it in
// place serves the endpoint on the Secret's event.
func TestSecretAtAnotherRevisionIsServedWhenItIsUpdated(t *testing.T) {
	controller, _ := runController(t)
	runFences(t, controller)
	endpoint, secret := testEndpoint(t, "mismatch", time.Now().Add(time.Hour))
	_, wrong := testEndpoint(t, "mismatch-other", time.Now().Add(2*time.Hour))
	wrong.Name = secret.Name
	ctx := context.Background()
	if err := controller.Client.Create(ctx, wrong); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	consistently(t, "an endpoint was served from a Secret at another revision", func() bool {
		return !controller.Registry.Applied(endpoint.Spec)
	})
	eventually(t, "the Secret to be watched", func() bool { return controller.secrets.SecretLive(secret.Name) })
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var current corev1.Secret
		if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(wrong), &current); err != nil {
			return err
		}
		current.Data, current.Annotations = secret.Data, secret.Annotations
		return controller.Client.Update(ctx, &current)
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "the endpoint to be served once its Secret matches",
		func() bool { return controller.Registry.Applied(endpoint.Spec) })
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the endpoint took %v to be served after its Secret was updated", elapsed)
	}
}

// TestSecretWatchesFollowTheEndpoints: a watch starts with the first endpoint
// that names its Secret, survives a pass that stopped early, and stops when a
// complete pass shows that no endpoint names it. A new endpoint's Secret does
// not take the others down.
func TestSecretWatchesFollowTheEndpoints(t *testing.T) {
	first, firstSecret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller, _ := runController(t, first, firstSecret)
	runFences(t, controller)
	eventually(t, "the first endpoint to be served", func() bool { return controller.Registry.Applied(first.Spec) })
	eventually(t, "the first Secret to be watched", func() bool { return controller.secrets.SecretLive(firstSecret.Name) })
	ctx := context.Background()
	second, secondSecret := testEndpoint(t, "second", time.Now().Add(time.Hour))
	if err := controller.Client.Create(ctx, secondSecret); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second endpoint to be served", func() bool { return controller.Registry.Applied(second.Spec) })
	if !controller.Registry.Applied(first.Spec) {
		t.Fatal("a new endpoint's Secret watch took the first endpoint down")
	}
	// A pass that stopped early does not stop a watch it did not reach.
	controller.followSecrets(map[string]bool{}, false)
	if !controller.secrets.SecretLive(firstSecret.Name) || !controller.secrets.SecretLive(secondSecret.Name) {
		t.Fatal("an incomplete pass stopped a Secret watch")
	}
	if err := controller.Client.Delete(ctx, second); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second Secret's watch to stop", func() bool {
		return !slices.Contains(controller.secrets.names(), secondSecret.Name)
	})
	if !slices.Contains(controller.secrets.names(), firstSecret.Name) {
		t.Fatal("the first Secret's watch stopped with the second endpoint")
	}
	// Referenced again, at the next revision its retained fence requires, its
	// watch starts again.
	second.ResourceVersion, second.Spec.Revision = "", 2
	if err := controller.Client.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second endpoint to be served again",
		func() bool { return controller.Registry.Applied(second.Spec) })
}

// TestControllerIsQuietWithNothingToDo counts passes over a window longer than
// any poll the controller once had: with nothing changing, it makes none.
func TestControllerIsQuietWithNothingToDo(t *testing.T) {
	passes := make(chan struct{}, 1000)
	controller, _ := runControllerWith(t, neverRetry, nil, func() {
		select {
		case passes <- struct{}{}:
		default:
		}
	})
	runFences(t, controller)
	endpoint, secret := testEndpoint(t, "settled", time.Now().Add(time.Hour))
	ctx := context.Background()
	if err := controller.Client.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	time.Sleep(100 * time.Millisecond)
	for len(passes) > 0 {
		<-passes
	}
	time.Sleep(3 * time.Second)
	if n := len(passes); n != 0 {
		t.Fatalf("%d passes ran in 3s with nothing changing", n)
	}
}

// TestInvalidateRepreparesTheTransport: a new transport epoch needs a
// preparation of its own, and nothing but Invalidate says so.
func TestInvalidateRepreparesTheTransport(t *testing.T) {
	endpoint, secret := testEndpoint(t, "epoch", time.Now().Add(time.Hour))
	controller, _ := runController(t, endpoint, secret)
	runFences(t, controller)
	eventually(t, "the listener to be prepared", controller.Prepared)
	controller.Invalidate()
	if controller.Prepared() {
		t.Fatal("the listener stayed prepared across a new transport epoch")
	}
	eventually(t, "the listener to be prepared again", controller.Prepared)
}

// TestReadyFlippingLateIsPrepared: a pass that runs while the provider is not
// Ready completes nothing, and nothing watched changes when Ready flips, so
// the flip itself says so through Poke.
func TestReadyFlippingLateIsPrepared(t *testing.T) {
	endpoint, secret := testEndpoint(t, "ready", time.Now().Add(time.Hour))
	var ready atomic.Bool
	controller, _ := runControllerWith(t, neverRetry, func(c *Controller) { c.Ready = ready.Load }, nil, endpoint, secret)
	runFences(t, controller)
	consistently(t, "the listener was prepared while the provider was not Ready",
		func() bool { return !controller.Prepared() })
	ready.Store(true)
	controller.Poke()
	eventually(t, "the listener to be prepared once Ready", controller.Prepared)
}

func TestDisabledEndpointStopsServingOnItsEvent(t *testing.T) {
	endpoint, secret := testEndpoint(t, "disabled", time.Now().Add(time.Hour))
	controller, _ := runController(t, endpoint, secret)
	runFences(t, controller)
	ctx := context.Background()
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	// The controller writes the endpoint's status as it serves it, so the
	// update retries on a conflict.
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var current galacticv1alpha1.MASQUEEndpoint
		if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &current); err != nil {
			return err
		}
		current.Spec.Enabled, current.Spec.Revision = false, 2
		return controller.Client.Update(ctx, &current)
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "the endpoint to stop being served", func() bool {
		_, ok := controller.Registry.Current(endpoint.Spec.Hostname)
		return !ok
	})
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("the endpoint took %v to stop being served; the controller runs on events only", elapsed)
	}
}

// TestStalledWatchFailsClosed breaks the watches the registry's entries rest
// on. The entries stop being served at once, which is within MaxStaleness,
// the listener stops being prepared, and a restarted watch re-reads the
// state before anything serves again.
func TestStalledWatchFailsClosed(t *testing.T) {
	endpoint, secret := testEndpoint(t, "stalled", time.Now().Add(time.Hour))
	changes := make(chan struct{}, 100)
	controller, broken := runControllerNotifying(t, func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}, endpoint, secret)
	runFences(t, controller)
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	eventually(t, "the listener to be prepared", controller.Prepared)
	for len(changes) > 0 {
		<-changes
	}
	open, release, err := controller.Registry.Resolve(request(endpoint.Spec))
	if err != nil {
		t.Fatal(err)
	}
	// A request's handler ends when its context does, and releases it.
	ended := make(chan struct{})
	go func() {
		<-open.Done()
		release()
		close(ended)
	}()

	broken.breakAll()
	eventually(t, "the endpoint to stop being served", func() bool { return !controller.Registry.Applied(endpoint.Spec) })
	if _, err := controller.Registry.GetCertificate(helloFor(endpoint.Spec)); err == nil {
		t.Fatal("a handshake was served on a dead watch")
	}
	if _, _, err := controller.Registry.Resolve(request(endpoint.Spec)); err == nil {
		t.Fatal("a request was admitted on a dead watch")
	}
	if controller.Prepared() {
		t.Fatal("the listener stayed prepared on a dead watch")
	}
	eventually(t, "the entry and its requests to be removed", func() bool {
		_, ok := controller.Registry.Current(endpoint.Spec.Hostname)
		return !ok
	})
	select {
	case <-ended:
	case <-time.After(within):
		t.Fatal("an open request kept running on a dead watch")
	}
	select {
	case <-changes:
	case <-time.After(within):
		t.Fatal("the listener was not told the controller's state changed")
	}

	broken.restore()
	eventually(t, "the endpoint to be served again", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	eventually(t, "the listener to be prepared again", controller.Prepared)
}

// TestChangeNoPassConfirmedExpires keeps the watches up but lets a change
// they reported go unconfirmed, as when every pass fails: the entry stops
// being served MaxStaleness after the change.
func TestChangeNoPassConfirmedExpires(t *testing.T) {
	endpoint, secret := testEndpoint(t, "unconfirmed", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	live := &liveness{live: true, gen: 1}
	controller.Registry.UseWatches(live)
	now := time.Now()
	controller.Registry.now = func() time.Time { return now }
	ctx := context.Background()
	if err := syncBoth(ctx, controller); err != nil {
		t.Fatal(err)
	}
	if !controller.Registry.Applied(endpoint.Spec) || !controller.Prepared() {
		t.Fatal("a confirmed endpoint is not served")
	}
	// A quiet hour does not age what the watches keep confirming.
	now = now.Add(30 * time.Minute)
	if !controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("a confirmed endpoint aged without any change")
	}
	controller.Registry.Noted()
	now = now.Add(MaxStaleness - time.Second)
	if !controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("an endpoint stopped being served before MaxStaleness")
	}
	now = now.Add(time.Second)
	if controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("an endpoint with an unconfirmed change was served for MaxStaleness")
	}
	// A pass that began after the change confirms it.
	if err := controller.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if !controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("a pass did not confirm the endpoint")
	}
	// A watch that restarted makes every earlier confirmation void.
	live.mu.Lock()
	live.gen++
	live.mu.Unlock()
	if controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("an endpoint confirmed before the watches restarted was served")
	}
}

func helloFor(spec galacticv1alpha1.MASQUEEndpointSpec) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{ServerName: spec.Hostname}
}

type liveness struct {
	mu   sync.Mutex
	live bool
	gen  uint64
}

func (l *liveness) Live() bool  { l.mu.Lock(); defer l.mu.Unlock(); return l.live }
func (l *liveness) Gen() uint64 { l.mu.Lock(); defer l.mu.Unlock(); return l.gen }

// TestFenceControllerAnnotatesTheEndpointOnce: the revision the fence accepts
// is recorded on the endpoint, and a second pass writes nothing.
func TestFenceControllerAnnotatesTheEndpointOnce(t *testing.T) {
	endpoint, secret := testEndpoint(t, "annotated", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	fences := &FenceController{Client: controller.Client, Namespace: testNamespace, Provider: testProvider}
	ctx := context.Background()
	if err := fences.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	var first galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &first); err != nil {
		t.Fatal(err)
	}
	if got := first.Annotations[FenceAnnotation]; got != "1" {
		t.Fatalf("fence annotation = %q, want the endpoint's revision 1", got)
	}
	if err := fences.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	var second galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &second); err != nil {
		t.Fatal(err)
	}
	if second.ResourceVersion != first.ResourceVersion {
		t.Fatalf("a second pass wrote the endpoint: resource version %s, then %s",
			first.ResourceVersion, second.ResourceVersion)
	}
}

// TestUngrantedSecretLeavesOnlyItsEndpointUnserved: the provider may watch
// only the Secrets its operator names. A Secret it was not granted has its
// watch refused, which fails closed for the endpoints whose certificate comes
// from it and for no other.
func TestUngrantedSecretLeavesOnlyItsEndpointUnserved(t *testing.T) {
	granted, grantedSecret := testEndpoint(t, "granted", time.Now().Add(time.Hour))
	ungranted, ungrantedSecret := testEndpoint(t, "ungranted", time.Now().Add(time.Hour))
	controller, _ := runControllerWith(t, neverRetry, func(c *Controller) {
		c.Client = interceptor.NewClient(c.Client.(client.WithWatch), interceptor.Funcs{Watch: func(ctx context.Context,
			cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) (watch.Interface, error) {
			if _, ok := list.(*corev1.SecretList); ok {
				var o client.ListOptions
				o.ApplyOptions(opts)
				if o.FieldSelector != nil && o.FieldSelector.String() == "metadata.name="+ungrantedSecret.Name {
					return nil, apierrors.NewForbidden(schema.GroupResource{Resource: secretsResource}, ungrantedSecret.Name,
						errors.New("not granted"))
				}
			}
			return cl.Watch(ctx, list, opts...)
		}})
	}, nil, granted, grantedSecret, ungranted, ungrantedSecret)
	runFences(t, controller)
	eventually(t, "the granted endpoint to be served", func() bool { return controller.Registry.Applied(granted.Spec) })
	consistently(t, "an endpoint whose Secret watch is refused was served", func() bool {
		return !controller.Registry.Applied(ungranted.Spec) && controller.Registry.Applied(granted.Spec)
	})
}

// TestSecretWatchFollowsTheCertificateNamespace: with CertificateNamespace
// set, each Secret is watched there by name. A pass that runs once the watch
// is up fails on the missing Secret, so what serves the endpoint after the
// Secret is created is the watch's event, not a pass that reads it anyway.
func TestSecretWatchFollowsTheCertificateNamespace(t *testing.T) {
	endpoint, secret := testEndpoint(t, "apart", time.Now().Add(time.Hour))
	secret.Namespace = otherNamespace
	passes := make(chan struct{}, 1000)
	controller, _ := runControllerWith(t, neverRetry, func(c *Controller) { c.CertificateNamespace = otherNamespace },
		func() {
			select {
			case passes <- struct{}{}:
			default:
			}
		}, endpoint)
	runFences(t, controller)
	eventually(t, "the Secret to be watched in the certificate namespace",
		func() bool { return controller.secrets.SecretLive(secret.Name) })
	// Passes run for the endpoint, then for the fence's annotation of it,
	// and each fails on the missing Secret. Let them all finish, so that no
	// pass is left to read the Secret once it exists.
	controller.Poke()
settled:
	for {
		select {
		case <-passes:
		case <-time.After(500 * time.Millisecond):
			break settled
		}
	}
	if controller.Registry.Applied(endpoint.Spec) {
		t.Fatal("the endpoint was served without its Secret")
	}
	if err := controller.Client.Create(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the endpoint to be served on its Secret's event in the certificate namespace",
		func() bool { return controller.Registry.Applied(endpoint.Spec) })
}

// TestServedEndpointWritesNoStatusWithoutAChange: once an endpoint's
// acknowledgment is written, repeated passes over it write nothing, so the
// status is not a heartbeat. Liveness is the provider Lease's renewal. Each
// poke is followed by the pass it runs, which Changed announces, and a last
// pass run here waits for any other still in flight.
func TestServedEndpointWritesNoStatusWithoutAChange(t *testing.T) {
	var writes atomic.Int64
	changed := make(chan struct{}, 1000)
	controller, _ := runControllerWith(t, neverRetry, func(c *Controller) {
		c.Client = interceptor.NewClient(c.Client.(client.WithWatch), interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object,
				opts ...client.SubResourceUpdateOption) error {
				if _, ok := obj.(*galacticv1alpha1.MASQUEEndpoint); ok {
					writes.Add(1)
				}
				return cl.SubResource(sub).Update(ctx, obj, opts...)
			}})
	}, func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	runFences(t, controller)
	endpoint, secret := testEndpoint(t, "unchanging", time.Now().Add(time.Hour))
	ctx := context.Background()
	if err := controller.Client.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the acknowledgment", func() bool {
		var observed galacticv1alpha1.MASQUEEndpoint
		return controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &observed) == nil &&
			len(observed.Status.Instances) == 1 && observed.Status.Instances[0].State == stateApplied
	})
	if err := controller.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	before := writes.Load()
	for range 20 {
		for len(changed) > 0 {
			<-changed
		}
		controller.Poke()
		select {
		case <-changed:
		case <-time.After(within):
			t.Fatal("a poke ran no pass")
		}
	}
	if err := controller.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := writes.Load() - before; got != 0 {
		t.Fatalf("%d status writes over 21 passes with no state change", got)
	}
}

// withListenerAttachment gives the controller a listener attachment created
// at created.
func withListenerAttachment(t *testing.T, controller *Controller, created time.Time) {
	t.Helper()
	controller.ListenerAttachment = func() string { return "listener" }
	attachment := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Name: "listener",
		Namespace: testNamespace, CreationTimestamp: metav1.NewTime(created)}}
	if err := controller.Client.Create(t.Context(), attachment); err != nil {
		t.Fatal(err)
	}
}

func heartbeatOf(t *testing.T, controller *Controller, endpoint client.Object) time.Time {
	t.Helper()
	var current galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &current); err != nil {
		t.Fatal(err)
	}
	return current.Status.Instances[0].LastHeartbeatTime.Time
}

// TestAcknowledgmentFollowsAListenerAttachmentCreatedAfterIt: an attachment
// created after the last write leaves the state unchanged, but the readiness
// consumers reject an acknowledgment that does not follow it, so the next
// pass writes again.
func TestAcknowledgmentFollowsAListenerAttachmentCreatedAfterIt(t *testing.T) {
	endpoint, secret := testEndpoint(t, "attached", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	first := heartbeatOf(t, controller, endpoint)
	// Make the recorded write 10 s old, then create the attachment 5 s before
	// the first write: after the write, and in an earlier second than now, so a new stamp
	// follows it.
	var current galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &current); err != nil {
		t.Fatal(err)
	}
	current.Status.Instances[0].LastHeartbeatTime = metav1.NewTime(first.Add(-10 * time.Second))
	if err := controller.Client.Status().Update(t.Context(), &current); err != nil {
		t.Fatal(err)
	}
	attached := first.Add(-5 * time.Second)
	withListenerAttachment(t, controller, attached)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if got := heartbeatOf(t, controller, endpoint); !got.After(attached) {
		t.Fatalf("acknowledgment at %v not rewritten after the attachment's creation at %v", got, attached)
	}
	// An acknowledgment that follows the attachment is left alone.
	written := heartbeatOf(t, controller, endpoint)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if got := heartbeatOf(t, controller, endpoint); !got.Equal(written) {
		t.Fatalf("an acknowledgment after the attachment was rewritten: %v, then %v", written, got)
	}
}

// TestAcknowledgmentTyingTheAttachmentSecondIsWrittenLater: the stamps and
// the consumer's comparison are truncated to the second, so a write in the
// attachment's own second would be rejected. The pass fails, and a later one
// writes once the clock has moved on.
func TestAcknowledgmentTyingTheAttachmentSecondIsWrittenLater(t *testing.T) {
	endpoint, secret := testEndpoint(t, "tied", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	created := time.Now().Truncate(time.Second).Add(time.Second)
	withListenerAttachment(t, controller, created)
	if err := syncBoth(t.Context(), controller); err == nil {
		t.Fatal("an acknowledgment that cannot follow the attachment was written")
	}
	before := heartbeatOf(t, controller, endpoint)
	if !before.Before(created) {
		t.Fatalf("the failed pass moved the acknowledgment to %v", before)
	}
	eventually(t, "a pass after the attachment's second", func() bool {
		return syncBoth(t.Context(), controller) == nil
	})
	if got := heartbeatOf(t, controller, endpoint); !got.After(created) {
		t.Fatalf("acknowledgment at %v does not follow the attachment's creation at %v", got, created)
	}
}

// TestAcknowledgmentIsWrittenWhileTheListenerAttachmentIsMissing: with no
// attachment there is nothing to follow, so the acknowledgment is written;
// the attachment's creation wakes the controller to write it again.
func TestAcknowledgmentIsWrittenWhileTheListenerAttachmentIsMissing(t *testing.T) {
	endpoint, secret := testEndpoint(t, "unattached", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	controller.ListenerAttachment = func() string { return "not-created-yet" }
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatalf("a missing listener attachment failed the pass: %v", err)
	}
	if heartbeatOf(t, controller, endpoint).IsZero() {
		t.Fatal("no acknowledgment was written without a listener attachment")
	}
}

// TestAcknowledgmentIsRewrittenWhenTheLeaseWasAcquiredAfterIt: an
// acknowledgment older than the floor is rejected by the readiness
// consumers, so it is written again though its state is the same.
func TestAcknowledgmentIsRewrittenWhenTheLeaseWasAcquiredAfterIt(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	status := galacticv1alpha1.MASQUEEndpointInstanceStatus{InstanceName: "ei", State: stateApplied,
		LastHeartbeatTime: metav1.NewTime(now.Add(-time.Second))}
	later := status
	later.LastHeartbeatTime = metav1.NewTime(now)
	if !unchanged(status, later, now.Add(-time.Minute)) {
		t.Fatal("an acknowledgment after the floor was written again for a newer timestamp")
	}
	if unchanged(status, later, now) {
		t.Fatal("an acknowledgment before the floor was kept")
	}
	changed := later
	changed.State = stateError
	if unchanged(status, changed, now.Add(-time.Minute)) {
		t.Fatal("a changed state was not written")
	}
}

type secretLiveness struct {
	mu   sync.Mutex
	live bool
	gen  uint64
}

func (s *secretLiveness) SecretLive(string) bool  { s.mu.Lock(); defer s.mu.Unlock(); return s.live }
func (s *secretLiveness) SecretGen(string) uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.gen }

// registryAt is a registry whose clock the test moves, with one endpoint
// applied by a check that began at the clock's start.
func registryAt(t *testing.T) (
	*Registry, *galacticv1alpha1.MASQUEEndpoint, *corev1.Secret, *liveness, *secretLiveness, *time.Time,
) {
	t.Helper()
	endpoint, secret := testEndpoint(t, "window", time.Now().Add(time.Hour))
	registry := NewRegistry()
	live := &liveness{live: true, gen: 1}
	secrets := &secretLiveness{live: true, gen: 1}
	registry.UseWatches(live)
	registry.UseSecretWatches(secrets)
	now := time.Now()
	registry.now = func() time.Time { return now }
	if err := registry.ApplyWith(endpoint, secret, now, 1, 1); err != nil {
		t.Fatal(err)
	}
	if !registry.Applied(endpoint.Spec) {
		t.Fatal("a confirmed endpoint is not served")
	}
	// A change is after the check that began a moment before it.
	now = now.Add(time.Second)
	return registry, endpoint, secret, live, secrets, &now
}

// TestRepeatedChangesDoNotExtendAnUnconfirmedEntry reports a change every
// 5 seconds for a minute while no pass confirms the entry: it is served for
// MaxStaleness after the first change, not the last.
func TestRepeatedChangesDoNotExtendAnUnconfirmedEntry(t *testing.T) {
	registry, endpoint, secret, _, _, now := registryAt(t)
	registry.Noted()
	start := *now
	for *now = start.Add(5 * time.Second); now.Sub(start) < MaxStaleness; *now = now.Add(5 * time.Second) {
		if !registry.Applied(endpoint.Spec) {
			t.Fatalf("an entry stopped being served %v after the change, before MaxStaleness", now.Sub(start))
		}
		registry.Noted()
	}
	if registry.Applied(endpoint.Spec) {
		t.Fatal("churn kept an unconfirmed entry served past MaxStaleness")
	}
	for ; now.Sub(start) <= time.Minute; *now = now.Add(5 * time.Second) {
		registry.Noted()
		if registry.Applied(endpoint.Spec) {
			t.Fatalf("an unconfirmed entry was served again %v after the change", now.Sub(start))
		}
	}
	registry.mu.Lock()
	next := registry.nextInvalid()
	registry.mu.Unlock()
	if next.After(*now) {
		t.Fatalf("the entry's deadline is %v ahead, though it is past MaxStaleness from the first change", next.Sub(*now))
	}
	// A pass that began after the churn confirms it again.
	if err := registry.ApplyWith(endpoint, secret, *now, 1, 1); err != nil {
		t.Fatal(err)
	}
	if !registry.Applied(endpoint.Spec) {
		t.Fatal("a pass did not confirm the entry")
	}
}

// TestChangeAfterACheckIsStillMeasuredFromItsOwnEvent: a pass confirms the
// changes before it began, not one reported after.
func TestChangeAfterACheckIsStillMeasuredFromItsOwnEvent(t *testing.T) {
	registry, endpoint, _, _, _, now := registryAt(t)
	registry.Noted()
	*now = now.Add(6 * time.Second)
	registry.mu.Lock()
	registry.entries[endpoint.Spec.Hostname].checked = *now
	registry.mu.Unlock()
	*now = now.Add(time.Second)
	registry.Noted()
	*now = now.Add(MaxStaleness - time.Second)
	if !registry.Applied(endpoint.Spec) {
		t.Fatal("an entry stopped being served before MaxStaleness from the change its check did not cover")
	}
	*now = now.Add(time.Second)
	if registry.Applied(endpoint.Spec) {
		t.Fatal("an entry was served past MaxStaleness from the change its check did not cover")
	}
}

// TestDownEndpointWatchFailsClosedInTheRegistry: with every other proof
// intact, a watch that is not established stops the entry being served.
func TestDownEndpointWatchFailsClosedInTheRegistry(t *testing.T) {
	registry, endpoint, _, live, _, _ := registryAt(t)
	live.mu.Lock()
	live.live = false
	live.mu.Unlock()
	if registry.Applied(endpoint.Spec) {
		t.Fatal("an entry was served on a watch that is down")
	}
	live.mu.Lock()
	live.live = true
	live.mu.Unlock()
	if !registry.Applied(endpoint.Spec) {
		t.Fatal("an entry was not served once its watch was back in the same run")
	}
}

// TestRestartedSecretWatchVoidsTheConfirmation: the Secret's watch is live
// again but in a later run than the check that confirmed the entry.
func TestRestartedSecretWatchVoidsTheConfirmation(t *testing.T) {
	registry, endpoint, _, _, secrets, _ := registryAt(t)
	secrets.mu.Lock()
	secrets.gen++
	secrets.mu.Unlock()
	if registry.Applied(endpoint.Spec) {
		t.Fatal("an entry confirmed before its Secret's watch restarted was served")
	}
	secrets.mu.Lock()
	secrets.live = false
	secrets.mu.Unlock()
	if registry.Applied(endpoint.Spec) {
		t.Fatal("an entry was served on a Secret watch that is down")
	}
}

// switchCertificate serves an endpoint from one Secret, then points it at a
// new revision in another that cannot be read yet: missing, or forbidden to
// the provider. The old certificate stays served, and its Secret stays
// watched, until the new Secret is readable. Then the endpoint switches and
// the old Secret's watch is dropped.
func switchCertificate(t *testing.T, forbidden bool) {
	t.Helper()
	endpoint, oldSecret := testEndpoint(t, "switch", time.Now().Add(time.Hour))
	next, nextSecret := testEndpoint(t, "switch", time.Now().Add(2*time.Hour))
	nextSecret.Name = "switch-next-tls"
	next.Spec.CertificateRef.Name, next.Spec.Revision = nextSecret.Name, 2
	var open atomic.Bool
	var listedSpec atomic.Pointer[galacticv1alpha1.MASQUEEndpointSpec]
	passes := make(chan struct{}, 1000)
	denied := func(name string) bool { return forbidden && !open.Load() && name == nextSecret.Name }
	controller, _ := runControllerWith(t, neverRetry, func(c *Controller) {
		c.Client = interceptor.NewClient(c.Client.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList,
				opts ...client.ListOption) error {
				err := cl.List(ctx, list, opts...)
				if endpoints, ok := list.(*galacticv1alpha1.MASQUEEndpointList); ok && err == nil &&
					len(endpoints.Items) == 1 {
					listedSpec.Store(&endpoints.Items[0].Spec)
				}
				return err
			},
			Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.Secret); ok && denied(key.Name) {
					return apierrors.NewForbidden(schema.GroupResource{Resource: secretsResource}, key.Name,
						errors.New("not granted"))
				}
				if config, ok := obj.(*corev1.ConfigMap); ok && key.Name == FenceName(endpoint.Spec.Hostname) {
					// The fence accepts whatever revision the pass listed, so
					// the pass for a change reaches its Secret.
					listed := listedSpec.Load()
					if listed == nil {
						return apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, key.Name)
					}
					fence, err := json.Marshal(Fence{Name: endpoint.Name, ObjectUID: string(endpoint.UID), Spec: *listed})
					if err != nil {
						return err
					}
					config.Namespace, config.Name = key.Namespace, key.Name
					config.Data = map[string]string{fenceKey: string(fence)}
					return nil
				}
				return cl.Get(ctx, key, obj, opts...)
			},
			Watch: func(ctx context.Context, cl client.WithWatch, list client.ObjectList,
				opts ...client.ListOption) (watch.Interface, error) {
				if _, ok := list.(*corev1.SecretList); ok {
					var o client.ListOptions
					o.ApplyOptions(opts)
					if o.FieldSelector != nil && denied(strings.TrimPrefix(o.FieldSelector.String(), "metadata.name=")) {
						return nil, apierrors.NewForbidden(schema.GroupResource{Resource: secretsResource}, nextSecret.Name,
							errors.New("not granted"))
					}
				}
				return cl.Watch(ctx, list, opts...)
			}})
	}, func() {
		select {
		case passes <- struct{}{}:
		default:
		}
	}, endpoint, oldSecret)
	eventually(t, "the endpoint to be served", func() bool { return controller.Registry.Applied(endpoint.Spec) })
	// Let the passes for the first serving finish, so that none is left
	// reading the endpoint as it changes.
settled:
	for {
		select {
		case <-passes:
		case <-time.After(300 * time.Millisecond):
			break settled
		}
	}
	ctx := context.Background()
	if forbidden {
		if err := controller.Client.Create(ctx, nextSecret); err != nil {
			t.Fatal(err)
		}
	}
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var current galacticv1alpha1.MASQUEEndpoint
		if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &current); err != nil {
			return err
		}
		current.Spec = next.Spec
		return controller.Client.Update(ctx, &current)
	}); err != nil {
		t.Fatal(err)
	}
	// The pass for the change falls back to the old certificate, which
	// keeps its entry, so its Secret must keep its watch.
	consistently(t, "the old certificate stopped being served before the new Secret was readable", func() bool {
		current, ok := controller.Registry.Current(endpoint.Spec.Hostname)
		return ok && current.CertificateRef.Name == oldSecret.Name && controller.secrets.SecretLive(oldSecret.Name) &&
			controller.Registry.Applied(current)
	})
	if forbidden {
		open.Store(true)
		controller.Poke()
	} else if err := controller.Client.Create(ctx, nextSecret); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new certificate to be served once its Secret is readable",
		func() bool { return controller.Registry.Applied(next.Spec) })
	eventually(t, "the old Secret's watch to be dropped", func() bool {
		return !slices.Contains(controller.secrets.names(), oldSecret.Name)
	})
	if !slices.Contains(controller.secrets.names(), nextSecret.Name) {
		t.Fatal("the new Secret is not watched")
	}
}

func TestOldCertificateStaysServedUntilTheNewSecretExists(t *testing.T) { switchCertificate(t, false) }

func TestOldCertificateStaysServedWhileTheNewSecretIsForbidden(t *testing.T) {
	switchCertificate(t, true)
}
