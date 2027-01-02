// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package wake

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const within = 5 * time.Second

func receive(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(within):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func quiet(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
		t.Fatalf("unexpected %s", what)
	case <-time.After(100 * time.Millisecond):
	}
}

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

func TestTriggerCoalesces(t *testing.T) {
	tr := NewTrigger()
	tr.Fire()
	tr.Fire()
	receive(t, tr.C(), "the pending wakeup")
	quiet(t, tr.C(), "a second wakeup")
}

func TestBroadcastWakesEveryWaiter(t *testing.T) {
	var b Broadcast
	first, second := b.Next(), b.Next()
	b.Fire()
	receive(t, first, "the first waiter")
	receive(t, second, "the second waiter")
	third := b.Next()
	quiet(t, third, "a wakeup before the next Fire")
	b.Fire()
	receive(t, third, "the next Fire")
}

// TestLoopRunsOnWakeupRetryAndDeadline drives a Loop through a wakeup, a
// failing pass and its retries, the retry that succeeds, and a deadline. Each
// pass reads its outcome before it reports, and reports that outcome, so the
// test knows which passes failed: a retry already under way when the test
// clears the failure still fails, and the test skips it rather than counting
// it as the one that succeeds.
func TestLoopRunsOnWakeupRetryAndDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr := NewTrigger()
	var mu sync.Mutex
	var fail error
	var deadline time.Time
	ran := make(chan error, 100)
	go (&Loop{Trigger: tr, Backoff: Backoff{Min: 10 * time.Millisecond, Max: 20 * time.Millisecond},
		Deadline: func() time.Time { mu.Lock(); defer mu.Unlock(); return deadline },
		Pass: func(context.Context) error {
			mu.Lock()
			err := fail
			mu.Unlock()
			ran <- err
			return err
		}}).Run(ctx)
	outcome := func(what string) error {
		t.Helper()
		select {
		case err := <-ran:
			return err
		case <-time.After(within):
			t.Fatalf("timed out waiting for %s", what)
			return nil
		}
	}
	next := func(what string) {
		t.Helper()
		_ = outcome(what)
	}
	none := func(what string) {
		t.Helper()
		select {
		case <-ran:
			t.Fatalf("unexpected %s", what)
		case <-time.After(100 * time.Millisecond):
		}
	}

	next("the first pass")
	none("a pass with nothing to wake it")
	tr.Fire()
	next("the pass for a wakeup")
	mu.Lock()
	fail = errors.New("not yet")
	mu.Unlock()
	tr.Fire()
	if outcome("the failing pass") == nil {
		t.Fatal("the pass after the failure was set succeeded")
	}
	if outcome("the first retry") == nil {
		t.Fatal("the first retry succeeded while the failure was set")
	}
	next("the second retry")
	mu.Lock()
	fail = nil
	mu.Unlock()
	for outcome("the retry that succeeds") != nil {
	}
	none("a retry after success")
	mu.Lock()
	deadline = time.Now().Add(30 * time.Millisecond)
	mu.Unlock()
	tr.Fire()
	next("the pass for the new deadline")
	next("the pass at the deadline")
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := galacticv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

// breakable is a client whose watches the test can end with an error and
// refuse to open again.
type breakable struct {
	mu      sync.Mutex
	streams []*watch.FakeWatcher
	down    bool
	opened  int
	// hang, while non-nil, holds every open until it is closed.
	hang chan struct{}
}

func (b *breakable) funcs() interceptor.Funcs {
	return interceptor.Funcs{Watch: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		opts ...client.ListOption) (watch.Interface, error) {
		b.mu.Lock()
		hang := b.hang
		b.mu.Unlock()
		if hang != nil {
			select {
			case <-hang:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.down {
			return nil, apierrors.NewServiceUnavailable("watch refused")
		}
		inner, err := c.Watch(ctx, list, opts...)
		if err != nil {
			return nil, err
		}
		stream := watch.NewFake()
		b.streams = append(b.streams, stream)
		b.opened++
		go func() {
			// The test stops the stream under the forwarder.
			defer func() { _ = recover() }()
			defer inner.Stop()
			for ev := range inner.ResultChan() {
				stream.Action(ev.Type, ev.Object)
			}
		}()
		return stream, nil
	}}
}

func (b *breakable) fail() {
	b.mu.Lock()
	b.down = true
	streams := b.streams
	b.mu.Unlock()
	for _, s := range streams {
		s.Error(&metav1.Status{Status: metav1.StatusFailure, Message: "watch broke"})
	}
}

func (b *breakable) restore() {
	b.mu.Lock()
	b.down = false
	b.mu.Unlock()
}

func TestSetReportsEventsAndLiveness(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &breakable{}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).
		WithStatusSubresource(&galacticv1alpha1.MASQUEEndpoint{}).Build(), b.funcs())
	tr := NewTrigger()
	changes := NewTrigger()
	set := NewSet(c, tr.Fire,
		&Watch{List: &galacticv1alpha1.MASQUEEndpointList{}, Options: []client.ListOption{client.InNamespace("ns")},
			IgnoreStatus: true},
		&Watch{List: &corev1.ConfigMapList{}, Options: []client.ListOption{client.InNamespace("ns")}})
	set.Changed, set.Retry = changes.Fire, 10*time.Millisecond
	if set.Live() {
		t.Fatal("watches live before Start")
	}
	set.Start(ctx)
	eventually(t, "both watches to be established", set.Live)
	first := set.Gen()
	receive(t, tr.C(), "the wakeup for the established watches")

	endpoint := &galacticv1alpha1.MASQUEEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "e"},
		Spec: galacticv1alpha1.MASQUEEndpointSpec{Hostname: "e.example.com"}}
	if err := c.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "the wakeup for a created endpoint")
	// A status write is the watching component's own, and wakes nothing.
	endpoint.Status.Instances = []galacticv1alpha1.MASQUEEndpointInstanceStatus{{InstanceName: "ei-a"}}
	if err := c.Status().Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	quiet(t, tr.C(), "a wakeup for a status write")
	endpoint.Spec.Revision = 2
	if err := c.Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "the wakeup for a spec change")
	if err := c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "fence"}}); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "the wakeup for a created ConfigMap")
	if err := c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "x"}}); err != nil {
		t.Fatal(err)
	}
	quiet(t, tr.C(), "a wakeup for another namespace")
	if set.Gen() != first {
		t.Fatal("the run changed without a break")
	}

	// A watch that breaks stops being live at once, and the run it
	// restarts with is a new one, whose state a pass must read again.
	b.fail()
	eventually(t, "the watches to be reported down", func() bool { return !set.Live() })
	time.Sleep(50 * time.Millisecond)
	if set.Live() {
		t.Fatal("watches live while the API refuses them")
	}
	b.restore()
	eventually(t, "the watches to be established again", set.Live)
	if set.Gen() == first {
		t.Fatal("a restarted watch kept the run of the broken one")
	}
	receive(t, tr.C(), "the wakeup for the restarted watches")
	receive(t, changes.C(), "the change report")
}

func TestSetResumesAClosedWatchWithoutANewRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &breakable{}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), b.funcs())
	tr := NewTrigger()
	set := NewSet(c, tr.Fire, &Watch{List: &corev1.ConfigMapList{}})
	set.Retry = 10 * time.Millisecond
	set.Start(ctx)
	eventually(t, "the watch", set.Live)
	<-tr.C()
	first := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: firstConfigMap}}
	if err := c.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "an event that gives the watch its resource version")
	gen := set.Gen()
	b.mu.Lock()
	b.streams[0].Stop()
	b.mu.Unlock()
	eventually(t, "the watch to be opened again", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.opened == 2 })
	if !set.Live() || set.Gen() != gen {
		t.Fatalf("a watch the server closed lost its run: live %v, run %d, want %d", set.Live(), set.Gen(), gen)
	}
	if err := c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "x"}}); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "an event on the resumed watch")
}

// TestSetFailsClosedWhenAClosedWatchDoesNotReopen hangs the reopen of a watch
// the server closed. The watch counts as down once its grace passes, comes
// back as a new run when the open completes, and a reopen that is quick never
// shows as down.
func TestSetFailsClosedWhenAClosedWatchDoesNotReopen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &breakable{}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), b.funcs())
	tr := NewTrigger()
	downs := make(chan struct{}, 16)
	set := NewSet(c, tr.Fire, &Watch{List: &corev1.ConfigMapList{}})
	set.Retry = 10 * time.Millisecond
	set.ReopenGrace = 100 * time.Millisecond
	set.MinOpenInterval = 10 * time.Millisecond
	set.Changed = func() {
		if !set.Live() {
			downs <- struct{}{}
		}
	}
	set.Start(ctx)
	eventually(t, "the watch", set.Live)
	<-tr.C()
	first := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: firstConfigMap}}
	if err := c.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "an event that gives the watch its resource version")

	// A quick reopen does not interrupt the watch.
	gen := set.Gen()
	b.mu.Lock()
	b.streams[0].Stop()
	b.mu.Unlock()
	eventually(t, "the watch to open again", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.opened == 2 })
	time.Sleep(3 * set.ReopenGrace)
	if !set.Live() || set.Gen() != gen || len(downs) != 0 {
		t.Fatalf("a quick reopen showed as down: live %v, run %d, want %d", set.Live(), set.Gen(), gen)
	}

	// A reopen that hangs does.
	hang := make(chan struct{})
	b.mu.Lock()
	b.hang = hang
	b.streams[1].Stop()
	b.mu.Unlock()
	eventually(t, "the watch with a hung reopen to count as down", func() bool { return !set.Live() })
	close(hang)
	eventually(t, "the watch to be live again", set.Live)
	if set.Gen() == gen {
		t.Fatal("a watch that was down kept its run")
	}
	receive(t, tr.C(), "a wakeup for the state after the watch came back")
}

// TestSetIsLiveAgainAfterAQuickRefusedReopen closes a watch after an event,
// as a server does, refuses its reopen for a moment, as an apiserver restart
// does, and then lets it open: the watch resumes and must be live as a new
// run, though it never hung and its version was kept.
func TestSetIsLiveAgainAfterAQuickRefusedReopen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &breakable{}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), b.funcs())
	tr := NewTrigger()
	set := NewSet(c, tr.Fire, &Watch{List: &corev1.ConfigMapList{}})
	set.Retry = 10 * time.Millisecond
	set.MinOpenInterval = 10 * time.Millisecond
	set.Start(ctx)
	eventually(t, "the watch", set.Live)
	<-tr.C()
	first := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: firstConfigMap}}
	if err := c.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	receive(t, tr.C(), "an event that gives the watch its resource version")
	gen := set.Gen()
	b.mu.Lock()
	b.down = true
	b.streams[0].Stop()
	b.mu.Unlock()
	eventually(t, "the refused watch to be down", func() bool { return !set.Live() })
	time.Sleep(100 * time.Millisecond)
	b.restore()
	eventually(t, "the watch to be live again", set.Live)
	if set.Gen() == gen {
		t.Fatal("a watch that was down kept its run")
	}
	receive(t, tr.C(), "a wakeup for the state after the watch came back")
}

// TestSetSpacesOpens closes every stream at once: the watch opens at most
// once per MinOpenInterval.
func TestSetSpacesOpens(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &breakable{}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), b.funcs())
	set := NewSet(c, func() {}, &Watch{List: &corev1.ConfigMapList{}})
	set.MinOpenInterval = 100 * time.Millisecond
	set.Start(ctx)
	eventually(t, "the watch", set.Live)
	deadline := time.Now().Add(450 * time.Millisecond)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		if n := len(b.streams); n > 0 {
			b.streams[n-1].Stop()
		}
		b.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	b.mu.Lock()
	opened := b.opened
	b.mu.Unlock()
	if opened > 7 {
		t.Fatalf("the watch opened %d times in 450ms, want at most one per 100ms", opened)
	}
}

// TestSetSkipsAKindTheAPIDoesNotServe: a watch of a kind without a CRD is not
// retried, and does not hold the set down.
func TestSetSkipsAKindTheAPIDoesNotServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var opens int
	var mu sync.Mutex
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), interceptor.Funcs{
		Watch: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
			opts ...client.ListOption) (watch.Interface, error) {
			if _, ok := list.(*galacticv1alpha1.MASQUEEndpointList); ok {
				mu.Lock()
				opens++
				mu.Unlock()
				return nil, noKind()
			}
			return c.Watch(ctx, list, opts...)
		}})
	set := NewSet(c, func() {}, &Watch{List: &corev1.ConfigMapList{}},
		&Watch{List: &galacticv1alpha1.MASQUEEndpointList{}})
	set.Retry = 10 * time.Millisecond
	set.Start(ctx)
	eventually(t, "the set to be live without the missing kind", set.Live)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	// The opens are spaced by MinOpenInterval and back off: far fewer than
	// the one per 10 ms an unbounded retry would make.
	if opens < 1 || opens > 3 {
		t.Fatalf("the unserved kind was opened %d times in 100ms, want a few", opens)
	}
}

// TestReopenOfAMissingKindDoesNotSpin: a pass that calls Reopen, and is woken
// by the trigger, must not be woken again by a kind that stays missing, or
// the passes and the opens would loop as fast as the API answers.
func TestReopenOfAMissingKindDoesNotSpin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var opens atomic.Int64
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), interceptor.Funcs{
		Watch: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) (watch.Interface, error) {
			opens.Add(1)
			return nil, noKind()
		}})
	tr := NewTrigger()
	var passes atomic.Int64
	set := NewSet(c, tr.Fire, &Watch{List: &galacticv1alpha1.MASQUEEndpointList{}})
	set.Start(ctx)
	// The loop of a component: reopen, then wait to be woken.
	go (&Loop{Trigger: tr, Backoff: Backoff{Min: time.Millisecond, Max: time.Millisecond},
		Pass: func(context.Context) error {
			passes.Add(1)
			set.Reopen()
			return nil
		}}).Run(ctx)
	time.Sleep(time.Second)
	if n := opens.Load(); n > 8 {
		t.Fatalf("%d opens of a missing kind in 1s, want a bounded few", n)
	}
	if n := passes.Load(); n > 8 {
		t.Fatalf("%d passes in 1s with nothing changing", n)
	}
}

// TestSetWatchesAKindOnceItsCRDIsInstalled: a watch of a kind the API did not
// serve starts when a pass reopens it after the CRD appears, and not before.
func TestSetWatchesAKindOnceItsCRDIsInstalled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var installed atomic.Bool
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), interceptor.Funcs{
		Watch: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
			opts ...client.ListOption) (watch.Interface, error) {
			if !installed.Load() {
				return nil, noKind()
			}
			return c.Watch(ctx, list, opts...)
		}})
	tr := NewTrigger()
	set := NewSet(c, tr.Fire, &Watch{List: &galacticv1alpha1.MASQUEEndpointList{}})
	set.Start(ctx)
	eventually(t, "the set to be live without the kind", set.Live)
	<-tr.C()
	gen := set.Gen()
	set.Reopen()
	time.Sleep(50 * time.Millisecond)
	installed.Store(true)
	set.Reopen()
	eventually(t, "a new run once the kind exists", func() bool { return set.Gen() != gen })
	eventually(t, "the watch", set.Live)
	endpoint := &galacticv1alpha1.MASQUEEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "e"}}
	if err := c.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	for {
		receive(t, tr.C(), "an event of the kind that was installed late")
		var list galacticv1alpha1.MASQUEEndpointList
		if err := c.List(ctx, &list); err == nil && len(list.Items) == 1 {
			return
		}
	}
}

// TestRefusedOpenBacksOff: an open the API keeps refusing is retried after a
// growing wait, not at a flat interval.
func TestRefusedOpenBacksOff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var opens atomic.Int64
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), interceptor.Funcs{
		Watch: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) (watch.Interface, error) {
			opens.Add(1)
			return nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "s", errors.New("no"))
		}})
	set := NewSet(c, func() {}, &Watch{List: &corev1.SecretList{}})
	set.Retry, set.MinOpenInterval = 10*time.Millisecond, time.Millisecond
	set.Start(ctx)
	time.Sleep(500 * time.Millisecond)
	// 10, 20, 40, 80, 80, ... ms: about 9 opens; a flat 10 ms makes about 50.
	if n := opens.Load(); n < 4 || n > 15 {
		t.Fatalf("%d opens in 500ms of a refused watch, want a growing wait", n)
	}
	if set.Live() {
		t.Fatal("a refused watch counts as live")
	}
}

// noKind is the error of a watch of a kind whose CRD is not installed.
func noKind() error {
	return &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "galactic.datumapis.com", Kind: "MASQUEEndpoint"}}
}

// TestRefusedOpenIsLoggedOncePerRun refuses a watch repeatedly, as a
// missing grant does: the first refusal is logged with its error and the
// retries are not; once the watch opens, a later refusal is logged again.
func TestRefusedOpenIsLoggedOncePerRun(t *testing.T) {
	var mu sync.Mutex
	var buf strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&lockedWriter{mu: &mu, w: &buf}, nil)))
	defer slog.SetDefault(previous)
	count := func() int { mu.Lock(); defer mu.Unlock(); return strings.Count(buf.String(), "a watch was refused") }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &breakable{down: true}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), b.funcs())
	set := NewSet(c, func() {}, &Watch{List: &corev1.ConfigMapList{}})
	set.Retry = 5 * time.Millisecond
	set.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("logged %d refusals over many retries, want 1", n)
	}
	mu.Lock()
	if !strings.Contains(buf.String(), "watch refused") {
		t.Fatalf("the log does not say why: %s", buf.String())
	}
	mu.Unlock()
	b.restore()
	eventually(t, "the watch", set.Live)
	b.fail()
	eventually(t, "the watch to be down", func() bool { return !set.Live() })
	eventually(t, "the second run of refusals to be logged", func() bool { return count() == 2 })
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *strings.Builder
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

const firstConfigMap = "first"
