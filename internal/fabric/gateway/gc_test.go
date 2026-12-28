// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	fabricapi "go.datum.net/galactic/internal/fabric/api/v1alpha1"
)

var gcExpiry = Expiry{Retention: time.Hour, Grace: 15 * time.Minute}

func gcClient(t *testing.T, funcs *interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = fabricapi.AddToScheme(s)
	b := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&fabricapi.FabricQuery{}).WithObjects(objs...)
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	return b.Build()
}

func expiredAt(at time.Time) func(*fabricapi.FabricQuery) {
	return func(fq *fabricapi.FabricQuery) { fq.Spec.ExpiresAt = metav1.NewTime(at) }
}

func gcRequest(name string) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testProject, Name: name}}
}

func queryExists(t *testing.T, c client.Client, name string) bool {
	t.Helper()
	err := c.Get(context.Background(), gcRequest(name).NamespacedName, &fabricapi.FabricQuery{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

func TestGarbageCollectorDeletesOnlyStale(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	completedLate := metav1.NewTime(now.Add(-10 * time.Minute))
	window := gcExpiry.Retention + gcExpiry.Grace
	cases := map[string]struct {
		mod          func(*fabricapi.FabricQuery)
		wantDeleted  bool
		wantRequeue  time.Duration
		wantNoAction bool
	}{
		"expired past the window": {mod: expiredAt(now.Add(-2 * time.Hour)), wantDeleted: true},
		"expired inside the window": {
			mod: expiredAt(now.Add(-30 * time.Minute)), wantRequeue: window - 30*time.Minute + requeueSlack,
		},
		"completed after expiry, inside the window": {
			mod: func(fq *fabricapi.FabricQuery) {
				fq.Spec.ExpiresAt = metav1.NewTime(now.Add(-2 * time.Hour))
				fq.Status.CompletionTime = &completedLate
			},
			wantRequeue: window - 10*time.Minute + requeueSlack,
		},
		"no expiration or completion": {
			mod:          func(fq *fabricapi.FabricQuery) { fq.Spec.ExpiresAt = metav1.Time{} },
			wantNoAction: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := gcClient(t, nil, newQuery("q", tc.mod))
			g := &GarbageCollector{Client: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
			res, err := g.Reconcile(context.Background(), gcRequest("q"))
			if err != nil {
				t.Fatal(err)
			}
			if got := !queryExists(t, c, "q"); got != tc.wantDeleted {
				t.Errorf("deleted = %v, want %v", got, tc.wantDeleted)
			}
			if res.RequeueAfter != tc.wantRequeue {
				t.Errorf("requeue = %v, want %v", res.RequeueAfter, tc.wantRequeue)
			}
		})
	}
}

func TestGarbageCollectorMissingQueryIsDone(t *testing.T) {
	g := &GarbageCollector{Client: gcClient(t, nil), Expiry: gcExpiry}
	res, err := g.Reconcile(context.Background(), gcRequest("gone"))
	if err != nil || res.RequeueAfter != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

// A query recreated under the same name after the collector read it has a
// new UID, so the delete's UID precondition must refuse it.
func TestGarbageCollectorUIDPrecondition(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	var unconditional bool
	funcs := &interceptor.Funcs{Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object,
		opts ...client.DeleteOption) error {
		// The query is replaced between the collector's read and its delete.
		if err := cl.Delete(ctx, obj); err != nil {
			return err
		}
		replacement := newQuery("q", expiredAt(now.Add(time.Minute)))
		replacement.UID = "fq-q-replacement"
		if err := cl.Create(ctx, replacement); err != nil {
			return err
		}
		// The fake client does not check UID preconditions; the API server does.
		var o client.DeleteOptions
		o.ApplyOptions(opts)
		if o.Preconditions == nil || o.Preconditions.UID == nil {
			unconditional = true
			return cl.Delete(ctx, obj)
		}
		var current fabricapi.FabricQuery
		if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), &current); err != nil {
			return err
		}
		if *o.Preconditions.UID != current.UID {
			return apierrors.NewConflict(schema.GroupResource{}, obj.GetName(), errors.New("uid"))
		}
		return cl.Delete(ctx, obj)
	}}
	c := gcClient(t, funcs, newQuery("q", expiredAt(now.Add(-2*time.Hour))))
	g := &GarbageCollector{Client: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
	if _, err := g.Reconcile(context.Background(), gcRequest("q")); err != nil {
		t.Fatal(err)
	}
	if unconditional {
		t.Fatal("delete carried no UID precondition")
	}
	var got fabricapi.FabricQuery
	if err := c.Get(context.Background(), gcRequest("q").NamespacedName, &got); err != nil {
		t.Fatalf("replacement was deleted: %v", err)
	}
	if got.UID != "fq-q-replacement" {
		t.Errorf("uid = %s", got.UID)
	}
}

// A query not yet due is requeued for its deadline and deleted when the
// clock passes it, with no sweep involved.
func TestGarbageCollectorRequeuesForDeadline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	c := gcClient(t, nil, newQuery("q", expiredAt(now.Add(-30*time.Minute))))
	g := &GarbageCollector{Client: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
	res, err := g.Reconcile(context.Background(), gcRequest("q"))
	if err != nil || res.RequeueAfter <= 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if !queryExists(t, c, "q") {
		t.Fatal("deleted before its deadline")
	}
	now = now.Add(res.RequeueAfter)
	if res, err = g.Reconcile(context.Background(), gcRequest("q")); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if queryExists(t, c, "q") {
		t.Error("not deleted at its deadline")
	}
}

func TestGarbageCollectorDeleteErrors(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	stale := expiredAt(now.Add(-2 * time.Hour))
	gr := schema.GroupResource{Group: "galactic.datumapis.com", Resource: "fabricqueries"}

	t.Run("NotFound is success", func(t *testing.T) {
		c := gcClient(t, &interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object,
			...client.DeleteOption) error {
			return apierrors.NewNotFound(gr, "q")
		}}, newQuery("q", stale))
		g := &GarbageCollector{Client: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
		if res, err := g.Reconcile(context.Background(), gcRequest("q")); err != nil || res.RequeueAfter != 0 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})

	t.Run("other errors are returned for retry", func(t *testing.T) {
		fail := true
		c := gcClient(t, &interceptor.Funcs{Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object,
			opts ...client.DeleteOption) error {
			if fail {
				return apierrors.NewServiceUnavailable("down")
			}
			return cl.Delete(ctx, obj, opts...)
		}}, newQuery("q", stale))
		g := &GarbageCollector{Client: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
		if _, err := g.Reconcile(context.Background(), gcRequest("q")); err == nil {
			t.Fatal("delete error was swallowed")
		}
		fail = false
		if _, err := g.Reconcile(context.Background(), gcRequest("q")); err != nil {
			t.Fatal(err)
		}
		if queryExists(t, c, "q") {
			t.Error("retry did not delete")
		}
	})

	t.Run("a failed delete does not stop the sweep", func(t *testing.T) {
		c := gcClient(t, &interceptor.Funcs{Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object,
			opts ...client.DeleteOption) error {
			if obj.GetName() == "a" {
				return apierrors.NewServiceUnavailable("down")
			}
			return cl.Delete(ctx, obj, opts...)
		}}, newQuery("a", stale), newQuery("b", stale))
		g := &GarbageCollector{Client: c, Reader: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
		n, err := g.Sweep(context.Background())
		if err != nil || n != 1 {
			t.Fatalf("deleted %d, err %v", n, err)
		}
		if !queryExists(t, c, "a") || queryExists(t, c, "b") {
			t.Error("sweep stopped at the failing delete")
		}
	})
}

func TestGarbageCollectorSweep(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	completedLate := metav1.NewTime(now.Add(-10 * time.Minute))
	c := gcClient(t, nil,
		newQuery("expired-long-ago", expiredAt(now.Add(-2*time.Hour))),
		newQuery("expired-recently", expiredAt(now.Add(-30*time.Minute))),
		newQuery("live", nil),
		newQuery("unset", func(fq *fabricapi.FabricQuery) { fq.Spec.ExpiresAt = metav1.Time{} }),
		newQuery("completed-recently", func(fq *fabricapi.FabricQuery) {
			fq.Spec.ExpiresAt = metav1.NewTime(now.Add(-2 * time.Hour))
			fq.Status.CompletionTime = &completedLate
		}),
	)
	g := &GarbageCollector{Client: c, Reader: c, Expiry: gcExpiry, Now: func() time.Time { return now }}
	n, err := g.Sweep(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("deleted %d, err %v", n, err)
	}
	for name, want := range map[string]bool{
		"expired-long-ago": false, "expired-recently": true, "live": true, "unset": true,
		"completed-recently": true,
	} {
		if got := queryExists(t, c, name); got != want {
			t.Errorf("%s exists = %v, want %v", name, got, want)
		}
	}
}

// The stale-object gauge and the garbage collector are built from one Expiry,
// so with a non-default pair the gauge counts exactly what the collector
// deletes.
func TestCleanupSharesExpiry(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	e := Expiry{Retention: 10 * time.Minute, Grace: 5 * time.Minute}
	c := gcClient(t, nil,
		newQuery("inside", expiredAt(now.Add(-14*time.Minute))),
		newQuery("outside", expiredAt(now.Add(-16*time.Minute))),
	)
	m := NewMetrics(func() float64 { return 0 })
	gc, counter := NewCleanup(c, c, m, e, 0)
	if gc.Expiry != counter.Expiry || gc.Expiry != e {
		t.Fatalf("expiry differs: gc %+v, counter %+v", gc.Expiry, counter.Expiry)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := counter.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(m.staleObjects); got != 1 {
		t.Fatalf("stale gauge = %v, want 1", got)
	}
	gc.Now = func() time.Time { return now }
	if n, err := gc.Sweep(context.Background()); err != nil || n != 1 {
		t.Fatalf("deleted %d, err %v", n, err)
	}
	if queryExists(t, c, "outside") || !queryExists(t, c, "inside") {
		t.Error("collector and gauge disagree on which query is stale")
	}
}
