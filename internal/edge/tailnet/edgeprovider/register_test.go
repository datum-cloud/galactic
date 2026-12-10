// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

// registerHarness is a provider whose EdgeInstance creates fail with
// createErr until allowed is set.
type registerHarness struct {
	p       *Provider
	c       client.Client
	creates atomic.Int32
	allowed atomic.Bool
	// skew moves the lease clock forward, past a new lease's takeover wait.
	skew atomic.Int64
}

func newRegisterHarness(t *testing.T, mode Mode, createErr error) *registerHarness {
	t.Helper()
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	h := &registerHarness{}
	h.c = fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*galacticv1alpha1.EdgeInstance); ok {
				h.creates.Add(1)
				if !h.allowed.Load() {
					return createErr
				}
			}
			return cl.Create(ctx, obj, opts...)
		},
	}).Build()
	start := time.Now()
	clock := func() time.Duration { return time.Since(start) + time.Duration(h.skew.Load()) }
	p, err := New(Config{
		Client: h.c, Provider: providerName, Mode: mode, Slots: 1,
		Pod: Pod{Namespace: podNS, Name: "provider-0", UID: testPodUID, Node: nodeName},
		Claims: &claim.Instance{ID: "holder", Clock: clock, Params: params,
			Store: provider.InstanceStore{Client: h.c, Namespace: podNS}},
		OpenDevice:  func(string) (datapath.PacketDevice, error) { return nil, nil },
		StartEngine: func(context.Context, EngineParams) (Engine, error) { return nil, nil },
		Tick:        10 * time.Millisecond, Renew: 10 * time.Millisecond,
		Log: testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	p.registerWait = func(int) time.Duration { return time.Millisecond }
	h.p = p
	return h
}

func (h *registerHarness) instanceName() string {
	return provider.NewInstance(podNS, providerName, "provider-0", testPodUID, nodeName, "").Name
}

func (h *registerHarness) run(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- h.p.Run(ctx, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 5*time.Second)
		})
	}()
	return done
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func forbidden() error {
	return apierrors.NewForbidden(schema.GroupResource{Group: galacticv1alpha1.GroupVersion.Group,
		Resource: "edgeinstances"}, "ei-pod-uid", errors.New("the provider is not approved"))
}

// TestRunWaitsForApproval: while creating the EdgeInstance is forbidden, as
// it is until the provider's approval is applied, Run keeps retrying and
// the provider is not ready. Once the create is permitted, the instance
// registers, takes its lease and becomes ready. Both modes share the path.
func TestRunWaitsForApproval(t *testing.T) {
	for _, mode := range []Mode{ModeHosted, ModeExternal} {
		t.Run(string(mode), func(t *testing.T) {
			h := newRegisterHarness(t, mode, forbidden())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := h.run(ctx)

			waitFor(t, "repeated forbidden creates", func() bool { return h.creates.Load() >= 3 })
			select {
			case err := <-done:
				t.Fatalf("Run returned while the create was forbidden: %v", err)
			default:
			}
			if h.p.Ready() {
				t.Fatal("ready before the instance registered")
			}

			h.allowed.Store(true)
			waitFor(t, "the lease record", func() bool {
				var l coordinationv1.Lease
				return h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: h.instanceName()}, &l) == nil
			})
			// A new lease is taken only after its takeover wait.
			h.skew.Store(int64(params.TakeoverWait() + time.Second))
			waitFor(t, "ready", h.p.Ready)
			var inst galacticv1alpha1.EdgeInstanceList
			if err := h.c.List(ctx, &inst, client.InNamespace(podNS)); err != nil || len(inst.Items) != 1 {
				t.Fatalf("EdgeInstances %d, err %v; want 1", len(inst.Items), err)
			}

			cancel()
			if err := <-done; err != nil {
				t.Fatalf("Run: %v", err)
			}
		})
	}
}

// TestRunStopsWhileWaitingForApproval: ending ctx while the create is
// forbidden ends Run without an error.
func TestRunStopsWhileWaitingForApproval(t *testing.T) {
	h := newRegisterHarness(t, ModeHosted, forbidden())
	ctx, cancel := context.WithCancel(context.Background())
	done := h.run(ctx)
	waitFor(t, "a forbidden create", func() bool { return h.creates.Load() >= 1 })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// TestRunFailsOnOtherCreateErrors: a create error other than forbidden
// still ends Run at once.
func TestRunFailsOnOtherCreateErrors(t *testing.T) {
	h := newRegisterHarness(t, ModeHosted, apierrors.NewInternalError(errors.New("storage unavailable")))
	select {
	case err := <-h.run(context.Background()):
		if !apierrors.IsInternalError(err) {
			t.Fatalf("Run returned %v, want the create error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run kept running after a create error other than forbidden")
	}
	if n := h.creates.Load(); n != 1 {
		t.Errorf("%d creates, want 1", n)
	}
	if h.p.Ready() {
		t.Error("ready after registration failed")
	}
}

// TestRegisterBackoff: forbidden creates wait one second, doubling to 30
// seconds.
func TestRegisterBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 5: 16 * time.Second,
		6: 30 * time.Second, 100: 30 * time.Second} {
		if got := registerBackoff(n); got != want {
			t.Errorf("registerBackoff(%d) = %v, want %v", n, got, want)
		}
	}
}
