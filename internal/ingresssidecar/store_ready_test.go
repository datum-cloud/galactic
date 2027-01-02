// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// readyTestNodeSource is the node source address the fake backend registers.
const readyTestNodeSource = "fd00:99::"

func readyTestRoute(t *testing.T) *DesiredRoute {
	t.Helper()
	return &DesiredRoute{VPC: testVPC1, Prefix: mustPrefix(t, "fd00::1"), SID: net.ParseIP("fd00:99::1")}
}

// Before the startup seed, an empty Store says nothing about what is wanted,
// so a probe that lands first must not latch ready.
func TestStoreNotReadyBeforeTheSeed(t *testing.T) {
	store := NewStore(newFakeBackend(), testGrace, nil)
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil before the seed finished, want an error")
	}
	// The failed probe must not have latched.
	ctx := context.Background()
	backend := newFakeBackend()
	backend.failEnsureVRF = errors.New("open pinned map: no such file or directory")
	store = NewStore(backend, testGrace, nil)
	_ = store.Ready()
	_ = store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t))
	store.MarkSeeded()
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil with a seeded route pending, want an error")
	}
}

// Once seeded, an empty Store has nothing to wait for.
func TestStoreReadyWithNothingDesired(t *testing.T) {
	store := NewStore(newFakeBackend(), testGrace, nil)
	store.MarkSeeded()
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready on an empty store = %v, want nil", err)
	}
}

// A route whose VRF could not be created yet, as when the datapath maps are
// not pinned right after a node reboot, keeps the Store not ready until a
// sweep applies it.
func TestStoreNotReadyWhileARouteIsPending(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	backend.failEnsureVRF = errors.New("open pinned map: no such file or directory")
	store := NewStore(backend, testGrace, nil)
	store.MarkSeeded()

	if err := store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t)); err == nil {
		t.Fatal("SetDesired succeeded, want the VRF failure")
	}
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil with a route pending, want an error")
	}

	backend.failEnsureVRF = nil
	store.Sweep(ctx, store.clock())
	// The node source address is checked by the same sweep.
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready after the retry applied = %v, want nil", err)
	}
}

// An applied route is not enough while the node's source address is not in
// node_src_addr_table: usid_egress fails open until it is.
func TestStoreNotReadyUntilNodeSourceAddressRegistered(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	backend.nodeSourceWant = readyTestNodeSource
	store := NewStore(backend, testGrace, nil)
	store.MarkSeeded()

	if err := store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t)); err != nil {
		t.Fatalf("SetDesired: %v", err)
	}
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil before the node source address was checked, want an error")
	}

	backend.failNodeSource = errors.New("open pinned node_src_addr_table: no such file or directory")
	store.Sweep(ctx, store.clock())
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil while the node source address cannot be written, want an error")
	}

	backend.failNodeSource = nil
	store.Sweep(ctx, store.clock())
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready after the address was registered = %v, want nil", err)
	}
}

// Once converged, a later failure does not pull a working proxy out of service.
func TestStoreStaysReadyAfterConverging(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	backend.nodeSourceWant = readyTestNodeSource
	store := NewStore(backend, testGrace, nil)
	store.MarkSeeded()

	if err := store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t)); err != nil {
		t.Fatalf("SetDesired: %v", err)
	}
	store.Sweep(ctx, store.clock())
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready = %v, want nil", err)
	}

	backend.failNodeSource = errors.New("map gone")
	store.Sweep(ctx, store.clock())
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready after a later failure = %v, want nil", err)
	}
}

// A sidecar with no node name can never register an address, so that alone
// does not hold it back.
func TestStoreReadyWithoutNodeSourceResolver(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	backend.failNodeSource = errNodeSourceUnconfigured
	store := NewStore(backend, testGrace, nil)
	store.MarkSeeded()

	if err := store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t)); err != nil {
		t.Fatalf("SetDesired: %v", err)
	}
	store.Sweep(ctx, store.clock())
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready without a resolver = %v, want nil", err)
	}
}

// One route that never applies must not keep the node's proxy out of service
// for every VPC: the hold ends at its limit, and the Store stays ready.
func TestStoreReadyAfterTheHoldLimit(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	backend.failEnsureVRF = errors.New("open pinned map: no such file or directory")
	store := NewStore(backend, testGrace, nil)
	store.MarkSeeded()
	now := store.created
	store.clock = func() time.Time { return now }

	_ = store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t))
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil with a route pending inside the hold limit, want an error")
	}
	now = now.Add(store.readyHold - time.Second)
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil just inside the hold limit, want an error")
	}
	now = now.Add(time.Second)
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready at the hold limit = %v, want nil", err)
	}
}

// A reapply that failed after a datapath reload leaves no claim pending, yet
// routes are absent, so the Store is not converged.
func TestStoreNotReadyWhileAReapplyIsPending(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	backend.nodeSourceWant = readyTestNodeSource
	backend.generation = "1/1"
	store := NewStore(backend, testGrace, nil)
	store.MarkSeeded()

	if err := store.SetDesired(ctx, "ns/pod-a", readyTestRoute(t)); err != nil {
		t.Fatalf("SetDesired: %v", err)
	}
	backend.generation = "2/2" // the datapath was reloaded
	backend.failEnsureVRF = errors.New("open pinned map: no such file or directory")
	store.Sweep(ctx, store.clock())
	if !store.reapplyPending {
		t.Fatal("test setup: the failed reapply left no reapplyPending")
	}
	if err := store.Ready(); err == nil {
		t.Fatal("Ready = nil with a reapply pending, want an error")
	}

	backend.failEnsureVRF = nil
	store.Sweep(ctx, store.clock())
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready after the reapply succeeded = %v, want nil", err)
	}
}

// A converged proxy answers its probe while a sweep holds the Store's lock
// across a slow backend call.
func TestStoreReadyDoesNotWaitForASweepOnceConverged(t *testing.T) {
	store := NewStore(newFakeBackend(), testGrace, nil)
	store.MarkSeeded()
	if err := store.Ready(); err != nil {
		t.Fatalf("Ready = %v, want nil", err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- store.Ready() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Ready = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ready waited for the Store's lock after it had converged")
	}
}
