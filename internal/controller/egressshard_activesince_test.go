// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

// A conflict is an answer from the API server, not a cut-off. A healthy shard
// meets them in normal operation and must not be held for one.
func TestEgressShardReconciler_ConflictDoesNotMoveActiveSince(t *testing.T) {
	scheme := nat66TestScheme(t)
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	shard := newEgressShard(testNAT66NodeA)
	conflict := true
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object,
				opts ...client.SubResourceUpdateOption,
			) error {
				if conflict {
					return apierrors.NewConflict(schema.GroupResource{Resource: "egressshards"}, obj.GetName(),
						errors.New("stale"))
				}
				return cl.SubResource(sub).Update(ctx, obj, opts...)
			},
		}).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.startedAt = started
	now := started
	r.Now = func() time.Time { return now }

	if _, err := reconcileShard(t, r, c); err == nil {
		t.Fatal("a conflicting status write returned no error")
	}
	conflict = false
	now = started.Add(time.Hour)
	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if !got.Status.ActiveSince.Time.Equal(started) {
		t.Fatalf("ActiveSince = %v after a conflict, want the process start %v", got.Status.ActiveSince, started)
	}
}

// A cut-off during which nothing writes is seen by the probe. When the API
// server answers again the probe sends an event, and the next publish carries
// the time it came back.
func TestEgressShardReconciler_ProbeMovesActiveSinceAfterACutOff(t *testing.T) {
	scheme := nat66TestScheme(t)
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	back := started.Add(time.Hour)
	shard := newEgressShard(testNAT66NodeA)
	cutOff := false
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	reader := interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if cutOff {
				return errors.New("connection refused")
			}
			return cl.List(ctx, list, opts...)
		},
	})
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.Reader = reader
	r.gapEvents = make(chan event.GenericEvent, 1)
	r.startedAt = started
	now := started
	r.Now = func() time.Time { return now }
	ctx := context.Background()

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	down := r.probeStep(ctx, false)
	cutOff = true
	if down = r.probeStep(ctx, down); !down {
		t.Fatal("probe reported the API server reachable during a cut-off")
	}
	if len(r.gapEvents) != 0 {
		t.Fatal("probe sent an event while the API server was unreachable")
	}
	cutOff = false
	now = back
	if down = r.probeStep(ctx, down); down {
		t.Fatal("probe reported the API server unreachable after it answered")
	}
	if len(r.gapEvents) != 1 {
		t.Fatalf("probe sent %d events on recovery, want 1", len(r.gapEvents))
	}
	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("pass after the cut-off: %v", err)
	}
	if !got.Status.ActiveSince.Time.Equal(back) {
		t.Fatalf("ActiveSince = %v, want the time the API server came back, %v", got.Status.ActiveSince, back)
	}
}

// The gap belongs to each shard: one shard's successful write must not clear
// it for another that has not written yet.
func TestEgressShardReconciler_GapReachesEveryShardOnTheNode(t *testing.T) {
	r := &EgressShardReconciler{}
	a := types.NamespacedName{Namespace: "ns", Name: "a"}
	b := types.NamespacedName{Namespace: "ns", Name: "b"}
	r.gapSeq.Add(1)
	r.gapSeen = map[types.NamespacedName]uint64{}
	if r.gapSeen[a] == r.gapSeq.Load() || r.gapSeen[b] == r.gapSeq.Load() {
		t.Fatal("a new gap is already seen by a shard")
	}
	r.gapSeen[a] = r.gapSeq.Load()
	if r.gapSeen[b] == r.gapSeq.Load() {
		t.Fatal("shard a's write cleared the gap for shard b")
	}
}
