// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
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
// server answers again after the cut-off threshold, the probe sends an event,
// and the next publish carries the time it came back.
func TestEgressShardReconciler_ProbeMovesActiveSinceAfterACutOff(t *testing.T) {
	scheme := nat66TestScheme(t)
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	var listErr error
	reader := interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if listErr != nil {
				return listErr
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
	refused := errors.New("connection refused")
	tooMany := apierrors.NewTooManyRequests("slow down", 1)
	unavailable := apierrors.NewServiceUnavailable("restarting")

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	var downSince time.Time

	// A blip shorter than the threshold moves nothing.
	listErr = refused
	downSince = r.probeStep(ctx, downSince)
	if downSince.IsZero() {
		t.Fatal("probe reported the API server reachable during a cut-off")
	}
	now = now.Add(defaultCutOffAfter - time.Second)
	listErr = nil
	if downSince = r.probeStep(ctx, downSince); !downSince.IsZero() || len(r.gapEvents) != 0 {
		t.Fatalf("a blip shorter than %s started a gap (downSince %v, events %d)",
			defaultCutOffAfter, downSince, len(r.gapEvents))
	}

	// An answer from the server, even an error status, is not a cut-off.
	for _, answer := range []error{tooMany, unavailable} {
		listErr = refused
		downSince = r.probeStep(ctx, downSince)
		now = now.Add(2 * defaultCutOffAfter)
		listErr = answer
		if downSince = r.probeStep(ctx, downSince); !downSince.IsZero() || len(r.gapEvents) != 1 {
			t.Fatalf("answer %v: downSince %v, events %d, want a gap from the long outage", answer, downSince, len(r.gapEvents))
		}
		<-r.gapEvents
		listErr = answer
		if downSince = r.probeStep(ctx, downSince); !downSince.IsZero() || len(r.gapEvents) != 0 {
			t.Fatalf("answer %v while up: downSince %v, events %d, want none", answer, downSince, len(r.gapEvents))
		}
	}

	// A cut-off that lasts the threshold starts a gap when it ends.
	listErr = refused
	downSince = r.probeStep(ctx, downSince)
	now = now.Add(defaultCutOffAfter)
	if downSince = r.probeStep(ctx, downSince); downSince.IsZero() || len(r.gapEvents) != 0 {
		t.Fatal("probe sent an event or reported recovery while the API server was unreachable")
	}
	back := now.Add(time.Second)
	now = back
	listErr = nil
	if downSince = r.probeStep(ctx, downSince); !downSince.IsZero() {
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

// A restart that adopts the datapath its predecessor programmed kept serving,
// so it publishes no start time and a rollout moves no workload. A start that
// finds nothing adopted, as after a reboot, publishes its start.
func TestEgressShardReconciler_OnlyAColdStartPublishesActiveSince(t *testing.T) {
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	identity := EgressShardIdentity{
		ShardSID:         netip.MustParseAddr(testNAT66ShardSIDVal),
		ShardAddressIPv6: netip.MustParseAddr(testNAT66ShardAddr),
	}
	for name, tc := range map[string]struct {
		adopted bool
		want    time.Time
	}{
		"adopted datapath": {adopted: true},
		"cold datapath":    {want: started},
	} {
		datapath := &fakeEgressDatapath{attached: true}
		if tc.adopted {
			if err := datapath.Program(identity); err != nil {
				t.Fatalf("%s: program: %v", name, err)
			}
		}
		r := &EgressShardReconciler{Datapath: datapath, Now: func() time.Time { return started }}
		r.markColdStart()
		if !r.startedAt.Equal(tc.want) {
			t.Errorf("%s: startedAt = %v, want %v", name, r.startedAt, tc.want)
		}
		shard := newEgressShard(testNAT66NodeA)
		r.setActiveSince(shard, false)
		if got := shard.Status.ActiveSince != nil; got != !tc.want.IsZero() {
			t.Errorf("%s: ActiveSince published = %v, want %v", name, got, !tc.want.IsZero())
		}
	}
}

// The gap belongs to each shard: with two shards on one node, a gap reaches
// both, not only the one whose write lands first.
func TestEgressShardReconciler_GapReachesEveryShardOnTheNode(t *testing.T) {
	scheme := nat66TestScheme(t)
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	back := started.Add(time.Hour)
	first := newEgressShard(testNAT66NodeA)
	second := newEgressShard(testNAT66NodeA)
	second.Name = "second-shard"
	c := newIndexedClientBuilder(scheme).WithObjects(first, second).WithStatusSubresource(first, second).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.startedAt = started
	now := started
	r.Now = func() time.Time { return now }

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	r.gapSeq.Add(1)
	now = back
	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("pass after the gap: %v", err)
	}
	for _, name := range []string{first.Name, second.Name} {
		got := &bgpv1alpha1.EgressShard{}
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: first.Namespace, Name: name}, got); err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		if got.Status.ActiveSince == nil || !got.Status.ActiveSince.Time.Equal(back) {
			t.Errorf("%s: ActiveSince = %v, want %v", name, got.Status.ActiveSince, back)
		}
	}
}
