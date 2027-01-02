// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	watchNode = "node-a"
	watchVPC  = "vpc-a"
)

// lockedBuffer is a bytes.Buffer safe for the watch loop's goroutine to log
// into while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureWatchLog sends the default logger to a goroutine-safe buffer for
// the rest of the test.
func captureWatchLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return buf
}

// watchScheme registers the types the watch lists.
func watchScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(bgpv1alpha1.AddToScheme(s))
	utilruntime.Must(cloudv1alpha1.AddToScheme(s))
	return s
}

// watchObjects returns a programmed shard on watchNode and an attachment of
// watchVPC on it.
func watchObjects() (*bgpv1alpha1.EgressShard, *cloudv1alpha1.VPCAttachment) {
	shard := &bgpv1alpha1.EgressShard{
		ObjectMeta: metav1.ObjectMeta{Name: "watch-shard", Namespace: "default", UID: "watch-shard-uid"},
		Spec: bgpv1alpha1.EgressShardSpec{
			TargetRef: bgpv1alpha1.TargetRef{Kind: "Node", Name: watchNode},
		},
	}
	shard.Status.ShardSID = "2001:db8:0:1::"
	shard.Status.Conditions = []metav1.Condition{{
		Type: bgpv1alpha1.ConditionTypeProgrammed, Status: metav1.ConditionTrue,
		Reason: "Programmed", LastTransitionTime: metav1.Now(),
	}}
	att := &cloudv1alpha1.VPCAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "att-a", Namespace: "default"},
	}
	att.Status.Node = watchNode
	att.Status.VPC = watchVPC
	return shard, att
}

// unstartedInformers is an informer cache that has not synced until started
// is closed.
type unstartedInformers struct {
	*informertest.FakeInformers
	started chan struct{}
}

func (u *unstartedInformers) WaitForCacheSync(ctx context.Context) bool {
	select {
	case <-u.started:
		return true
	case <-ctx.Done():
		return false
	}
}

// startGatedReader fails every List the way the manager's client does until
// started is closed, and counts those early Lists.
type startGatedReader struct {
	client.Reader
	started <-chan struct{}
	early   atomic.Int32
}

func (r *startGatedReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	select {
	case <-r.started:
		return r.Reader.List(ctx, list, opts...)
	default:
		r.early.Add(1)
		return &cache.ErrCacheNotStarted{}
	}
}

// failingReader fails every List of the type fail names.
type failingReader struct {
	client.Reader
	fail func(client.ObjectList) bool
}

func (r *failingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if r.fail(list) {
		return errors.New("list failed")
	}
	return r.Reader.List(ctx, list, opts...)
}

// workerSources returns the shard and VPCs w has been given.
func workerSources(w *natWorker) (shardIdentity, map[string]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	vpcs := map[string]bool{}
	for v := range w.wantVPCs {
		vpcs[v] = true
	}
	return w.shard, vpcs
}

// TestWatchWorkerSourcesWaitsForCacheSync covers #1797: starting the watch
// before the manager starts its cache logs no List warning, and the worker
// gets its shard and VPCs once the cache syncs.
func TestWatchWorkerSourcesWaitsForCacheSync(t *testing.T) {
	logs := captureWatchLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := watchScheme()
	shard, att := watchObjects()
	started := make(chan struct{})
	inf := &unstartedInformers{FakeInformers: &informertest.FakeInformers{Scheme: s}, started: started}
	reader := &startGatedReader{
		Reader:  fake.NewClientBuilder().WithScheme(s).WithObjects(shard, att).Build(),
		started: started,
	}
	w := newNATWorker(watchNode, nil, nil)

	if err := watchWorkerSources(ctx, inf, reader, watchNode, w); err != nil {
		t.Fatalf("watchWorkerSources: %v", err)
	}
	// Give the loop time to List if it would before the cache starts.
	time.Sleep(200 * time.Millisecond)
	if n := reader.early.Load(); n != 0 {
		t.Errorf("listed %d times before the cache synced, want 0", n)
	}

	close(started)
	want := shardIdentity{Name: shard.Name, UID: string(shard.UID)}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, vpcs := workerSources(w)
		if got == want && len(vpcs) == 1 && vpcs[watchVPC] {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker has shard %+v and VPCs %v, want %+v and [%s]", got, vpcs, want, watchVPC)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if out := logs.String(); strings.Contains(out, "Cannot list") {
		t.Errorf("start logged a List warning:\n%s", out)
	}
}

// TestWatchWorkerSourcesWarnsOnListFailure covers #1797: once the cache has
// synced, a failure to list EgressShards or VPCAttachments is still logged.
func TestWatchWorkerSourcesWarnsOnListFailure(t *testing.T) {
	tests := []struct {
		name string
		fail func(client.ObjectList) bool
		want string
	}{
		{
			name: "EgressShards",
			fail: func(l client.ObjectList) bool { _, ok := l.(*bgpv1alpha1.EgressShardList); return ok },
			want: "Cannot list EgressShards for local shard delivery",
		},
		{
			name: "VPCAttachments",
			fail: func(l client.ObjectList) bool { _, ok := l.(*cloudv1alpha1.VPCAttachmentList); return ok },
			want: "Cannot list VPCAttachments for local shard delivery",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureWatchLog(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			s := watchScheme()
			shard, att := watchObjects()
			inf := &informertest.FakeInformers{Scheme: s}
			reader := &failingReader{
				Reader: fake.NewClientBuilder().WithScheme(s).WithObjects(shard, att).Build(),
				fail:   tt.fail,
			}
			w := newNATWorker(watchNode, nil, nil)

			if err := watchWorkerSources(ctx, inf, reader, watchNode, w); err != nil {
				t.Fatalf("watchWorkerSources: %v", err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(logs.String(), tt.want) {
				if time.Now().After(deadline) {
					t.Fatalf("no %q warning after a List failure; log:\n%s", tt.want, logs.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
