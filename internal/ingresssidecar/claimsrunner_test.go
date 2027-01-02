// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/pkg/workerclient"
)

// leftoverWorker is a Worker that holds one claim an earlier container made.
type leftoverWorker struct {
	workerv1alpha1.UnimplementedWorkerServer
	claim    *workerv1alpha1.ClaimStatus
	released atomic.Int32
}

func (*leftoverWorker) GetCapabilities(context.Context, *workerv1alpha1.GetCapabilitiesRequest) (
	*workerv1alpha1.GetCapabilitiesResponse, error) {
	return &workerv1alpha1.GetCapabilitiesResponse{Version: workerv1alpha1.Version, SessionId: "s"}, nil
}

func (w *leftoverWorker) Observe(_ *workerv1alpha1.ObserveRequest,
	s grpc.ServerStreamingServer[workerv1alpha1.ObserveResponse]) error {
	if err := s.SendHeader(metadata.Pairs("test", "admitted")); err != nil {
		return err
	}
	if err := s.Send(&workerv1alpha1.ObserveResponse{Status: w.claim}); err != nil {
		return err
	}
	<-s.Context().Done()
	return nil
}

func (w *leftoverWorker) Release(context.Context, *workerv1alpha1.ReleaseRequest) (
	*workerv1alpha1.ReleaseResponse, error) {
	w.released.Add(1)
	return &workerv1alpha1.ReleaseResponse{}, nil
}

// TestClaimsRunnerKeepsLeftoversWhenStoppedBeforeTheCacheSyncs: a container
// stopped before its first lists arrive releases none of the claims an earlier
// container made, which the next one needs.
func TestClaimsRunnerKeepsLeftoversWhenStoppedBeforeTheCacheSyncs(t *testing.T) {
	dir, err := os.MkdirTemp("", "claimsrunner")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "w.sock")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	w := &leftoverWorker{claim: newFakeWorker().status(&workerv1alpha1.ClaimKey{Node: claimTestNode, Vpc: testVPCA,
		AttachmentUid: testProxyA}, 1, &workerv1alpha1.ClaimSpec{})}
	w.claim.Revision = 1
	srv := grpc.NewServer()
	workerv1alpha1.RegisterWorkerServer(srv, w)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)

	// The earlier container was ready with this one claim in place.
	link := newFakePodLink()
	link.podEnd[testVPCA] = "Gpod" + testVPCA
	if err := link.SetLoaded(1); err != nil {
		t.Fatal(err)
	}
	r := &ClaimsRunner{Cache: unsyncedCache{}, Interval: time.Second, Log: slog.Default(), Metrics: NewClaimMetrics(),
		Dial: func(ctx context.Context) (*workerclient.Client, error) {
			return workerclient.Dial(ctx, workerclient.Options{SocketPath: socket, NoKeepAlive: true,
				Token: func() (string, error) { return "token", nil }})
		},
		Build: func(c ClaimClient) *Claims {
			return NewClaims(c, &fakeInputs{}, link, claimTestNode, NewClaimMetrics())
		}}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Start(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for r.Ready() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("not ready with the earlier container's claim: %v", r.Ready())
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := w.released.Load(); n != 0 {
		t.Errorf("released %d claims, want them kept for the next container", n)
	}
}
