// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"go.datum.net/galactic/pkg/workerclient"
)

var (
	errRefused   = &net.OpError{Op: "dial", Net: "unix", Err: syscall.ECONNREFUSED}
	errForbidden = apierrors.NewForbidden(discoveryv1.Resource("endpointslices"), "", errors.New("no RBAC"))
)

func neverSyncs(ctx context.Context) bool {
	<-ctx.Done()
	return false
}

func TestAPIUnreachable(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"Success", nil, false},
		{"Refused", errRefused, true},
		{"Timeout", context.DeadlineExceeded, true},
		{"Overloaded", apierrors.NewTooManyRequests("slow down", 1), true},
		{"Unavailable", apierrors.NewServiceUnavailable("starting"), true},
		{"Forbidden", errForbidden, false},
		{"Unauthorized", apierrors.NewUnauthorized("bad token"), false},
		{"MissingCRD", apierrors.NewNotFound(discoveryv1.Resource("endpointslices"), ""), false},
		{"TLSAlert", &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, false},
		{"NotTLS", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, false},
		{"WrongCA", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.err
			if err != nil {
				err = fmt.Errorf("list EndpointSlices: %w", err)
			}
			if got := apiUnreachable(err); got != tt.want {
				t.Errorf("apiUnreachable(%v) = %t, want %t", err, got, tt.want)
			}
		})
	}
}

// TestAPIConnectionRun checks which failures end Run: those the API answers
// with, once they have kept the caches from syncing for the limit, and never
// an unreachable API or anything after the first sync.
func TestAPIConnectionRun(t *testing.T) {
	synced := func(context.Context) bool { return true }
	tests := []struct {
		name  string
		err   error
		sync  func(context.Context) bool
		fatal string
	}{
		{"UnreachableNeverSynced", errRefused, neverSyncs, ""},
		{"UnreachableAfterSync", errRefused, synced, ""},
		{"ForbiddenAfterSync", errForbidden, synced, ""},
		{"ForbiddenNeverSynced", errForbidden, neverSyncs, "no RBAC"},
		{"AnswersButNeverSyncs", nil, neverSyncs, "did not sync"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			var probes atomic.Int32
			a := &APIConnection{WaitForSync: tt.sync, Log: slog.Default(),
				Interval: 5 * time.Millisecond, SyncLimit: 100 * time.Millisecond,
				Probe: func(context.Context) error {
					probes.Add(1)
					return tt.err
				}}
			err := a.Run(ctx)
			if tt.fatal == "" {
				if err != nil {
					t.Fatalf("Run() = %v, want it to keep running", err)
				}
				if probes.Load() < 2 {
					t.Errorf("probed %d times, want it to keep probing", probes.Load())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.fatal) {
				t.Fatalf("Run() = %v, want an error containing %q", err, tt.fatal)
			}
		})
	}
}

// TestAPIConnectionOutageResetsTheLimit checks that time without the API does
// not count towards the limit once it answers again.
func TestAPIConnectionOutageResetsTheLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	var n int
	a := &APIConnection{WaitForSync: neverSyncs, Log: slog.Default(),
		Interval: 10 * time.Millisecond, SyncLimit: 300 * time.Millisecond,
		Probe: func(context.Context) error {
			n++
			if n%5 == 0 {
				return errRefused
			}
			return nil
		}}
	if err := a.Run(ctx); err != nil {
		t.Errorf("Run() = %v, want each outage to restart the limit", err)
	}
}

// TestAPIConnectionWaitsForAnArrivingList checks that a first list that takes
// longer than the limit does not end Run while parts of it keep arriving.
func TestAPIConnectionWaitsForAnArrivingList(t *testing.T) {
	const limit = 100 * time.Millisecond
	var received atomic.Int64
	run := func(progress func() int64) error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*limit)
		defer cancel()
		a := &APIConnection{WaitForSync: neverSyncs, Log: slog.Default(), Progress: progress,
			Interval: 5 * time.Millisecond, SyncLimit: limit, Probe: func(context.Context) error { return nil }}
		return a.Run(ctx)
	}
	if err := run(func() int64 { return received.Add(1) }); err != nil {
		t.Errorf("Run() while the list arrives = %v, want nil", err)
	}
	if err := run(received.Load); err == nil {
		t.Error("Run() with a stalled list = nil, want an error")
	}
}

func TestAPIMetrics(t *testing.T) {
	m := NewAPIMetrics()
	values := func() [3]float64 {
		return [3]float64{testutil.ToFloat64(m.connected), testutil.ToFloat64(m.lastSuccess), testutil.ToFloat64(m.synced)}
	}
	if got := values(); got != [3]float64{} {
		t.Errorf("before the first probe = %v, want zeros", got)
	}
	m.probed(nil, time.Unix(100, 0))
	m.setSynced()
	if got := values(); got != [3]float64{1, 100, 1} {
		t.Errorf("connected = %v, want 1 100 1", got)
	}
	m.probed(errRefused, time.Unix(200, 0))
	if got := values(); got != [3]float64{0, 100, 1} {
		t.Errorf("after losing the API = %v, want 0 100 1", got)
	}
}

func TestReadyWithoutAPI(t *testing.T) {
	notReady := errors.New("the Worker claims have not been synced yet")
	var state error
	a := &APIConnection{}
	ready := a.ReadyWithoutAPI(func() error { return state })

	state = notReady
	if err := ready(); err == nil {
		t.Error("ready before the API was found unreachable")
	}
	a.startedWithoutAPI.Store(true)
	if err := ready(); err != nil {
		t.Errorf("started without the API: %v, want ready", err)
	}
	state = nil
	if err := ready(); err != nil {
		t.Errorf("converged: %v, want ready", err)
	}
	state = notReady
	if err := ready(); err == nil {
		t.Error("the exception outlived the first convergence")
	}
}

// unsyncedCache is a cache whose first list never arrives.
type unsyncedCache struct{ cache.Cache }

func (unsyncedCache) WaitForCacheSync(ctx context.Context) bool { return neverSyncs(ctx) }

// TestClaimsRunnerReachesWorkerBeforeTheCacheSyncs checks that a restarted
// sidecar opens its Worker session, which keeps its claims' lease alive,
// without waiting for the Kubernetes API.
func TestClaimsRunnerReachesWorkerBeforeTheCacheSyncs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var dialed atomic.Bool
	r := &ClaimsRunner{Cache: unsyncedCache{}, Interval: time.Second, Log: slog.Default(),
		Dial: func(context.Context) (*workerclient.Client, error) {
			dialed.Store(true)
			cancel()
			return nil, errors.New("no Worker in this test")
		}}
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if !dialed.Load() {
		t.Error("Worker was not dialed while the cache was unsynced")
	}
}

// outageInputs are inputs that cannot be read while err is set.
type outageInputs struct {
	*fakeInputs
	err error
}

func (o *outageInputs) Attachments(ctx context.Context) ([]ProxyAttachment, error) {
	if o.err != nil {
		return nil, o.err
	}
	return o.fakeInputs.Attachments(ctx)
}

// TestClaimsSurviveUnreadableInputs checks that a pass that cannot read its
// inputs releases nothing, and that a backend deleted meanwhile goes once they
// can be read again.
func TestClaimsSurviveUnreadableInputs(t *testing.T) {
	w, fake, link, _ := claimFixture()
	in := &outageInputs{fakeInputs: fake}
	c := NewClaims(w, in, link, claimTestNode, NewClaimMetrics())
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	in.err = errRefused
	for range 3 {
		if err := c.Sync(t.Context()); err == nil {
			t.Fatal("Sync succeeded without its inputs")
		}
	}
	if len(w.claims) != 2 || c.Ready() != nil {
		t.Fatalf("during the outage: %d claims, ready %v; want 2 claims and ready", len(w.claims), c.Ready())
	}
	in.err, fake.backends = nil, nil
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(w.claims) != 0 {
		t.Errorf("claims after the backends were deleted = %d, want 0", len(w.claims))
	}
}
