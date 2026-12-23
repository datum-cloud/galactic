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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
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

// runContainer runs RunStartup over backend as one sidecar container, for long
// enough to sweep a few times, and returns whether it ended ready. Every
// EndpointSlice list fails while apiErr is set.
func runContainer(t *testing.T, backend *fakeBackend, apiErr error, m *ConvergenceMetrics,
	slices ...client.Object,
) bool {
	t.Helper()
	reader := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(slices...).
		WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch,
			list client.ObjectList, opts ...client.ListOption) error {
			if apiErr != nil {
				return apiErr
			}
			return c.List(ctx, list, opts...)
		}}).Build()
	store := NewStore(backend, testGrace, nil)
	store.SetConvergenceMetrics(m)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	RunStartup(ctx, reader, store, 10*time.Millisecond, nil)
	return store.Ready() == nil
}

// TestReadyAfterRestartWithoutAPI checks whether a container that never reaches
// the API is ready, given what the pod's earlier container did.
func TestReadyAfterRestartWithoutAPI(t *testing.T) {
	slice := func() client.Object { return readySlice("vpc1-att1", "fd00:99::1", "fd00::1") }
	tests := []struct {
		name    string
		earlier func(t *testing.T) *fakeBackend
		want    bool
	}{
		{"Finished", func(t *testing.T) *fakeBackend {
			b := newFakeBackend()
			runContainer(t, b, nil, nil, slice())
			return b
		}, true},
		{"FinishedWithoutRoutes", func(t *testing.T) *fakeBackend {
			b := newFakeBackend()
			runContainer(t, b, nil, nil)
			return b
		}, true},
		{"DiedPartway", func(*testing.T) *fakeBackend {
			b := newFakeBackend()
			b.vrfs["vpc1"] = 1
			return b
		}, false},
		// A new pod, and any pod after a node reboot, has a new network
		// namespace: no VRF, route or marker.
		{"NewNetworkNamespace", func(*testing.T) *fakeBackend { return newFakeBackend() }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := tt.earlier(t)
			vrfs := b.vrfCount()
			if got := runContainer(t, b, errRefused, nil); got != tt.want {
				t.Errorf("ready = %t, want %t", got, tt.want)
			}
			if got := b.vrfCount(); got != vrfs {
				t.Errorf("VRFs = %d, want the %d the earlier container left", got, vrfs)
			}
		})
	}
}

// TestReadyWithFailingRoutes checks that a pod whose routes all fail to install
// is ready, and that the failures show in the metrics.
func TestReadyWithFailingRoutes(t *testing.T) {
	backend := newFakeBackend()
	backend.failEnsureVRF = errRefused
	m := NewConvergenceMetrics()
	if !runContainer(t, backend, nil, m, readySlice("vpc1-att1", "fd00:99::1", "fd00::1")) || !backend.Loaded() {
		t.Error("not ready although the EndpointSlices were listed")
	}
	if got := testutil.ToFloat64(m.applyPending); got != 1 {
		t.Errorf("route_claims_apply_pending = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.operations.WithLabelValues(OpEnsureVRF, OpError)); got < 2 {
		t.Errorf("failed ensure_vrf operations = %v, want one for each attempt", got)
	}
}
