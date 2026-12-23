// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
)

const (
	apiProbeInterval = 15 * time.Second
	apiProbeTimeout  = 10 * time.Second
	apiReminder      = 5 * time.Minute

	// apiSyncLimit matches controller-runtime's default CacheSyncTimeout.
	apiSyncLimit = 2 * time.Minute
)

// APIConnection watches the sidecar's connection to the Kubernetes API.
//
// Losing the API is not a reason to stop: the VRFs and routes already
// programmed keep forwarding, and the informers reconnect by themselves. So an
// unreachable API is reported and waited out, however long it lasts. An API
// that answers while the caches still do not sync is a fault that waiting does
// not fix, such as missing RBAC, a missing CRD or a wrong CA, and ends Run
// with an error.
type APIConnection struct {
	// Probe reads what the sidecar watches, bypassing the cache.
	Probe func(ctx context.Context) error
	// WaitForSync blocks until the informer caches hold their first list, and
	// returns false if ctx ends first.
	WaitForSync func(ctx context.Context) bool
	// Progress, when set, returns a number that changes while a first list is
	// arriving, which postpones SyncLimit.
	Progress func() int64
	Metrics  *APIMetrics
	Log      *slog.Logger

	// Interval, Timeout and SyncLimit default to the constants above.
	Interval  time.Duration
	Timeout   time.Duration
	SyncLimit time.Duration

	synced atomic.Bool
	// startedWithoutAPI is true from the first time the API is unreachable
	// before the caches synced until the sidecar has converged.
	startedWithoutAPI atomic.Bool
}

// ProbeWatched returns a Probe that reads one object of each kind the claims
// depend on, so that missing RBAC or a missing CRD fails it too.
func ProbeWatched(reader client.Reader) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if err := reader.List(ctx, &discoveryv1.EndpointSliceList{}, client.Limit(1)); err != nil {
			return fmt.Errorf("list EndpointSlices: %w", err)
		}
		if err := reader.List(ctx, &cloudv1alpha1.VPCAttachmentList{}, client.Limit(1)); err != nil {
			return fmt.Errorf("list VPCAttachments: %w", err)
		}
		return nil
	}
}

// Synced reports whether the caches have held their first list.
func (a *APIConnection) Synced() bool { return a.synced.Load() }

// ReadyWithoutAPI wraps a readiness check so that a sidecar that started
// without the API is ready until check first passes. After that check decides
// alone.
func (a *APIConnection) ReadyWithoutAPI(check func() error) func() error {
	return func() error {
		err := check()
		if err == nil {
			a.startedWithoutAPI.Store(false)
			return nil
		}
		if a.startedWithoutAPI.Load() {
			return nil
		}
		return err
	}
}

// Run probes the API until ctx ends, and returns nil then. It returns an error
// when the caches have not synced after SyncLimit of the API answering without
// any part of their first list arriving.
func (a *APIConnection) Run(ctx context.Context) error {
	interval, timeout, limit := a.Interval, a.Timeout, a.SyncLimit
	if interval == 0 {
		interval = apiProbeInterval
	}
	if timeout == 0 {
		timeout = apiProbeTimeout
	}
	if limit == 0 {
		limit = apiSyncLimit
	}

	ctx, cancel := context.WithCancel(ctx)
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		if a.WaitForSync(ctx) {
			a.synced.Store(true)
			a.Metrics.setSynced()
			a.Log.Info("the caches hold the Kubernetes API's state")
		}
	}()
	defer func() {
		cancel()
		<-waited
	}()

	t := time.NewTicker(interval)
	defer t.Stop()
	var down apiOutage
	var answeredSince time.Time
	var received int64
	for {
		pctx, pcancel := context.WithTimeout(ctx, timeout)
		err := a.Probe(pctx)
		pcancel()
		if ctx.Err() != nil {
			return nil
		}
		now := time.Now()
		a.Metrics.probed(err, now)
		down.report(a.Log, err, now)
		receiving := false
		if a.Progress != nil {
			n := a.Progress()
			receiving, received = err == nil && n != received, n
		}

		switch {
		case a.Synced():
		case apiUnreachable(err):
			a.startedWithoutAPI.Store(true)
			answeredSince = time.Time{}
		case answeredSince.IsZero() || receiving:
			answeredSince = now
		case now.Sub(answeredSince) >= limit:
			if err == nil {
				err = errors.New("the last read succeeded")
			}
			return fmt.Errorf("the caches did not sync in %s although the Kubernetes API answers: %w", limit, err)
		}

		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// apiOutage logs the start and end of each loss of the API, and a reminder
// while it lasts.
type apiOutage struct {
	since, logged time.Time
}

func (o *apiOutage) report(log *slog.Logger, err error, now time.Time) {
	switch {
	case err == nil && !o.since.IsZero():
		log.Info("the Kubernetes API is back", "after", now.Sub(o.since).Round(time.Second))
		*o = apiOutage{}
	case err != nil && (o.since.IsZero() || now.Sub(o.logged) >= apiReminder):
		if o.since.IsZero() {
			o.since = now
		}
		o.logged = now
		log.Error("cannot read the Kubernetes API; keeping every VRF and route, and retrying",
			"unreachable", apiUnreachable(err), "since", o.since, "error", err)
	}
}

// apiUnreachable reports whether err means the API server gave no usable
// answer, so waiting can fix it. A refusal, such as 401, 403 or 404, a failed
// TLS handshake and an endpoint that does not speak TLS are answers.
func apiUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	if errors.As(err, &cert) || errors.As(err, &record) || errors.Is(err, http.ErrSchemeMismatch) {
		return false
	}
	// crypto/tls reports an alert as a net.OpError with one of these two
	// operations, whose cause is an unexported type. With TLS 1.3 a server
	// refuses a client certificate only after the client's handshake, so a
	// broken pipe can hide that alert and count as unreachable. The sidecar
	// signs in with a token, not a certificate.
	var op *net.OpError
	if errors.As(err, &op) && (op.Op == "remote error" || op.Op == "local error") {
		return false
	}
	var st apierrors.APIStatus
	if errors.As(err, &st) {
		code := st.Status().Code
		return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
	}
	return true
}
