// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/cache"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/pkg/workerclient"
)

// ClaimsRunner connects the claim manager to Worker and runs it until the
// context ends, then releases the claims. Run it beside the manager rather than
// in it: the manager starts nothing until its caches sync, and the session has
// to open before that.
type ClaimsRunner struct {
	// Dial opens a Worker session.
	Dial func(ctx context.Context) (*workerclient.Client, error)
	// Build makes the manager over a connected client.
	Build func(client ClaimClient) *Claims
	// Cache is synced before the first pass, so a pass never sees a
	// partial view and releases a claim it still needs. The Worker session
	// opens before that, because it is what renews the lease on the claims an
	// earlier container of this pod made: without it Worker would withdraw
	// their routes while the Kubernetes API is unreachable.
	Cache    cache.Cache
	Interval time.Duration
	Metrics  *ClaimMetrics
	Log      *slog.Logger
	// WithoutAPI, when set, makes a sidecar ready with the Worker session
	// alone while it returns true: the Kubernetes API is unreachable, so
	// which claims to make is not known.
	WithoutAPI func() bool

	ready atomic.Pointer[Claims]
	// observing is true while Worker serves the status stream.
	observing atomic.Bool
	// readyWithoutAPI is true once WithoutAPI has made the sidecar ready.
	readyWithoutAPI atomic.Bool
}

// releaseTimeout bounds the release of every claim at shutdown.
const releaseTimeout = 5 * time.Second

// Ready is the readiness check: nil once the session with Worker is open and no
// VPC's claim is worth waiting for any longer, and from then on.
func (r *ClaimsRunner) Ready() error {
	c := r.ready.Load()
	if c == nil {
		return errors.New("not connected to Galactic Worker yet")
	}
	if r.readyWithoutAPI.Load() {
		return nil
	}
	err := c.Ready()
	if err != nil && r.WithoutAPI != nil && r.observing.Load() && r.WithoutAPI() {
		r.readyWithoutAPI.Store(true)
		r.Log.Warn("ready without the Kubernetes API: requests to VPC backends fail until it is back")
		return nil
	}
	return err
}

// Start runs until ctx ends.
func (r *ClaimsRunner) Start(ctx context.Context) error {
	backoff := time.Second
	var cl *workerclient.Client
	for cl == nil {
		c, err := r.Dial(ctx)
		if err == nil {
			cl = c
			break
		}
		r.Log.Warn("cannot reach Galactic Worker; retrying", "error", err, "in", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
	defer cl.Close() //nolint:errcheck // closing a finished session
	r.Metrics.SetConnected(true)
	defer r.Metrics.SetConnected(false)
	caps := cl.Capabilities()
	r.Metrics.SetCapabilities(caps.GetCapabilities())
	claims := r.Build(cl)
	r.ready.Store(claims)

	kick := make(chan struct{}, 1)
	octx, stopObserve := context.WithCancel(ctx)
	observed := make(chan struct{})
	go func() {
		defer close(observed)
		r.observe(octx, cl, claims, kick)
	}()
	// The stream stops before the client closes, deferred above.
	defer func() {
		stopObserve()
		<-observed
	}()

	if r.Cache != nil && !r.Cache.WaitForCacheSync(ctx) {
		// Stopped before the first lists. This container has made no claim.
		// Those an earlier container of the pod made are kept: without the
		// API the next container could not make them again, and Worker gives
		// them to another pod once this one is gone.
		return nil
	}
	t := time.NewTicker(r.Interval)
	defer t.Stop()
	for {
		if c := cl.Capabilities(); c != caps {
			// The client renews its session, and Worker answers with its
			// current capabilities.
			caps = c
			r.Metrics.SetCapabilities(caps.GetCapabilities())
		}
		claims.SetNodeFault(missingCapability(caps.GetCapabilities()))
		if err := claims.Sync(ctx); err != nil && ctx.Err() == nil {
			r.Log.Info("Worker claims not converged; retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			rctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
			defer cancel()
			if err := claims.ReleaseAll(rctx); err != nil {
				r.Log.Warn("release Worker claims at shutdown", "error", err)
			} else {
				r.Log.Info("released Worker claims at shutdown")
			}
			return nil
		case <-t.C:
		case <-kick:
		}
	}
}

// missingCapability returns why no claim can work on this node, going by caps,
// or "". Every claim needs local.socket.
func missingCapability(caps []*workerv1alpha1.Capability) string {
	const name = workerv1alpha1.CapabilityLocalSocket
	for _, c := range caps {
		switch {
		case c.GetName() != name:
			continue
		case !c.GetAllowed():
			return "Galactic Worker does not let this sidecar use " + name
		case c.GetState() != workerv1alpha1.CapabilityState_CAPABILITY_STATE_AVAILABLE:
			return fmt.Sprintf("Galactic Worker reports %s unavailable: %s", name, c.GetReason())
		}
		return ""
	}
	return "Galactic Worker does not offer " + name
}

// observe feeds every status snapshot of the caller's claims to claims,
// reopening the stream with backoff when it ends, and kicks a pass after
// each snapshot.
func (r *ClaimsRunner) observe(ctx context.Context, cl *workerclient.Client, claims *Claims, kick chan struct{}) {
	backoff := time.Second
	for ctx.Err() == nil {
		obs, err := cl.Observe(ctx, nil)
		if err == nil {
			r.observing.Store(true)
			got := false
			for {
				st, err := obs.Recv()
				if err != nil {
					break
				}
				got = true
				claims.Observe(st)
				select {
				case kick <- struct{}{}:
				default:
				}
			}
			r.observing.Store(false)
			if got {
				backoff = time.Second
			}
		} else if ctx.Err() == nil {
			r.Log.Warn("open the Worker status stream", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}
