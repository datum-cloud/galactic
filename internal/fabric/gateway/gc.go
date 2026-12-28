// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"context"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"

	fabricapi "go.datum.net/galactic/internal/fabric/api/v1alpha1"
)

// Cleanup defaults.
const (
	// DefaultRetention is how long a finished query is kept.
	DefaultRetention = time.Hour
	// DefaultCleanupGrace is how long past retention the cell waits for the
	// federation to delete a query before deleting its copy itself.
	DefaultCleanupGrace = 15 * time.Minute
	// DefaultGCResync is how often the garbage collector lists every query
	// from the API server, in case its watch has stalled.
	DefaultGCResync = 30 * time.Minute

	// requeueSlack is added to a query's deadline so the requeue lands after
	// it, never on the instant it is still not stale.
	requeueSlack = time.Second
)

// Expiry is the one retention and grace pair the cell applies to a
// FabricQuery. The garbage collector and the stale-object metric both read
// it, so what is deleted and what is counted as overdue cannot differ. A
// non-positive field takes its default.
type Expiry struct {
	// Retention is how long a finished query is kept.
	Retention time.Duration
	// Grace is how long past retention the cell waits for the federation to
	// delete a query before deleting its copy itself.
	Grace time.Duration
}

// deadline returns when fq becomes stale: the later of its expiration and
// completion, plus retention and grace. ok is false for a query with neither
// set, which is never stale.
func (e Expiry) deadline(fq *fabricapi.FabricQuery) (at time.Time, ok bool) {
	retention, grace := e.Retention, e.Grace
	if retention <= 0 {
		retention = DefaultRetention
	}
	if grace <= 0 {
		grace = DefaultCleanupGrace
	}
	end := fq.Spec.ExpiresAt.Time
	if c := fq.Status.CompletionTime; c != nil && c.After(end) {
		end = c.Time
	}
	if end.IsZero() {
		return time.Time{}, false
	}
	return end.Add(retention + grace), true
}

// stale reports whether fq is past its deadline at now.
func (e Expiry) stale(fq *fabricapi.FabricQuery, now time.Time) bool {
	at, ok := e.deadline(fq)
	return ok && now.After(at)
}

// GarbageCollector deletes FabricQuery copies in this cell that the
// federation failed to delete: any query whose expiration or completion,
// whichever is later, is more than Expiry's retention plus grace in the past.
//
// It is a controller on FabricQuery that requeues each query for its own
// deadline, so a query is deleted when it falls due. Sweep, run every Resync,
// covers a stalled watch. Deletes carry a UID precondition, so a new query
// reusing a name is never touched, and concurrent replicas are safe: the
// loser sees NotFound or Conflict and treats the query as gone. It never
// creates or modifies anything.
type GarbageCollector struct {
	// Client reads from the cache and deletes.
	Client client.Client
	// Reader reads from the API server, for Sweep.
	Reader client.Reader
	Expiry Expiry
	// Resync is the interval between sweeps; non-positive takes
	// DefaultGCResync.
	Resync time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

func (g *GarbageCollector) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Reconcile deletes the named query once it is stale, and requeues it for
// its deadline until then. A failed delete is returned, so the workqueue
// retries it with backoff.
func (g *GarbageCollector) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var fq fabricapi.FabricQuery
	if err := g.Client.Get(ctx, req.NamespacedName, &fq); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if fq.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}
	at, ok := g.Expiry.deadline(&fq)
	if !ok {
		return ctrl.Result{}, nil
	}
	if now := g.now(); !now.After(at) {
		return ctrl.Result{RequeueAfter: at.Sub(now) + requeueSlack}, nil
	}
	_, err := g.delete(ctx, &fq)
	return ctrl.Result{}, err
}

// delete removes fq with a UID precondition. It reports whether this call
// deleted it; an object that is already gone or was replaced is not an error.
func (g *GarbageCollector) delete(ctx context.Context, fq *fabricapi.FabricQuery) (bool, error) {
	key := client.ObjectKeyFromObject(fq).String()
	err := g.Client.Delete(ctx, fq, client.Preconditions{UID: &fq.UID})
	switch {
	case err == nil:
		slog.Info("deleted expired fabric query", "fabricQuery", key,
			"requestID", fq.Spec.RequestID, "expiredAt", fq.Spec.ExpiresAt.Time)
		return true, nil
	case apierrors.IsNotFound(err) || apierrors.IsConflict(err):
		slog.Debug("expired fabric query already gone", "fabricQuery", key)
		return false, nil
	default:
		slog.Warn("could not delete expired fabric query", "fabricQuery", key, "error", err)
		return false, err
	}
}

// Sweep lists every query from the API server and deletes each stale one. It
// returns the number it deleted. A delete that fails is logged and skipped;
// the next sweep or reconcile retries it.
func (g *GarbageCollector) Sweep(ctx context.Context) (int, error) {
	now := g.now()
	deleted := 0
	var cont string
	for {
		var list fabricapi.FabricQueryList
		if err := g.Reader.List(ctx, &list, client.Limit(500), client.Continue(cont)); err != nil {
			return deleted, err
		}
		for i := range list.Items {
			fq := &list.Items[i]
			if fq.DeletionTimestamp != nil || !g.Expiry.stale(fq, now) {
				continue
			}
			if ok, _ := g.delete(ctx, fq); ok {
				deleted++
			}
		}
		cont = list.Continue
		if cont == "" {
			return deleted, nil
		}
	}
}

// Start sweeps every Resync until ctx ends.
func (g *GarbageCollector) Start(ctx context.Context) error {
	interval := g.Resync
	if interval <= 0 {
		interval = DefaultGCResync
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if n, err := g.Sweep(ctx); err != nil {
			slog.Error("fabric query sweep failed", "error", err)
		} else if n > 0 {
			slog.Info("fabric query sweep", "deleted", n)
		}
	}
}

// NeedLeaderElection is false: every replica collects garbage, which the UID
// precondition makes safe.
func (*GarbageCollector) NeedLeaderElection() bool { return false }

// SetupWithManager registers the controller, which watches every FabricQuery
// in the cell, and the resync sweep. Both run on every replica.
func (g *GarbageCollector) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.Add(g); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("fabricquery-gc").
		For(&fabricapi.FabricQuery{}).
		WithOptions(controller.Options{NeedLeaderElection: ptr.To(false)}).
		Complete(g)
}

// StaleCounter publishes how many of this cell's FabricQuery objects are
// stale, from the gateway's cache, so a cleanup backlog is visible when the
// garbage collector cannot delete. It runs on every replica.
type StaleCounter struct {
	Reader   client.Reader
	Expiry   Expiry
	Metrics  *Metrics
	Interval time.Duration
}

// NewCleanup builds the garbage collector and the stale-object counter from
// one Expiry.
func NewCleanup(c client.Client, reader client.Reader, m *Metrics, e Expiry, resync time.Duration,
) (*GarbageCollector, *StaleCounter) {
	return &GarbageCollector{Client: c, Reader: reader, Expiry: e, Resync: resync},
		&StaleCounter{Reader: c, Expiry: e, Metrics: m}
}

// Start counts every Interval until ctx ends.
func (s *StaleCounter) Start(ctx context.Context) error {
	interval := s.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var list fabricapi.FabricQueryList
		if err := s.Reader.List(ctx, &list); err == nil {
			n, now := 0, time.Now()
			for i := range list.Items {
				if s.Expiry.stale(&list.Items[i], now) {
					n++
				}
			}
			s.Metrics.staleObjects.Set(float64(n))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// NeedLeaderElection is false: every replica reports the same count.
func (*StaleCounter) NeedLeaderElection() bool { return false }
