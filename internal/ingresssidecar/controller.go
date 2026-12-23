// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"go.datum.net/galactic/internal/crdnames"
)

// Reconciler is the controller-runtime glue turning EndpointSlice watch events
// into desired-state updates on the Store, where all the actual VRF and route
// lifecycle logic lives. A pure translation layer with no state of its own.
type Reconciler struct {
	client.Client
	Store *Store
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	inputs := r.Store.inputMetrics()
	slice := &discoveryv1.EndpointSlice{}
	err := r.Get(ctx, req.NamespacedName, slice)
	switch {
	case apierrors.IsNotFound(err):
		inputs.forget(req.String())
		if serr := r.Store.SetDesired(ctx, req.String(), nil); serr != nil {
			return ctrl.Result{}, fmt.Errorf("mark EndpointSlice %s absent: %w", req.NamespacedName, serr)
		}
		return ctrl.Result{}, nil
	case err != nil:
		return ctrl.Result{}, fmt.Errorf("get EndpointSlice %s: %w", req.NamespacedName, err)
	}

	state, desired, err := classifySlice(slice)
	inputs.observeWatch(req.String(), state)
	if err != nil {
		// Selected but malformed in a way retrying cannot fix: a bad annotation
		// will not parse differently next time. Log through the returned
		// error, which controller-runtime logs itself, and drop it rather than
		// requeue-loop forever.
		ctrl.LoggerFrom(ctx).Error(err, "skipping malformed EndpointSlice", "endpointslice", req.String())
		return ctrl.Result{}, nil
	}
	if desired != nil {
		inputs.observeReady(req.String(), desired.SliceUID, desired.SliceCreated)
	}
	if err := r.Store.SetDesired(ctx, req.String(), desired); err != nil {
		return ctrl.Result{}, fmt.Errorf("reconcile EndpointSlice %s: %w", req.NamespacedName, err)
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers the controller against mgr, watching every
// EndpointSlice cluster-wide, since these land in each pod's own namespace
// rather than one fixed namespace, and filtering to those carrying the tenant
// label (see tenantLabelPredicate).
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.Client = mgr.GetClient()
	return ctrl.NewControllerManagedBy(mgr).
		For(&discoveryv1.EndpointSlice{}, builder.WithPredicates(tenantLabelPredicate())).
		Complete(r)
}

// tenantLabelPredicate passes an event for a slice carrying the tenant label,
// and an update when either the old or the new version carries it, so a slice
// losing the label is reconciled, found no longer selected, and its route torn
// down after the usual grace period.
func tenantLabelPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return hasTenantLabel(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return hasTenantLabel(e.ObjectOld) || hasTenantLabel(e.ObjectNew)
		},
		DeleteFunc:  func(e event.DeleteEvent) bool { return hasTenantLabel(e.Object) },
		GenericFunc: func(e event.GenericEvent) bool { return hasTenantLabel(e.Object) },
	}
}

func hasTenantLabel(obj client.Object) bool {
	_, ok := obj.GetLabels()[crdnames.LabelTenantID]
	return ok
}

// seedRetryInitial and seedRetryMax bound the backoff between failed attempts
// to list EndpointSlices at startup. Variables so tests can shorten them.
var (
	seedRetryInitial = time.Second
	seedRetryMax     = 30 * time.Second
)

// RunStartup blocks, seeding store from reader, taking its inventory of host
// state, removing the eBPF map rows an earlier sidecar pod left behind, then
// sweeping it every interval until ctx is done.
//
// The prune runs only after a successful inventory. A failed one can leave a
// VRF in this pod untracked, and pruning then would remove its live rows.
// A failed inventory is retried before each sweep until it succeeds, and the
// prune follows it. On a node that has just booted, the sidecar can start
// before galactic-cni pins the shared eBPF maps the inventory reads, and that
// failure lasts only until they appear.
//
// Only a failed EndpointSlice list holds the sweep back, retried with backoff:
// running Inventory without the seed would reopen the race SeedFromAPI closes.
// A slice that fails to apply does not, since the store still records it as
// desired and the sweep both retries it and keeps cleaning up everything else.
//
// metrics, which may be nil, reports each stage's progress and the sweep's.
func RunStartup(ctx context.Context, reader client.Reader, store *Store, interval time.Duration,
	metrics *LifecycleMetrics,
) {
	if store.backend.Loaded() {
		store.ready.Store(true)
	}
	delay := seedRetryInitial
	for {
		metrics.setStage(StageSeed, StatusRunning)
		err := SeedFromAPI(ctx, reader, store)
		if ctx.Err() != nil {
			return // shutting down: an interrupted attempt is not a result
		}
		metrics.attempt(StageSeed, err)
		if err == nil {
			break
		}
		slog.Error("ingresssidecar: startup seed; retrying", "retryIn", delay, "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, seedRetryMax)
	}

	metrics.setStage(StageInventory, StatusRunning)
	adopted := adoptHostState(ctx, store, metrics)
	if ctx.Err() != nil {
		return
	}
	metrics.startupComplete()
	store.markLoaded()
	runSweeps(ctx, store, interval, metrics, adopted)
}

// adoptHostState takes the store's inventory of host state and, if that
// succeeds, removes the eBPF map rows an earlier sidecar pod left behind,
// reporting both stages to metrics. It reports whether the inventory
// succeeded; a prune failure does not count against it.
//
// Inventory is safe to repeat: anything a failed attempt already seeded is
// known to the store, and a later attempt leaves it alone.
//
// A retry leaves the inventory stage reporting failed while it runs, rather
// than running, so a stage that keeps failing reads failed on every scrape.
func adoptHostState(ctx context.Context, store *Store, metrics *LifecycleMetrics) bool {
	err := store.Inventory(ctx, time.Now())
	if ctx.Err() != nil {
		return false
	}
	metrics.attempt(StageInventory, err)
	if err != nil {
		slog.Error("ingresssidecar: startup inventory; retrying before the next sweep", "error", err)
		metrics.setStage(StagePrune, StatusSkipped)
		return false
	}

	metrics.setStage(StagePrune, StatusRunning)
	removed, err := store.PruneForeignDatapath()
	metrics.pruned(removed)
	if ctx.Err() != nil {
		return true
	}
	metrics.attempt(StagePrune, err)
	if err != nil {
		// Not retried: the rows it leaves only hold map slots until the
		// next sidecar pod's startup prune, or until the host's installer
		// judges every sidecar on this node gone.
		slog.Error("ingresssidecar: startup prune", "error", err)
	}
	return true
}

// runSweeps blocks, sweeping the store on a fixed interval until ctx is done.
// It is what actually acts on expired teardown grace periods, and has to be
// polling-driven rather than reactive: VRF teardown is an aggregate condition
// over many routes, not one watched object's transition. Until adopted is
// true, each tick first retries adoptHostState.
//
// Callers must not start it until the API seed and a first inventory attempt
// have both run. metrics, which may be nil, records each completed sweep.
func runSweeps(ctx context.Context, store *Store, interval time.Duration, metrics *LifecycleMetrics,
	adopted bool,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !adopted {
			adopted = adoptHostState(ctx, store, metrics)
			if ctx.Err() != nil {
				return
			}
		}
		start := metrics.sweepStart()
		store.Sweep(ctx, time.Now())
		metrics.sweepDone(start)
		store.markLoaded()
	}
}
