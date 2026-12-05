// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// Setup registers s's cache indexes, the informer handlers that push netmap
// changes, and the reconciler that issues each tailnet's EdgeService, with
// mgr.
func (s *Server) Setup(ctx context.Context, mgr manager.Manager) error {
	if err := AddIndexes(ctx, mgr.GetFieldIndexer()); err != nil {
		return fmt.Errorf("add tailnet indexes: %w", err)
	}
	kick := toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { s.Kick() },
		UpdateFunc: func(any, any) { s.Kick() },
		DeleteFunc: func(any) { s.Kick() },
	}
	for _, obj := range []client.Object{
		&galacticv1alpha1.Tailnet{}, &galacticv1alpha1.TailnetDevice{}, &galacticv1alpha1.EdgeRoute{},
		&galacticv1alpha1.EdgeService{}, &galacticv1alpha1.EdgeInstance{},
	} {
		inf, err := mgr.GetCache().GetInformer(ctx, obj)
		if err != nil {
			return fmt.Errorf("informer for %T: %w", obj, err)
		}
		if _, err := inf.AddEventHandler(kick); err != nil {
			return fmt.Errorf("watch %T: %w", obj, err)
		}
	}
	if err := (&EdgeServiceReconciler{Client: s.Direct, Reader: mgr.GetClient(), Provider: s.Provider}).
		SetupWithManager(mgr); err != nil {
		return err
	}
	if !s.Slots.Enabled() {
		return nil
	}
	if err := s.Slots.Validate(); err != nil {
		return err
	}
	// The netmap reads the holder's slot from its EdgeInstance, which the
	// informer above already watches.
	return (&SlotReconciler{Client: s.Direct, Reader: mgr.GetClient(), Config: s.Slots,
		ProviderNamespace: s.ProviderNamespace}).SetupWithManager(mgr)
}

// EdgeServiceReconciler issues each Tailnet's EdgeService: it creates the
// service DesiredEdgeService derives and keeps its traffic policy in step.
type EdgeServiceReconciler struct {
	Client   client.Client
	Reader   client.Reader
	Provider string
}

// SetupWithManager registers the reconciler with mgr.
func (r *EdgeServiceReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("tailnet-edgeservice").
		For(&galacticv1alpha1.Tailnet{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&galacticv1alpha1.EdgeService{}).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler.
func (r *EdgeServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var t galacticv1alpha1.Tailnet
	if err := r.Reader.Get(ctx, req.NamespacedName, &t); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !t.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	desired, err := tailnet.DesiredEdgeService(&t, r.Provider)
	if err != nil {
		return ctrl.Result{}, err
	}
	var existing galacticv1alpha1.EdgeService
	err = r.Client.Get(ctx, req.NamespacedName, &existing)
	if apierrors.IsNotFound(err) {
		if err := r.Client.Create(ctx, desired); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, err
		}
		ctrl.LoggerFrom(ctx).Info("issued tailnet EdgeService", "provider", r.Provider)
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if !metav1.IsControlledBy(&existing, &t) {
		return ctrl.Result{}, fmt.Errorf("EdgeService %s is not controlled by tailnet uid %s", req, t.UID)
	}
	if tailnet.UpdateEdgeService(&existing, desired) {
		if err := r.Client.Update(ctx, &existing); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, nil
}
