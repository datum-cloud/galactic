// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/listener"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// slotResync is how often the slots reconcile without a change, and how
// soon a pass that could not finish retries.
const slotResync = time.Minute

// slotsRequest is the one request the slot reconciler serves: every pass
// reconciles every slot.
var slotsRequest = reconcile.Request{NamespacedName: types.NamespacedName{Name: "slots"}}

// SlotReconciler writes each provider slot's ingress EdgeService and UDP
// EdgeListener (tailnet.SlotConfig), and removes those of a slot beyond
// Config.Slots once no instance of that slot holds a shard.
type SlotReconciler struct {
	// Client writes, and reads what a write depends on, without a cache.
	Client client.Client
	// Reader may read through a cache.
	Reader client.Reader
	Config tailnet.SlotConfig
	// ProviderNamespace holds the provider's EdgeInstances and EdgeRoutes.
	ProviderNamespace string
	// VPCs finds the provider's ingress gVPC. Nil uses listener.VPCLookup
	// on Reader in Config.Namespace.
	VPCs listener.IngressVPCs
}

// SetupWithManager registers the reconciler with mgr: any change to a slot
// object, the provider's routes and instances, or the ingress gVPC runs a
// pass.
func (r *SlotReconciler) SetupWithManager(mgr manager.Manager) error {
	if r.VPCs == nil {
		r.VPCs = listener.VPCLookup{Reader: r.Reader, Namespace: r.Config.Namespace}
	}
	all := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{slotsRequest}
	})
	inNamespace := func(ns string) predicate.Predicate {
		return predicate.NewPredicateFuncs(func(o client.Object) bool { return o.GetNamespace() == ns })
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("tailnet-slots").
		Watches(&galacticv1alpha1.EdgeListener{}, all, builder.WithPredicates(inNamespace(r.Config.Namespace))).
		Watches(&galacticv1alpha1.EdgeService{}, all, builder.WithPredicates(inNamespace(r.Config.Namespace))).
		Watches(&cloudv1alpha1.VPC{}, all, builder.WithPredicates(predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetNamespace() == r.Config.Namespace && o.GetName() == listener.IngressVPCName(r.Config.Provider)
		}))).
		Watches(&galacticv1alpha1.EdgeRoute{}, all, builder.WithPredicates(inNamespace(r.ProviderNamespace))).
		Watches(&galacticv1alpha1.EdgeInstance{}, all, builder.WithPredicates(inNamespace(r.ProviderNamespace))).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler. It makes one pass over every
// slot, and always comes back after slotResync.
func (r *SlotReconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	if r.VPCs == nil {
		r.VPCs = listener.VPCLookup{Reader: r.Reader, Namespace: r.Config.Namespace}
	}
	log := ctrl.LoggerFrom(ctx)
	errs := []error{r.retire(ctx)}
	vpc, why, err := r.VPCs.IngressVPC(ctx, r.Config.Provider)
	switch {
	case err != nil:
		errs = append(errs, err)
	case vpc == nil:
		log.Info("slots wait for the provider's ingress gVPC", "reason", why)
	default:
		for slot := range r.Config.Slots {
			errs = append(errs, r.ensureService(ctx, slot, vpc), r.ensureListener(ctx, slot))
		}
	}
	if err := errors.Join(errs...); err != nil {
		log.Error(err, "slot reconcile incomplete")
	}
	return reconcile.Result{RequeueAfter: slotResync}, nil
}

// ours reports whether obj is a slot object this reconciler may write: it
// carries SlotLabel for its name's slot and names the provider.
func (r *SlotReconciler) ours(obj client.Object, provider string) (int, bool) {
	slot, ok := tailnet.SlotOf(obj)
	return slot, ok && obj.GetName() == tailnet.SlotName(slot) && provider == r.Config.Provider
}

func (r *SlotReconciler) ensureService(ctx context.Context, slot int, vpc *cloudv1alpha1.VPC) error {
	desired, err := tailnet.DesiredSlotService(r.Config, slot, vpc)
	if err != nil {
		return err
	}
	var existing galacticv1alpha1.EdgeService
	err = r.Client.Get(ctx, client.ObjectKeyFromObject(desired), &existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, desired); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create EdgeService %s: %w", desired.Name, err)
		}
		ctrl.LoggerFrom(ctx).Info("issued slot EdgeService", "slot", slot, "clientPool", desired.Spec.ClientPool)
		return nil
	case err != nil:
		return err
	}
	if _, ok := r.ours(&existing, existing.Spec.ProviderRef.Name); !ok {
		return fmt.Errorf("EdgeService %s/%s is not slot %d's: it lacks %s=%d or names provider %q",
			existing.Namespace, existing.Name, slot, tailnet.SlotLabel, slot, existing.Spec.ProviderRef.Name)
	}
	if !existing.DeletionTimestamp.IsZero() {
		return nil
	}
	if tailnet.SlotServiceReplaced(&existing, desired) {
		// The VPC UID, pool and capabilities cannot change in place. The
		// next pass creates the service again.
		uid := existing.UID
		if err := r.Client.Delete(ctx, &existing, client.Preconditions{UID: &uid}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("replace EdgeService %s: %w", existing.Name, err)
		}
		ctrl.LoggerFrom(ctx).Info("replacing slot EdgeService", "slot", slot, "vpcUID", desired.Spec.VPCRef.UID)
		return nil
	}
	if tailnet.UpdateSlotService(&existing, desired) {
		if err := r.Client.Update(ctx, &existing); err != nil {
			return fmt.Errorf("update EdgeService %s: %w", existing.Name, err)
		}
	}
	return nil
}

func (r *SlotReconciler) ensureListener(ctx context.Context, slot int) error {
	desired := tailnet.DesiredSlotListener(r.Config, slot)
	var existing galacticv1alpha1.EdgeListener
	err := r.Client.Get(ctx, client.ObjectKeyFromObject(desired), &existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, desired); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create EdgeListener %s: %w", desired.Name, err)
		}
		ctrl.LoggerFrom(ctx).Info("issued slot EdgeListener", "slot", slot, "port", r.Config.Port(slot))
		return nil
	case err != nil:
		return err
	}
	if _, ok := r.ours(&existing, existing.Spec.ProviderRef.Name); !ok ||
		existing.Spec.ServiceRef != desired.Spec.ServiceRef {
		return fmt.Errorf("EdgeListener %s/%s is not slot %d's: it lacks %s=%d or names another provider or service",
			existing.Namespace, existing.Name, slot, tailnet.SlotLabel, slot)
	}
	if existing.DeletionTimestamp.IsZero() && tailnet.UpdateSlotListener(&existing, desired) {
		if err := r.Client.Update(ctx, &existing); err != nil {
			return fmt.Errorf("update EdgeListener %s: %w", existing.Name, err)
		}
	}
	return nil
}

// retire deletes the listener, then the service, of every slot at or
// beyond Config.Slots that no longer holds a shard. The listener goes
// first, so it never names a missing service.
func (r *SlotReconciler) retire(ctx context.Context) error {
	var listeners galacticv1alpha1.EdgeListenerList
	if err := r.Client.List(ctx, &listeners, client.InNamespace(r.Config.Namespace),
		client.HasLabels{tailnet.SlotLabel}); err != nil {
		return fmt.Errorf("list slot EdgeListeners: %w", err)
	}
	var services galacticv1alpha1.EdgeServiceList
	if err := r.Client.List(ctx, &services, client.InNamespace(r.Config.Namespace),
		client.HasLabels{tailnet.SlotLabel}); err != nil {
		return fmt.Errorf("list slot EdgeServices: %w", err)
	}
	retired := map[int]bool{}
	for i := range listeners.Items {
		if slot, ok := r.ours(&listeners.Items[i], listeners.Items[i].Spec.ProviderRef.Name); ok && slot >= r.Config.Slots {
			retired[slot] = true
		}
	}
	for i := range services.Items {
		if slot, ok := r.ours(&services.Items[i], services.Items[i].Spec.ProviderRef.Name); ok && slot >= r.Config.Slots {
			retired[slot] = true
		}
	}
	if len(retired) == 0 {
		return nil
	}
	held, err := r.heldSlots(ctx)
	if err != nil {
		return err
	}
	log := ctrl.LoggerFrom(ctx)
	var errs []error
	listenerLeft := map[int]bool{}
	for i := range listeners.Items {
		l := &listeners.Items[i]
		slot, ok := r.ours(l, l.Spec.ProviderRef.Name)
		if !ok || !retired[slot] {
			continue
		}
		if held[slot] {
			listenerLeft[slot] = true
			continue
		}
		uid := l.UID
		if err := r.Client.Delete(ctx, l, client.Preconditions{UID: &uid}); client.IgnoreNotFound(err) != nil {
			errs = append(errs, fmt.Errorf("delete EdgeListener %s: %w", l.Name, err))
			listenerLeft[slot] = true
			continue
		}
		log.Info("retired slot EdgeListener", "slot", slot)
		// Core's finalizer holds the listener until its services are
		// gone, so the service waits for a later pass.
		listenerLeft[slot] = true
	}
	for i := range services.Items {
		s := &services.Items[i]
		slot, ok := r.ours(s, s.Spec.ProviderRef.Name)
		if !ok || !retired[slot] || held[slot] || listenerLeft[slot] {
			continue
		}
		uid := s.UID
		if err := r.Client.Delete(ctx, s, client.Preconditions{UID: &uid}); client.IgnoreNotFound(err) != nil {
			errs = append(errs, fmt.Errorf("delete EdgeService %s: %w", s.Name, err))
			continue
		}
		log.Info("retired slot EdgeService", "slot", slot)
	}
	return errors.Join(errs...)
}

// heldSlots returns the slots whose instances still hold a shard of the
// provider: an EdgeRoute with an unreleased claim, or an acceptance, names
// an instance whose pod's name ends with that slot's ordinal. An instance
// that no longer exists holds nothing: core reaps its claims.
func (r *SlotReconciler) heldSlots(ctx context.Context) (map[int]bool, error) {
	var routes galacticv1alpha1.EdgeRouteList
	if err := r.Client.List(ctx, &routes, client.InNamespace(r.ProviderNamespace)); err != nil {
		return nil, fmt.Errorf("list EdgeRoutes: %w", err)
	}
	instances := map[string]bool{}
	for i := range routes.Items {
		rt := &routes.Items[i]
		if rt.Spec.ProviderRef.Name != r.Config.Provider {
			continue
		}
		if c := rt.Spec.Claim; c != nil && !c.Released && c.HolderInstance != "" {
			instances[c.HolderInstance] = true
		}
		if a := rt.Status.Accepted; a != nil && a.Instance != "" {
			instances[a.Instance] = true
		}
	}
	held := map[int]bool{}
	for name := range instances {
		var inst galacticv1alpha1.EdgeInstance
		err := r.Client.Get(ctx, client.ObjectKey{Namespace: r.ProviderNamespace, Name: name}, &inst)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if inst.Spec.ProviderRef.Name != r.Config.Provider {
			continue
		}
		if slot, err := tailnet.SlotFromPodName(inst.Spec.PodName); err == nil {
			held[slot] = true
		}
	}
	return held, nil
}

// slotOfInstance returns the slot of the provider instance named inst, from
// its pod's name, or false when it has none.
func (s *Server) slotOfInstance(ctx context.Context, inst string) (int, bool) {
	var ei galacticv1alpha1.EdgeInstance
	if err := s.Cache.Get(ctx, client.ObjectKey{Namespace: s.ProviderNamespace, Name: inst}, &ei); err != nil ||
		ei.Spec.ProviderRef.Name != s.Provider {
		return 0, false
	}
	slot, err := tailnet.SlotFromPodName(ei.Spec.PodName)
	return slot, err == nil
}
