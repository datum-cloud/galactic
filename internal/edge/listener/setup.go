// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// Config is what the listener controllers need from the command line.
type Config struct {
	// Namespace is the gateway namespace: it holds the ingress gVPCs.
	Namespace string
	// Identities maps a provider name to its ingress gVPC's fabric
	// identity.
	Identities map[string]uint64
	// IngressPrefix is the platform prefix ingress gVPCs take their /64s
	// from. It must be valid when Identities is not empty.
	IngressPrefix netip.Prefix
	// Events records why a provider has no ingress gVPC; nil records none.
	Events events.EventRecorder
	// PrefixRetry is IngressReconciler.PrefixRetry.
	PrefixRetry time.Duration
}

// Setup registers the ingress gVPC reconciler with mgr. It runs on the
// leader only.
func Setup(mgr ctrl.Manager, cfg Config) error {
	if len(cfg.Identities) > 0 && !cfg.IngressPrefix.IsValid() {
		return errors.New("an ingress prefix is required with ingress identities")
	}
	ingress := &IngressReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Namespace: cfg.Namespace,
		Identities: cfg.Identities, Prefix: cfg.IngressPrefix, Events: cfg.Events, PrefixRetry: cfg.PrefixRetry,
	}
	if err := ingress.setup(mgr); err != nil {
		return fmt.Errorf("set up ingress gVPC reconciler: %w", err)
	}
	return nil
}

func (r *IngressReconciler) setup(mgr ctrl.Manager) error {
	// An ingress gVPC is decided by its provider, named on it.
	toProvider := handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
		if o.GetNamespace() != r.Namespace || o.GetLabels()[LabelIngress] != LabelIngressValue {
			return nil
		}
		p := o.GetAnnotations()[AnnotationIngressProvider]
		if p == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: p}}}
	})
	// A NetworkService naming an ingress gVPC's identifier holds it from
	// being reclaimed, so its events reach the gVPC's provider.
	byNetworkService := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		s, ok := o.(*bgpv1alpha1.NetworkService)
		if !ok || s.Spec.VPCRef == "" {
			return nil
		}
		var vpcs cloudv1alpha1.VPCList
		if err := mgr.GetClient().List(ctx, &vpcs, client.InNamespace(r.Namespace),
			client.MatchingLabels{LabelIngress: LabelIngressValue}); err != nil {
			log.FromContext(ctx).Error(err, "list ingress gVPCs")
			return nil
		}
		var out []reconcile.Request
		for i := range vpcs.Items {
			if p := vpcs.Items[i].Annotations[AnnotationIngressProvider]; p != "" && vpcs.Items[i].Status.VPC == s.Spec.VPCRef {
				out = append(out, reconcile.Request{NamespacedName: client.ObjectKey{Name: p}})
			}
		}
		return out
	})
	// An EdgeService in the gateway namespace holds its provider's ingress
	// gVPC from being reclaimed.
	byServiceProvider := handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
		s, ok := o.(*galacticv1alpha1.EdgeService)
		if !ok || s.Namespace != r.Namespace {
			return nil
		}
		return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: s.Spec.ProviderRef.Name}}}
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("edge-ingress-vpc").
		For(&galacticv1alpha1.EdgeProvider{}).
		Watches(&cloudv1alpha1.VPC{}, toProvider).
		Watches(&galacticv1alpha1.EdgeService{}, byServiceProvider).
		Watches(&bgpv1alpha1.NetworkService{}, byNetworkService).
		Complete(r)
}
