// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/edge/provider"
	edgeroute "go.datum.net/galactic/internal/edge/route"
)

// indexServiceUID indexes an EdgeAttachment by its EdgeService's UID, which
// finds a listener's attachments.
const indexServiceUID = "listener.spec.serviceRef.uid"

// Config is what the listener controllers need from the command line.
type Config struct {
	// Namespace is the gateway namespace: it holds the ingress gVPCs, the
	// listeners and the NetworkGateways.
	Namespace string
	// Identities maps a provider name to its ingress gVPC's fabric
	// identity.
	Identities map[string]uint64
	// IngressPrefix is the platform prefix ingress gVPCs take their /64s
	// from. It must be valid when Identities is not empty.
	IngressPrefix netip.Prefix
	// VIPPrefixes are the cell's gateway VIP prefixes, which every listener
	// address must fall in.
	VIPPrefixes []netip.Prefix
	// MaxSkew is the cell's maximum wall-clock error, galactic-controller's
	// --edge-max-skew.
	MaxSkew time.Duration
	// LeaseDuration is Reconciler.LeaseDuration.
	LeaseDuration time.Duration
	// AdmissionWait is Reconciler.AdmissionWait.
	AdmissionWait time.Duration
	// WithdrawDelay is Reconciler.WithdrawDelay.
	WithdrawDelay time.Duration
	// Events records why a provider has no ingress gVPC; nil records none.
	Events events.EventRecorder
	// PrefixRetry is IngressReconciler.PrefixRetry.
	PrefixRetry time.Duration
	// Now is the wall clock. Nil means time.Now.
	Now func() time.Time
}

// ListenerAPIServed reports whether mapper, the API server's discovery,
// serves the EdgeListener kind. It is false, with no error, when the kind is
// not installed.
func ListenerAPIServed(mapper apimeta.RESTMapper) (bool, error) {
	gk := schema.GroupKind{Group: galacticv1alpha1.GroupVersion.Group, Kind: "EdgeListener"}
	_, err := mapper.RESTMapping(gk, galacticv1alpha1.GroupVersion.Version)
	switch {
	case err == nil:
		return true, nil
	case apimeta.IsNoMatchError(err):
		return false, nil
	}
	return false, fmt.Errorf("discover %s: %w", gk, err)
}

// Setup registers the ingress gVPC reconciler and the listener reconciler
// with mgr. They run on the leader only. The manager's cache must hold only
// instance leases (see edgeroute.LeaseCache).
//
// When the API server does not serve EdgeListener, Setup registers neither
// and logs an error saying why, so a controller rolled out before the
// bundle's CRDs and RBAC runs everything else rather than failing its cache
// sync. The ingress gVPC reconciler is skipped too: its gVPCs serve only
// listeners, and the Role that grants its VPC writes ships in the same bundle
// as the CRD. Only a restart after the CRD is installed starts them.
func Setup(mgr ctrl.Manager, cfg Config) error {
	if len(cfg.Identities) > 0 && !cfg.IngressPrefix.IsValid() {
		return errors.New("an ingress prefix is required with ingress identities")
	}
	served, err := ListenerAPIServed(mgr.GetRESTMapper())
	if err != nil {
		return err
	}
	if !served {
		log.Log.WithName("edge-listener").Error(nil, "the API server does not serve EdgeListener; the ingress "+
			"gVPC and public listener controllers are not started. Apply the bundle's CRDs and config/galactic-edge, "+
			"then restart")
		return nil
	}
	ingress := &IngressReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Namespace: cfg.Namespace,
		Identities: cfg.Identities, Prefix: cfg.IngressPrefix, Events: cfg.Events, PrefixRetry: cfg.PrefixRetry,
	}
	if err := ingress.setup(mgr); err != nil {
		return fmt.Errorf("set up ingress gVPC reconciler: %w", err)
	}
	listeners := &Reconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Namespace: cfg.Namespace,
		VPCs:        VPCLookup{Reader: mgr.GetAPIReader(), Namespace: cfg.Namespace},
		VIPPrefixes: cfg.VIPPrefixes, MaxSkew: cfg.MaxSkew, Now: cfg.Now, LeaseDuration: cfg.LeaseDuration,
		AdmissionWait: cfg.AdmissionWait, WithdrawDelay: cfg.WithdrawDelay, Events: cfg.Events,
	}
	if err := listeners.setup(mgr); err != nil {
		return fmt.Errorf("set up EdgeListener reconciler: %w", err)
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
	// A NetworkService naming an ingress gVPC's identifier, or a listener
	// /128 published in it, holds it from being reclaimed, so its events
	// reach the gVPC's provider.
	byIdentifier := func(ctx context.Context, id string) []reconcile.Request {
		if id == "" {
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
			if p := vpcs.Items[i].Annotations[AnnotationIngressProvider]; p != "" && vpcs.Items[i].Status.VPC == id {
				out = append(out, reconcile.Request{NamespacedName: client.ObjectKey{Name: p}})
			}
		}
		return out
	}
	byNetworkService := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		s, ok := o.(*bgpv1alpha1.NetworkService)
		if !ok {
			return nil
		}
		return byIdentifier(ctx, s.Spec.VPCRef)
	})
	byAdvertisement := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		return byIdentifier(ctx, o.GetLabels()[crdnames.LabelEdgeListenerVPC])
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
		Watches(&bgpv1alpha1.BGPAdvertisement{}, byAdvertisement).
		Complete(r)
}

// specOrDeletion admits creates, deletes, and updates that change an
// object's spec or start its deletion.
var specOrDeletion = predicate.Or(predicate.GenerationChangedPredicate{}, predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
	},
})

// contention admits what changes whether an EdgeListener contends with
// newer listeners for its addresses and service: creates, deletes, and
// updates that change its spec, start its deletion or change its Accepted
// condition.
var contention = predicate.Or[client.Object](specOrDeletion, predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*galacticv1alpha1.EdgeListener)
		n, ok2 := e.ObjectNew.(*galacticv1alpha1.EdgeListener)
		return ok1 && ok2 && contends(o) != contends(n)
	},
})

// localDeliveryChanged admits updates of a NetworkGateway that change whether
// it delivers locally (deliversLocally), which decides whether a backend on
// its node serves (gatewayNodes). Creates and deletes are left to the
// generation predicate it is combined with.
func localDeliveryChanged() predicate.Funcs {
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			o, ok1 := e.ObjectOld.(*bgpv1alpha1.NetworkGateway)
			n, ok2 := e.ObjectNew.(*bgpv1alpha1.NetworkGateway)
			return ok1 && ok2 && deliversLocally(o) != deliversLocally(n)
		},
	}
}

// inNamespace admits only objects in namespace.
func inNamespace(namespace string) predicate.Predicate {
	return predicate.NewPredicateFuncs(func(o client.Object) bool { return o.GetNamespace() == namespace })
}

// leaseHolding admits creates, deletes, and updates of a Lease that change
// whether it is held: its holder, epoch, released annotation, or what binds
// it to its instance, or a renewal of a lease that had expired by the wall
// clock at now. Other renewals only move a lease's expiry later, and the
// listener is decided again at the expiry it last saw.
func (r *Reconciler) leaseHolding() predicate.Funcs {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*coordinationv1.Lease)
		n, ok2 := e.ObjectNew.(*coordinationv1.Lease)
		if !ok1 || !ok2 {
			return true
		}
		if leaseChanged(o, n) {
			return true
		}
		now := r.now()
		oldUntil, oldOK, _ := provider.WallExpiry(o, r.leaseDuration())
		newUntil, newOK, _ := provider.WallExpiry(n, r.leaseDuration())
		return (!oldOK || !now.Before(oldUntil.Add(-r.MaxSkew))) && newOK && now.Before(newUntil.Add(-r.MaxSkew))
	}}
}

// leaseChanged reports whether n differs from o in what HoldsLease reads.
func leaseChanged(o, n *coordinationv1.Lease) bool {
	released, pod := galacticv1alpha1.EdgeLeaseReleasedAnnotation, galacticv1alpha1.EdgeLeasePodUIDAnnotation
	return !equality.Semantic.DeepEqual(o.Spec.HolderIdentity, n.Spec.HolderIdentity) ||
		!equality.Semantic.DeepEqual(o.Spec.LeaseTransitions, n.Spec.LeaseTransitions) ||
		o.Annotations[released] != n.Annotations[released] || o.Annotations[pod] != n.Annotations[pod] ||
		o.Labels[galacticv1alpha1.EdgeLeaseProviderLabel] != n.Labels[galacticv1alpha1.EdgeLeaseProviderLabel] ||
		!equality.Semantic.DeepEqual(o.OwnerReferences, n.OwnerReferences) ||
		o.DeletionTimestamp.IsZero() != n.DeletionTimestamp.IsZero()
}

func (r *Reconciler) setup(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &galacticv1alpha1.EdgeAttachment{},
		indexServiceUID, func(o client.Object) []string {
			a, ok := o.(*galacticv1alpha1.EdgeAttachment)
			if !ok || a.Spec.ServiceRef.UID == "" {
				return nil
			}
			return []string{a.Spec.ServiceRef.UID}
		}); err != nil {
		return fmt.Errorf("index EdgeAttachment %s: %w", indexServiceUID, err)
	}
	c := mgr.GetClient()
	// where enqueues every listener match selects.
	where := func(ctx context.Context, match func(*galacticv1alpha1.EdgeListener) bool) []reconcile.Request {
		var list galacticv1alpha1.EdgeListenerList
		if err := c.List(ctx, &list, client.InNamespace(r.Namespace)); err != nil {
			log.FromContext(ctx).Error(err, "list EdgeListeners to enqueue")
			return nil
		}
		var out []reconcile.Request
		for i := range list.Items {
			if match(&list.Items[i]) {
				out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
			}
		}
		return out
	}
	all := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		return where(ctx, func(*galacticv1alpha1.EdgeListener) bool { return true })
	})
	byProvider := func(ctx context.Context, name string) []reconcile.Request {
		return where(ctx, func(l *galacticv1alpha1.EdgeListener) bool { return l.Spec.ProviderRef.Name == name })
	}
	byService := func(ctx context.Context, namespace, name string) []reconcile.Request {
		return where(ctx, func(l *galacticv1alpha1.EdgeListener) bool {
			return l.Spec.ServiceRef.Namespace == namespace && l.Spec.ServiceRef.Name == name
		})
	}
	// An instance or its lease reaches the listeners of the attachments
	// that name it.
	byInstance := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		var list galacticv1alpha1.EdgeAttachmentList
		if err := c.List(ctx, &list, client.InNamespace(o.GetNamespace())); err != nil {
			log.FromContext(ctx).Error(err, "list EdgeAttachments to enqueue", "namespace", o.GetNamespace())
			return nil
		}
		var out []reconcile.Request
		for i := range list.Items {
			if a := &list.Items[i]; a.Spec.InstanceRef.Name == o.GetName() {
				out = append(out, byService(ctx, a.Spec.ServiceRef.Namespace, a.Spec.ServiceRef.Name)...)
			}
		}
		return out
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("edge-listener").
		// The galactic-edge-listener-namespace policy (config/galactic-edge)
		// already refuses an EdgeListener outside galactic-system; the
		// predicate also ignores one where that policy is not applied or the
		// gateway namespace is another, rather than failing on it forever.
		For(&galacticv1alpha1.EdgeListener{}, builder.WithPredicates(inNamespace(r.Namespace))).
		// Another listener's addresses, ports, age and acceptance decide
		// this one's claims, and so does every NetworkService's.
		Watches(&galacticv1alpha1.EdgeListener{}, all, builder.WithPredicates(contention)).
		Watches(&bgpv1alpha1.NetworkService{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, o client.Object) []reconcile.Request {
				out := where(ctx, func(*galacticv1alpha1.EdgeListener) bool { return true })
				// A listener removed without its finalizer withdraws its
				// /128s only once its services are gone.
				if s, ok := o.(*bgpv1alpha1.NetworkService); ok && s.Spec.EdgeListenerRef != nil {
					out = append(out, reconcile.Request{NamespacedName: client.ObjectKey{
						Namespace: s.Namespace, Name: s.Spec.EdgeListenerRef.Name}})
				}
				return out
			}), builder.WithPredicates(specOrDeletion)).
		Watches(&galacticv1alpha1.EdgeProvider{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, o client.Object) []reconcile.Request {
				return byProvider(ctx, o.GetName())
			})).
		Watches(&galacticv1alpha1.EdgeService{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, o client.Object) []reconcile.Request {
				return byService(ctx, o.GetNamespace(), o.GetName())
			})).
		Watches(&cloudv1alpha1.VPC{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, o client.Object) []reconcile.Request {
				if o.GetLabels()[LabelIngress] != LabelIngressValue {
					return nil
				}
				return byProvider(ctx, o.GetAnnotations()[AnnotationIngressProvider])
			})).
		Watches(&galacticv1alpha1.EdgeAttachment{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, o client.Object) []reconcile.Request {
				a, ok := o.(*galacticv1alpha1.EdgeAttachment)
				if !ok {
					return nil
				}
				return byService(ctx, a.Spec.ServiceRef.Namespace, a.Spec.ServiceRef.Name)
			})).
		Watches(&galacticv1alpha1.EdgeInstance{}, byInstance, builder.WithPredicates(specOrDeletion)).
		// A lease has its instance's namespace and name. Only who holds it
		// decides a backend, not its renewals.
		Watches(&coordinationv1.Lease{}, byInstance, builder.WithPredicates(edgeroute.InstanceLeases, r.leaseHolding())).
		// A backend on a gateway's node serves only while that gateway
		// reports LocalDelivery (gatewayNodes).
		Watches(&bgpv1alpha1.NetworkGateway{}, all, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{}, localDeliveryChanged()))).
		// An advertisement's listener, from its annotation, withdraws it
		// once it may no longer publish it.
		Watches(&bgpv1alpha1.BGPAdvertisement{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, o client.Object) []reconcile.Request {
				if _, ok := o.GetLabels()[crdnames.LabelEdgeListener]; !ok {
					return nil
				}
				ns, n, ok := strings.Cut(o.GetAnnotations()[crdnames.AnnotationEdgeListener], "/")
				if !ok {
					return nil
				}
				return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: ns, Name: n}}}
			})).
		// A VPC's VRF on a node is what a backend there is published into.
		Watches(&bgpv1alpha1.BGPVRFInstance{}, all, builder.WithPredicates(specOrDeletion)).
		Complete(r)
}
