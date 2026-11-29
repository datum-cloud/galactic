// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// deadlineRetry is how soon a listener is decided again when a deadline it
// waits for has just passed.
const deadlineRetry = time.Second

// defaultLeaseDuration is the foundation's lease duration, timing.Params'.
const defaultLeaseDuration = 15 * time.Second

// Reconciler admits EdgeListeners, reports their backends and publishes the
// /128 of each serving backend.
//
// A listener is Accepted when its provider may hold a listener, its
// EdgeService grants the provider SocketAccess and PublicListener on the
// provider's ingress gVPC, its addresses are in the cell's gateway VIP
// prefixes, and nothing else serves them on its ports. Its backends are the
// attachments made against its EdgeService; one serves while the listener
// is accepted and the attachment is programmed, ready, holding its
// instance's lease unexpired and not past its drain deadline, unless its
// node runs a gateway, which cannot deliver to its own node. Each serving
// backend's address is advertised into the gVPC's VRF on its node, and
// withdrawn once it stops serving or its listener is gone.
type Reconciler struct {
	// Client reads listeners, attachments, instances, leases, services and
	// gateways from the cache, and writes status.
	Client client.Client
	// APIReader reads providers, EdgeServices and advertisements uncached.
	APIReader client.Reader
	// Namespace is the gateway namespace, where NetworkGateways and the
	// cell's BGP objects live.
	Namespace string
	// VPCs finds each provider's ingress gVPC.
	VPCs IngressVPCs
	// VIPPrefixes are the cell's gateway VIP prefixes; a listener address
	// outside them is refused.
	VIPPrefixes []netip.Prefix
	// MaxSkew is the cell's maximum wall-clock error; a grant stops
	// admitting MaxSkew before its validUntil, and a backend stops serving
	// MaxSkew before its lease expires.
	MaxSkew time.Duration
	// LeaseDuration is how long a renewal holds an instance lease that
	// records no duration of its own. Zero means defaultLeaseDuration.
	LeaseDuration time.Duration
	// Now is the wall clock. Nil means time.Now.
	Now func() time.Time
	// Events records backends whose advertisement name another object
	// holds; nil records none.
	Events events.EventRecorder
}

// ReasonAdvertisementNameTaken is the reason of the Event core records on a
// listener whose backend's /128 advertisement name another object holds.
const ReasonAdvertisementNameTaken = "BGPAdvertisementNameTaken"

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// decision is what one pass decided for a listener.
type decision struct {
	accepted   metav1.Condition
	programmed metav1.Condition
	backends   []backend
	// grant is the accepted listener's grant, nil when it is not accepted.
	grant *grant
	// next is the earliest instant the decision may change with no API
	// event, zero for none.
	next time.Time
}

// Reconcile implements reconcile.Reconciler for EdgeListeners.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var l galacticv1alpha1.EdgeListener
	switch err := r.Client.Get(ctx, req.NamespacedName, &l); {
	case apierrors.IsNotFound(err):
		return ctrl.Result{}, r.withdrawGone(ctx, req.NamespacedName)
	case err != nil:
		return ctrl.Result{}, err
	}
	if !l.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	now := r.now()
	d, err := r.decide(ctx, &l, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	for i := range d.backends {
		if b := &d.backends[i]; b.advertisementTaken && r.Events != nil {
			r.Events.Eventf(&l, nil, corev1.EventTypeWarning, ReasonAdvertisementNameTaken, "PublishAddress",
				"%s: %s, so its address is not published", b.att.Namespace+"/"+b.att.Name, b.unpublishable)
		}
	}
	if err := r.publish(ctx, &l, d.backends); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.setStatus(ctx, &l, d); err != nil {
		return ctrl.Result{}, err
	}
	return requeue(d.next, now), nil
}

// decide admits l and decides its backends.
func (r *Reconciler) decide(ctx context.Context, l *galacticv1alpha1.EdgeListener, now time.Time,
) (*decision, error) {
	var svc *galacticv1alpha1.EdgeService
	var s galacticv1alpha1.EdgeService
	ref := l.Spec.ServiceRef
	switch err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &s); {
	case err == nil:
		svc = &s
	case !apierrors.IsNotFound(err):
		return nil, err
	}
	var listeners galacticv1alpha1.EdgeListenerList
	if err := r.Client.List(ctx, &listeners, client.InNamespace(l.Namespace)); err != nil {
		return nil, fmt.Errorf("list EdgeListeners: %w", err)
	}
	var services bgpv1alpha1.NetworkServiceList
	if err := r.Client.List(ctx, &services); err != nil {
		return nil, fmt.Errorf("list NetworkServices: %w", err)
	}
	g, refused, err := r.admit(ctx, l, svc, listeners.Items, services.Items, now)
	if err != nil {
		return nil, err
	}
	d := &decision{grant: g, accepted: metav1.Condition{Type: galacticv1alpha1.EdgeListenerAccepted,
		Status: metav1.ConditionTrue, Reason: galacticv1alpha1.EdgeListenerReasonAccepted,
		Message: "the listener is admitted", ObservedGeneration: l.Generation}}
	vpc := ""
	if refused != nil {
		d.accepted.Status, d.accepted.Reason, d.accepted.Message = metav1.ConditionFalse, refused.reason,
			refused.message
	} else {
		vpc, d.next = g.vpc.Status.VPC, g.notAfter
	}
	gateways, err := r.gatewayNodes(ctx)
	if err != nil {
		return nil, err
	}
	backends, drain, err := r.backends(ctx, l, svc, vpc, gateways, now)
	if err != nil {
		return nil, err
	}
	d.backends = backends
	if !drain.IsZero() && (d.next.IsZero() || drain.Before(d.next)) {
		d.next = drain
	}
	d.programmed = programmed(l, refused == nil, backends)
	return d, nil
}

// maxCauses is how many unpublishable backends Programmed's message names.
const maxCauses = 3

// programmed is l's Programmed condition from its backends.
func programmed(l *galacticv1alpha1.EdgeListener, accepted bool, backends []backend) metav1.Condition {
	serving, local, unpublished := 0, 0, 0
	var causes []string
	for i := range backends {
		switch b := &backends[i]; {
		case b.serving:
			serving++
		case accepted && b.eligible && b.local:
			local++
		case b.unpublished(accepted):
			unpublished++
			if len(causes) < maxCauses {
				causes = append(causes, b.att.Namespace+"/"+b.att.Name+": "+b.unpublishable)
			}
		}
	}
	why := strings.Join(causes, "; ")
	if unpublished > len(causes) {
		why += fmt.Sprintf("; and %d more", unpublished-len(causes))
	}
	c := metav1.Condition{Type: galacticv1alpha1.EdgeListenerProgrammed, Status: metav1.ConditionFalse,
		Reason: galacticv1alpha1.EdgeListenerReasonNoBackends, ObservedGeneration: l.Generation}
	switch {
	case serving > 0:
		c.Status, c.Reason = metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady
		c.Message = fmt.Sprintf("%d of %d listener attachments are serving", serving, len(backends))
		if local > 0 {
			c.Message += fmt.Sprintf("; %d on gateway nodes are excluded", local)
		}
		if unpublished > 0 {
			c.Message += fmt.Sprintf("; %d cannot be published (%s)", unpublished, why)
		}
	case !accepted:
		c.Message = "the listener is not accepted"
	case local > 0:
		c.Reason = galacticv1alpha1.EdgeListenerReasonLocalBackendsExcluded
		c.Message = fmt.Sprintf("every eligible listener attachment, %d, is on a gateway node, which cannot "+
			"deliver to its own node", local)
	case unpublished > 0:
		c.Message = fmt.Sprintf("the address of every eligible listener attachment, %d, cannot be published: %s",
			unpublished, why)
	default:
		c.Message = "no listener attachment is programmed, ready and holding its instance's lease"
	}
	return c
}

// setStatus writes d into l's status, unless it already holds it.
func (r *Reconciler) setStatus(ctx context.Context, l *galacticv1alpha1.EdgeListener, d *decision) error {
	before := l.DeepCopy()
	s := &l.Status
	s.ObservedGeneration = l.Generation
	meta.SetStatusCondition(&s.Conditions, d.accepted)
	meta.SetStatusCondition(&s.Conditions, d.programmed)
	s.Backends = nil
	for i := range d.backends {
		if len(s.Backends) == maxBackends {
			break
		}
		s.Backends = append(s.Backends, d.backends[i].status())
	}
	if equality.Semantic.DeepEqual(before.Status, l.Status) {
		return nil
	}
	if err := r.Client.Status().Patch(ctx, l,
		client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return fmt.Errorf("update EdgeListener %s/%s status: %w", l.Namespace, l.Name, err)
	}
	return nil
}

// requeue schedules the next pass at next, or soon after now when next has
// passed; zero next schedules none.
func requeue(next, now time.Time) ctrl.Result {
	if next.IsZero() {
		return ctrl.Result{}
	}
	return ctrl.Result{RequeueAfter: max(next.Sub(now), deadlineRetry)}
}
