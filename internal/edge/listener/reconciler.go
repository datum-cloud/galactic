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
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// deadlineRetry is how soon a listener is decided again when a deadline it
// waits for has just passed.
const deadlineRetry = time.Second

// teardownRecheck bounds how long a listener waits, with no event, to see
// that its NetworkServices or advertisements are gone.
const teardownRecheck = 5 * time.Second

// defaultLeaseDuration is the foundation's lease duration, timing.Params'.
const defaultLeaseDuration = 15 * time.Second

// Reconciler admits EdgeListeners, reports their backends, publishes the
// /128 of each serving backend and writes each accepted listener's
// NetworkServices.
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
// withdrawn once it stops serving or its listener is gone. An accepted
// listener has one NetworkService per port in the gateway namespace; a
// listener refused or deleted loses them, and its /128s only once they are
// gone.
type Reconciler struct {
	// Client reads listeners, attachments, instances, leases, services and
	// gateways from the cache, and writes status, finalizers,
	// NetworkServices and advertisements.
	Client client.Client
	// APIReader reads providers, EdgeServices, advertisements and the
	// listener's own NetworkServices uncached.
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
	// WithdrawDelay is how long a listener's /128s outlive its
	// NetworkServices (withdrawHold). Zero means DefaultWithdrawDelay.
	WithdrawDelay time.Duration
	// AdmissionWait is how long an accepted listener keeps serving while its
	// EdgeService's Admitted condition is a generation behind, before it
	// withdraws until the admission catches up. Zero means
	// DefaultAdmissionWait.
	AdmissionWait time.Duration
	// Now is the wall clock. Nil means time.Now.
	Now func() time.Time
	// Events records listeners whose NetworkService names, or whose
	// backends' advertisement names, another object holds; nil records
	// none.
	Events events.EventRecorder
}

// Reasons of the Events core records on a listener one of whose
// NetworkService names, or one of whose backends' /128 advertisement names,
// another object holds.
const (
	ReasonServiceNameTaken       = "NetworkServiceNameTaken"
	ReasonAdvertisementNameTaken = "BGPAdvertisementNameTaken"
)

// DefaultAdmissionWait is the admission wait when none is configured.
const DefaultAdmissionWait = 5 * time.Minute

// admissionWait is AdmissionWait, or DefaultAdmissionWait when it is zero.
func (r *Reconciler) admissionWait() time.Duration {
	if r.AdmissionWait <= 0 {
		return DefaultAdmissionWait
	}
	return r.AdmissionWait
}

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
		held, err := r.withdrawGone(ctx, req.NamespacedName)
		if held {
			return ctrl.Result{RequeueAfter: teardownRecheck}, err
		}
		return ctrl.Result{}, err
	case err != nil:
		return ctrl.Result{}, err
	}
	if !l.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, &l)
	}
	if !controllerutil.ContainsFinalizer(&l, Finalizer) {
		before := l.DeepCopy()
		controllerutil.AddFinalizer(&l, Finalizer)
		if err := r.Client.Patch(ctx, &l,
			client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, fmt.Errorf("add EdgeListener %s finalizer: %w", req.NamespacedName, err)
		}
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
	var want []*bgpv1alpha1.NetworkService
	if d.grant != nil {
		want = desiredServices(&l, d.grant.vpc.Status.VPC)
	}
	leaving, taken, err := r.syncServices(ctx, &l, want)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(taken) > 0 {
		msg := fmt.Sprintf("NetworkServices %s in %s exist and are not this listener's, so their ports are not "+
			"served", strings.Join(taken, ", "), l.Namespace)
		d.programmed.Message += "; " + msg
		if r.Events != nil {
			r.Events.Eventf(&l, nil, corev1.EventTypeWarning, ReasonServiceNameTaken, "WriteNetworkService", "%s", msg)
		}
	}
	// A listener no longer accepted keeps its backends' /128s until the
	// gateways have let its services go and drained them (withdrawHold).
	hold, wait := false, time.Duration(0)
	if d.grant == nil {
		if hold, wait, err = r.withdrawHold(ctx, &l, leaving, now); err != nil {
			return ctrl.Result{}, err
		}
	} else if err := r.setServicesGone(ctx, &l, ""); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.publish(ctx, &l, d.backends, hold, now); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.setStatus(ctx, &l, d); err != nil {
		return ctrl.Result{}, err
	}
	res := requeue(d.next, now)
	if leaving > 0 && (res.RequeueAfter == 0 || res.RequeueAfter > teardownRecheck) {
		res.RequeueAfter = teardownRecheck
	}
	if hold && wait > 0 && (res.RequeueAfter == 0 || res.RequeueAfter > wait) {
		res.RequeueAfter = wait
	}
	return res, nil
}

// finalize tears a deleted listener down in order: it deletes its
// NetworkServices and waits until they are gone, which the gateways allow
// only once they have withdrawn its addresses, and then for the withdraw
// delay, while the gateways drain them (withdrawHold), withdrawing meanwhile
// only the /128s of backends that would no longer serve; then it withdraws
// every /128; then it removes its finalizer.
func (r *Reconciler) finalize(ctx context.Context, l *galacticv1alpha1.EdgeListener) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(l, Finalizer) {
		return ctrl.Result{}, nil
	}
	leaving, _, err := r.syncServices(ctx, l, nil)
	if err != nil {
		return ctrl.Result{}, err
	}
	key := client.ObjectKeyFromObject(l)
	now := r.now()
	hold, wait, err := r.withdrawHold(ctx, l, leaving, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	if hold {
		if err := r.withdrawIf(ctx, key, func(adv *bgpv1alpha1.BGPAdvertisement) bool {
			return !r.stillServes(ctx, adv, now)
		}); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	if err := r.withdrawIf(ctx, key, func(*bgpv1alpha1.BGPAdvertisement) bool { return true }); err != nil {
		return ctrl.Result{}, err
	}
	switch left, err := r.advertisements(ctx, key); {
	case err != nil:
		return ctrl.Result{}, err
	case left:
		return ctrl.Result{RequeueAfter: teardownRecheck}, nil
	}
	before := l.DeepCopy()
	controllerutil.RemoveFinalizer(l, Finalizer)
	if err := r.Client.Patch(ctx, l,
		client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, fmt.Errorf("remove EdgeListener %s finalizer: %w", key, err)
	}
	return ctrl.Result{}, nil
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
		if g.awaiting != "" {
			d.accepted.Reason = galacticv1alpha1.EdgeListenerReasonAwaitingAdmission
			d.accepted.Message = g.awaiting + "; the listener keeps serving meanwhile"
			if d.next.IsZero() || g.awaitingUntil.Before(d.next) {
				d.next = g.awaitingUntil
			}
		}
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
	prior := meta.FindStatusCondition(s.Conditions, d.accepted.Type)
	began := d.accepted.Status == metav1.ConditionTrue &&
		d.accepted.Reason == galacticv1alpha1.EdgeListenerReasonAwaitingAdmission &&
		(prior == nil || prior.Reason != d.accepted.Reason)
	meta.SetStatusCondition(&s.Conditions, d.accepted)
	if c := meta.FindStatusCondition(s.Conditions, d.accepted.Type); began && c != nil {
		// Accepted stays True while the wait begins, so the condition's own
		// transition time would not date it; the admission wait counts from here.
		c.LastTransitionTime = metav1.NewTime(r.now())
	}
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
