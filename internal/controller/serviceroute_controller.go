// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientretry "k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/source"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	edgeapi "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/srv6"
	"go.datum.net/galactic/internal/serviceroute"
	"go.datum.net/galactic/pkg/serviceplan"
)

// ServiceRoutePolicyReconciler resolves service policies against local Cloud
// API attachments and programs the resulting stateful eBPF forwarding policy
// directly on this node. It intentionally does not create child Kubernetes
// resources or Linux routes.
type ServiceRoutePolicyReconciler struct {
	client.Client
	Scheme          *runtime.Scheme
	NodeName        string
	BGPNamespace    string
	Programmer      serviceroute.RouteProgrammer
	Metrics         *serviceroute.Metrics
	FrontendEnabled bool
	// SpreadPairing chooses the remote producer this node's consumers of a
	// Spread endpoint are sent to. Empty is serviceplan.SpreadPairingFirst.
	// Producer halves are installed under every pairing regardless.
	SpreadPairing serviceplan.SpreadPairing
	Now           func() time.Time

	// startupRetryWait waits between startup sync attempts and reports false
	// once ctx is done. Tests replace it; nil waits on a real timer.
	startupRetryWait func(ctx context.Context, d time.Duration) bool

	mu      sync.Mutex
	Applied map[types.NamespacedName]map[serviceroute.IntentSlot]serviceroute.RouteIntent

	// conflicted is the conflict set the last reconcile computed, and
	// requeue carries the policies that entered or left it since
	// (noteConflicts).
	conflicted map[types.NamespacedName]bool
	requeue    chan event.GenericEvent

	// conflictClaims caches each policy's claims across conflict scans
	// (conflictingPolicies), so a scan compiles only the policies whose
	// inputs changed. compileHook, when set, is called on every compile;
	// tests count compiles with it.
	conflictClaims map[types.NamespacedName]conflictEntry
	compileHook    func()

	// devices maps each interface name an applied intent uses to the
	// policies using it, so an interface event requeues them
	// (InterfaceChanged). It has its own lock so the interface watch never
	// waits on a reconcile.
	devicesMu sync.Mutex
	devices   map[string]map[types.NamespacedName]struct{}

	// heldBackoff is the next recheck delay of each policy that holds a
	// consumer for an interface that is not ready (retryHeld).
	heldBackoff map[types.NamespacedName]time.Duration
}

// compile compiles policy for node with this router's options.
func (r *ServiceRoutePolicyReconciler) compile(policy *networkv1alpha1.ServiceRoutePolicy,
	endpoint *networkv1alpha1.ServiceEndpoint, attachments []*cloudv1alpha1.VPCAttachment, node string,
	resolveSID serviceplan.SIDResolver, vpcIdentity string, edge serviceplan.EdgeInputs,
) ([]serviceroute.RouteIntent, error) {
	if r.compileHook != nil {
		r.compileHook()
	}
	return serviceplan.CompileWithOptions(policy, endpoint, attachments, node, resolveSID,
		serviceplan.CompileOptions{ConsumerVPCIdentity: vpcIdentity, SpreadPairing: r.SpreadPairing, Edge: edge})
}

const serviceRouteMapResyncInterval = 30 * time.Second

// retryHeld rechecks a policy sooner while the programmer holds one of its
// consumers for an interface that is not ready, backing off from
// heldInterfaceRetry to serviceRouteMapResyncInterval so a consumer whose
// interface never returns costs one reconcile per resync. It logs when a
// policy starts holding.
func (r *ServiceRoutePolicyReconciler) retryHeld(logger logr.Logger, key types.NamespacedName,
	intents []serviceroute.RouteIntent, result ctrl.Result,
) ctrl.Result {
	holder, ok := r.Programmer.(interface {
		Holding([]serviceroute.RouteIntent) bool
	})
	if !ok || !holder.Holding(intents) {
		delete(r.heldBackoff, key)
		return result
	}
	if r.heldBackoff == nil {
		r.heldBackoff = make(map[types.NamespacedName]time.Duration)
	}
	wait, held := r.heldBackoff[key]
	if !held {
		logger.Info("holding a service route until its interface is ready")
		wait = heldInterfaceRetry
	}
	r.heldBackoff[key] = min(2*wait, serviceRouteMapResyncInterval)
	if result.RequeueAfter == 0 || result.RequeueAfter > wait {
		// A held consumer's retry is not a periodic recheck, so it must not
		// keep the resyncPriority of the result it replaces.
		result.RequeueAfter = wait
		result.Priority = new(defaultPriority)
	}
	return result
}

// heldInterfaceRetry is the first recheck delay of a policy holding a consumer
// for an interface that has no attachment identity yet. An interface event
// installs one that only lacked the interface.
const heldInterfaceRetry = time.Second

// Startup sync retries back off from startupSyncInitialBackoff to
// startupSyncMaxBackoff. A map that is not pinned yet logs at V(1) until it
// has been missing for startupSyncMissingMapGrace, since the datapath loader
// may legitimately start after galactic-router.
const (
	startupSyncInitialBackoff  = time.Second
	startupSyncMaxBackoff      = time.Minute
	startupSyncMissingMapGrace = 5 * time.Minute
)

type serviceRouteStartupSyncError struct {
	err   error
	retry bool
}

type serviceRoutePolicyCleanupError struct{ err error }

func (e *serviceRoutePolicyCleanupError) Error() string { return e.err.Error() }
func (e *serviceRoutePolicyCleanupError) Unwrap() error { return e.err }

func isServiceRoutePolicyCleanupError(err error) bool {
	var cleanupErr *serviceRoutePolicyCleanupError
	return errors.As(err, &cleanupErr)
}

func (e *serviceRouteStartupSyncError) Error() string { return e.err.Error() }
func (e *serviceRouteStartupSyncError) Unwrap() error { return e.err }

func startupSyncError(err error, retry bool) error {
	if err == nil {
		return nil
	}
	return &serviceRouteStartupSyncError{err: err, retry: retry}
}

func startupSyncNeedsRetry(err error) bool {
	var syncErr *serviceRouteStartupSyncError
	return !errors.As(err, &syncErr) || syncErr.retry
}

// Reconcile resolves one policy and replaces the local routes previously
// programmed for that policy.
func (r *ServiceRoutePolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	start := time.Now()
	errorReason := ""
	result, err := r.reconcilePolicy(ctx, req, &errorReason)
	if err != nil && errorReason == "" {
		errorReason = serviceroute.ReconcileOther
	}
	r.Metrics.ObserveReconcile(errorReason, time.Since(start))
	return withDefaultPriority(result, err), err
}

// withDefaultPriority sets the default queue priority on result unless it is
// a periodic recheck at resyncPriority with no error. controller-runtime
// requeues an error, a RequeueAfter and a Requeue at result.Priority, and
// when that is nil at the priority the request was dequeued at, so without
// this a policy reached by a low-priority recheck or fan-out would retry a
// failure or a held consumer behind every other policy. An error ignores
// RequeueAfter and retries with backoff, so it always gets the default
// priority, even from a result that carries resyncPriority.
func withDefaultPriority(result ctrl.Result, err error) ctrl.Result {
	if err != nil || result.Priority == nil {
		result.Priority = new(defaultPriority)
	}
	return result
}

// reconcilePolicy is Reconcile without its metric. It sets *errorReason to
// the step that failed, when it knows which.
func (r *ServiceRoutePolicyReconciler) reconcilePolicy(
	ctx context.Context, req ctrl.Request, errorReason *string,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("policy", req.String(), "nodeName", r.NodeName)

	r.mu.Lock()
	defer r.mu.Unlock()

	policy := &networkv1alpha1.ServiceRoutePolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		if apierrors.IsNotFound(err) {
			err := r.removePolicyLocked(req.NamespacedName)
			if err != nil {
				*errorReason = serviceroute.ReconcileRemoveDeleted
				logger.Error(err, "remove eBPF policy for deleted ServiceRoutePolicy")
			}
			return ctrl.Result{}, err
		}
		*errorReason = serviceroute.ReconcileGetPolicy
		logger.Error(err, "get ServiceRoutePolicy")
		return ctrl.Result{}, err
	}
	inputDigest := ""
	programmed := false
	if policy.Spec.Frontend != nil {
		defer func() {
			if err := r.setNodeProgramming(ctx, policy, inputDigest, programmed); err != nil {
				logger.Error(err, "publish node programming acknowledgment")
			}
		}()
	}
	if policy.DeletionTimestamp != nil {
		return ctrl.Result{}, r.removePolicyLocked(req.NamespacedName)
	}
	endpoint := &networkv1alpha1.ServiceEndpoint{}
	if policy.Spec.Frontend != nil && !r.FrontendEnabled {
		joined := errors.Join(r.replacePolicyLocked(req.NamespacedName, nil),
			r.setAccepted(ctx, policy, metav1.ConditionFalse, "FeatureDisabled", "service frontend translation is disabled"))
		return ctrl.Result{}, joined
	}
	endpointKey := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.ServiceRef.Name}
	if err := r.Get(ctx, endpointKey, endpoint); err != nil {
		if apierrors.IsNotFound(err) {
			joined := errors.Join(
				r.replacePolicyLocked(req.NamespacedName, nil),
				r.setAccepted(ctx, policy, metav1.ConditionFalse, "EndpointNotFound", "referenced ServiceEndpoint does not exist"),
			)
			if joined != nil {
				*errorReason = serviceroute.ReconcileRevokeMissingEndpoint
				logger.Error(joined, "revoke eBPF policy for missing ServiceEndpoint")
			}
			return ctrl.Result{}, joined
		}
		*errorReason = serviceroute.ReconcileGetEndpoint
		logger.Error(err, "get ServiceEndpoint", "serviceEndpoint", policy.Spec.ServiceRef.Name)
		return ctrl.Result{}, fmt.Errorf("get ServiceEndpoint %s/%s: %w", policy.Namespace, policy.Spec.ServiceRef.Name, err)
	}
	if endpoint.DeletionTimestamp != nil {
		return ctrl.Result{}, errors.Join(r.removePolicyLocked(req.NamespacedName), r.setAccepted(ctx, policy,
			metav1.ConditionFalse, "EndpointDeleting", "service endpoint is deleting"))
	}
	endpoint, err := r.withProducerReports(ctx, endpoint)
	if err != nil {
		*errorReason = serviceroute.ReconcileProducerReports
		logger.Error(err, "read producer reports", "serviceEndpoint", endpoint.Name)
		return ctrl.Result{}, err
	}
	vpcIdentity, err := r.consumerVPCIdentity(ctx, policy)
	if err != nil {
		joined := errors.Join(r.replacePolicyLocked(req.NamespacedName, nil),
			r.setAccepted(ctx, policy, metav1.ConditionFalse, "InvalidConsumerVPC", err.Error()))
		return ctrl.Result{}, joined
	}
	if err := r.validateAuthorization(policy); err != nil {
		return resyncResult(serviceRouteMapResyncInterval),
			errors.Join(r.removePolicyLocked(req.NamespacedName), r.setAccepted(ctx, policy, metav1.ConditionFalse,
				"InvalidAuthorization", err.Error()))
	}
	attachments := &cloudv1alpha1.VPCAttachmentList{}
	if err := r.List(ctx, attachments); err != nil {
		*errorReason = serviceroute.ReconcileListAttachments
		logger.Error(err, "list VPCAttachments")
		return ctrl.Result{}, fmt.Errorf("list VPCAttachments: %w", err)
	}
	all := make([]*cloudv1alpha1.VPCAttachment, 0, len(attachments.Items))
	for i := range attachments.Items {
		all = append(all, &attachments.Items[i])
	}
	conflicts, edge, conflictErr := r.conflictingPolicies(ctx, all)
	if conflictErr != nil {
		*errorReason = serviceroute.ReconcileConflictLookup
		return ctrl.Result{}, errors.Join(conflictErr, r.removePolicyLocked(req.NamespacedName))
	}
	r.noteConflicts(req.NamespacedName, conflicts)
	if policy.Spec.Frontend != nil {
		inputDigest = serviceProgrammingDigest(policy, endpoint, all, vpcIdentity, r.NodeName, edge)
	}
	if conflicts[req.NamespacedName] {
		var errs []error
		for key := range conflicts {
			errs = append(errs, r.removePolicyLocked(key))
		}
		errs = append(errs, r.setAccepted(ctx, policy, metav1.ConditionFalse, "ConflictingPolicies",
			"multiple policies claim a translated consumer tuple"))
		return resyncResult(serviceRouteMapResyncInterval), errors.Join(errs...)
	}
	intents, err := r.compile(policy, endpoint, all, r.NodeName, r.sidResolver(ctx), vpcIdentity, edge)
	if err != nil {
		var dependencyErr *serviceplan.DependencyNotReadyError
		if errors.As(err, &dependencyErr) {
			// Accepted describes the shared policy contract. SID readiness is a
			// node-local dependency, so publishing Invalid here would race with
			// uninvolved nodes that correctly compile no local intents. Revoke
			// this node's stale state and return the error for controller-runtime
			// to retry while leaving the policy accepted cluster-wide.
			joined := errors.Join(
				err,
				r.removePolicyLocked(req.NamespacedName),
				r.setAccepted(ctx, policy, metav1.ConditionTrue, "Accepted", "policy is valid"),
			)
			*errorReason = serviceroute.ReconcileDependencyNotReady
			logger.Error(joined, "resolve service routing dependency", "serviceEndpoint", endpoint.Name)
			return ctrl.Result{}, joined
		}
		joined := errors.Join(
			err,
			r.removePolicyLocked(req.NamespacedName),
			r.setAccepted(ctx, policy, metav1.ConditionFalse, "Invalid", err.Error()),
		)
		*errorReason = serviceroute.ReconcileCompile
		logger.Error(joined, "compile service eBPF policy", "serviceEndpoint", endpoint.Name)
		return ctrl.Result{}, joined
	}
	if len(intents) != 0 {
		// The datapath loader may replace an incompatible pinned map while this
		// controller process stays alive. Initialize detects the map identity
		// change and reconstructs all desired state before an unchanged intent
		// is otherwise skipped by replacePolicy.
		if err := r.Programmer.Initialize(); err != nil {
			*errorReason = serviceroute.ReconcileRefreshMaps
			logger.Error(err, "refresh service route maps", "serviceEndpoint", endpoint.Name)
			return ctrl.Result{}, fmt.Errorf("refresh service route maps: %w", err)
		}
	}
	logger.Info("compiled service eBPF policy", "serviceEndpoint", endpoint.Name, "attachments", len(intents))
	logUnresolvedNextHops(logger, endpoint.Name, intents)
	if err := r.replacePolicyLocked(req.NamespacedName, intents); err != nil {
		*errorReason = serviceroute.ReconcileProgram
		logger.Error(err, "program service eBPF policy", "serviceEndpoint", endpoint.Name)
		return ctrl.Result{}, err
	}
	programmed = len(intents) != 0 && inputDigest != ""
	if err := r.setAccepted(ctx, policy, metav1.ConditionTrue, "Accepted", "policy is valid"); err != nil {
		*errorReason = serviceroute.ReconcileAcceptStatus
		logger.Error(err, "update ServiceRoutePolicy acceptance status")
		return ctrl.Result{}, err
	}
	result := serviceRouteRequeue(policy, endpoint, intents, time.Now())
	return r.retryHeld(logger, req.NamespacedName, intents, result), nil
}

// serviceRouteRequeue returns when a programmed policy is next checked: at the
// map resync interval while it has intents or a frontend, and no later than
// the next expiry of one of endpoint's producer reports, which can move
// consumers to another node's producer without any event, including onto a
// node with no intents yet. The recheck runs at resyncPriority.
func serviceRouteRequeue(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	intents []serviceroute.RouteIntent, now time.Time,
) ctrl.Result {
	requeue := ctrl.Result{}
	if len(intents) != 0 || policy.Spec.Frontend != nil {
		requeue.RequeueAfter = serviceRouteMapResyncInterval
	}
	if left, ok := serviceplan.NextProducerReportExpiry(endpoint, now); ok &&
		(requeue.RequeueAfter == 0 || left < requeue.RequeueAfter) {
		requeue.RequeueAfter = left
	}
	if requeue.RequeueAfter == 0 {
		return requeue
	}
	return resyncResult(requeue.RequeueAfter)
}

func (r *ServiceRoutePolicyReconciler) setAccepted(
	ctx context.Context,
	policy *networkv1alpha1.ServiceRoutePolicy,
	status metav1.ConditionStatus,
	reason, message string,
) error {
	desired := metav1.Condition{
		Type:               networkv1alpha1.ConditionTypeServiceRouteAccepted,
		Status:             status,
		ObservedGeneration: policy.Generation,
		Reason:             reason,
		Message:            message,
	}
	apply := func(obj *networkv1alpha1.ServiceRoutePolicy) bool {
		before := obj.Status.DeepCopy()
		obj.Status.ObservedGeneration = policy.Generation
		meta.SetStatusCondition(&obj.Status.Conditions, desired)
		return !reflect.DeepEqual(before, &obj.Status)
	}
	if !apply(policy.DeepCopy()) {
		return nil
	}
	// Every node that runs the router accepts the same shared policy, so a
	// write from a stale copy loses to another node's. Read the policy again
	// on a conflict, and write nothing once another node has already recorded
	// the same result.
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
	err := clientretry.RetryOnConflict(clientretry.DefaultBackoff, func() error {
		current := &networkv1alpha1.ServiceRoutePolicy{}
		if err := r.Get(ctx, key, current); err != nil {
			return client.IgnoreNotFound(err)
		}
		if current.UID != policy.UID || current.Generation != policy.Generation {
			// The change requeues the policy, which then records its own
			// result; this stale result must not overwrite it.
			return nil
		}
		if !apply(current) {
			current.DeepCopyInto(policy)
			return nil
		}
		if err := r.Status().Update(ctx, current); err != nil {
			return err
		}
		current.DeepCopyInto(policy)
		return nil
	})
	if err != nil {
		return fmt.Errorf("update ServiceRoutePolicy status: %w", err)
	}
	return nil
}

// SetupWithManager watches policies, endpoints, and attachments. Events from
// either backing API requeue matching policies so status.node moves and service
// endpoint changes converge without child resources.
func (r *ServiceRoutePolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return nil
		}
		return r.runStartupSync(ctx)
	})); err != nil {
		return fmt.Errorf("add initial service route policy map sync: %w", err)
	}
	r.requeue = make(chan event.GenericEvent, 1024)
	watch := ctrl.NewControllerManagedBy(mgr).
		For(&networkv1alpha1.ServiceRoutePolicy{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A policy another policy's reconcile moved into or out of conflict.
		WatchesRawSource(source.Channel(r.requeue, &handler.EnqueueRequestForObject{})).
		// A policy's spec change requeues every policy at resyncPriority; the
		// For watch above requeues the changed policy itself ahead of them.
		Watches(&networkv1alpha1.ServiceRoutePolicy{}, fanOutAtResyncPriority(r.policyEventPolicies),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A renewal of producer entries that are still current changes no
		// route; expiry is handled by requeueing.
		Watches(&networkv1alpha1.ServiceEndpoint{}, handler.EnqueueRequestsFromMapFunc(r.endpointPolicies),
			builder.WithPredicates(predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
				return !producerReportsOnlyRenewed(e.ObjectOld, e.ObjectNew, time.Now())
			}})).
		Watches(&networkv1alpha1.ServiceEndpointProducerReport{}, handler.EnqueueRequestsFromMapFunc(r.endpointPolicies),
			builder.WithPredicates(predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
				return !producerReportsOnlyRenewed(e.ObjectOld, e.ObjectNew, time.Now())
			}})).
		// An attachment or VPC event requeues only the policies it can change
		// (serviceroute_requeue.go).
		Watches(&cloudv1alpha1.VPCAttachment{}, r.attachmentEventPolicies()).
		Watches(&cloudv1alpha1.VPC{}, handler.EnqueueRequestsFromMapFunc(r.vpcPolicies)).
		// Only the spec of a BGPRouter or BGPVRFInstance feeds an attachment's
		// SID. Their status, and the router's config-hash annotation, change
		// on nearly every BGPRouter reconcile, and each change would requeue
		// every policy on every node.
		Watches(&networkv1alpha1.BGPRouter{}, fanOutAtResyncPriority(r.routingDependencyPolicies),
			builder.WithPredicates(routingDependencyChanged)).
		Watches(&networkv1alpha1.BGPVRFInstance{}, fanOutAtResyncPriority(r.routingDependencyPolicies),
			builder.WithPredicates(routingDependencyChanged))
	for _, obj := range []client.Object{&edgeapi.EdgeService{}, &edgeapi.EdgeAttachment{}} {
		kind, err := mgr.GetClient().GroupVersionKindFor(obj)
		if err != nil {
			return err
		}
		_, err = mgr.GetRESTMapper().RESTMapping(kind.GroupKind(), kind.Version)
		if meta.IsNoMatchError(err) {
			continue
		}
		if err != nil {
			return err
		}
		watch = watch.Watches(obj, handler.EnqueueRequestsFromMapFunc(r.edgeServicePolicies))
	}
	return watch.Complete(r)
}

func (r *ServiceRoutePolicyReconciler) runStartupSync(ctx context.Context) error {
	const msg = "initial service route policy map adoption and sweep"
	logger := log.FromContext(ctx)
	backoff := startupSyncInitialBackoff
	var missingSince time.Time
	for {
		err := r.syncAllPolicies(ctx)
		if err == nil {
			return nil
		}
		if !startupSyncNeedsRetry(err) {
			// The complete snapshot was finalized and policy forwarding was
			// enabled. Per-policy errors are retried by their ordinary
			// reconciles; globally gating the datapath again would disrupt all
			// successfully established services.
			logger.Error(err, msg)
			return nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			now := r.now()
			if missingSince.IsZero() {
				missingSince = now
			}
			if missing := now.Sub(missingSince); missing < startupSyncMissingMapGrace {
				logger.V(1).Info(msg+": service route maps not pinned yet", "error", err.Error(), "retryIn", backoff)
			} else {
				logger.Error(err, msg, "missingFor", missing.Round(time.Second), "retryIn", backoff)
			}
		} else {
			missingSince = time.Time{}
			logger.Error(err, msg, "retryIn", backoff)
		}
		if !r.waitStartupRetry(ctx, backoff) {
			return nil
		}
		backoff = min(backoff*2, startupSyncMaxBackoff)
	}
}

func (r *ServiceRoutePolicyReconciler) waitStartupRetry(ctx context.Context, d time.Duration) bool {
	if r.startupRetryWait != nil {
		return r.startupRetryWait(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// syncAllPolicies adopts a complete cache-synchronized desired set before
// sweeping stale policy entries. The reconciler mutex spans compilation,
// programming, and the sweep so an ordinary reconcile cannot reintroduce an
// object from a snapshot older than the one being finalized.
func (r *ServiceRoutePolicyReconciler) syncAllPolicies(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	policies := &networkv1alpha1.ServiceRoutePolicyList{}
	if err := r.List(ctx, policies); err != nil {
		return startupSyncError(fmt.Errorf("list ServiceRoutePolicies for startup sync: %w", err), true)
	}
	attachments := &cloudv1alpha1.VPCAttachmentList{}
	if err := r.List(ctx, attachments); err != nil {
		return startupSyncError(fmt.Errorf("list VPCAttachments for startup sync: %w", err), true)
	}
	allAttachments := make([]*cloudv1alpha1.VPCAttachment, 0, len(attachments.Items))
	for index := range attachments.Items {
		allAttachments = append(allAttachments, &attachments.Items[index])
	}

	conflicts, edge, err := r.conflictingPolicies(ctx, allAttachments)
	if err != nil {
		return startupSyncError(err, true)
	}
	type compiledPolicy struct {
		key     types.NamespacedName
		intents []serviceroute.RouteIntent
	}
	compiled := make([]compiledPolicy, 0, len(policies.Items))
	currentPolicies := make(map[types.NamespacedName]struct{}, len(policies.Items))
	for index := range policies.Items {
		policy := &policies.Items[index]
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
		currentPolicies[key] = struct{}{}
		if policy.Spec.Frontend != nil {
			if err := r.setNodeProgramming(ctx, policy, "", false); err != nil {
				return startupSyncError(err, true)
			}
		}

		if (policy.Spec.Frontend != nil && !r.FrontendEnabled) || r.validateAuthorization(policy) != nil || conflicts[key] {
			compiled = append(compiled, compiledPolicy{key: key})
			continue
		}
		endpoint := &networkv1alpha1.ServiceEndpoint{}
		endpointKey := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.ServiceRef.Name}
		if err := r.Get(ctx, endpointKey, endpoint); err != nil {
			if apierrors.IsNotFound(err) {
				compiled = append(compiled, compiledPolicy{key: key})
				continue
			}
			return startupSyncError(fmt.Errorf("get ServiceEndpoint %s for startup sync: %w", endpointKey, err), true)
		}
		if endpoint, err = r.withProducerReports(ctx, endpoint); err != nil {
			return startupSyncError(err, true)
		}
		vpcIdentity, err := r.consumerVPCIdentity(ctx, policy)
		if err != nil {
			compiled = append(compiled, compiledPolicy{key: key})
			continue
		}
		intents, err := r.compile(
			policy, endpoint, allAttachments, r.NodeName, r.sidResolver(ctx), vpcIdentity, edge)
		if err != nil {
			// Invalid policies and node-local dependencies that are not ready
			// both fail closed in the startup snapshot. Ordinary reconciliation
			// publishes their precise status and retries dependency failures.
			compiled = append(compiled, compiledPolicy{key: key})
			continue
		}
		compiled = append(compiled, compiledPolicy{key: key, intents: intents})
	}
	sort.Slice(compiled, func(i, j int) bool { return compiled[i].key.String() < compiled[j].key.String() })

	if err := r.Programmer.Initialize(); err != nil {
		return startupSyncError(fmt.Errorf("initialize service route maps for startup sync: %w", err), true)
	}
	var removed []types.NamespacedName
	for key := range r.Applied {
		if _, exists := currentPolicies[key]; !exists {
			removed = append(removed, key)
		}
	}
	sort.Slice(removed, func(i, j int) bool { return removed[i].String() < removed[j].String() })
	var syncErrs []error
	cleanupFailed := false
	for _, key := range removed {
		if err := r.removePolicyLocked(key); err != nil {
			cleanupFailed = cleanupFailed || isServiceRoutePolicyCleanupError(err)
			syncErrs = append(syncErrs,
				fmt.Errorf("remove obsolete service route policy %s during startup sync: %w", key, err))
		}
	}
	for _, policy := range compiled {
		if err := r.replacePolicyLocked(policy.key, policy.intents); err != nil {
			cleanupFailed = cleanupFailed || isServiceRoutePolicyCleanupError(err)
			syncErrs = append(syncErrs,
				fmt.Errorf("apply service route policy %s during startup sync: %w", policy.key, err))
			// A permanently broken policy must not keep its previous desired
			// references alive and thereby exempt them from the stale sweep.
			// Remove any intents established before the failure and continue
			// adopting independent policies.
			if removeErr := r.removePolicyLocked(policy.key); removeErr != nil {
				cleanupFailed = true
				syncErrs = append(syncErrs,
					fmt.Errorf("fail closed service route policy %s during startup sync: %w", policy.key, removeErr))
			}
		}
	}
	if cleanupFailed {
		// Finalize enables service policy after sweeping against the
		// programmer's retained desired references. A failed rollback or
		// removal can leave an authorization reference in that snapshot, so
		// keep the global gate closed and retry cleanup instead.
		return startupSyncError(errors.Join(syncErrs...), true)
	}
	finalized := true
	if err := r.Programmer.Finalize(); err != nil {
		finalized = false
		syncErrs = append(syncErrs, fmt.Errorf("sweep stale service route policy maps: %w", err))
	}
	return startupSyncError(errors.Join(syncErrs...), !finalized)
}

func (r *ServiceRoutePolicyReconciler) consumerVPCIdentity(
	ctx context.Context, policy *networkv1alpha1.ServiceRoutePolicy,
) (string, error) {
	return resolveConsumerVPCIdentity(policy, func(key types.NamespacedName) (*cloudv1alpha1.VPC, error) {
		vpc := &cloudv1alpha1.VPC{}
		return vpc, r.Get(ctx, key, vpc)
	})
}

// resolveConsumerVPCIdentity returns the allocated identity of the VPC policy
// pins, reading it through lookup. Every caller gets the same validation
// whether lookup reads one object or an indexed list.
func resolveConsumerVPCIdentity(policy *networkv1alpha1.ServiceRoutePolicy,
	lookup func(types.NamespacedName) (*cloudv1alpha1.VPC, error),
) (string, error) {
	if policy.Spec.ConsumerVPCRef == nil {
		if policy.Spec.Frontend != nil {
			return "", errors.New("frontend translation requires consumerVPCRef")
		}
		return "", nil
	}
	if policy.Spec.ConsumerVPCRef.Name == "" || policy.Spec.ConsumerVPCRef.UID == "" {
		return "", errors.New("consumerVPCRef requires name and UID")
	}
	ref := policy.Spec.ConsumerVPCRef
	key := types.NamespacedName{Namespace: policy.Namespace, Name: ref.Name}
	vpc, err := lookup(key)
	if err != nil {
		return "", fmt.Errorf("resolve consumer VPC %s: %w", key, err)
	}
	if vpc.DeletionTimestamp != nil {
		return "", errors.New("consumer VPC is deleting")
	}
	if string(vpc.UID) != ref.UID {
		return "", fmt.Errorf("consumer VPC %s UID is %q, policy pins %q", key, vpc.UID, ref.UID)
	}
	if vpc.Status.VPC == "" {
		return "", fmt.Errorf("consumer VPC %s has no allocated status identity", key)
	}
	return vpc.Status.VPC, nil
}

// producerReportsOnlyRenewed reports whether newObj, a ServiceEndpoint or a
// ServiceEndpointProducerReport, differs from oldObj only in the renewTime of
// producer entries that are current at now in both.
func producerReportsOnlyRenewed(oldObj, newObj client.Object, now time.Time) bool {
	entries := func(obj client.Object) (client.Object, []networkv1alpha1.ServiceEndpointProducerStatus, bool) {
		switch o := obj.(type) {
		case *networkv1alpha1.ServiceEndpoint:
			o = o.DeepCopy()
			return o, o.Status.Producers, true
		case *networkv1alpha1.ServiceEndpointProducerReport:
			o = o.DeepCopy()
			return o, o.Spec.Producers, true
		}
		return nil, nil, false
	}
	oldCopy, oldEntries, ok := entries(oldObj)
	if !ok {
		return false
	}
	newCopy, newEntries, ok := entries(newObj)
	if !ok || len(oldEntries) != len(newEntries) {
		return false
	}
	for _, list := range [][]networkv1alpha1.ServiceEndpointProducerStatus{oldEntries, newEntries} {
		for i := range list {
			if !serviceplan.ProducerReportCurrent(list[i], now) {
				return false
			}
			list[i].RenewTime = nil
		}
	}
	for _, obj := range []client.Object{oldCopy, newCopy} {
		obj.SetResourceVersion("")
		obj.SetManagedFields(nil)
	}
	return equality.Semantic.DeepEqual(oldCopy, newCopy)
}

// withProducerReports returns endpoint with the producer entries of its
// ServiceEndpointProducerReports, as serviceplan.WithProducerReports
// describes.
func (r *ServiceRoutePolicyReconciler) withProducerReports(ctx context.Context,
	endpoint *networkv1alpha1.ServiceEndpoint,
) (*networkv1alpha1.ServiceEndpoint, error) {
	if endpoint.Spec.Distribution != networkv1alpha1.ServiceEndpointDistributionSpread {
		return endpoint, nil
	}
	reports := &networkv1alpha1.ServiceEndpointProducerReportList{}
	if err := r.List(ctx, reports, client.InNamespace(endpoint.Namespace)); err != nil {
		return endpoint, fmt.Errorf("list ServiceEndpointProducerReports in %s: %w", endpoint.Namespace, err)
	}
	return serviceplan.WithProducerReports(endpoint, reports.Items), nil
}

// routingDependencyChanged passes the BGPRouter and BGPVRFInstance events that
// can change an attachment's SID: creation, deletion, and a spec change.
var routingDependencyChanged = predicate.GenerationChangedPredicate{}

func (r *ServiceRoutePolicyReconciler) routingDependencyPolicies(ctx context.Context, _ client.Object) []ctrl.Request {
	return r.allPolicies(ctx)
}

func (r *ServiceRoutePolicyReconciler) edgeServicePolicies(ctx context.Context, obj client.Object) []ctrl.Request {
	ref := edgeapi.EdgeServiceReference{Namespace: obj.GetNamespace(), Name: obj.GetName(), UID: string(obj.GetUID())}
	if att, ok := obj.(*edgeapi.EdgeAttachment); ok {
		ref = att.Spec.ServiceRef
	}
	var policies networkv1alpha1.ServiceRoutePolicyList
	if err := r.List(ctx, &policies, client.InNamespace(ref.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "list policies for edge event")
		return nil
	}
	var result []ctrl.Request
	for index := range policies.Items {
		policy := &policies.Items[index]
		for _, pin := range policy.Spec.EdgeServiceRefs {
			if edgeapi.EdgeServiceReference(pin) == ref {
				result = append(result, policyRequest(policy))
				break
			}
		}
	}
	return result
}

// sidResolver derives an attachment's End.DT46 SID from the same BGPRouter and
// BGPVRFInstance identities the CNI publish path used. It deliberately does not
// resolve by address containment: a guest-managed attachment may advertise no
// prefix, and tenant address spaces may overlap.
func (r *ServiceRoutePolicyReconciler) sidResolver(ctx context.Context) serviceplan.SIDResolver {
	cache := make(map[string]net.IP)
	return func(attachment *cloudv1alpha1.VPCAttachment) (net.IP, error) {
		identity := attachment.Status.VPC + "|" + attachment.Status.Node
		if sid, ok := cache[identity]; ok {
			return append(net.IP(nil), sid...), nil
		}
		namespace := r.BGPNamespace
		if namespace == "" {
			namespace = config.DefaultNamespace
		}
		vrf := &networkv1alpha1.BGPVRFInstance{}
		vrfKey := types.NamespacedName{
			Namespace: namespace,
			Name:      crdnames.BGPVRFInstanceName(attachment.Status.VPC, attachment.Status.Node),
		}
		if err := r.Get(ctx, vrfKey, vrf); err != nil {
			return nil, fmt.Errorf("get BGPVRFInstance %s: %w", vrfKey, err)
		}
		if vrf.Spec.RouterRef == nil || vrf.Spec.RouterRef.Name == "" {
			return nil, fmt.Errorf("BGPVRFInstance %s does not have an explicit routerRef", vrfKey)
		}
		routerKey := types.NamespacedName{Namespace: namespace, Name: vrf.Spec.RouterRef.Name}
		router := &networkv1alpha1.BGPRouter{}
		if err := r.Get(ctx, routerKey, router); err != nil {
			return nil, fmt.Errorf("get BGPRouter %s: %w", routerKey, err)
		}
		if !networkv1alpha1.IsLegacyOwned(router) {
			return nil, fmt.Errorf("BGPRouter %s names routerClassName %q and is not a Galactic router",
				routerKey, *router.Spec.RouterClassName)
		}
		if router.Spec.TargetRef.Name != attachment.Status.Node {
			return nil, fmt.Errorf("BGPRouter %s targets node %q, not attachment node %q",
				routerKey, router.Spec.TargetRef.Name, attachment.Status.Node)
		}
		sid, err := srv6.ComputeSID(router.Spec.SRv6Locator, router.Spec.NodeID, vrf.Spec.VRFID,
			networkv1alpha1.SRv6FunctionEndDT46)
		if err != nil {
			return nil, fmt.Errorf("compute attachment SID from BGPRouter %s and BGPVRFInstance %s: %w",
				routerKey, vrfKey, err)
		}
		resolved := net.IP(sid.AsSlice())
		cache[identity] = append(net.IP(nil), resolved...)
		return resolved, nil
	}
}

func (r *ServiceRoutePolicyReconciler) allPolicies(ctx context.Context) []ctrl.Request {
	list := &networkv1alpha1.ServiceRoutePolicyList{}
	if err := r.List(ctx, list); err != nil {
		return nil
	}
	requests := make([]ctrl.Request, 0, len(list.Items))
	for _, policy := range list.Items {
		requests = append(requests, ctrl.Request{NamespacedName: types.NamespacedName{
			Namespace: policy.Namespace,
			Name:      policy.Name,
		}})
	}
	return requests
}

func (r *ServiceRoutePolicyReconciler) replacePolicy(
	key types.NamespacedName,
	intents []serviceroute.RouteIntent,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.replacePolicyLocked(key, intents)
}

func (r *ServiceRoutePolicyReconciler) replacePolicyLocked(
	key types.NamespacedName,
	intents []serviceroute.RouteIntent,
) error {
	defer r.updateProgrammedGauge()
	defer r.indexPolicyDevices(key)
	if r.Applied == nil {
		r.Applied = make(map[types.NamespacedName]map[serviceroute.IntentSlot]serviceroute.RouteIntent)
	}
	current := r.Applied[key]
	if current == nil {
		current = make(map[serviceroute.IntentSlot]serviceroute.RouteIntent)
		r.Applied[key] = current
	}
	desired := make(map[serviceroute.IntentSlot]serviceroute.RouteIntent, len(intents))
	for _, intent := range intents {
		desired[intent.Slot()] = intent
	}

	// A LocalSet intent whose producers or their health changed is replaced
	// in place: the new one goes in before the old one comes out, so the
	// consumer's route never disappears and the flows of producers that stay
	// keep going.
	for slot, existing := range current {
		next, ok := desired[slot]
		if !ok || existing.Kind != serviceroute.RouteIntentLocalSet || next.Kind != serviceroute.RouteIntentLocalSet ||
			reflect.DeepEqual(existing, next) {
			continue
		}
		if err := r.Programmer.Apply(next); err != nil {
			// The two cannot coexist, for example because the route's
			// authorization changed too. Fall back to the replacement below.
			r.Metrics.ObserveOperation("apply", err)
			if cleanupErr := r.Programmer.Cleanup(next); cleanupErr != nil {
				return errors.Join(err, &serviceRoutePolicyCleanupError{err: cleanupErr})
			}
			continue
		}
		r.Metrics.ObserveOperation("apply", nil)
		if err := r.Programmer.Remove(existing); err != nil {
			r.Metrics.ObserveOperation("remove", err)
			// Take the new intent back out so the programmer again holds only
			// what Applied records.
			return errors.Join(&serviceRoutePolicyCleanupError{err: err}, r.Programmer.Remove(next))
		}
		r.Metrics.ObserveOperation("remove", nil)
		current[slot] = next
	}

	// Revoke obsolete or changed intents first. Each successful operation is
	// reflected in Applied immediately, so a later failure leaves an accurate,
	// retryable snapshot rather than leaking untracked kernel state.
	for slot, existing := range current {
		next, ok := desired[slot]
		if ok && reflect.DeepEqual(existing, next) {
			continue
		}
		if err := r.Programmer.Remove(existing); err != nil {
			r.Metrics.ObserveOperation("remove", err)
			return &serviceRoutePolicyCleanupError{err: err}
		}
		r.Metrics.ObserveOperation("remove", nil)
		delete(current, slot)
	}
	// One consumer that cannot be programmed must not hold back the others,
	// so every intent is tried and the failures are returned together.
	var applyErrs []error
	for slot, intent := range desired {
		if existing, ok := current[slot]; ok && reflect.DeepEqual(existing, intent) {
			continue
		}
		if err := r.Programmer.Apply(intent); err != nil {
			r.Metrics.ObserveOperation("apply", err)
			if cleanupErr := r.Programmer.Cleanup(intent); cleanupErr != nil {
				return errors.Join(append(applyErrs, err, &serviceRoutePolicyCleanupError{err: cleanupErr})...)
			}
			applyErrs = append(applyErrs, err)
			continue
		}
		r.Metrics.ObserveOperation("apply", nil)
		current[slot] = intent
	}
	if len(current) == 0 {
		delete(r.Applied, key)
	}
	return errors.Join(applyErrs...)
}

func (r *ServiceRoutePolicyReconciler) removePolicy(key types.NamespacedName) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removePolicyLocked(key)
}

func (r *ServiceRoutePolicyReconciler) removePolicyLocked(key types.NamespacedName) error {
	defer r.updateProgrammedGauge()
	defer r.indexPolicyDevices(key)
	delete(r.heldBackoff, key)
	current := r.Applied[key]
	for attachment, intent := range current {
		if err := r.Programmer.Remove(intent); err != nil {
			r.Metrics.ObserveOperation("remove", err)
			return &serviceRoutePolicyCleanupError{err: err}
		}
		r.Metrics.ObserveOperation("remove", nil)
		delete(current, attachment)
	}
	delete(r.Applied, key)
	return nil
}

// logUnresolvedNextHops names each path that will forward to the destination
// address for lack of a consumer next hop; the unresolved-next-hops gauge
// counts them.
func logUnresolvedNextHops(logger logr.Logger, endpoint string, intents []serviceroute.RouteIntent) {
	for _, intent := range intents {
		if intent.UnresolvedNextHop() {
			logger.Info("service path has no consumer next hop and forwards to the destination address",
				"serviceEndpoint", endpoint, "attachment", intent.Attachment.String(), "service", intent.Service.String())
		}
	}
}

func (r *ServiceRoutePolicyReconciler) updateProgrammedGauge() {
	count, unresolved := 0, 0
	for _, intents := range r.Applied {
		count += len(intents)
		for _, intent := range intents {
			if intent.UnresolvedNextHop() {
				unresolved++
			}
		}
	}
	r.Metrics.SetProgrammedRoutes(count)
	r.Metrics.SetUnresolvedNextHops(unresolved)
	held := 0
	if counter, ok := r.Programmer.(interface{ HeldEdgeGrants() int }); ok {
		held = counter.HeldEdgeGrants()
	}
	r.Metrics.SetHeldEdgeGrants(held)
}
