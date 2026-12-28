// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	ctrlreconcile "sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/model"
	"go.datum.net/galactic/internal/plumbing/nptv6"
	"go.datum.net/galactic/internal/reconcile"
	galacticruntime "go.datum.net/galactic/internal/runtime"
)

// annotationConfigHash is the annotation key used to persist the last-applied
// config hash across pod restarts, enabling no-op detection on reconcile.
const annotationConfigHash = "galactic.datum.net/config-hash"

// peerStatusRequeue is how often the router reconciler re-checks GoBGP session
// state. BGP state transitions are not Kubernetes events, so a periodic requeue
// is what keeps BGPPeer status current.
const peerStatusRequeue = 30 * time.Second

const advertisementLeaseRequeue = 5 * time.Second

// reasonAccepted is the shared condition Reason used across this
// reconciler's Accepted-condition updates below.
const reasonAccepted = "Accepted"

// ReasonGateClosed is the Advertised reason of a Galactic Edge route's
// advertisement this node leaves out because its forwarding gate is closed.
const ReasonGateClosed = "GateClosed"

// BGPRouterReconciler reconciles BGPRouter resources.
type BGPRouterReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	APIReader      client.Reader
	Reconciler     *reconcile.Reconciler
	RuntimeManager galacticruntime.RuntimeManager
	Hasher         func(model.DesiredRouter) (string, error)
	NodeName       string
	// Wake, when set, reconciles the BGPRouter each event names: what the
	// desired router is built from changed outside the API, such as a
	// forwarding gate opening or closing.
	Wake <-chan event.GenericEvent

	// vrfRetryAt holds, by router, when a VRF the runtime last reported not
	// in the router's network namespace is next retried.
	vrfRetryMu sync.Mutex
	vrfRetryAt map[types.NamespacedName]time.Time
}

// vrfNotInNetnsRetryInterval is how often a router whose only unwired VRFs
// are not in its network namespace re-applies to look for them. Such a VRF
// is usually served by the ingress sidecar and never appears, so retrying it
// on every reconcile would re-apply the whole router, and rewrite its status,
// on every event that reaches it.
const vrfNotInNetnsRetryInterval = 30 * time.Second

// Reconcile reconciles a single BGPRouter.
func (r *BGPRouterReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	router := &bgpv1alpha1.BGPRouter{}
	if err := r.Get(ctx, req.NamespacedName, router); err != nil {
		if errors.IsNotFound(err) {
			// Router deleted: stop its runtime.
			if stopErr := r.RuntimeManager.Stop(ctx, req.NamespacedName); stopErr != nil {
				return ctrl.Result{}, stopErr
			}
			forgetRouterMetrics(req.NamespacedName)
			r.forgetVRFRetry(req.NamespacedName)
			return ctrl.Result{}, r.releaseStoppedRouterAdvertisements(ctx, req.NamespacedName)
		}
		return ctrl.Result{}, fmt.Errorf("get BGPRouter %s: %w", req.NamespacedName, err)
	}

	// A router naming a routerClassName belongs to that class's controller
	// (the fabric underlay). galactic-router never starts a runtime for it,
	// writes its status, or acts on its deletion.
	if !bgpv1alpha1.IsLegacyOwned(router) {
		return ctrl.Result{}, nil
	}

	// Handle deletion.
	if !router.DeletionTimestamp.IsZero() {
		if router.Spec.TargetRef.Name != r.NodeName {
			return ctrl.Result{}, nil
		}
		if stopErr := r.RuntimeManager.Stop(ctx, req.NamespacedName); stopErr != nil {
			return ctrl.Result{}, stopErr
		}
		forgetRouterMetrics(req.NamespacedName)
		r.forgetVRFRetry(req.NamespacedName)
		if err := r.releaseStoppedRouterAdvertisements(ctx, req.NamespacedName); err != nil {
			return ctrl.Result{}, err
		}
		routerCopy := router.DeepCopy()
		setRouterPhase(routerCopy, bgpv1alpha1.BGPRouterPhaseFailed)
		setRouterCondition(routerCopy, metav1.Condition{
			Type:    ConditionReady,
			Status:  metav1.ConditionFalse,
			Reason:  "Terminating",
			Message: "BGPRouter is being deleted",
		})
		if updateErr := r.Status().Update(ctx, routerCopy); updateErr != nil {
			logger.Error(updateErr, "update status for terminating router")
		}
		return ctrl.Result{}, nil
	}

	fenced, err := r.prepareCoordinatedAdvertisements(ctx, router)
	if err != nil {
		// Harmless for a router this node does not run: its status is empty,
		// and only peers already exported here are touched.
		r.recordRuntimePeers(ctx, req.NamespacedName)
		return ctrl.Result{}, err
	}

	// Build desired state.
	desired, err := r.Reconciler.BuildDesiredRouterExcluding(ctx, router, fenced)
	if err != nil {
		routerCopy := router.DeepCopy()
		setRouterPhase(routerCopy, bgpv1alpha1.BGPRouterPhaseFailed)
		setRouterCondition(routerCopy, metav1.Condition{
			Type:    ConditionReady,
			Status:  metav1.ConditionFalse,
			Reason:  "ReconcileError",
			Message: err.Error(),
		})
		recordRouterReady(routerCopy)
		if updateErr := r.Status().Update(ctx, routerCopy); updateErr != nil {
			logger.Error(updateErr, "update status after reconcile error")
		}
		return ctrl.Result{}, err
	}
	if desired == nil {
		// Not for this node/role — skip silently. A router retargeted away
		// from this node must not keep reporting the state it had here.
		forgetRouterMetrics(req.NamespacedName)
		return ctrl.Result{}, nil
	}

	requeueAfter, err := r.advertisementRequeueAfter(ctx, router, time.Now())
	if err != nil {
		r.recordRuntimePeers(ctx, req.NamespacedName)
		return ctrl.Result{}, err
	}

	if err := r.refreshAdvertisementLeases(ctx, req.NamespacedName, desired.Advertisements); err != nil {
		r.recordRuntimePeers(ctx, req.NamespacedName)
		return ctrl.Result{}, err
	}

	// Hash the desired state to skip no-op reconciles.
	newHash, hashErr := r.Hasher(*desired)
	if hashErr != nil {
		r.recordRuntimePeers(ctx, req.NamespacedName)
		return ctrl.Result{}, fmt.Errorf("hash desired router: %w", hashErr)
	}

	// Fetched early so peer status updates happen on every reconcile, even when
	// the config hash is unchanged. Otherwise session-state transitions would
	// never reach BGPPeer status, the no-op path returning before the update
	// runs.
	runtimeStatus, statusErr := r.RuntimeManager.Status(ctx, req.NamespacedName)
	if statusErr != nil {
		logger.Error(statusErr, "get runtime status")
	}

	// Skip Apply only when the runtime is healthy, the config is unchanged, and
	// every desired peer is actually present in the runtime's live list.
	//
	// Health reflects only whether the GoBGP process is up, not whether it
	// still holds every desired peer. A peer can be dropped from live state
	// without the desired config's hash changing, for instance when churn
	// deletes and recreates the CRs backing it and they hash identically.
	// Without the presence check the no-op branch wedges permanently, and Apply
	// never runs again until something busts the hash annotation.
	//
	// An unhealthy runtime, such as after a restart where GoBGP is not yet
	// running, must also re-apply even when the hash matches.
	//
	// So must a VRF the runtime has not yet wired into the kernel. Apply does
	// not fail for one, so as not to hold every other VRF back, and the hash
	// is persisted regardless; without this check a VRF whose first attempt
	// failed would never be retried until some unrelated change moved the
	// hash. A VRF not in this netns is retried only every
	// vrfNotInNetnsRetryInterval: it is usually served by the ingress sidecar
	// and never appears here.
	vrfsSettled, retryIn := r.vrfsSettled(req.NamespacedName, desired.VRFInstances, runtimeStatus, time.Now())
	if router.Annotations[annotationConfigHash] == newHash && runtimeStatus.Healthy &&
		allDesiredPeersPresent(desired.Peers, runtimeStatus) && vrfsSettled &&
		advertisementsMatchRuntime(desired.Advertisements, runtimeStatus) {
		// True no-op: runtime is healthy with the current config.
		r.reportNoOp(ctx, req.NamespacedName, router, runtimeStatus)
		return ctrl.Result{RequeueAfter: earliestRequeue(requeueAfter, retryIn)}, nil
	}

	// Apply to runtime.
	if applyErr := r.RuntimeManager.Apply(ctx, req.NamespacedName, *desired); applyErr != nil {
		routerCopy := router.DeepCopy()
		setRouterPhase(routerCopy, bgpv1alpha1.BGPRouterPhaseFailed)
		setRouterCondition(routerCopy, metav1.Condition{
			Type:    ConditionConfigApplied,
			Status:  metav1.ConditionFalse,
			Reason:  "ApplyFailed",
			Message: applyErr.Error(),
		})
		recordRouterReady(routerCopy)
		recordPeerStates(req.NamespacedName, runtimeStatus)
		if updateErr := r.Status().Update(ctx, routerCopy); updateErr != nil {
			logger.Error(updateErr, "update status after apply error")
		}
		// Still update peer statuses with whatever state we have.
		r.updatePeerStatuses(ctx, router, runtimeStatus)
		return ctrl.Result{}, applyErr
	}

	// Fetch fresh status after apply so BGPRouter and BGPPeer statuses reflect
	// the post-apply GoBGP state (peers now configured, possibly transitioning).
	postApplyStatus, postStatusErr := r.RuntimeManager.Status(ctx, req.NamespacedName)
	if postStatusErr != nil {
		logger.Error(postStatusErr, "get post-apply runtime status")
		postApplyStatus = runtimeStatus
	}

	// Update BGPRouter status.
	routerCopy := router.DeepCopy()
	r.updateRouterStatus(routerCopy, postApplyStatus)
	recordRouterReady(routerCopy)
	recordPeerStates(req.NamespacedName, postApplyStatus)
	if updateErr := r.Status().Update(ctx, routerCopy); updateErr != nil {
		logger.Error(updateErr, "update BGPRouter status")
	}

	r.scheduleVRFRetry(req.NamespacedName, postApplyStatus, desired.VRFInstances, time.Now())

	// Persist the config hash as an annotation so no-op detection survives pod restarts.
	patchBase := router.DeepCopy()
	if patchBase.Annotations == nil {
		patchBase.Annotations = make(map[string]string)
	}
	patchBase.Annotations[annotationConfigHash] = newHash
	if patchErr := r.Patch(ctx, patchBase, client.MergeFrom(router)); patchErr != nil {
		logger.Error(patchErr, "patch config-hash annotation")
	}

	// Update per-peer BGPPeer statuses.
	r.updatePeerStatuses(ctx, router, postApplyStatus)

	// Update per-advertisement BGPAdvertisement statuses.
	r.updateAdvertisementStatuses(ctx, router, postApplyStatus)

	// Update per-policy BGPPolicy statuses.
	r.updatePolicyStatuses(ctx, router)

	// Update per-VRF-instance BGPVRFInstance statuses.
	r.updateVRFInstanceStatuses(ctx, router, postApplyStatus)

	if _, absent := unwiredVRFs(desired.VRFInstances, postApplyStatus); absent != 0 {
		requeueAfter = earliestRequeue(requeueAfter, vrfNotInNetnsRetryInterval)
	}
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// recordRuntimePeers refreshes galactic_router_peer_established for key from
// its runtime's current status. A reconcile that returns an error before
// reaching the status update calls it, so a session that drops while
// reconciles keep failing still reads 0 instead of its last value.
func (r *BGPRouterReconciler) recordRuntimePeers(ctx context.Context, key types.NamespacedName) {
	rs, err := r.RuntimeManager.Status(ctx, key)
	if err != nil {
		log.FromContext(ctx).Error(err, "get runtime status for peer metrics")
		return
	}
	recordPeerStates(key, rs)
}

// updateRouterStatus updates the BGPRouter status from runtime status.
func (r *BGPRouterReconciler) updateRouterStatus(router *bgpv1alpha1.BGPRouter, rs model.RuntimeStatus) {
	router.Status.ObservedGeneration = router.Generation
	router.Status.SupportsAdvertisementLeases = rs.Healthy
	if rs.Healthy {
		now := metav1.Now()
		router.Status.LastSuccessfulReconcileTime = &now
	}
	if rs.Healthy {
		setRouterPhase(router, bgpv1alpha1.BGPRouterPhaseReady)
		setRouterCondition(router, metav1.Condition{
			Type:    ConditionReady,
			Status:  metav1.ConditionTrue,
			Reason:  "RuntimeReady",
			Message: "BGP runtime is healthy",
		})
		setRouterCondition(router, metav1.Condition{
			Type:    ConditionConfigApplied,
			Status:  metav1.ConditionTrue,
			Reason:  "Applied",
			Message: "Configuration applied successfully",
		})
	} else {
		setRouterPhase(router, bgpv1alpha1.BGPRouterPhasePending)
		setRouterCondition(router, metav1.Condition{
			Type:    ConditionReady,
			Status:  metav1.ConditionFalse,
			Reason:  "RuntimeNotReady",
			Message: "BGP runtime is not healthy",
		})
	}

	established := int32(0)
	for _, ps := range rs.Peers {
		if ps.SessionState == model.BGPPeerStateEstablished {
			established++
		}
	}
	router.Status.Peers = bgpv1alpha1.BGPRouterPeerSummary{
		Total:       int32(len(rs.Peers)),
		Established: established,
	}
}

// updatePeerStatuses updates BGPPeer status for the peers targeting this
// router, resolving direct references through the name index and evaluating
// selector-based bindings.
func (r *BGPRouterReconciler) updatePeerStatuses(
	ctx context.Context, router *bgpv1alpha1.BGPRouter,
	rs model.RuntimeStatus,
) {
	logger := log.FromContext(ctx)

	// A classed router runs in FRR, and the fabric config agent on its node
	// writes its peers' status from FRR. Writing it here too would have two
	// writers claim one peer.
	if router.Spec.RouterClassName != nil {
		return
	}

	// Build a lookup map by normalized peer address so IPv6 variants
	// (e.g. 2001:db8:01fb::2 vs 2001:db8:1fb::2) match.
	stateByAddr := make(map[string]model.PeerStatus, len(rs.Peers))
	for _, ps := range rs.Peers {
		stateByAddr[normalizeIP(ps.Address)] = ps
	}

	// Find peers that target this router, either via direct reference or selector.
	targetPeers, err := peersForRouter(ctx, r.Client, router)
	if err != nil {
		logger.Error(err, "list BGPPeers for status update")
		return
	}

	for _, peer := range targetPeers {
		ps, ok := stateByAddr[normalizeIP(peer.Spec.Address)]
		if !ok {
			logger.V(1).Info("peer not found in runtime status, skipping status update",
				"peer", peer.Name, "address", peer.Spec.Address,
				"knownAddresses", func() []string {
					addrs := make([]string, 0, len(stateByAddr))
					for a := range stateByAddr {
						addrs = append(addrs, a)
					}
					return addrs
				}())
			continue
		}
		peerCopy := peer.DeepCopy()
		setPeerReadyCondition(peerCopy, ps.SessionState, "Idle")
		if ps.LastEstablishedTime != nil {
			peerCopy.Status.LastEstablishedTime = ps.LastEstablishedTime
		}
		if equality.Semantic.DeepEqual(peer.Status, peerCopy.Status) {
			continue
		}
		if updateErr := r.Status().Update(ctx, peerCopy); updateErr != nil {
			logger.Error(updateErr, "update BGPPeer status", "peer", peer.Name)
		}
	}
}

// peersForRouter returns every BGPPeer targeting router, whether by direct
// reference or by a selector matching the router's labels. Shared by the polled
// status update and the real-time event emitter, so both resolve "which BGPPeer
// does this belong to" the same way.
func peersForRouter(
	ctx context.Context, c client.Client, router *bgpv1alpha1.BGPRouter,
) ([]*bgpv1alpha1.BGPPeer, error) {
	logger := log.FromContext(ctx)

	var targetPeers []*bgpv1alpha1.BGPPeer

	// Peers with direct routerRef.name match.
	peerByRef := &bgpv1alpha1.BGPPeerList{}
	if err := c.List(ctx, peerByRef,
		client.InNamespace(router.Namespace),
		client.MatchingFields{BGPPeerByRouterName: router.Name},
	); err != nil {
		return nil, fmt.Errorf("list BGPPeers by routerRef: %w", err)
	}
	for i := range peerByRef.Items {
		targetPeers = append(targetPeers, &peerByRef.Items[i])
	}

	// Peers with routerSelector: list all peers and evaluate the selector.
	peerList := &bgpv1alpha1.BGPPeerList{}
	if err := c.List(ctx, peerList, client.InNamespace(router.Namespace)); err != nil {
		return nil, fmt.Errorf("list BGPPeers for selector match: %w", err)
	}
	for i := range peerList.Items {
		peer := &peerList.Items[i]
		// Skip peers already matched by routerRef.
		if peer.Spec.RouterRef != nil && peer.Spec.RouterRef.Name == router.Name {
			continue
		}
		if peer.Spec.RouterSelector != nil {
			sel, err := metav1.LabelSelectorAsSelector(&metav1.LabelSelector{
				MatchLabels:      peer.Spec.RouterSelector.MatchLabels,
				MatchExpressions: peer.Spec.RouterSelector.MatchExpressions,
			})
			if err != nil {
				logger.V(1).Info("invalid routerSelector, skipping peer", "peer", peer.Name, "err", err)
				continue
			}
			if sel.Matches(labels.Set(router.Labels)) {
				targetPeers = append(targetPeers, peer)
			}
		}
	}
	return targetPeers, nil
}

// updateAdvertisementStatuses updates the status of the router's
// BGPAdvertisements from rs, writing only those whose status changed.
func (r *BGPRouterReconciler) updateAdvertisementStatuses(
	ctx context.Context, router *bgpv1alpha1.BGPRouter,
	rs model.RuntimeStatus,
) {
	logger := log.FromContext(ctx)

	advByName := make(map[string]model.AdvertisementStatus, len(rs.Advertisements))
	for _, as := range rs.Advertisements {
		advByName[as.Name] = as
	}

	advList := &bgpv1alpha1.BGPAdvertisementList{}
	if err := r.List(ctx, advList,
		client.InNamespace(router.Namespace),
		client.MatchingFields{BGPAdvByRouterName: router.Name},
	); err != nil {
		logger.Error(err, "list BGPAdvertisements for status update")
		return
	}
	for i := range advList.Items {
		adv := &advList.Items[i]
		advCopy := adv.DeepCopy()
		advCopy.Status.ObservedGeneration = adv.Generation
		if as, ok := advByName[adv.Name]; ok {
			advCopy.Status.AdvertisedPrefixes = as.AdvertisedPrefixes
			setAdvertisementCondition(advCopy, metav1.Condition{
				Type:    ConditionAdvertised,
				Status:  metav1.ConditionTrue,
				Reason:  "Advertised",
				Message: "Prefixes are being advertised",
			})
		} else if reconcile.AdvertisementLeaseExpired(adv, time.Now()) {
			advCopy.Status.AdvertisedPrefixes = 0
			setAdvertisementCondition(advCopy, metav1.Condition{
				Type: ConditionAdvertised, Status: metav1.ConditionFalse,
				Reason: "LeaseExpired", Message: "The serving lease expired and its prefixes were withdrawn",
			})
		} else if reconcile.IsEdgeAdvertisement(adv) && !r.Reconciler.EdgeGateOpen(adv) {
			// Left out of the desired router because its forwarding
			// gate is not open on this node.
			advCopy.Status.AdvertisedPrefixes = 0
			setAdvertisementCondition(advCopy, metav1.Condition{
				Type:    ConditionAdvertised,
				Status:  metav1.ConditionFalse,
				Reason:  ReasonGateClosed,
				Message: "the forwarding gate for the prefix is not open on this node",
			})
		}
		setAdvertisementCondition(advCopy, metav1.Condition{
			Type:    ConditionReady,
			Status:  metav1.ConditionTrue,
			Reason:  reasonAccepted,
			Message: "Advertisement accepted",
		})
		if equality.Semantic.DeepEqual(adv.Status, advCopy.Status) {
			continue
		}
		if updateErr := r.Status().Update(ctx, advCopy); updateErr != nil {
			logger.Error(updateErr, "update BGPAdvertisement status", "advertisement", adv.Name)
		}
	}
}

// updatePolicyStatuses updates BGPPolicy status.
func (r *BGPRouterReconciler) updatePolicyStatuses(ctx context.Context, router *bgpv1alpha1.BGPRouter) {
	logger := log.FromContext(ctx)

	policyList := &bgpv1alpha1.BGPPolicyList{}
	if err := r.List(ctx, policyList,
		client.InNamespace(router.Namespace),
		client.MatchingFields{BGPPolicyByRouterName: router.Name},
	); err != nil {
		logger.Error(err, "list BGPRoutePolicies for status update")
		return
	}
	for i := range policyList.Items {
		policy := &policyList.Items[i]
		policyCopy := policy.DeepCopy()
		policyCopy.Status.ObservedGeneration = policy.Generation
		setPolicyCondition(policyCopy, metav1.Condition{
			Type:    ConditionPolicyApplied,
			Status:  metav1.ConditionTrue,
			Reason:  "Applied",
			Message: "Policy applied successfully",
		})
		setPolicyCondition(policyCopy, metav1.Condition{
			Type:    ConditionReady,
			Status:  metav1.ConditionTrue,
			Reason:  "Ready",
			Message: "Policy is ready",
		})
		if equality.Semantic.DeepEqual(policy.Status, policyCopy.Status) {
			continue
		}
		if updateErr := r.Status().Update(ctx, policyCopy); updateErr != nil {
			logger.Error(updateErr, "update BGPPolicy status", "policy", policy.Name)
		}
	}
}

// updateVRFInstanceStatuses updates BGPVRFInstance status from the runtime's
// per-VRF outcome, so a VRF whose routes cannot be installed reads Ready=False
// rather than looking healthy while carrying no traffic.
func (r *BGPRouterReconciler) updateVRFInstanceStatuses(
	ctx context.Context, router *bgpv1alpha1.BGPRouter, rs model.RuntimeStatus,
) {
	logger := log.FromContext(ctx)

	vrfList := &bgpv1alpha1.BGPVRFInstanceList{}
	if err := r.List(ctx, vrfList,
		client.InNamespace(router.Namespace),
		client.MatchingFields{BGPVRFInstanceByRouterName: router.Name},
	); err != nil {
		logger.Error(err, "list BGPVRFInstances for status update")
		return
	}
	vrfByName := make(map[string]model.VRFStatus, len(rs.VRFs))
	for _, vs := range rs.VRFs {
		vrfByName[vs.Name] = vs
	}
	for i := range vrfList.Items {
		vrf := &vrfList.Items[i]
		vrfCopy := vrf.DeepCopy()
		vs, ok := vrfByName[vrf.Name]
		setVRFInstanceCondition(vrfCopy, vrfReadyCondition(vs, ok))
		if vrfCopy.Spec.NPTv6 != nil {
			setVRFInstanceCondition(vrfCopy, nptv6ConfiguredCondition(vrfCopy.Spec.NPTv6))
		}
		if equality.Semantic.DeepEqual(vrf.Status, vrfCopy.Status) {
			continue
		}
		if updateErr := r.Status().Update(ctx, vrfCopy); updateErr != nil {
			logger.Error(updateErr, "update BGPVRFInstance status", "vrf", vrf.Name)
		}
	}
}

// vrfReadyCondition returns the Ready condition for a VRF instance whose
// runtime outcome is vs, ok being false when the runtime reported none.
func vrfReadyCondition(vs model.VRFStatus, ok bool) metav1.Condition {
	if !ok {
		return metav1.Condition{
			Type: ConditionReady, Status: metav1.ConditionUnknown,
			Reason: "Pending", Message: "VRF instance not yet applied by the runtime",
		}
	}
	switch vs.State {
	case model.VRFStateApplied:
		return metav1.Condition{
			Type: ConditionReady, Status: metav1.ConditionTrue,
			Reason: reasonAccepted, Message: "VRF instance wired into the kernel",
		}
	case model.VRFStateNotInNetns:
		// Expected where only the ingress sidecar serves this VPC, which wires
		// the VRF inside its own pod's namespace, out of this process's sight.
		return metav1.Condition{
			Type: ConditionReady, Status: metav1.ConditionTrue,
			Reason: vs.Reason, Message: "VRF accepted; its kernel interface is not in the router's network " +
				"namespace, as expected for a VPC served only by the ingress sidecar on this node",
		}
	default:
		return metav1.Condition{
			Type: ConditionReady, Status: metav1.ConditionFalse,
			Reason: vs.Reason, Message: vs.Message,
		}
	}
}

// nptv6ConfiguredCondition validates spec, checking that the CIDRs parse, that
// the prefix lengths match, and that the length is supported, and returns the
// condition reporting the result.
//
// This reconciler cannot reach the datapath's nptv6_table at all, its DaemonSet
// having neither the bpffs mount nor CAP_BPF, so the condition reflects spec
// validity only and never live kernel state.
func nptv6ConfiguredCondition(spec *bgpv1alpha1.NPTv6Spec) metav1.Condition {
	_, ula, err := net.ParseCIDR(spec.ULAPrefix)
	if err != nil {
		return metav1.Condition{
			Type: ConditionNPTv6Configured, Status: metav1.ConditionFalse,
			Reason: "InvalidULAPrefix", Message: err.Error(),
		}
	}
	_, pub, err := net.ParseCIDR(spec.PublicPrefix)
	if err != nil {
		return metav1.Condition{
			Type: ConditionNPTv6Configured, Status: metav1.ConditionFalse,
			Reason: "InvalidPublicPrefix", Message: err.Error(),
		}
	}
	if _, err := (nptv6.Mapping{ULAPrefix: ula, PublicPrefix: pub}).Adjustment(); err != nil {
		return metav1.Condition{
			Type: ConditionNPTv6Configured, Status: metav1.ConditionFalse,
			Reason: "InvalidMapping", Message: err.Error(),
		}
	}
	return metav1.Condition{
		Type: ConditionNPTv6Configured, Status: metav1.ConditionTrue,
		Reason: reasonAccepted, Message: "NPTv6 mapping is valid",
	}
}

// SetupWithManager registers the BGPRouterReconciler with the manager.
func (r *BGPRouterReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.APIReader = mgr.GetAPIReader()
	b := ctrl.NewControllerManagedBy(mgr)
	if r.Wake != nil {
		b = b.WatchesRawSource(source.Channel(r.Wake, &handler.EnqueueRequestForObject{}))
	}
	return b.
		For(&bgpv1alpha1.BGPRouter{}).
		Watches(&bgpv1alpha1.BGPPeer{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
				return peerToRouterRequests(ctx, r.Client, obj)
			}),
		).
		Watches(&bgpv1alpha1.BGPPolicy{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
				return policyToRouterRequests(ctx, r.Client, obj)
			}),
		).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
				return secretToRouterRequests(ctx, r.Client, obj)
			}),
		).
		Watches(&bgpv1alpha1.BGPAdvertisement{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, obj client.Object) []ctrlreconcile.Request {
				adv, ok := obj.(*bgpv1alpha1.BGPAdvertisement)
				if !ok {
					return nil
				}
				return []ctrlreconcile.Request{{
					NamespacedName: types.NamespacedName{
						Namespace: adv.Namespace,
						Name:      adv.Spec.RouterRef.Name,
					},
				}}
			}),
		).
		Named("bgprouter").
		Complete(r)
}

// allDesiredPeersPresent reports whether every desired peer appears in the
// runtime's live list, matched by normalized address. It is what separates a
// true no-op reconcile from a runtime that is nominally healthy but has
// silently lost a peer, which must fall through to Apply instead.
func allDesiredPeersPresent(peers []model.DesiredPeer, rs model.RuntimeStatus) bool {
	present := make(map[string]bool, len(rs.Peers))
	for _, ps := range rs.Peers {
		present[normalizeIP(ps.Address)] = true
	}
	for _, p := range peers {
		if !present[normalizeIP(p.Address)] {
			return false
		}
	}
	return true
}

// reportNoOp publishes the statuses of a reconcile that applies nothing.
func (r *BGPRouterReconciler) reportNoOp(ctx context.Context, key types.NamespacedName,
	router *bgpv1alpha1.BGPRouter, runtimeStatus model.RuntimeStatus,
) {
	routerCopy := router.DeepCopy()
	routerCopy.Status.ObservedGeneration = router.Generation
	r.updateRouterStatus(routerCopy, runtimeStatus)
	recordRouterReady(routerCopy)
	recordPeerStates(key, runtimeStatus)
	if updateErr := r.Status().Update(ctx, routerCopy); updateErr != nil {
		log.FromContext(ctx).Error(updateErr, "update observedGeneration (no-op reconcile)")
	}
	r.updatePeerStatuses(ctx, router, runtimeStatus)
	// A Galactic Edge advertisement left out by a closed gate does not
	// move the hash, so it is reported here too.
	r.updateAdvertisementStatuses(ctx, router, runtimeStatus)
}

// earliestRequeue returns the sooner of two requeue delays, zero meaning none.
func earliestRequeue(a, b time.Duration) time.Duration {
	if a == 0 || (b > 0 && b < a) {
		return b
	}
	return a
}

// forgetVRFRetry stops tracking the VRF retry of a router this node no longer
// runs.
func (r *BGPRouterReconciler) forgetVRFRetry(key types.NamespacedName) {
	r.vrfRetryMu.Lock()
	defer r.vrfRetryMu.Unlock()
	delete(r.vrfRetryAt, key)
}

// unwiredVRFs counts the desired VRFs the runtime reports failed, and those it
// reports not in the router's network namespace or not at all. A failed VRF
// sends every reconcile through Apply; the others are retried every
// vrfNotInNetnsRetryInterval.
func unwiredVRFs(vrfs []model.DesiredVRFInstance, rs model.RuntimeStatus) (failed, absent int) {
	state := make(map[string]model.VRFState, len(rs.VRFs))
	for _, vs := range rs.VRFs {
		state[vs.Name] = vs.State
	}
	for _, v := range vrfs {
		switch state[v.Name] {
		case model.VRFStateApplied:
		case model.VRFStateFailed:
			failed++
		default:
			absent++
		}
	}
	return failed, absent
}

// vrfsSettled reports whether key's VRFs need no apply now: none failed, and
// any not in its network namespace are not yet due a retry, in which case it
// also returns how long until they are. A router with every VRF wired stops
// being tracked.
func (r *BGPRouterReconciler) vrfsSettled(key types.NamespacedName, vrfs []model.DesiredVRFInstance,
	rs model.RuntimeStatus, now time.Time,
) (bool, time.Duration) {
	failed, absent := unwiredVRFs(vrfs, rs)
	r.vrfRetryMu.Lock()
	defer r.vrfRetryMu.Unlock()
	if absent == 0 {
		delete(r.vrfRetryAt, key)
		return failed == 0, 0
	}
	at, ok := r.vrfRetryAt[key]
	if failed != 0 || !ok || !now.Before(at) {
		return false, 0
	}
	return true, at.Sub(now)
}

// scheduleVRFRetry records, after an apply, when key's VRFs that are still
// not in its network namespace are next retried, and forgets the router when
// none are left.
func (r *BGPRouterReconciler) scheduleVRFRetry(key types.NamespacedName, rs model.RuntimeStatus,
	vrfs []model.DesiredVRFInstance, now time.Time,
) {
	r.vrfRetryMu.Lock()
	defer r.vrfRetryMu.Unlock()
	if _, absent := unwiredVRFs(vrfs, rs); absent == 0 {
		delete(r.vrfRetryAt, key)
		return
	}
	if r.vrfRetryAt == nil {
		r.vrfRetryAt = make(map[types.NamespacedName]time.Time)
	}
	r.vrfRetryAt[key] = now.Add(vrfNotInNetnsRetryInterval)
}

// normalizeIP returns the canonical text form of an IP address, so an IPv6
// address written with leading zeros matches its normalized form. Falls back to
// the original string when parsing fails.
func normalizeIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

func (r *BGPRouterReconciler) advertisementRequeueAfter(
	ctx context.Context, router *bgpv1alpha1.BGPRouter, now time.Time,
) (time.Duration, error) {
	var advertisements bgpv1alpha1.BGPAdvertisementList
	if err := r.List(ctx, &advertisements, client.InNamespace(router.Namespace),
		client.MatchingFields{BGPAdvByRouterName: router.Name}); err != nil {
		return 0, fmt.Errorf("list advertisement lease deadlines: %w", err)
	}
	delay := peerStatusRequeue
	for _, adv := range advertisements.Items {
		if adv.Labels[serviceAddressLabel] != "" {
			delay = min(delay, advertisementLeaseRequeue)
		}
		if adv.Spec.ExpiresAt == nil {
			continue
		}
		delay = min(delay, advertisementLeaseRequeue)
		remaining := adv.Spec.ExpiresAt.Sub(now)
		if remaining > 0 {
			delay = min(delay, remaining)
		}
	}
	return delay, nil
}

func advertisementsMatchRuntime(desired []model.DesiredAdvertisement, status model.RuntimeStatus) bool {
	if len(desired) != len(status.Advertisements) {
		return false
	}
	names := make(map[string]bool, len(status.Advertisements))
	for _, advertisement := range status.Advertisements {
		names[advertisement.Name] = true
	}
	for _, advertisement := range desired {
		if !names[advertisement.Name] {
			return false
		}
	}
	return true
}

func (r *BGPRouterReconciler) refreshAdvertisementLeases(
	ctx context.Context,
	key types.NamespacedName,
	advertisements []model.DesiredAdvertisement,
) error {
	if leases, ok := r.RuntimeManager.(galacticruntime.AdvertisementLeaseManager); ok {
		return leases.RefreshAdvertisementLeases(ctx, key, advertisements)
	}
	return nil
}
