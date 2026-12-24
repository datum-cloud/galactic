// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlreconcile "sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// EgressShardIdentity is the identity an egress translation datapath is
// programmed with: the shard SID tenant egress routes encapsulate toward, and
// the masquerade address of each family it serves. ShardAddressIPv4 and
// NAT64Prefix are valid together or not at all, and TranslateWellKnownPrefix
// is set only alongside them.
//
// It is this package's own type rather than the datapath's map row so the
// controller package, which every binary links, does not pull in the egress
// translation eBPF objects.
type EgressShardIdentity struct {
	ShardSID         netip.Addr
	ShardAddressIPv6 netip.Addr
	ShardAddressIPv4 netip.Addr
	NAT64Prefix      netip.Prefix

	TranslateWellKnownPrefix bool
}

// EgressDatapath is this node's egress translation XDP datapath, as
// EgressShardReconciler drives it. It is an interface so tests can fake it.
type EgressDatapath interface {
	// Attached reports whether the datapath is loaded and attached.
	Attached() bool

	// MissingUplinks reports the uplinks the datapath should be translating
	// on but is not, empty when it covers every one. An uplink it misses is
	// one whose traffic leaves untranslated and uncounted, so any keeps the
	// shard from reporting Ready.
	MissingUplinks() []string

	// Program replaces the identity the datapath translates with. It rejects
	// an identity the datapath cannot translate with, leaving the previous one
	// in place.
	Program(EgressShardIdentity) error

	// Clear removes the identity, so the datapath claims no packet.
	Clear() error

	// Programmed reports the identity the datapath currently translates with,
	// and false when it has none.
	Programmed() (EgressShardIdentity, bool)
}

const (
	// reasonEgressDatapathAttached is the Ready condition reason once the
	// datapath is confirmed attached.
	reasonEgressDatapathAttached = "DatapathAttached"

	// reasonEgressDatapathNotAttached is the Ready condition reason while
	// the datapath is not yet (or no longer) attached.
	reasonEgressDatapathNotAttached = "DatapathNotAttached"

	// reasonEgressDatapathUplinksMissing is the Ready condition reason while
	// the datapath is attached but not to every uplink it should cover.
	reasonEgressDatapathUplinksMissing = "UplinksMissing"

	// reasonEgressDatapathDisabled is the Ready and Programmed condition reason
	// while this node's datapath is turned off by configuration.
	reasonEgressDatapathDisabled = "DatapathDisabled"

	// reasonEgressShardConflict is the Programmed condition reason on every
	// EgressShard targeting a node that more than one targets. The datapath
	// holds one identity, so none of them is programmed until the conflict is
	// resolved.
	reasonEgressShardConflict = "ShardConflict"

	// reasonEgressShardLocatorConflict is the Programmed condition reason on
	// an EgressShard whose SID shares its Block and Node-ID with a BGPRouter.
	// The datapath claims every packet matching those 64 bits, so programming
	// the shard would capture that router's tenant ingress.
	reasonEgressShardLocatorConflict = "LocatorConflict"
)

// EgressShardReconciler programs this node's egress translation datapath from
// the spec of the single EgressShard whose spec.targetRef.name is this node,
// and publishes what the datapath is actually programmed with in its status.
// Ready reports that the datapath is attached to every uplink it should cover;
// Programmed reports that it is
// translating with the identity the spec assigns.
//
// It also maintains one BGPAdvertisement per shard carrying the shard SID's
// locator and the IPv6 masquerade address, built from status rather than spec
// so the fabric only learns an identity this node actually translates with.
//
// That advertisement is what makes both reachable across the fabric, in the
// same route-target-less, VRFID-less shape the gateway's VIP advertisements
// use. Without the SID's route, a tenant VRF default egress route points at a
// SID no node ever learns a kernel route to, so no forward traffic reaches this
// shard. Without the address's route, forward traffic arrives and is correctly
// translated, but the reply has no route back from anywhere else on the fabric,
// so a TCP connection never completes even while every forward-path counter
// looks healthy.
type EgressShardReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	NodeName string

	// Datapath is this node's egress translation datapath -- see
	// EgressDatapath's doc comment.
	Datapath EgressDatapath

	// Disabled is set when this node's datapath is turned off by
	// configuration. The reconciler then keeps the datapath cleared and every
	// shard targeting the node unprogrammed, which withdraws its
	// advertisement, so the fabric stops sending egress traffic to a node that
	// will not translate it.
	Disabled bool

	// DrainHold is how long this shard holds a draining shard's dedicated-egress
	// workloads preferred, which it publishes as status.drainHold. Zero
	// publishes none.
	DrainHold time.Duration

	// CoverageEvents, when non-nil, delivers an event whenever the datapath's
	// uplink coverage changes, so Ready follows it without waiting for an
	// unrelated EgressShard or BGPRouter event.
	CoverageEvents <-chan event.GenericEvent

	// Now returns the current time. Nil means time.Now; tests set it.
	Now func() time.Time

	// startedAt is when this process started cold, published as
	// status.activeSince so a rebooted shard is held. It stays zero when the
	// process adopted a datapath its predecessor programmed, which kept serving
	// through the restart, so a rollout moves no workload.
	startedAt time.Time

	// CutOffAfter is how long the API server must stay unreachable before its
	// return counts as a gap. Zero uses defaultCutOffAfter. A shorter outage
	// is a blip that moves no workload.
	CutOffAfter time.Duration

	// Reader reads from the API server directly, not from the cache, so the
	// reachability probe sees a cut-off the cached client hides. Nil disables
	// the probe, and a cut-off is then noticed only through a failed status
	// write.
	Reader client.Reader

	// ProbeInterval is how often the probe checks the API server. Zero uses
	// defaultProbeInterval. A cut-off shorter than this can go unseen.
	ProbeInterval time.Duration

	// gapSeq counts the times this shard's host lost the API server for at
	// least CutOffAfter and got it back, as the probe sees it. A shard whose
	// last published sequence differs publishes activeSince as now.
	gapSeq atomic.Uint64

	// gapSeen is the gapSeq each shard last published. Guarded by syncMu.
	gapSeen map[types.NamespacedName]uint64

	// gapEvents carries an event when the probe sees the API server again, so
	// the shard republishes without waiting for an unrelated event.
	gapEvents chan event.GenericEvent

	// syncMu serializes syncNode between the controller's reconciles and the
	// startup sync SetupWithManager registers, which run concurrently.
	syncMu sync.Mutex
}

// Reconcile reconciles a single EgressShard.
//
// The datapath holds one identity per node, so which shard it is programmed
// from is a property of every EgressShard targeting this node together, not of
// the one named in req. Every request therefore ends in syncNode, which
// re-derives the datapath's state from all of them. That is also what clears
// the datapath when this node's shard is deleted: by then the object is gone
// and could not say which node it targeted.
func (r *EgressShardReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	shard := &bgpv1alpha1.EgressShard{}
	err := r.Get(ctx, req.NamespacedName, shard)
	switch {
	case apierrors.IsNotFound(err):
		// EgressShard carries no finalizer, so by the time this Get sees
		// NotFound the object is gone everywhere, on whichever node's
		// process handled the event and not necessarily the shard's own.
		// Withdraw keyed on req.Name, which the advertisement name is
		// derived from, rather than on the unreadable deleted object.
		if err := withdrawShardAdvertisement(ctx, r.Client, req.Namespace, req.Name); err != nil {
			logger.Error(err, "withdraw BGPAdvertisement for deleted EgressShard", "egressShard", req.NamespacedName)
			return ctrl.Result{}, err
		}
		// The exit prefixes the shard advertised are owned by it, so the garbage
		// collector removes them too; deleting them here, by label, is what
		// withdraws them at once, and without relying on it.
		if err := withdrawExitAdvertisements(ctx, r.Client, req.Namespace, req.Name); err != nil {
			logger.Error(err, "withdraw exit BGPAdvertisements for deleted EgressShard",
				"egressShard", req.NamespacedName)
			return ctrl.Result{}, err
		}
	case err != nil:
		return ctrl.Result{}, fmt.Errorf("get EgressShard %s: %w", req.NamespacedName, err)
	case !shard.DeletionTimestamp.IsZero() && shard.Spec.TargetRef.Name == r.NodeName:
		// Not known to be reachable while there is no finalizer, the NotFound
		// branch above being the one a real delete takes, but kept correct in
		// case that changes.
		if err := withdrawShardAdvertisement(ctx, r.Client, shard.Namespace, shard.Name); err != nil {
			logger.Error(err, "withdraw BGPAdvertisement for terminating EgressShard", "egressShard", req.NamespacedName)
			return ctrl.Result{}, err
		}
		if err := withdrawExitAdvertisements(ctx, r.Client, shard.Namespace, shard.Name); err != nil {
			logger.Error(err, "withdraw exit BGPAdvertisements for terminating EgressShard",
				"egressShard", req.NamespacedName)
			return ctrl.Result{}, err
		}
	}

	if err := r.syncNode(ctx); err != nil {
		logger.Error(err, "sync egress translation datapath", "nodeName", r.NodeName)
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// syncNode drives the datapath from every live EgressShard targeting this node
// and publishes the result on each of them:
//
//   - the datapath turned off (Disabled): it is cleared and every one of them
//     reports it, so each withdraws its advertisement.
//   - none: the datapath is cleared. Nothing assigns this node an identity, so
//     it must not keep translating with one a deleted shard left behind.
//   - one: the datapath is programmed from its spec.
//   - more than one: the datapath is cleared and every one of them reports the
//     conflict. Picking one would make which shard translates depend on list
//     order, and the other would publish an identity nothing translates with.
func (r *EgressShardReconciler) syncNode(ctx context.Context) error {
	if r.Datapath == nil {
		return errors.New("no egress translation datapath configured")
	}
	r.syncMu.Lock()
	defer r.syncMu.Unlock()

	shardList := &bgpv1alpha1.EgressShardList{}
	if err := r.List(ctx, shardList); err != nil {
		return fmt.Errorf("list EgressShards: %w", err)
	}
	var mine []*bgpv1alpha1.EgressShard
	for i := range shardList.Items {
		s := &shardList.Items[i]
		if s.Spec.TargetRef.Name == r.NodeName && s.DeletionTimestamp.IsZero() {
			mine = append(mine, s)
		}
	}

	var programmed metav1.Condition
	switch {
	case r.Disabled:
		if err := r.Datapath.Clear(); err != nil {
			return fmt.Errorf("clear egress translation datapath: %w", err)
		}
		programmed = metav1.Condition{
			Type:    bgpv1alpha1.ConditionTypeProgrammed,
			Status:  metav1.ConditionFalse,
			Reason:  reasonEgressDatapathDisabled,
			Message: fmt.Sprintf("The egress translation datapath on node %s is turned off", r.NodeName),
		}
	case len(mine) == 0:
		if err := r.Datapath.Clear(); err != nil {
			return fmt.Errorf("clear egress translation datapath: %w", err)
		}
		return nil
	case len(mine) == 1:
		var err error
		if programmed, err = r.program(ctx, mine[0]); err != nil {
			// Publish why before returning the error for a retry.
			if pubErr := r.publish(ctx, mine[0], programmed); pubErr != nil {
				return errors.Join(err, pubErr)
			}
			return err
		}
	default:
		if err := r.Datapath.Clear(); err != nil {
			return fmt.Errorf("clear egress translation datapath: %w", err)
		}
		programmed = metav1.Condition{
			Type:    bgpv1alpha1.ConditionTypeProgrammed,
			Status:  metav1.ConditionFalse,
			Reason:  reasonEgressShardConflict,
			Message: fmt.Sprintf("%d EgressShards target node %s; exactly one may", len(mine), r.NodeName),
		}
	}

	var errs []error
	for _, s := range mine {
		errs = append(errs, r.publish(ctx, s, programmed))
	}
	return errors.Join(errs...)
}

// program writes shard's spec into the datapath and returns the resulting
// Programmed condition. A spec that assigns no usable identity yet clears the
// datapath rather than leaving a previous one in place, which is not an error:
// the assignment arrives later as a spec update. A SID that shares its Block
// and Node-ID with a BGPRouter is refused too; see routerLocatorConflict.
func (r *EgressShardReconciler) program(ctx context.Context, shard *bgpv1alpha1.EgressShard) (metav1.Condition, error) {
	cond := metav1.Condition{Type: bgpv1alpha1.ConditionTypeProgrammed, Status: metav1.ConditionFalse}

	identity, missing, err := identityFromSpec(shard.Spec)
	if err != nil {
		cond.Reason = bgpv1alpha1.ProgrammedReasonProgrammingFailed
		cond.Message = err.Error()
		return cond, nil
	}
	if missing != "" {
		if err := r.Datapath.Clear(); err != nil {
			return cond, fmt.Errorf("clear egress translation datapath: %w", err)
		}
		cond.Reason = bgpv1alpha1.ProgrammedReasonAddressUnassigned
		cond.Message = missing
		return cond, nil
	}
	conflict, err := r.routerLocatorConflict(ctx, identity.ShardSID)
	if err != nil {
		cond.Reason = bgpv1alpha1.ProgrammedReasonProgrammingFailed
		cond.Message = err.Error()
		return cond, err
	}
	if conflict != "" {
		if err := r.Datapath.Clear(); err != nil {
			cond.Reason = bgpv1alpha1.ProgrammedReasonProgrammingFailed
			cond.Message = err.Error()
			return cond, fmt.Errorf("clear egress translation datapath: %w", err)
		}
		cond.Reason = reasonEgressShardLocatorConflict
		cond.Message = conflict
		return cond, nil
	}
	if err := r.Datapath.Program(identity); err != nil {
		cond.Reason = bgpv1alpha1.ProgrammedReasonProgrammingFailed
		cond.Message = err.Error()
		return cond, fmt.Errorf("program egress translation datapath from EgressShard %s/%s: %w",
			shard.Namespace, shard.Name, err)
	}

	cond.Status = metav1.ConditionTrue
	cond.Reason = bgpv1alpha1.ProgrammedReasonAddressesProgrammed
	cond.Message = "Egress translation datapath is translating with the assigned identity"
	return cond, nil
}

// routerLocatorConflict reports, as a condition message, the first BGPRouter
// whose Block and Node-ID equal sid's top 64 bits, or "" if none does.
//
// locator_matches in internal/plumbing/ebpf/natprog/nat.c claims every
// encapsulated packet matching those 64 bits, so a shard reusing a router's
// Block and Node-ID captures the tenant ingress addressed to it and drops what
// it cannot translate. Every BGPRouter in the cluster is checked, not only this
// node's: the shard's SID is advertised across the fabric, so a clash with any
// router misroutes that router's traffic. Classed routers (the fabric
// underlay) are checked too: the clash misroutes their traffic just the
// same, whoever owns the router. A router whose locator or Node-ID is
// unset or invalid owns no uSID identity and is skipped.
func (r *EgressShardReconciler) routerLocatorConflict(ctx context.Context, sid netip.Addr) (string, error) {
	if !sid.Is6() {
		return "", nil
	}
	routers := &bgpv1alpha1.BGPRouterList{}
	if err := r.List(ctx, routers); err != nil {
		return "", fmt.Errorf("list BGPRouters: %w", err)
	}
	shardLocator := netip.PrefixFrom(sid, uformat.LocatorBits).Masked()
	for i := range routers.Items {
		router := &routers.Items[i]
		if router.Spec.SRv6Locator == "" || router.Spec.NodeID == 0 {
			continue
		}
		base, err := srv6.NodeSIDBase(router.Spec.SRv6Locator, router.Spec.NodeID)
		if err != nil {
			log.FromContext(ctx).V(1).Info("skip BGPRouter with no valid uSID identity",
				"bgpRouter", client.ObjectKeyFromObject(router), "error", err.Error())
			continue
		}
		if netip.PrefixFrom(base, uformat.LocatorBits).Masked() == shardLocator {
			return fmt.Sprintf(
				"Shard SID %s shares Block and Node-ID %s with BGPRouter %s/%s (srv6Locator %s, nodeID %d); "+
					"a shard needs a Node-ID no BGPRouter uses",
				sid, shardLocator, router.Namespace, router.Name, router.Spec.SRv6Locator, router.Spec.NodeID), nil
		}
	}
	return "", nil
}

// identityFromSpec parses spec's identity fields. missing is non-empty, with
// the error nil, when the spec does not yet assign enough to translate with: a
// SID and at least one family. err is a value that does not parse, which the
// CRD's own validation should already have rejected.
func identityFromSpec(spec bgpv1alpha1.EgressShardSpec) (identity EgressShardIdentity, missing string, err error) {
	parseAddr := func(field, raw string) (netip.Addr, error) {
		if raw == "" {
			return netip.Addr{}, nil
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("spec.%s: %w", field, err)
		}
		return addr, nil
	}

	if identity.ShardSID, err = parseAddr("shardSID", spec.ShardSID); err != nil {
		return identity, "", err
	}
	if identity.ShardAddressIPv6, err = parseAddr("shardAddressIPv6", spec.ShardAddressIPv6); err != nil {
		return identity, "", err
	}
	if identity.ShardAddressIPv4, err = parseAddr("shardAddressIPv4", spec.ShardAddressIPv4); err != nil {
		return identity, "", err
	}
	if spec.NAT64Prefix != "" {
		if identity.NAT64Prefix, err = netip.ParsePrefix(spec.NAT64Prefix); err != nil {
			return identity, "", fmt.Errorf("spec.nat64Prefix: %w", err)
		}
		identity.TranslateWellKnownPrefix = spec.TranslateWellKnownPrefix
	}

	switch {
	case !identity.ShardSID.IsValid():
		return identity, "No shard SID is assigned", nil
	case !identity.ShardAddressIPv6.IsValid() && !identity.ShardAddressIPv4.IsValid():
		return identity, "No masquerade address is assigned for either family", nil
	}
	return identity, "", nil
}

// publish writes shard's status from what the datapath is programmed with --
// not from its spec, so a shard that has not converged shows it -- together
// with the Ready and Programmed conditions, then reconciles its advertisement
// to match.
func (r *EgressShardReconciler) publish(ctx context.Context, shard *bgpv1alpha1.EgressShard,
	programmed metav1.Condition,
) error {
	shardCopy := shard.DeepCopy()
	shardCopy.Status.ObservedGeneration = shard.Generation
	shardCopy.Status.ShardSID = ""
	shardCopy.Status.ShardAddressIPv6 = ""
	shardCopy.Status.ShardAddressIPv4 = ""
	shardCopy.Status.NAT64Prefix = ""
	shardCopy.Status.TranslatesWellKnownPrefix = false
	// A conflicting shard publishes no identity even while the datapath holds
	// one, which it cannot here: syncNode clears it first. Checking the
	// condition rather than relying on that keeps the two from drifting.
	if programmed.Reason != reasonEgressShardConflict && programmed.Reason != reasonEgressDatapathDisabled {
		if identity, ok := r.Datapath.Programmed(); ok {
			shardCopy.Status.ShardSID = addrString(identity.ShardSID)
			shardCopy.Status.ShardAddressIPv6 = addrString(identity.ShardAddressIPv6)
			shardCopy.Status.ShardAddressIPv4 = addrString(identity.ShardAddressIPv4)
			if identity.NAT64Prefix.IsValid() {
				shardCopy.Status.NAT64Prefix = identity.NAT64Prefix.String()
				shardCopy.Status.TranslatesWellKnownPrefix = identity.TranslateWellKnownPrefix
			}
		}
	}
	// The start of a drain is published so every reader measures the drain
	// limit from one instant: kept while the drain continues, cleared when it
	// ends.
	switch {
	case !shard.Spec.Drain:
		shardCopy.Status.DrainStartTime = nil
	case shard.Status.DrainStartTime == nil:
		now := metav1.Now()
		shardCopy.Status.DrainStartTime = &now
	}
	// The drain hold the shard is configured with is published beside it, so a
	// compute node and the advertisement of exit prefixes hold a draining shard
	// for the same time from the one value, not from two settings that must
	// match. Unset publishes nothing, and readers use their own default.
	shardCopy.Status.DrainHold = nil
	if r.DrainHold > 0 {
		shardCopy.Status.DrainHold = &metav1.Duration{Duration: r.DrainHold}
	}
	// ActiveSince follows the process, not the datapath: it is this process's
	// start, and moves to now when the API server was lost and is back. Neither
	// changes Ready, which is why the conditions alone cannot tell readers.
	key := client.ObjectKeyFromObject(shard)
	seq := r.gapSeq.Load()
	_, published := r.gapSeen[key]
	r.setActiveSince(shardCopy, r.gapSeen[key] != seq, !published)
	setEgressShardCondition(shardCopy, r.readyCondition())
	setEgressShardCondition(shardCopy, programmed)

	if err := r.Status().Update(ctx, shardCopy); err != nil {
		// A failed write is not a gap by itself: the probe decides, so a blip
		// shorter than CutOffAfter moves nothing.
		return fmt.Errorf("update EgressShard %s/%s status: %w", shard.Namespace, shard.Name, err)
	}
	if r.gapSeen == nil {
		r.gapSeen = map[types.NamespacedName]uint64{}
	}
	r.gapSeen[key] = seq
	if err := r.applyShardAdvertisement(ctx, shardCopy); err != nil {
		return fmt.Errorf("apply BGPAdvertisement for EgressShard %s/%s: %w", shard.Namespace, shard.Name, err)
	}
	return nil
}

// defaultProbeInterval is how often the reachability probe checks the API
// server. The cache hides a cut-off and no event arrives while the watch is
// down, so this is the one timer: stalled-watch detection, not polling for
// state a watch reports.
const defaultProbeInterval = 10 * time.Second

// defaultCutOffAfter is how long the API server must stay unreachable before
// its return counts as a gap. A shorter outage is a blip: the data plane
// kept serving and nodes failed nothing over.
const defaultCutOffAfter = 30 * time.Second

// probeTimeout bounds one probe request.
const probeTimeout = 5 * time.Second

// isConnectivityError reports whether err means the API server could not be
// reached, as opposed to an answer from it (a conflict, a forbidden, a
// throttle, a server error). Only the first means the shard may have been
// cut off.
func isConnectivityError(err error) bool {
	var status apierrors.APIStatus
	return err != nil && !errors.As(err, &status)
}

// probeStep checks the API server once. downSince is when the previous steps
// first found it unreachable, zero while it was reachable. It returns the
// new downSince. An answer from the server, even an error status, means it is
// reachable. A return after at least CutOffAfter of unreachability starts a
// new gap and sends an event so the shard republishes.
func (r *EgressShardReconciler) probeStep(ctx context.Context, downSince time.Time) time.Time {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	list := &bgpv1alpha1.EgressShardList{}
	err := r.Reader.List(pctx, list, client.Limit(1))
	now := r.now()
	if isConnectivityError(err) {
		if downSince.IsZero() {
			log.FromContext(ctx).Error(err, "egress shard cannot reach the API server", "nodeName", r.NodeName)
			return now
		}
		return downSince
	}
	if downSince.IsZero() {
		return time.Time{}
	}
	after := r.CutOffAfter
	if after <= 0 {
		after = defaultCutOffAfter
	}
	if now.Sub(downSince) >= after {
		r.gapSeq.Add(1)
		select {
		case r.gapEvents <- event.GenericEvent{Object: &bgpv1alpha1.EgressShard{}}:
		default:
		}
	}
	return time.Time{}
}

// watchReachability runs probeStep every ProbeInterval until ctx ends.
func (r *EgressShardReconciler) watchReachability(ctx context.Context) error {
	interval := r.ProbeInterval
	if interval <= 0 {
		interval = defaultProbeInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var downSince time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			downSince = r.probeStep(ctx, downSince)
		}
	}
}

// markColdStart records the process start as the time to publish, unless the
// datapath already holds an identity its predecessor programmed. Its maps are
// pinned, so that datapath kept translating through the restart and nothing
// moved off the shard: a rollout is not a recovery. A reboot clears the pins,
// so the shard comes up with nothing adopted and is held.
func (r *EgressShardReconciler) markColdStart() {
	if !r.startedAt.IsZero() {
		return
	}
	if r.Datapath != nil {
		if _, adopted := r.Datapath.Programmed(); adopted {
			return
		}
	}
	r.startedAt = r.now()
}

func (r *EgressShardReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// setActiveSince sets status.activeSince on shard: now when the API server was
// lost and is back (gap), else this process's cold start when this process has
// not published the shard yet (first) or the published value is older. The
// first publish replaces a later value too, so a host that rebooted with its
// clock behind is held. Later writes in the same process keep the value.
func (r *EgressShardReconciler) setActiveSince(shard *bgpv1alpha1.EgressShard, gap, first bool) {
	switch {
	case gap:
		t := metav1.NewTime(r.now())
		shard.Status.ActiveSince = &t
	case r.startedAt.IsZero():
	case first || shard.Status.ActiveSince == nil || shard.Status.ActiveSince.Time.Before(r.startedAt):
		t := metav1.NewTime(r.startedAt)
		shard.Status.ActiveSince = &t
	}
}

// addrString is addr's string form, or empty for the zero Addr rather than
// netip's "invalid IP".
func addrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

// shardAdvertisementName derives the deterministic BGPAdvertisement name for a
// EgressShard, so withdrawal keyed on a deletion event's name alone never needs
// to read the object it is naming. The "-sid" suffix predates the advertisement
// also carrying the shard address, and is kept rather than churning every
// existing shard's name for a cosmetic rename.
func shardAdvertisementName(shardName string) string {
	return shardName + "-sid"
}

// shardAdvertisementPrefixes builds the prefixes advertised for shard: the
// shard SID, which is the forward leg a tenant VRF's egress routes encapsulate
// toward, and the IPv6 shard address, which is the return leg a reply's
// destination is rewritten to and which needs a route back from wherever that
// reply's next hop is, not just from this node.
//
// The SID is advertised as its covering /64 -- Block and Node-ID, the shard's
// whole uSID identity -- not as a /128. A tenant VRF's egress route encapsulates
// toward this SID with that tenant's own 12-bit Argument written into it, so the
// destination differs per tenant and a /128 covers exactly one of them. The
// datapath already treats the top 64 bits as the shard's identity: see
// locator_matches in internal/plumbing/ebpf/natprog/nat.c, which deliberately
// does not compare the Argument, and locator_table's key in prog/usid.c. This
// makes the control plane agree with that.
//
// Whatever Argument the operator baked into the configured SID is therefore not
// advertised and carries no meaning; attachreg overwrites it per
// tenant. Reserving the Block and Node-ID for this shard alone is what the /64
// requires, which was already true -- locator_matches' doc comment spells out
// what reusing a co-located BGPRouter's Node-ID silently breaks, and program
// refuses a shard that does.
//
// The shard address stays a /128. It is an ordinary masquerade source address,
// not a uSID, and nothing varies below it.
//
// Status.ShardAddressIPv4 is deliberately absent. A NAT64 reply arrives from the
// IPv4 internet rather than across this fabric, so advertising that address into
// the EVPN mesh would not make it reachable by the party that needs to reach it;
// the underlay or an upstream announcement has to attract it to this node. See
// EgressShard's own field documentation.
//
// Either prefix may be independently unset -- a NAT64-only shard has no IPv6
// address, and a shard its node is not translating for has neither -- in which
// case it is omitted rather than failing the whole advertisement. Callers treat
// an empty result as nothing to advertise, not an error.
func shardAdvertisementPrefixes(shard *bgpv1alpha1.EgressShard) ([]bgpv1alpha1.Prefix, error) {
	var prefixes []bgpv1alpha1.Prefix

	if raw := shard.Status.ShardSID; raw != "" {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("parse %q: %w", raw, err)
		}
		if addr.BitLen() < uformat.LocatorBits {
			return nil, fmt.Errorf("parse %q: a shard SID must be an IPv6 address", raw)
		}
		prefixes = append(prefixes,
			bgpv1alpha1.Prefix(netip.PrefixFrom(addr, uformat.LocatorBits).Masked().String()))
	}

	if raw := shard.Status.ShardAddressIPv6; raw != "" {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("parse %q: %w", raw, err)
		}
		prefixes = append(prefixes, bgpv1alpha1.Prefix(netip.PrefixFrom(addr, addr.BitLen()).String()))
	}

	return prefixes, nil
}

// applyShardAdvertisement reconciles this shard's single BGPAdvertisement
// covering both prefixes, in the route-target-less, VRFID-less plain
// reachability shape the gateway's VIP advertisements use.
//
// With neither prefix set, which is a shard its node is not translating for,
// any advertisement left from an earlier identity is withdrawn. With no
// BGPRouter targeting this node yet it is a no-op rather than an error: the
// BGPRouter watch retries once one appears.
func (r *EgressShardReconciler) applyShardAdvertisement(ctx context.Context, shard *bgpv1alpha1.EgressShard) error {
	prefixes, err := shardAdvertisementPrefixes(shard)
	if err != nil {
		return fmt.Errorf("build advertised prefixes: %w", err)
	}
	if len(prefixes) == 0 {
		return withdrawShardAdvertisement(ctx, r.Client, shard.Namespace, shard.Name)
	}

	routerName, err := routerNameForNode(ctx, r.Client, shard.Namespace, r.NodeName)
	if err != nil {
		return fmt.Errorf("look up BGPRouter for node %s: %w", r.NodeName, err)
	}
	if routerName == "" {
		return nil
	}

	name := shardAdvertisementName(shard.Name)
	key := types.NamespacedName{Namespace: shard.Namespace, Name: name}
	want := bgpv1alpha1.BGPAdvertisementSpec{
		RouterRef:     bgpv1alpha1.RouterRef{Name: routerName},
		AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
		Prefixes:      prefixes,
	}

	// galactic-router writes this object's status, so a read can be stale by
	// the time it is updated. Retry a conflict against the latest object, and
	// skip the write when the spec already matches.
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		adv := &bgpv1alpha1.BGPAdvertisement{}
		err := r.Get(ctx, key, adv)
		switch {
		case apierrors.IsNotFound(err):
			adv = &bgpv1alpha1.BGPAdvertisement{
				ObjectMeta: metav1.ObjectMeta{Namespace: shard.Namespace, Name: name},
				Spec:       want,
			}
			if err := r.Create(ctx, adv); err != nil {
				return fmt.Errorf("create BGPAdvertisement %s: %w", name, err)
			}
			return nil
		case err != nil:
			return fmt.Errorf("get BGPAdvertisement %s: %w", name, err)
		}

		if shardAdvertisementSpecMatches(adv.Spec, want) {
			return nil
		}
		advCopy := adv.DeepCopy()
		advCopy.Spec.RouterRef = want.RouterRef
		advCopy.Spec.AddressFamily = want.AddressFamily
		advCopy.Spec.Prefixes = want.Prefixes
		if err := r.Update(ctx, advCopy); err != nil {
			return fmt.Errorf("update BGPAdvertisement %s: %w", name, err)
		}
		return nil
	})
}

// shardAdvertisementSpecMatches reports whether got already carries the router
// reference, address family and prefixes applyShardAdvertisement sets. Other
// spec fields are not applyShardAdvertisement's to manage and are ignored.
func shardAdvertisementSpecMatches(got, want bgpv1alpha1.BGPAdvertisementSpec) bool {
	return got.RouterRef == want.RouterRef &&
		got.AddressFamily == want.AddressFamily &&
		slices.Equal(got.Prefixes, want.Prefixes)
}

// withdrawShardAdvertisement deletes the BGPAdvertisement
// applyShardAdvertisement creates for shardName, if any. One that never existed
// or is already gone is not an error.
func withdrawShardAdvertisement(ctx context.Context, c client.Client, namespace, shardName string) error {
	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: shardAdvertisementName(shardName)},
	}
	if err := c.Delete(ctx, adv); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete BGPAdvertisement %s: %w", adv.Name, err)
	}
	return nil
}

// readyCondition computes the Ready condition from the datapath's current
// attachment state. A nil datapath, not expected in production, is treated as
// not attached rather than a panic.
func (r *EgressShardReconciler) readyCondition() metav1.Condition {
	if r.Disabled {
		return metav1.Condition{
			Type:    bgpv1alpha1.ConditionTypeReady,
			Status:  metav1.ConditionFalse,
			Reason:  reasonEgressDatapathDisabled,
			Message: "Egress translation datapath is turned off on this node",
		}
	}
	if r.Datapath != nil && r.Datapath.Attached() {
		if missing := r.Datapath.MissingUplinks(); len(missing) > 0 {
			return metav1.Condition{
				Type:   bgpv1alpha1.ConditionTypeReady,
				Status: metav1.ConditionFalse,
				Reason: reasonEgressDatapathUplinksMissing,
				Message: fmt.Sprintf("Egress translation datapath does not cover uplinks %s; "+
					"traffic arriving on them leaves untranslated", strings.Join(missing, ", ")),
			}
		}
		return metav1.Condition{
			Type:    bgpv1alpha1.ConditionTypeReady,
			Status:  metav1.ConditionTrue,
			Reason:  reasonEgressDatapathAttached,
			Message: "Egress translation datapath is attached and serving traffic",
		}
	}
	return metav1.Condition{
		Type:    bgpv1alpha1.ConditionTypeReady,
		Status:  metav1.ConditionFalse,
		Reason:  reasonEgressDatapathNotAttached,
		Message: "Egress translation datapath is not yet attached",
	}
}

// SetupWithManager registers the reconciler with the manager.
//
// The BGPRouter watch closes a startup race: without it, a EgressShard whose
// node's BGPRouter does not exist yet at first reconcile fails its router
// lookup once and gets no second chance until an unrelated event triggers a
// fresh reconcile. It also re-checks this node's shard against every
// BGPRouter's uSID identity whenever any of them changes, in any namespace,
// so a router created over the shard's Block and Node-ID unprograms it and
// one moved off them programs it again.
//
// The startup runnable closes another. The datapath's maps are pinned, so a
// restarted process inherits whatever identity its predecessor programmed. If
// this node's shard was deleted while no process was running and no other
// EgressShard exists, no event ever arrives to clear it, and the node would go
// on translating for a shard that no longer exists.
func (r *EgressShardReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.markColdStart()
	r.gapEvents = make(chan event.GenericEvent, 1)
	if r.Reader != nil {
		if err := mgr.Add(manager.RunnableFunc(r.watchReachability)); err != nil {
			return fmt.Errorf("add API reachability probe: %w", err)
		}
	}
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return nil
		}
		if err := r.syncNode(ctx); err != nil {
			// Not fatal: the next EgressShard event syncs again.
			log.FromContext(ctx).Error(err, "initial egress translation datapath sync", "nodeName", r.NodeName)
		}
		return nil
	})); err != nil {
		return fmt.Errorf("add initial EgressShard sync: %w", err)
	}

	b := ctrl.NewControllerManagedBy(mgr).
		For(&bgpv1alpha1.EgressShard{}).
		Watches(&bgpv1alpha1.BGPRouter{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, _ client.Object) []ctrlreconcile.Request {
				return r.nodeShardRequests(ctx)
			}),
		)
	b = b.WatchesRawSource(source.Channel(r.gapEvents, handler.EnqueueRequestsFromMapFunc(
		func(ctx context.Context, _ client.Object) []ctrlreconcile.Request {
			return r.nodeShardRequests(ctx)
		}),
	))
	if r.CoverageEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.CoverageEvents, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, _ client.Object) []ctrlreconcile.Request {
				return r.nodeShardRequests(ctx)
			}),
		))
	}
	return b.Named("egressshard").Complete(r)
}

// nodeShardRequests enqueues every EgressShard targeting this node. A change in
// this node's datapath concerns only those, and syncNode re-derives them all
// from any one request.
func (r *EgressShardReconciler) nodeShardRequests(ctx context.Context) []ctrlreconcile.Request {
	shardList := &bgpv1alpha1.EgressShardList{}
	if err := r.List(ctx, shardList); err != nil {
		log.FromContext(ctx).Error(err, "list EgressShards for datapath coverage change", "nodeName", r.NodeName)
		return nil
	}
	var reqs []ctrlreconcile.Request
	for _, s := range shardList.Items {
		if s.Spec.TargetRef.Name == r.NodeName {
			reqs = append(reqs, ctrlreconcile.Request{
				NamespacedName: types.NamespacedName{Namespace: s.Namespace, Name: s.Name},
			})
		}
	}
	return reqs
}
