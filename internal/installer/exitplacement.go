// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/exitplacement"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/metrics"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
)

// maxExitBlockBits is the longest private block a rule's workload may have:
// the low 32 bits of a source address carry the exit address, so a block longer
// than /96 cannot.
const maxExitBlockBits = 96

// exitSnapshot is what one placement pass reads. Synced is false until every
// informer has listed, and an unsynced snapshot's empty lists are not "no
// rules".
type exitSnapshot struct {
	Synced      bool
	Rules       []bgpv1alpha1.EgressExitRule
	Attachments []cloudv1alpha1.VPCAttachment
	Shards      []bgpv1alpha1.EgressShard
}

// exitInputs reads the objects dedicated placement is computed from.
type exitInputs interface {
	List(ctx context.Context) (exitSnapshot, error)
}

// shardConditionWriter writes a condition on a node's own EgressShard. The
// inputs implement it when the node may write shard status; a node that cannot
// still places workloads and only does not report the class gap.
type shardConditionWriter interface {
	SetShardCondition(ctx context.Context, shard *bgpv1alpha1.EgressShard, cond metav1.Condition) error
}

// exitTable is egress_dedicated_place and its locator set.
type exitTable interface {
	Sync(desired map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow, shardSIDs []netip.Addr) (
		egressroutemap.DedicatedResult, error)
}

// exitPlacement keeps egress_dedicated_place in line with the cluster's
// EgressExitRules: every workload that holds a rule and is attached to this
// node is sent to this node's own NAT shard. It applies only when the node runs
// ordered egress mode and has a local shard; otherwise the workloads are
// reported not applicable and get no row. It never uses another node's shard.
// See docs/nat/dedicated-egress.md.
//
// It is event driven. Changes to rules, attachments and shards kick it, as does
// every sweep of the egress group, which runs on each change of the local
// shard's path. The only timer it arms is the instant exitplacement.Plan
// reports as the next time its answer changes with no event: an attachment
// grace running out.
type exitPlacement struct {
	nodeName string
	pinDir   string
	// mode is the node's egress mode. Dedicated egress applies only in
	// ordered mode.
	mode config.EgressMode
	// classes are the translation classes the node routes: NAT66, and one per
	// configured NAT64 prefix. Fixed at construction.
	classes []egressroutemap.TranslationClass

	inputs  exitInputs
	placer  *exitplacement.Placer
	metrics *metrics.EgressControl
	// open opens the maps. A variable so tests supply a fake.
	open func() (exitTable, func(), error)
	// vrfTable gives the routing table of a VRF device by name.
	vrfTable func(name string) (uint32, error)

	trigger chan struct{}
	// syncGrace is how long watchSync waits before reporting an unsynced
	// watch. Set at construction and never changed, so tests shorten it
	// per instance.
	syncGrace time.Duration
	// readLocalShards reads egress_local_shard. A variable so tests supply
	// rows.
	readLocalShards func() (map[uint32]egressroutemap.LocalShard, bool)
	// localRows and localSIDs are the local-shard view of the sweep in
	// progress: the rows by VRF table, and the SID of each local candidate
	// shard by name. Written and read by the sweep only.
	localRows map[uint32]egressroutemap.LocalShard
	localSIDs map[string]netip.Addr

	mu    sync.Mutex
	timer *time.Timer
	last  map[exitplacement.Workload]exitplacement.State
}

func newExitPlacement(
	nodeName, pinDir string, mode config.EgressMode, classes []egressroutemap.TranslationClass, inputs exitInputs,
	ctl *metrics.EgressControl,
) *exitPlacement {
	placer := exitplacement.NewPlacer(exitplacement.SystemClock{})
	p := &exitPlacement{
		nodeName: nodeName, pinDir: pinDir, mode: mode, classes: classes, inputs: inputs, placer: placer,
		metrics: ctl, vrfTable: linkVRFTable,
		syncGrace: exitWatchSyncGrace,
		trigger:   make(chan struct{}, 1), last: map[exitplacement.Workload]exitplacement.State{},
	}
	p.open = func() (exitTable, func(), error) {
		table, closer, err := egressroutemap.OpenPinnedDedicatedTable(pinDir)
		if err != nil {
			return nil, nil, err
		}
		return table, func() { _ = closer.Close() }, nil
	}
	p.readLocalShards = func() (map[uint32]egressroutemap.LocalShard, bool) { return readLocalShards(pinDir) }
	placer.LocalReady = p.localReady
	return p
}

// localReady reports whether the VRF routing table tableID has a ready path
// into the local shard named shard: the same test ordinary placement uses to
// send a VPC's tenants to this node's own shard, an egress_local_shard row for
// the table that names the shard. Like ordinary placement, it compares the
// locator key, the block and node ID in the SID's top 64 bits, not the whole
// SID, so the two cannot disagree about which shard a row names. It reads the
// rows and SIDs of the sweep in progress, and is only called by it.
func (p *exitPlacement) localReady(tableID uint32, shard string) bool {
	row, ok := p.localRows[tableID]
	if !ok {
		return false
	}
	sid, ok := p.localSIDs[shard]
	if !ok {
		return false
	}
	want, err := uformat.LocatorKeyFromAddr(row.ShardSID.Unmap())
	if err != nil {
		return false
	}
	have, err := uformat.LocatorKeyFromAddr(sid.Unmap())
	return err == nil && want == have
}

func linkVRFTable(name string) (uint32, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0, err
	}
	vrf, ok := link.(*netlink.Vrf)
	if !ok {
		return 0, fmt.Errorf("%s is not a VRF device", name)
	}
	return vrf.Table, nil
}

// kick asks for a pass without blocking.
func (p *exitPlacement) kick() {
	select {
	case p.trigger <- struct{}{}:
	default:
	}
}

// run passes on every kick until ctx ends.
func (p *exitPlacement) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.trigger:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(egressGroupDebounce):
		}
		p.pass(ctx)
	}
}

// pass runs one placement and arms the timer for the next instant it can
// change on its own.
func (p *exitPlacement) pass(ctx context.Context) {
	recheck, err := p.sweep(ctx)
	if err != nil {
		slog.Error("Dedicated egress placement failed; the datapath keeps its last rows", "err", err)
		p.metrics.SweepError("dedicated")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	switch {
	case err != nil:
		p.timer = time.AfterFunc(egressGroupStaleRetry*5, p.kick)
	case !recheck.IsZero():
		p.timer = time.AfterFunc(max(time.Until(recheck), time.Millisecond), p.kick)
	}
}

// sweep computes the plan and writes it. It returns the plan's recheck time.
func (p *exitPlacement) sweep(ctx context.Context) (time.Time, error) {
	snap, err := p.inputs.List(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !snap.Synced {
		return time.Time{}, nil
	}
	p.metrics.SetDedicatedWatchSynced(true)
	table, closeTable, err := p.open()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// A datapath older than the maps cannot place a workload.
			return time.Time{}, nil
		}
		return time.Time{}, err
	}
	defer closeTable()

	// With no rule there is nothing to place, and where dedicated egress does
	// not apply no shard is read: the datapath's locator set stays empty, so
	// every packet takes the path it took before dedicated placement existed.
	rules := p.rules(snap.Rules)
	var (
		shards []exitplacement.Shard
		routes map[string]egressroutemap.DedicatedRow
		sids   []netip.Addr
	)
	p.localRows, p.localSIDs = nil, map[string]netip.Addr{}
	p.placer.NotApplicable = p.notApplicable(snap.Shards)
	p.reportClassGap(ctx, snap.Shards, p.placer.NotApplicable == "")
	if len(rules) > 0 && p.placer.NotApplicable == "" {
		if rows, ok := p.readLocalShards(); ok {
			p.localRows = rows
		}
		shards, routes, sids = p.shards(snap.Shards)
	}
	plan := p.placer.Plan(rules, shards, p.attachments(snap.Attachments))

	desired := make(map[egressroutemap.DedicatedKey]egressroutemap.DedicatedRow, len(plan.Entries))
	for key, name := range plan.Entries {
		row, ok := routes[name]
		if !ok {
			continue
		}
		desired[egressroutemap.DedicatedKey{TableID: key.TableID, Block: key.Block}] = row
	}
	if len(desired) == 0 {
		// No row, so no packet can use a shard locator.
		sids = nil
	}
	res, err := table.Sync(desired, sids)
	p.report(plan)
	if res.Put > 0 || res.Deleted > 0 {
		slog.Info("Dedicated egress placement updated", "put", res.Put, "deleted", res.Deleted,
			"unchanged", res.Unchanged)
	}
	return plan.Recheck, err
}

// reportClassGap records on the node's own EgressShard whether the shard
// translates every class the node routes, in its NodeClassesServed condition.
// A node whose prefix list differs from its shard's cannot place a workload on
// the shard (see servesEveryClass), and the shard's rule controller reads the
// condition to say so on each rule's status. It writes only when the condition
// changes, and only once the shard has published its identity, so a shard that
// has not filled its status yet is not reported as a gap. Where placement does
// not apply (applies is false), a gap recorded earlier is withdrawn: the
// condition becomes Unknown with reason NotApplicable, so a rule does not keep
// reading PlacementGap for a node that places nothing.
func (p *exitPlacement) reportClassGap(ctx context.Context, list []bgpv1alpha1.EgressShard, applies bool) {
	w, ok := p.inputs.(shardConditionWriter)
	if !ok {
		return
	}
	for i := range list {
		s := &list[i]
		if !targetsNode(s.Spec.TargetRef, p.nodeName) || !s.DeletionTimestamp.IsZero() {
			continue
		}
		if _, ok := exitplacement.PublishedSIDIgnoringGate(s); !ok {
			continue
		}
		want := metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeNodeClassesServed, Status: metav1.ConditionTrue,
			Reason:  bgpv1alpha1.NodeClassesServedReasonServed,
			Message: "the shard translates every class its node routes",
		}
		if !applies {
			// Only a recorded gap is withdrawn. A node that never reported one
			// has nothing to clear.
			if have := meta.FindStatusCondition(s.Status.Conditions, want.Type); have == nil ||
				have.Status != metav1.ConditionFalse {
				continue
			}
			want.Status, want.Reason = metav1.ConditionUnknown, bgpv1alpha1.NodeClassesServedReasonNotApplicable
			want.Message = "dedicated egress placement does not apply on this node"
		} else if missing := unservedClasses(s.Status, p.classes); len(missing) > 0 {
			want.Status, want.Reason = metav1.ConditionFalse, bgpv1alpha1.NodeClassesServedReasonClassNotServed
			want.Message = fmt.Sprintf("the node routes %s, which the shard does not translate", strings.Join(missing, ", "))
		}
		if have := meta.FindStatusCondition(s.Status.Conditions, want.Type); have != nil &&
			have.Status == want.Status && have.Reason == want.Reason && have.Message == want.Message {
			continue
		}
		if err := w.SetShardCondition(ctx, s, want); err != nil {
			slog.Warn("Could not record the node's translation classes on its EgressShard", "shard", s.Name, "err", err)
			p.metrics.SweepError("dedicated")
		}
	}
}

// unservedClasses names the classes the shard with status does not translate:
// "NAT66", or "NAT64 prefix <p>".
func unservedClasses(status bgpv1alpha1.EgressShardStatus, classes []egressroutemap.TranslationClass) []string {
	var out []string
	for _, class := range classes {
		if translates(status, class) {
			continue
		}
		if class.NAT64 {
			out = append(out, "NAT64 prefix "+class.Prefix.String())
		} else {
			out = append(out, "NAT66")
		}
	}
	return out
}

// notApplicable says why dedicated egress does not apply on this node, or the
// empty string when it does: the node runs hashed egress mode, or no
// EgressShard targets it. A node never places a ruled workload on another
// node's shard, and no node ranks the shard pool for one.
func (p *exitPlacement) notApplicable(list []bgpv1alpha1.EgressShard) string {
	if p.mode != config.EgressModeOrdered {
		return "dedicated egress needs ordered egress mode; this node runs " + string(p.mode) + " mode"
	}
	for i := range list {
		if targetsNode(list[i].Spec.TargetRef, p.nodeName) && list[i].DeletionTimestamp.IsZero() {
			return ""
		}
	}
	return "no NAT shard runs on this node"
}

// shards turns this node's own EgressShard into the one placement shard, its
// row, and the SID of every published shard for the locator set. Only the
// node's own shard is a candidate and no route to another shard is resolved. The shard is a candidate when it has a
// SID, is Programmed and Ready, the evidence the shard's own advertisement is
// built from (exitplacement.PublishedSID); it serves every translation class
// the node routes (see servesEveryClass); and it holds the workload's rule,
// which the Rule's Holders carry (exitplacement.RuleHolders). A drain is not
// read: a draining local shard keeps serving. It is usable through the
// egress_local_shard row of the workload's VRF, see localReady.
func (p *exitPlacement) shards(list []bgpv1alpha1.EgressShard) (
	[]exitplacement.Shard, map[string]egressroutemap.DedicatedRow, []netip.Addr,
) {
	var (
		out    []exitplacement.Shard
		routes = map[string]egressroutemap.DedicatedRow{}
		sids   []netip.Addr
	)
	for i := range list {
		s := &list[i]
		if _, ok := exitplacement.PublishedSIDIgnoringGate(s); !ok {
			continue
		}
		sid := net.ParseIP(s.Status.ShardSID)
		addr, ok := netip.AddrFromSlice(sid)
		if sid == nil || !ok || !servesEveryClass(s, p.classes) {
			continue
		}
		// Every published shard stays in the locator set, the node's own and
		// the others, gated or not. The datapath applies a workload's row only
		// when the route it resolved points at a listed locator or at the
		// local class route, and the ordered route can point at any shard. The
		// set is what lets the row override a route toward a remote shard, and
		// it keeps a workload configured to a gated shard off that shard's
		// shared address. Only the node's own shard is a candidate, and no
		// next hop is resolved for the others.
		sids = append(sids, addr.Unmap())
		if !targetsNode(s.Spec.TargetRef, p.nodeName) || s.Spec.DisableDedicatedEgress {
			continue
		}
		p.localSIDs[s.Name] = addr.Unmap()
		routes[s.Name] = egressroutemap.DedicatedRow{SID: addr.Unmap(), LinkIndex: egressroutemap.DedicatedLocalLink}
		out = append(out, exitplacement.Shard{Name: s.Name, Local: true})
	}
	return out, routes, sids
}

// servesEveryClass reports whether shard can take a ruled workload's flows of
// every translation class the node routes. A dedicated row replaces the group
// for all of the workload's flows, NAT64 and shared-address ones included, so a
// shard that cannot translate one of the classes would break that class for
// the workload. When the local shard does not qualify, the workload falls back
// to ordinary placement and the gap is reported.
func servesEveryClass(shard *bgpv1alpha1.EgressShard, classes []egressroutemap.TranslationClass) bool {
	for _, class := range classes {
		if !translates(shard.Status, class) {
			return false
		}
	}
	return true
}

func (p *exitPlacement) rules(list []bgpv1alpha1.EgressExitRule) []exitplacement.Rule {
	out := make([]exitplacement.Rule, 0, len(list))
	for i := range list {
		r := &list[i]
		if !r.DeletionTimestamp.IsZero() {
			continue
		}
		ref := r.Spec.WorkloadRef
		out = append(out, exitplacement.Rule{
			Workload: exitplacement.Workload{Namespace: ref.Namespace, Attachment: ref.VPCAttachmentRef},
			VPC:      ref.VPCRef,
			Holders:  exitplacement.RuleHolders(r),
		})
	}
	return out
}

// attachments resolves the VPCAttachments on this node that have a block the
// datapath can key by: an IPv6 pod subnet no longer than /96, in a VRF the node
// has. An attachment with none is absent, which placement reports as
// unresolved, or holds for its grace when it had one a moment ago.
func (p *exitPlacement) attachments(
	list []cloudv1alpha1.VPCAttachment,
) map[exitplacement.Workload]exitplacement.Attachment {
	out := map[exitplacement.Workload]exitplacement.Attachment{}
	for i := range list {
		a := &list[i]
		if a.Status.Node != p.nodeName || a.Status.PodSubnet == "" || a.Status.VRFInterface == "" ||
			!a.DeletionTimestamp.IsZero() {
			continue
		}
		block, err := netip.ParsePrefix(a.Status.PodSubnet)
		if err != nil || !block.Addr().Is6() || block.Addr().Is4In6() || block.Bits() > maxExitBlockBits {
			continue
		}
		table, err := p.vrfTable(a.Status.VRFInterface)
		if err != nil {
			slog.Warn("Dedicated egress: could not read the attachment's VRF table",
				"attachment", a.Namespace+"/"+a.Name, "vrf", a.Status.VRFInterface, "err", err)
			continue
		}
		out[exitplacement.Workload{Namespace: a.Namespace, Attachment: a.Name}] = exitplacement.Attachment{
			VPC: a.Spec.VPC.Name, TableID: table, Block: block.Masked(),
		}
	}
	return out
}

// report exports the placement counts and logs each workload whose state
// changed, so a gap or a not-applicable node is said once rather than every pass.
func (p *exitPlacement) report(plan exitplacement.Plan) {
	counts := make(map[string]int, len(exitplacement.States))
	for _, s := range exitplacement.States {
		counts[string(s)] = 0
	}
	now := make(map[exitplacement.Workload]exitplacement.State, len(plan.Placements))
	for _, pl := range plan.Placements {
		counts[string(pl.State)]++
		now[pl.Workload] = pl.State
		if before, seen := p.last[pl.Workload]; !seen || before != pl.State {
			level := slog.LevelInfo
			if pl.State == exitplacement.StateGap {
				// No usable shard: the workload's flows fall back to ordinary
				// placement and replies to its dedicated addresses may not
				// return. The shard programming task shows it in rule status.
				level = slog.LevelWarn
			}
			slog.Log(context.Background(), level, "Dedicated egress placement",
				"workload", pl.Workload.String(), "state", string(pl.State),
				"active", pl.Active, "blocked", pl.Blocked, "reason", pl.Reason)
		}
	}
	p.last = now
	p.metrics.SetDedicatedPlacements(counts)
}

// cacheExitInputs lists the placement inputs from a controller-runtime cache.
type cacheExitInputs struct {
	reader         client.Reader
	writer         client.Client
	synced         atomic.Bool
	shardNamespace string
}

// SetShardCondition writes cond on shard's status by server-side apply under
// the field manager galactic-cni, so it never replaces a condition another
// writer owns.
func (c *cacheExitInputs) SetShardCondition(
	ctx context.Context, shard *bgpv1alpha1.EgressShard, cond metav1.Condition,
) error {
	if c.writer == nil {
		return errors.New("no client to write the EgressShard status")
	}
	cond.ObservedGeneration = shard.Generation
	cond.LastTransitionTime = metav1.Now()
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": bgpv1alpha1.GroupVersion.String(),
		"kind":       "EgressShard",
		"metadata":   map[string]any{"name": shard.Name, "namespace": shard.Namespace},
		"status": map[string]any{"conditions": []any{map[string]any{
			"type": cond.Type, "status": string(cond.Status), "reason": cond.Reason, "message": cond.Message,
			"observedGeneration": cond.ObservedGeneration,
			"lastTransitionTime": cond.LastTransitionTime.UTC().Format(time.RFC3339),
		}}},
	}}
	err := c.writer.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner("galactic-cni"), client.ForceOwnership)
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func (c *cacheExitInputs) List(ctx context.Context) (exitSnapshot, error) {
	if !c.synced.Load() {
		return exitSnapshot{}, nil
	}
	snap := exitSnapshot{Synced: true}
	var rules bgpv1alpha1.EgressExitRuleList
	if err := c.reader.List(ctx, &rules); err != nil {
		return exitSnapshot{}, fmt.Errorf("list EgressExitRules: %w", err)
	}
	var atts cloudv1alpha1.VPCAttachmentList
	if err := c.reader.List(ctx, &atts); err != nil {
		return exitSnapshot{}, fmt.Errorf("list VPCAttachments: %w", err)
	}
	var shards bgpv1alpha1.EgressShardList
	if err := c.reader.List(ctx, &shards, client.InNamespace(c.shardNamespace)); err != nil {
		return exitSnapshot{}, fmt.Errorf("list EgressShards: %w", err)
	}
	snap.Rules, snap.Attachments, snap.Shards = rules.Items, atts.Items, shards.Items
	return snap, nil
}

// trimVPCAttachment is the cache transform for VPCAttachments. Every node
// lists and watches every attachment in the cluster, because the CRD declares
// no selectable field a server-side selector on status.node could use, so each
// object is cut down to what placement reads before it is stored. An
// attachment on another node keeps only its identity and node, which is enough
// to tell it is not ours; the block and VRF are kept for this node's
// attachments alone. Scale assumption: the cluster's attachment count times a
// few hundred bytes of identity fits comfortably in galactic-cni's memory, and
// the list on start is one request per node.
func trimVPCAttachment(nodeName string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		a, ok := obj.(*cloudv1alpha1.VPCAttachment)
		if !ok {
			return obj, nil
		}
		out := &cloudv1alpha1.VPCAttachment{
			TypeMeta: a.TypeMeta,
			ObjectMeta: metav1.ObjectMeta{
				Name: a.Name, Namespace: a.Namespace, UID: a.UID, ResourceVersion: a.ResourceVersion,
				DeletionTimestamp: a.DeletionTimestamp,
			},
		}
		out.Spec.VPC = a.Spec.VPC
		out.Status.Node = a.Status.Node
		if a.Status.Node == nodeName {
			out.Status.PodSubnet = a.Status.PodSubnet
			out.Status.VRFInterface = a.Status.VRFInterface
		}
		return out, nil
	}
}

// attachmentEventHandler kicks onChange for a VPCAttachment event only when the
// attachment is on this node before or after it, so another node's churn does
// not cause a pass here.
func attachmentEventHandler(nodeName string, onChange func()) toolscache.ResourceEventHandler {
	onNode := func(obj any) bool {
		if tomb, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
			obj = tomb.Obj
		}
		a, ok := obj.(*cloudv1alpha1.VPCAttachment)
		return !ok || a.Status.Node == nodeName
	}
	return toolscache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if onNode(obj) {
				onChange()
			}
		},
		UpdateFunc: func(oldObj, newObj any) {
			if onNode(oldObj) || onNode(newObj) {
				onChange()
			}
		},
		DeleteFunc: func(obj any) {
			if onNode(obj) {
				onChange()
			}
		},
	}
}

// startExitPlacementWatch starts informers on EgressExitRules, VPCAttachments
// and the namespace's EgressShards for the life of ctx, kicking onChange on
// every event that can change a placement on nodeName. It returns once they
// are registered, not once they have synced; see watchSync for a watch that
// never does.
func startExitPlacementWatch(
	ctx context.Context, shardNamespace, nodeName string, onChange func(),
) (exitInputs, error) {
	restConfig, err := newRestConfigFn()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster config: %w", err)
	}
	c, err := cache.New(restConfig, cache.Options{
		Scheme: scheme,
		ByObject: map[client.Object]cache.ByObject{
			&bgpv1alpha1.EgressShard{}:     {Namespaces: map[string]cache.Config{shardNamespace: {}}},
			&cloudv1alpha1.VPCAttachment{}: {Transform: trimVPCAttachment(nodeName)},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("create dedicated egress cache: %w", err)
	}
	all := toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { onChange() },
		UpdateFunc: func(any, any) { onChange() },
		DeleteFunc: func(any) { onChange() },
	}
	handlers := map[client.Object]toolscache.ResourceEventHandler{
		&bgpv1alpha1.EgressExitRule{}:  all,
		&cloudv1alpha1.VPCAttachment{}: attachmentEventHandler(nodeName, onChange),
		&bgpv1alpha1.EgressShard{}:     all,
	}
	for obj, handler := range handlers {
		informer, err := c.GetInformer(ctx, obj, cache.BlockUntilSynced(false))
		if err != nil {
			return nil, fmt.Errorf("get %T informer: %w", obj, err)
		}
		if _, err := informer.AddEventHandler(handler); err != nil {
			return nil, fmt.Errorf("watch %T: %w", obj, err)
		}
	}
	inputs := &cacheExitInputs{reader: c, shardNamespace: shardNamespace}
	if w, err := client.New(restConfig, client.Options{Scheme: scheme}); err != nil {
		slog.Warn("Dedicated egress placement cannot write EgressShard status; a class gap shows only in the "+
			"node metric and log", "err", err)
	} else {
		inputs.writer = w
	}
	go func() {
		if err := c.Start(ctx); err != nil {
			slog.Error("Dedicated egress watch stopped", "err", err)
		}
	}()
	go func() {
		if c.WaitForCacheSync(ctx) {
			inputs.synced.Store(true)
			onChange()
		}
	}()
	return inputs, nil
}

// newExitPlacementFn is a variable so tests can fake the datapath maps of the
// placement startExitPlacement builds.
var newExitPlacementFn = newExitPlacement

// startExitPlacementFn is a variable so tests can substitute fake inputs.
var startExitPlacementFn = startExitPlacementWatch

// startExitPlacement starts dedicated egress placement beside g's sweep. A
// failure to start is logged and leaves ordinary placement in force: no
// workload gets a row.
func startExitPlacement(ctx context.Context, g *egressGroup, namespace string, ctl *metrics.EgressControl) {
	p := newExitPlacementFn(g.nodeName, g.pinDir, g.cfg.Mode, g.classes, nil, ctl)
	inputs, err := startExitPlacementFn(ctx, namespace, g.nodeName, p.kick)
	if err != nil {
		slog.Error("Dedicated egress placement: the rule watch failed to start; workloads keep ordinary placement",
			"err", err)
		return
	}
	p.inputs = inputs
	// A sweep of the egress group follows every change of the local shard's
	// path, so it is also the signal to re-place.
	g.afterSweep = p.kick
	go p.run(ctx)
	go p.watchSync(ctx)
	p.kick()
	slog.Info("Dedicated egress placement running", "mode", g.cfg.Mode, "resource_namespace", namespace)
}

// exitWatchSyncGrace is how long the informers get to list the cluster before
// a watch that has not synced is reported. A watch whose list or watch call is
// refused, as when the node's role lacks the permission, retries forever and
// never reports synced, so without this check placement would do nothing and
// say nothing. It is stall detection, the one timer here besides the plan's
// own deadlines.
const exitWatchSyncGrace = 2 * time.Minute

// watchSync reports a watch that has not synced within p.syncGrace, and
// every grace period after that until it does: an error log naming the likely
// cause, the watch sweep error counter, and a synced gauge of 0. It sets the
// gauge to 1 and returns once the watch has synced.
func (p *exitPlacement) watchSync(ctx context.Context) {
	p.metrics.SetDedicatedWatchSynced(false)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(p.syncGrace):
		}
		snap, err := p.inputs.List(ctx)
		if err == nil && snap.Synced {
			p.metrics.SetDedicatedWatchSynced(true)
			return
		}
		p.metrics.SetDedicatedWatchSynced(false)
		p.metrics.SweepError("watch")
		slog.Error("Dedicated egress placement: the EgressExitRule, VPCAttachment and EgressShard watch has not synced; "+
			"no workload is placed until it does. Check that galactic-cni may list and watch egressexitrules, "+
			"vpcattachments and egressshards",
			"after", p.syncGrace, "err", err)
	}
}
