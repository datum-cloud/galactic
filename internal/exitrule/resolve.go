// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// Reasons the shard reports in a rule's per-shard status.
const (
	ReasonApplied             = "Applied"
	ReasonRebindGrace         = "RebindGrace"
	ReasonConflicting         = "Conflicting"
	ReasonNotSelected         = "NotSelected"
	ReasonWorkloadOnOtherNode = "WorkloadOnOtherNode"
	ReasonNoLocalShard        = "NoLocalShard"
	ReasonHashedEgressMode    = "HashedEgressMode"
	ReasonUnresolved          = "WorkloadUnresolved"
	ReasonOutsideVPC          = "OutsideVPC"
	ReasonSourceCheck         = "SourceCheckNotEnforced"
	ReasonFamilyNotServed     = "FamilyNotServed"
	ReasonPlacementGap        = "PlacementGap"
	ReasonBudgetExceeded      = "BudgetExceeded"
	ReasonAddressInUse        = "AddressInUse"
	ReasonWriteFailed         = "WriteFailed"
	ReasonCoversNodeAddress   = "PrefixCoversNodeAddress"
	ReasonTooManyEntries      = "TooManyEntries"
	ReasonShardNotProgrammed  = "ShardNotProgrammed"
)

// workload is a rule's workload as the datapath names it.
type workload struct {
	VPC      string
	Blocks   []netip.Prefix
	EncapSrc netip.Addr
	// Argument is the VPC's Argument on the workload's node.
	Argument uint16
}

// resolution is what a rule's workload reference resolves to now.
type resolution struct {
	wl workload

	// resolved is set when the attachment and its block were found, and peer
	// then names its VPC, node and attachment for the peer check.
	resolved bool
	peer     peerRef

	// unresolved is set while the reference names no usable attachment yet or
	// any more; the rule keeps its previous entries for the grace period.
	unresolved       bool
	unresolvedReason string
	unresolvedMsg    string

	// refuse is set when the rule must not be programmed and gets no grace:
	// the attachment is outside the named VPC, or the source check does not
	// cover it.
	refuse    string
	refuseMsg string
	// refuseGrace is set when the refusal is only that the source check has
	// not examined the attachment yet, which a recreated advertisement shows
	// until galactic-cni annotates it. A rule that holds entries keeps them for
	// the rebind grace; an explicit "not eligible" has no grace.
	refuseGrace bool

	status *bgpv1alpha1.EgressExitRuleResolved
	conds  []metav1.Condition
}

func cond(t string, s metav1.ConditionStatus, reason, msg string) metav1.Condition {
	return metav1.Condition{Type: t, Status: s, Reason: reason, Message: msg}
}

// resolve reads the rule's attachment, its advertisement and its router, from
// which it derives the workload's private blocks, its VPC argument and its
// source SID.
func resolve(
	ctx context.Context, c client.Reader, rule *bgpv1alpha1.EgressExitRule, advNamespace string, peers *peerChecker,
) (resolution, error) {
	ref := rule.Spec.WorkloadRef
	var r resolution
	unresolved := func(reason, msg string) {
		r.unresolved, r.unresolvedReason, r.unresolvedMsg = true, ReasonUnresolved, msg
		r.conds = append(r.conds, cond(bgpv1alpha1.EgressExitRuleConditionWorkloadResolved,
			metav1.ConditionFalse, reason, msg))
	}

	var att cloudv1alpha1.VPCAttachment
	err := c.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.VPCAttachmentRef}, &att)
	switch {
	case apierrors.IsNotFound(err):
		unresolved(bgpv1alpha1.EgressExitRuleReasonAttachmentNotFound,
			fmt.Sprintf("no VPCAttachment %s/%s", ref.Namespace, ref.VPCAttachmentRef))
		r.conds = append(r.conds, cond(bgpv1alpha1.EgressExitRuleConditionAttachmentInVPC,
			metav1.ConditionUnknown, bgpv1alpha1.EgressExitRuleReasonAttachmentNotFound, "the attachment does not exist"),
			cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced, metav1.ConditionUnknown,
				ReasonUnresolved, "the workload is not resolved"))
		return r, nil
	case err != nil:
		return r, fmt.Errorf("get VPCAttachment %s/%s: %w", ref.Namespace, ref.VPCAttachmentRef, err)
	}

	if att.Spec.VPC.Name != ref.VPCRef {
		msg := fmt.Sprintf("VPCAttachment %s belongs to VPC %s, not %s", att.Name, att.Spec.VPC.Name, ref.VPCRef)
		r.conds = append(r.conds,
			cond(bgpv1alpha1.EgressExitRuleConditionWorkloadResolved, metav1.ConditionTrue,
				bgpv1alpha1.EgressExitRuleReasonResolved, "the attachment exists"),
			cond(bgpv1alpha1.EgressExitRuleConditionAttachmentInVPC, metav1.ConditionFalse,
				bgpv1alpha1.EgressExitRuleReasonOutsideVPC, msg),
			cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced, metav1.ConditionUnknown,
				ReasonOutsideVPC, "the attachment is outside the named VPC"))
		r.refuse, r.refuseMsg = ReasonOutsideVPC, msg
		return r, nil
	}
	inVPC := cond(bgpv1alpha1.EgressExitRuleConditionAttachmentInVPC, metav1.ConditionTrue,
		bgpv1alpha1.EgressExitRuleReasonInVPC, "the attachment belongs to the named VPC")

	st := att.Status
	if st.VPC == "" || st.VPCAttachment == "" || st.Node == "" {
		unresolved(bgpv1alpha1.EgressExitRuleReasonBlockPending,
			fmt.Sprintf("VPCAttachment %s has no node or identifiers yet", att.Name))
		r.conds = append(r.conds, inVPC, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionUnknown, ReasonUnresolved, "the workload is not resolved"))
		return r, nil
	}

	var adv bgpv1alpha1.BGPAdvertisement
	advKey := types.NamespacedName{
		Namespace: advNamespace, Name: crdnames.BGPAdvertisementName(st.VPC, st.VPCAttachment, st.Node),
	}
	switch err := c.Get(ctx, advKey, &adv); {
	case apierrors.IsNotFound(err):
		unresolved(bgpv1alpha1.EgressExitRuleReasonBlockPending, "the attachment's block is not advertised yet")
		r.conds = append(r.conds, inVPC, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionUnknown, ReasonUnresolved, "the workload is not resolved"))
		return r, nil
	case err != nil:
		return r, fmt.Errorf("get BGPAdvertisement %s: %w", advKey.Name, err)
	}

	var blocks []netip.Prefix
	for _, p := range adv.Spec.Prefixes {
		prefix, err := netip.ParsePrefix(string(p))
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			continue
		}
		blocks = append(blocks, prefix.Masked())
	}
	if len(blocks) == 0 || adv.Spec.VRFID == nil {
		unresolved(bgpv1alpha1.EgressExitRuleReasonBlockPending, "the attachment has no private IPv6 block yet")
		r.conds = append(r.conds, inVPC, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionUnknown, ReasonUnresolved, "the workload is not resolved"))
		return r, nil
	}

	var router bgpv1alpha1.BGPRouter
	routerKey := types.NamespacedName{Namespace: adv.Namespace, Name: adv.Spec.RouterRef.Name}
	switch err := c.Get(ctx, routerKey, &router); {
	case apierrors.IsNotFound(err):
		unresolved(bgpv1alpha1.EgressExitRuleReasonBlockPending,
			fmt.Sprintf("BGPRouter %s of the attachment's node does not exist", routerKey.Name))
		r.conds = append(r.conds, inVPC, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionUnknown, ReasonUnresolved, "the workload is not resolved"))
		return r, nil
	case err != nil:
		return r, fmt.Errorf("get BGPRouter %s: %w", routerKey.Name, err)
	}
	encap, err := srv6.ComputeSID(router.Spec.SRv6Locator, router.Spec.NodeID, *adv.Spec.VRFID,
		bgpv1alpha1.SRv6FunctionEndDT46)
	if err != nil {
		unresolved(bgpv1alpha1.EgressExitRuleReasonBlockPending,
			fmt.Sprintf("cannot derive the workload's source SID: %v", err))
		r.conds = append(r.conds, inVPC, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionUnknown, ReasonUnresolved, "the workload is not resolved"))
		return r, nil
	}

	r.resolved = true
	r.peer = peerRef{router: adv.Spec.RouterRef.Name, vpc: st.VPC, node: st.Node, self: adv.Name, vrf: *adv.Spec.VRFID}
	r.wl = workload{VPC: st.VPC, Blocks: blocks, EncapSrc: encap, Argument: uint16(*adv.Spec.VRFID)}
	r.status = &bgpv1alpha1.EgressExitRuleResolved{VPC: st.VPC, Block: blocks[0].String()}
	r.conds = append(r.conds,
		cond(bgpv1alpha1.EgressExitRuleConditionWorkloadResolved, metav1.ConditionTrue,
			bgpv1alpha1.EgressExitRuleReasonResolved, "the attachment and its block were found"),
		inVPC)

	// Eligible says the check could cover the attachment; only enforced says it
	// does. The exit block a rule's workload is matched by is shared by every
	// attachment of its VPC on the node, so each of them must be enforced too.
	// An advertisement no one has annotated yet, as a recreated attachment's is,
	// gets the rebind grace; everything else is refused at once.
	notEnforced := func(msg string, grace bool) {
		r.conds = append(r.conds, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionFalse, "NotEnforced", msg))
		r.refuse, r.refuseMsg, r.refuseGrace = ReasonSourceCheck, msg, grace
	}
	// The peers are checked first and on their own, so a recreated holder
	// advertisement with no annotation yet never graces an unenforced neighbour.
	verdict, err := uncheckedPeers(ctx, peers, r.peer)
	if err != nil {
		return r, err
	}
	eligible := adv.Annotations[crdnames.AnnotationSourceCheckEligible]
	switch {
	case verdict.bad != "":
		notEnforced(verdict.bad, false)
	case eligible == crdnames.AnnotationSourceCheckIneligibleValue:
		why := adv.Annotations[crdnames.AnnotationSourceCheckReason]
		if why == "" {
			why = "NotEligible"
		}
		notEnforced("the source check cannot cover the attachment: "+why, false)
	case eligible == "":
		notEnforced("the attachment has not been examined by the source check yet", true)
	case !isEnforced(&adv):
		notEnforced("the source check is not enforced for the attachment yet", false)
	case verdict.fresh != "":
		// A new neighbour that galactic-cni has not marked yet: the rule's
		// entries stay for peerGrace, and a rule not programmed yet waits.
		notEnforced(verdict.fresh, true)
	default:
		r.conds = append(r.conds, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionTrue, "Enforced",
			"the source address of every attachment of the VPC on the node is checked in enforce mode"))
	}
	return r, nil
}

func isEnforced(adv *bgpv1alpha1.BGPAdvertisement) bool {
	return adv.Annotations[crdnames.AnnotationSourceCheckEligible] == crdnames.AnnotationSourceCheckEnforcedValue
}

// peerLister lists the BGPAdvertisements of one VRF of one router: the
// attachments of a VPC on a node, in the shard's namespace.
type peerLister func(ctx context.Context, router string, vrf int32) ([]bgpv1alpha1.BGPAdvertisement, error)

// peerRef names the attachments to check: the VPC's VRF on the workload's
// node, and the workload's own advertisement, which is not its own peer.
type peerRef struct {
	router, vpc, node, self string
	vrf                     int32
}

// uncheckedPeers names the other attachments of the VPC on the node whose
// advertisement does not read enforced, as a verdict with an empty message for
// a kind it did not find. A
// rule's exit block is keyed by the node and the VPC, not by the attachment, so
// a workload that is not checked could send from the block of the rule's.
//
// An attachment is on the node once its advertisement is, and a self-managed
// guest has one like any other, so the advertisements of the VRF are the peers.
// An attachment with none, as one still pending or placed on another node, is
// not on this node and does not affect the rule; it is judged the pass after
// its advertisement appears. The legacy ingress sidecar's advertisement is not
// an attachment: no link backs it, galactic-cni never marks it, and the sidecar
// is not a tenant workload that can send from the rule's exit block, so it is
// not a peer.
//
// A peer whose advertisement carries no source-check mark at all is new: galactic-cni
// writes the advertisement before it examines the attachment, and a scale-up or
// rolling update puts one there next to a working rule. It is given peerGrace
// from the first pass that saw it unmarked, counted per advertisement, and is
// refused once that has passed. A peer with any mark that is not enforced, an
// explicit "not eligible" included, is refused at once.
func uncheckedPeers(ctx context.Context, pc *peerChecker, ref peerRef) (peerVerdict, error) {
	var v peerVerdict
	list, err := pc.list(ctx, ref.router, ref.vrf)
	if err != nil {
		return v, err
	}
	prefix := crdnames.VPCSegment(ref.vpc) + "-"
	legacyIngress := crdnames.BGPAdvertisementName(ref.vpc, crdnames.LegacyIngressAttachment, ref.node)
	var bad, fresh []string
	for i := range list {
		a := &list[i]
		if a.Name == ref.self || a.Name == legacyIngress {
			continue
		}
		if !strings.HasPrefix(a.Name, prefix) || a.Labels[crdnames.LabelEdgeRoute] != "" {
			continue
		}
		if isEnforced(a) {
			delete(pc.unmarked, a.Name)
			continue
		}
		if a.Annotations[crdnames.AnnotationSourceCheckEligible] != "" {
			delete(pc.unmarked, a.Name)
			bad = append(bad, a.Name)
			continue
		}
		first, seen := pc.unmarked[a.Name]
		if !seen {
			first = pc.now
			pc.unmarked[a.Name] = first
		}
		if pc.now.Before(first.Add(peerGrace)) {
			fresh = append(fresh, a.Name)
			continue
		}
		bad = append(bad, a.Name)
	}
	const shared = "the rule's exit block is shared by every attachment of the VPC on the node"
	if len(bad) > 0 {
		v.bad = fmt.Sprintf("%d other attachments of the VPC on this node are not source checked in enforce mode "+
			"(%s); %s", len(bad), nameList(bad), shared)
	}
	if len(fresh) > 0 {
		v.fresh = fmt.Sprintf("%d other attachments of the VPC on this node are not examined by the source check "+
			"yet (%s); %s", len(fresh), nameList(fresh), shared)
	}
	return v, nil
}

// peerVerdict is what the peer check found: bad names peers to refuse for at
// once, fresh peers still inside their grace.
type peerVerdict struct{ bad, fresh string }

// nameList lists up to three names, sorted, and counts the rest.
func nameList(names []string) string {
	slices.Sort(names)
	shown := names
	if len(shown) > 3 {
		shown = shown[:3]
	}
	more := ""
	if len(names) > len(shown) {
		more = fmt.Sprintf(" and %d more", len(names)-len(shown))
	}
	return strings.Join(shown, ", ") + more
}

// peerGrace is how long a peer whose advertisement has no source-check mark yet
// may stay that way before it refuses the rule: galactic-cni marks an
// advertisement within a pass of writing it, so this is a margin for a busy
// node, well inside the rebind grace.
const peerGrace = 30 * time.Second

// peerChecker is what a pass uses to judge peers: the lister, when the pass
// runs, and the controller's record of when each advertisement was first seen
// without a mark.
type peerChecker struct {
	list     peerLister
	unmarked map[string]time.Time
	now      time.Time
}
