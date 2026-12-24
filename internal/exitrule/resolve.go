// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"
	"net/netip"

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
	ReasonApplied            = "Applied"
	ReasonRebindGrace        = "RebindGrace"
	ReasonConflicting        = "Conflicting"
	ReasonNotSelected        = "NotSelected"
	ReasonUnresolved         = "WorkloadUnresolved"
	ReasonOutsideVPC         = "OutsideVPC"
	ReasonSourceCheck        = "SourceCheckNotEnforced"
	ReasonFamilyNotServed    = "FamilyNotServed"
	ReasonBudgetExceeded     = "BudgetExceeded"
	ReasonAddressInUse       = "AddressInUse"
	ReasonWriteFailed        = "WriteFailed"
	ReasonCoversNodeAddress  = "PrefixCoversNodeAddress"
	ReasonTooManyEntries     = "TooManyEntries"
	ReasonShardNotProgrammed = "ShardNotProgrammed"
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

	// resolved is set when the attachment and its block were found.
	resolved bool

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
	ctx context.Context, c client.Reader, rule *bgpv1alpha1.EgressExitRule, advNamespace string,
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
	r.wl = workload{VPC: st.VPC, Blocks: blocks, EncapSrc: encap, Argument: uint16(*adv.Spec.VRFID)}
	r.status = &bgpv1alpha1.EgressExitRuleResolved{VPC: st.VPC, Block: blocks[0].String()}
	r.conds = append(r.conds,
		cond(bgpv1alpha1.EgressExitRuleConditionWorkloadResolved, metav1.ConditionTrue,
			bgpv1alpha1.EgressExitRuleReasonResolved, "the attachment and its block were found"),
		inVPC)

	switch eligible := adv.Annotations[crdnames.AnnotationSourceCheckEligible]; eligible {
	case crdnames.AnnotationSourceCheckEligibleValue:
		r.conds = append(r.conds, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionTrue, "Enforced", "the attachment's source address is checked in enforce mode"))
	default:
		msg := "the attachment has not been examined by the source check yet"
		if eligible == crdnames.AnnotationSourceCheckIneligibleValue {
			why := adv.Annotations[crdnames.AnnotationSourceCheckReason]
			if why == "" {
				why = "NotEligible"
			}
			msg = "the source check cannot cover the attachment: " + why
		}
		r.conds = append(r.conds, cond(bgpv1alpha1.EgressExitRuleConditionSourceCheckEnforced,
			metav1.ConditionFalse, "NotEnforced", msg))
		r.refuse, r.refuseMsg = ReasonSourceCheck, msg
		r.refuseGrace = eligible != crdnames.AnnotationSourceCheckIneligibleValue
	}
	return r, nil
}
