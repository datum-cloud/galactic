// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
)

// maxBackends is the most backends a listener's status lists.
const maxBackends = 1024

// backend is one listener attachment and what core decided for it.
type backend struct {
	att *galacticv1alpha1.EdgeAttachment
	// eligible is whether the attachment may receive new flows wherever it
	// is: programmed, ready, holding its lease and not drained.
	eligible bool
	// local is whether the attachment is on a node whose gateway advertises
	// the listener's addresses but cannot deliver to a backend on its own
	// node (gatewayNodes).
	local bool
	// adv is the advertisement of its /128, nil while its gVPC's VRF on its
	// node names no router or export route target.
	adv *bgpv1alpha1.BGPAdvertisement
	// serving is whether it receives new flows: the listener is accepted,
	// it is eligible and not local, and its /128 can be published.
	serving bool
	// unpublishable is why its /128 cannot be published, when it would
	// serve but for that.
	unpublishable string
	// advertisementTaken is whether that is because another object holds
	// its advertisement's name.
	advertisementTaken bool
}

// unpublished reports whether b would serve but for its /128, which cannot be
// published yet.
func (b *backend) unpublished(accepted bool) bool {
	return accepted && b.eligible && !b.local && !b.serving
}

// status is the backend as the listener's status reports it.
func (b *backend) status() galacticv1alpha1.EdgeListenerBackend {
	return galacticv1alpha1.EdgeListenerBackend{
		Attachment: b.att.Namespace + "/" + b.att.Name, UID: string(b.att.UID), Node: b.att.Status.NodeName,
		Address: b.att.Status.Address, HostLink: b.att.Status.HostLink, Serving: b.serving,
	}
}

// attachmentEligible reports whether att may receive new flows at now as far
// as its own status says: it is not being deleted; Allocated, Programmed and
// Ready are True; its node, gVPC, address and host link are set; and either
// it is Admitted, or it is Draining with a drain deadline after now. It also
// returns that drain deadline, zero when att is not draining.
func attachmentEligible(att *galacticv1alpha1.EdgeAttachment, now time.Time) (bool, time.Time) {
	c, s := att.Status.Conditions, &att.Status
	switch {
	case !att.DeletionTimestamp.IsZero(),
		!meta.IsStatusConditionTrue(c, galacticv1alpha1.EdgeAttachmentAllocated),
		!meta.IsStatusConditionTrue(c, galacticv1alpha1.EdgeAttachmentProgrammed),
		!meta.IsStatusConditionTrue(c, galacticv1alpha1.EdgeAttachmentReady),
		s.NodeName == "", s.VPC == "", s.Address == "", s.HostLink == "":
		return false, time.Time{}
	case meta.IsStatusConditionTrue(c, galacticv1alpha1.EdgeAttachmentDraining):
		if s.DrainDeadline == nil || !now.Before(s.DrainDeadline.Time) {
			return false, time.Time{}
		}
		return true, s.DrainDeadline.Time
	}
	return meta.IsStatusConditionTrue(c, galacticv1alpha1.EdgeAttachmentAdmitted), time.Time{}
}

// backends reads the attachments made against svc, the listener's
// EdgeService, and decides each one. vpc is the ingress gVPC's fabric
// identifier when the listener is accepted, and "" otherwise; gateways are
// the nodes that advertise the listener's addresses. It also returns the
// earliest drain deadline of an eligible backend, zero for none.
func (r *Reconciler) backends(ctx context.Context, l *galacticv1alpha1.EdgeListener,
	svc *galacticv1alpha1.EdgeService, vpc string, gateways map[string]bool, now time.Time,
) ([]backend, time.Time, error) {
	if svc == nil {
		return nil, time.Time{}, nil
	}
	var list galacticv1alpha1.EdgeAttachmentList
	if err := r.Client.List(ctx, &list, client.MatchingFields{indexServiceUID: string(svc.UID)}); err != nil {
		return nil, time.Time{}, fmt.Errorf("list attachments of EdgeService %s/%s: %w", svc.Namespace, svc.Name, err)
	}
	slices.SortFunc(list.Items, func(a, b galacticv1alpha1.EdgeAttachment) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	var next time.Time
	out := make([]backend, 0, len(list.Items))
	for i := range list.Items {
		att := &list.Items[i]
		b := backend{att: att}
		eligible, deadline := attachmentEligible(att, now)
		if eligible && att.Spec.ProviderRef == l.Spec.ProviderRef {
			until, held, err := r.instanceHolds(ctx, att)
			if err != nil {
				return nil, time.Time{}, err
			}
			b.eligible = held && now.Before(until)
			if b.eligible && (next.IsZero() || until.Before(next)) {
				next = until
			}
		}
		if b.eligible && !deadline.IsZero() && (next.IsZero() || deadline.Before(next)) {
			next = deadline
		}
		b.local = gateways[att.Status.NodeName]
		switch {
		case !b.eligible || b.local || vpc == "":
		case att.Status.VPC != vpc:
			b.unpublishable = fmt.Sprintf("it is in gVPC %s, not the listener's %s", att.Status.VPC, vpc)
		default:
			adv, why, err := r.desiredAdvertisement(ctx, l, att)
			if err != nil {
				return nil, time.Time{}, err
			}
			if adv != nil {
				taken, err := r.advertisementTaken(ctx, l, adv.Name)
				if err != nil {
					return nil, time.Time{}, err
				}
				if taken != "" {
					adv, why, b.advertisementTaken = nil, taken, true
				}
			}
			b.adv, b.serving, b.unpublishable = adv, adv != nil, why
		}
		out = append(out, b)
	}
	return out, next, nil
}

// instanceHolds reports whether att's instance is its pod's, on its node,
// and holds its lease, and until when by the wall clock: the lease's expiry
// (provider.LeaseExpiry) less the cell's maximum skew, so a holder whose
// clock runs ahead never keeps a backend serving past its lease. Both are read from the cache: the manager caches only
// Leases carrying the instance lease label, which every lease bound to an
// instance carries, so a Lease the cache lacks is one HoldsLease refuses
// anyway.
func (r *Reconciler) instanceHolds(ctx context.Context, att *galacticv1alpha1.EdgeAttachment,
) (time.Time, bool, error) {
	var inst galacticv1alpha1.EdgeInstance
	key := client.ObjectKey{Namespace: att.Namespace, Name: att.Spec.InstanceRef.Name}
	switch err := r.Client.Get(ctx, key, &inst); {
	case apierrors.IsNotFound(err):
		return time.Time{}, false, nil
	case err != nil:
		return time.Time{}, false, err
	case inst.Spec.PodUID != att.Spec.PodUID || inst.Spec.NodeName != att.Status.NodeName:
		return time.Time{}, false, nil
	}
	until, held, err := provider.LeaseExpiry(ctx, r.Client, &inst, r.leaseDuration())
	return until.Add(-r.MaxSkew), held, err
}

// gatewayNodes is the set of nodes a NetworkGateway in the gateway namespace
// targets without reporting LocalDelivery. Every gateway advertises every
// accepted service's addresses, and one that cannot deliver to a backend on
// its own node drops the flows that pick it, so a backend there never serves.
// A gateway that reports LocalDelivery hands those flows to the backend
// through its own uplink, and its node's backends serve.
func (r *Reconciler) gatewayNodes(ctx context.Context) (map[string]bool, error) {
	var list bgpv1alpha1.NetworkGatewayList
	if err := r.Client.List(ctx, &list, client.InNamespace(r.Namespace)); err != nil {
		return nil, fmt.Errorf("list NetworkGateways in %s: %w", r.Namespace, err)
	}
	out := make(map[string]bool, len(list.Items))
	for i := range list.Items {
		gw := &list.Items[i]
		if deliversLocally(gw) {
			continue
		}
		if ref := gw.Spec.TargetRef; (ref.Kind == "" || ref.Kind == "Node") && ref.Name != "" {
			out[ref.Name] = true
		}
	}
	return out, nil
}

// deliversLocally reports whether gw delivers flows to backends on its own
// node: it reports LocalDelivery and is Ready. A gateway that stopped, or
// whose datapath failed, may still carry an old LocalDelivery, so Ready is
// required too.
func deliversLocally(gw *bgpv1alpha1.NetworkGateway) bool {
	return gw.Status.LocalDelivery && meta.IsStatusConditionTrue(gw.Status.Conditions, bgpv1alpha1.ConditionTypeReady)
}

// leaseDuration is LeaseDuration, or defaultLeaseDuration when it is zero.
func (r *Reconciler) leaseDuration() time.Duration {
	if r.LeaseDuration == 0 {
		return defaultLeaseDuration
	}
	return r.LeaseDuration
}
