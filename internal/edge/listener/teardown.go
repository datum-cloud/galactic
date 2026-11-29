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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// AnnotationServicesGone is the instant, in RFC 3339 with nanoseconds, core
// first saw a listener's NetworkServices gone while it held the listener's
// /128s. It is recorded on the listener so a restart of core cannot shorten
// the hold.
const AnnotationServicesGone = "galactic.datumapis.com/edge-listener-services-gone"

// GatewayDrainDelay is how long each gateway node keeps serving a
// NetworkService after the service's advertisements are gone
// (ruleDrainDelay in internal/controller). A withdraw delay must exceed it.
const GatewayDrainDelay = 5 * time.Second

// DefaultWithdrawDelay is the withdraw delay when none is configured: the
// gateway drain delay plus time for the withdrawal to converge in BGP.
const DefaultWithdrawDelay = 30 * time.Second

// withdrawDelay is WithdrawDelay, or DefaultWithdrawDelay when it is zero.
func (r *Reconciler) withdrawDelay() time.Duration {
	if r.WithdrawDelay == 0 {
		return DefaultWithdrawDelay
	}
	return r.WithdrawDelay
}

// withdrawHold decides whether a listener losing its NetworkServices, being
// refused or deleted, still holds its backends' /128s: while any of its
// services remains, leaving > 0, and then for the withdraw delay after core
// first saw them gone, which it records in AnnotationServicesGone. The
// gateways keep serving a service's addresses for their drain delay after
// its advertisements go, and BGP takes time to converge, so a backend must
// stay resolvable until then. It returns whether to hold and how soon to
// look again. A listener with no /128s left holds nothing.
func (r *Reconciler) withdrawHold(ctx context.Context, l *galacticv1alpha1.EdgeListener, leaving int,
	now time.Time) (bool, time.Duration, error) {
	if leaving > 0 {
		return true, teardownRecheck, nil
	}
	has, err := r.advertisements(ctx, client.ObjectKeyFromObject(l))
	if err != nil || !has {
		return false, 0, err
	}
	gone, err := time.Parse(time.RFC3339Nano, l.Annotations[AnnotationServicesGone])
	if err != nil {
		gone = now
		if err := r.setServicesGone(ctx, l, now.UTC().Format(time.RFC3339Nano)); err != nil {
			return false, 0, err
		}
	}
	if until := gone.Add(r.withdrawDelay()); now.Before(until) {
		return true, until.Sub(now), nil
	}
	return false, 0, nil
}

// setServicesGone sets AnnotationServicesGone on l to value, or removes it
// when value is "", unless l already holds that.
func (r *Reconciler) setServicesGone(ctx context.Context, l *galacticv1alpha1.EdgeListener, value string) error {
	if l.Annotations[AnnotationServicesGone] == value {
		return nil
	}
	before := l.DeepCopy()
	if value == "" {
		delete(l.Annotations, AnnotationServicesGone)
	} else {
		if l.Annotations == nil {
			l.Annotations = map[string]string{}
		}
		l.Annotations[AnnotationServicesGone] = value
	}
	if err := r.Client.Patch(ctx, l,
		client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return fmt.Errorf("record EdgeListener %s/%s services gone: %w", l.Namespace, l.Name, err)
	}
	return nil
}

// stillServes reports whether the backend adv was published for would still
// serve but for its listener: its attachment exists as the object it was
// published for, still has the gVPC and address adv advertises
// (advertises), is eligible (attachmentEligible) and its instance holds an
// unexpired lease. While a listener's /128s are held, only these stay. An
// error reading them keeps the advertisement, and is logged.
func (r *Reconciler) stillServes(ctx context.Context, adv *bgpv1alpha1.BGPAdvertisement, now time.Time) bool {
	ns, name, ok := strings.Cut(adv.Annotations[crdnames.AnnotationEdgeListenerAttachment], "/")
	if !ok {
		return false
	}
	var att galacticv1alpha1.EdgeAttachment
	switch err := r.Client.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &att); {
	case apierrors.IsNotFound(err):
		return false
	case err != nil:
		log.FromContext(ctx).Error(err, "read a held advertisement's attachment; keeping it", "advertisement", adv.Name)
		return true
	case string(att.UID) != adv.Labels[crdnames.LabelEdgeListenerAttachment], !advertises(adv, &att):
		return false
	}
	if eligible, _ := attachmentEligible(&att, now); !eligible {
		return false
	}
	until, held, err := r.instanceHolds(ctx, &att)
	if err != nil {
		log.FromContext(ctx).Error(err, "read a held advertisement's lease; keeping it", "advertisement", adv.Name)
		return true
	}
	return held && now.Before(until)
}

// advertises reports whether adv advertises att as att now is: adv's gVPC
// is att's status.vpc and its only prefix is the /128 of att's
// status.address. An attachment that moved to another gVPC or address no
// longer matches its old advertisement, which must not stay published in
// the old network.
func advertises(adv *bgpv1alpha1.BGPAdvertisement, att *galacticv1alpha1.EdgeAttachment) bool {
	if adv.Labels[crdnames.LabelEdgeListenerVPC] != att.Status.VPC || len(adv.Spec.Prefixes) != 1 {
		return false
	}
	addr, err := netip.ParseAddr(att.Status.Address)
	if err != nil {
		return false
	}
	p, err := netip.ParsePrefix(string(adv.Spec.Prefixes[0]))
	return err == nil && p == netip.PrefixFrom(addr, 128)
}
