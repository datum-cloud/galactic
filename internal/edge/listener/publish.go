// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// publish keeps one BGPAdvertisement of the /128 of each of l's serving
// backends, in the gVPC's VRF on the backend's node, so the gateways can
// resolve the backend's uSID, and withdraws every other advertisement of l;
// while hold is set, only those whose backend would no longer serve
// (stillServes). A backend serves only once its advertisement can be
// built (see backends).
func (r *Reconciler) publish(ctx context.Context, l *galacticv1alpha1.EdgeListener, backends []backend,
	hold bool, now time.Time) error {
	keep := map[string]bool{}
	for i := range backends {
		b := &backends[i]
		if !b.serving || b.adv == nil {
			continue
		}
		if err := r.applyAdvertisement(ctx, l, b.adv); err != nil {
			return err
		}
		keep[b.adv.Name] = true
	}
	if hold {
		return r.withdrawIf(ctx, client.ObjectKeyFromObject(l), func(adv *bgpv1alpha1.BGPAdvertisement) bool {
			return !keep[adv.Name] && !r.stillServes(ctx, adv, now)
		})
	}
	return r.withdrawIf(ctx, client.ObjectKeyFromObject(l), func(adv *bgpv1alpha1.BGPAdvertisement) bool {
		return !keep[adv.Name]
	})
}

// desiredAdvertisement returns the advertisement of att's /128 for l, or nil
// and why it cannot be published: att's address is not a plain IPv6
// address, or its VRF on its node does not exist or names no router or
// export route target. The VRF is read from the cache, which its watch
// keeps.
func (r *Reconciler) desiredAdvertisement(ctx context.Context, l *galacticv1alpha1.EdgeListener,
	att *galacticv1alpha1.EdgeAttachment) (*bgpv1alpha1.BGPAdvertisement, string, error) {
	addr, err := netip.ParseAddr(att.Status.Address)
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return nil, fmt.Sprintf("its address %q is not a plain IPv6 address", att.Status.Address), nil
	}
	key := client.ObjectKey{Namespace: r.Namespace,
		Name: crdnames.BGPVRFInstanceName(att.Status.VPC, att.Status.NodeName)}
	var vrf bgpv1alpha1.BGPVRFInstance
	switch err := r.Client.Get(ctx, key, &vrf); {
	case apierrors.IsNotFound(err):
		log.FromContext(ctx).V(1).Info("VRF not ready for a listener attachment", "vrf", key.Name,
			"attachment", att.Name)
		return nil, fmt.Sprintf("BGPVRFInstance %s does not exist yet", key.Name), nil
	case err != nil:
		return nil, "", err
	case vrf.Spec.RouterRef == nil || vrf.Spec.RouterRef.Name == "" || len(vrf.Spec.ExportRouteTargets) == 0:
		log.FromContext(ctx).V(1).Info("VRF names no router or export route target", "vrf", key.Name,
			"attachment", att.Name)
		return nil, fmt.Sprintf("BGPVRFInstance %s names no router or export route target", key.Name), nil
	}
	vrfID := vrf.Spec.VRFID
	function := bgpv1alpha1.SRv6FunctionEndDT46
	return &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Name: crdnames.EdgeListenerAdvertisementName(string(att.UID)), Namespace: r.Namespace,
			Labels: map[string]string{
				crdnames.LabelEdgeListener:           string(l.UID),
				crdnames.LabelEdgeListenerAttachment: string(att.UID),
				crdnames.LabelEdgeListenerKey:        crdnames.EdgeListenerKey(l.Namespace, l.Name),
				crdnames.LabelEdgeListenerVPC:        att.Status.VPC,
			},
			Annotations: map[string]string{
				crdnames.AnnotationEdgeListener:           l.Namespace + "/" + l.Name,
				crdnames.AnnotationEdgeListenerAttachment: att.Namespace + "/" + att.Name,
			},
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: vrf.Spec.RouterRef.Name},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{bgpv1alpha1.Prefix(netip.PrefixFrom(addr, 128).String())},
			Communities:   []bgpv1alpha1.Community{bgpv1alpha1.Community(vrf.Spec.ExportRouteTargets[0].Value)},
			VRFID:         &vrfID,
			Function:      &function,
		},
	}, "", nil
}

// listenersAdvertisement reports whether adv is a listener attachment's
// advertisement of the listener l's name: it carries LabelEdgeListener and
// l's LabelEdgeListenerKey. Only such an advertisement is l's to update or
// withdraw.
func listenersAdvertisement(adv *bgpv1alpha1.BGPAdvertisement, l *galacticv1alpha1.EdgeListener) bool {
	return ownedBy(adv, client.ObjectKeyFromObject(l))
}

// ownedBy reports whether adv is a listener attachment's advertisement of
// the listener named key: it carries LabelEdgeListener and key's
// LabelEdgeListenerKey.
func ownedBy(adv *bgpv1alpha1.BGPAdvertisement, key client.ObjectKey) bool {
	_, ok := adv.Labels[crdnames.LabelEdgeListener]
	return ok && adv.Labels[crdnames.LabelEdgeListenerKey] == crdnames.EdgeListenerKey(key.Namespace, key.Name)
}

// advertisementTaken returns why the advertisement name belongs to another
// object, or "" when no object holds it or it is l's
// (listenersAdvertisement). It reads from the cache.
func (r *Reconciler) advertisementTaken(ctx context.Context, l *galacticv1alpha1.EdgeListener, name string,
) (string, error) {
	var cur bgpv1alpha1.BGPAdvertisement
	switch err := r.Client.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: name}, &cur); {
	case apierrors.IsNotFound(err):
		return "", nil
	case err != nil:
		return "", err
	case listenersAdvertisement(&cur, l):
		return "", nil
	}
	return fmt.Sprintf("BGPAdvertisement %s/%s exists and is not this listener's", r.Namespace, name), nil
}

// applyAdvertisement creates want or updates the advertisement of its name
// to it. One of that name that is not l's (listenersAdvertisement) is left
// alone.
func (r *Reconciler) applyAdvertisement(ctx context.Context, l *galacticv1alpha1.EdgeListener,
	want *bgpv1alpha1.BGPAdvertisement) error {
	var cur bgpv1alpha1.BGPAdvertisement
	switch err := r.APIReader.Get(ctx, client.ObjectKeyFromObject(want), &cur); {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("publish BGPAdvertisement %s: %w", want.Name, err)
		}
		return nil
	case err != nil:
		return err
	case !listenersAdvertisement(&cur, l):
		return nil
	}
	if equality.Semantic.DeepEqual(cur.Spec, want.Spec) && subset(want.Labels, cur.Labels) &&
		subset(want.Annotations, cur.Annotations) {
		return nil
	}
	cur.Spec = want.Spec
	if cur.Labels == nil {
		cur.Labels = map[string]string{}
	}
	if cur.Annotations == nil {
		cur.Annotations = map[string]string{}
	}
	maps.Copy(cur.Labels, want.Labels)
	maps.Copy(cur.Annotations, want.Annotations)
	if err := r.Client.Update(ctx, &cur); err != nil {
		return fmt.Errorf("publish BGPAdvertisement %s: %w", want.Name, err)
	}
	return nil
}

func subset(want, have map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

// withdrawGone withdraws the advertisements of the listener named key, which
// was found gone, except those of a listener recreated under its name since:
// that listener's own pass decides them. A listener removed without its
// finalizer still has NetworkServices, which the garbage collector deletes
// through its owner references and the gateways hold until they have
// withdrawn its addresses; an advertisement is kept while a NetworkService
// of the listener object it was published for exists, and withdrawGone then
// reports held.
func (r *Reconciler) withdrawGone(ctx context.Context, key client.ObjectKey) (bool, error) {
	var l galacticv1alpha1.EdgeListener
	err := r.APIReader.Get(ctx, key, &l)
	if err != nil && !apierrors.IsNotFound(err) {
		return false, err
	}
	gone := err != nil
	held := false
	services := map[string]bool{}
	werr := r.withdrawIf(ctx, key, func(adv *bgpv1alpha1.BGPAdvertisement) bool {
		uid := adv.Labels[crdnames.LabelEdgeListener]
		if !gone && uid == string(l.UID) {
			return false
		}
		has, seen := services[uid]
		if !seen {
			var list bgpv1alpha1.NetworkServiceList
			if err := r.APIReader.List(ctx, &list, client.InNamespace(key.Namespace),
				client.MatchingLabels{crdnames.LabelEdgeListener: uid}); err != nil {
				log.FromContext(ctx).Error(err, "list NetworkServices of a gone listener; keeping its advertisement")
				has = true
			} else {
				has = len(list.Items) > 0
			}
			services[uid] = has
		}
		held = held || has
		return !has
	})
	return held, werr
}

// listenerAdvertisements reads the advertisements of the listener named key,
// selected by LabelEdgeListenerKey and checked against
// AnnotationEdgeListener. Only those core would update (ownedBy) are
// returned, so an advertisement it refuses to update is never withdrawn
// either.
func (r *Reconciler) listenerAdvertisements(ctx context.Context, key client.ObjectKey,
) ([]bgpv1alpha1.BGPAdvertisement, error) {
	var list bgpv1alpha1.BGPAdvertisementList
	if err := r.APIReader.List(ctx, &list, client.InNamespace(r.Namespace),
		client.MatchingLabels{crdnames.LabelEdgeListenerKey: crdnames.EdgeListenerKey(key.Namespace, key.Name)},
	); err != nil {
		return nil, fmt.Errorf("list advertisements of EdgeListener %s: %w", key, err)
	}
	out := list.Items[:0]
	for i := range list.Items {
		if ownedBy(&list.Items[i], key) && list.Items[i].Annotations[crdnames.AnnotationEdgeListener] == key.String() {
			out = append(out, list.Items[i])
		}
	}
	return out, nil
}

// withdrawIf deletes the advertisements of the listener named key that
// remove selects, each on a precondition of the version read, so an
// advertisement rewritten since is decided again rather than deleted.
func (r *Reconciler) withdrawIf(ctx context.Context, key client.ObjectKey,
	remove func(*bgpv1alpha1.BGPAdvertisement) bool) error {
	list, err := r.listenerAdvertisements(ctx, key)
	if err != nil {
		return err
	}
	for i := range list {
		adv := &list[i]
		if !remove(adv) {
			continue
		}
		uid, rv := adv.UID, adv.ResourceVersion
		err := r.Client.Delete(ctx, adv, client.Preconditions{UID: &uid, ResourceVersion: &rv})
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return fmt.Errorf("withdraw BGPAdvertisement %s: %w", adv.Name, err)
		}
	}
	return nil
}

// advertisements reports whether any advertisement annotated with the
// listener named key exists.
func (r *Reconciler) advertisements(ctx context.Context, key client.ObjectKey) (bool, error) {
	list, err := r.listenerAdvertisements(ctx, key)
	return len(list) > 0, err
}
