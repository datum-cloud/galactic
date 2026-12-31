// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kptr "k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// LabelExitUnicastShard marks a BGPStaticRoute or unicast BGPAdvertisement that
// originates a shard's dedicated exit prefix toward the border, and names the
// shard. It is how the advertiser finds the objects it owns to update or
// withdraw them, and keeps them apart from the EVPN advertisements that carry
// LabelExitAdvertisementShard.
const LabelExitUnicastShard = "galactic.datumapis.com/egress-exit-unicast-shard"

// errAmbiguousFabricRouter means a node has more than one fabric router, so the
// advertiser cannot tell which one the border sessions run on.
var errAmbiguousFabricRouter = errors.New("more than one fabric router")

// fabricRouterNameForNode returns the name of the fabric router that targets
// nodeName: the BGPRouter with a routerClassName on the Underlay plane. It is
// the router that implements static routes and unicast advertisements; the
// Galactic EVPN router accepts both objects and ignores them. It returns "" when
// the node has none.
func fabricRouterNameForNode(ctx context.Context, c client.Client, namespace, nodeName string) (string, error) {
	list := &bgpv1alpha1.BGPRouterList{}
	if err := c.List(ctx, list, client.InNamespace(namespace),
		client.MatchingFields{BGPRouterByTargetName: nodeName}); err != nil {
		return "", fmt.Errorf("list BGPRouters for node %s: %w", nodeName, err)
	}
	var names []string
	for i := range list.Items {
		r := &list.Items[i]
		if r.Spec.RouterClassName != nil && r.Spec.Plane != nil &&
			*r.Spec.Plane == bgpv1alpha1.BGPRoutingPlaneUnderlay {
			names = append(names, r.Name)
		}
	}
	switch len(names) {
	case 0:
		return "", nil
	case 1:
		return names[0], nil
	default:
		sort.Strings(names)
		return "", fmt.Errorf("%w: node %s has %d (%s)", errAmbiguousFabricRouter, nodeName, len(names),
			strings.Join(names, ", "))
	}
}

// exitUnicastRouteName names the discard route of one prefix. The prefix is in
// the name, so a prefix that moves gets a new object and the old one is
// withdrawn.
func exitUnicastRouteName(shard string, p netip.Prefix) string {
	r := strings.NewReplacer(".", "-", ":", "-", "/", "-")
	return fmt.Sprintf("%s-exit-%s", shard, r.Replace(p.Masked().String()))
}

func exitUnicastAdvertisementName(shard string, ipv6 bool, n int) string {
	family := "u4"
	if ipv6 {
		family = "u6"
	}
	return fmt.Sprintf("%s-exit-%s-%d", shard, family, n)
}

// unicastPrefixes flattens ranks to one sorted set. Dedicated egress uses rank 0
// only; a unicast route has no preference, so every rank folds into one.
func unicastPrefixes(ranks [][]netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]struct{}{}
	for _, group := range ranks {
		for _, p := range group {
			seen[p.Masked()] = struct{}{}
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return out
}

func afiOf(p netip.Prefix) bgpv1alpha1.AFI {
	if p.Addr().Is4() {
		return bgpv1alpha1.AFIIPv4
	}
	return bgpv1alpha1.AFIIPv6
}

// applyUnicast makes the shard's unicast origination exactly the prefixes in
// ranks, when OriginateUnicast is on, and nothing when it is off. Each prefix
// gets a Discard BGPStaticRoute, which puts it in the fabric router's table, and
// the prefixes of one family go out in unicast BGPAdvertisements, which
// originate them: installing a route never advertises it. Both sit on the node's
// fabric router and are owned by the shard's EgressShard.
//
// It creates and updates first and deletes last, like Apply, so a prefix that
// stays is never withdrawn in between. Neither object carries a lease: the
// fabric compiler ignores expiresAt, and the revision digest covers the whole
// advertisement, so a lease renewed every minute would cut a new fabric revision
// on every node. The fabric router applies the objects only when a fabric release
// promotes a revision that holds them.
func (a *ExitAdvertiser) applyUnicast(ctx context.Context, shard ExitShard, ranks [][]netip.Prefix) error {
	var prefixes []netip.Prefix
	if a.OriginateUnicast {
		prefixes = unicastPrefixes(ranks)
	}
	routes, advs, err := a.desiredUnicast(ctx, shard, prefixes)
	if err != nil {
		return err
	}

	var haveRoutes bgpv1alpha1.BGPStaticRouteList
	if err := a.Client.List(ctx, &haveRoutes, client.InNamespace(shard.Namespace),
		client.MatchingLabels{LabelExitUnicastShard: shard.Name}); err != nil {
		return fmt.Errorf("list exit BGPStaticRoutes of shard %s: %w", shard.Name, err)
	}
	var haveAdvs bgpv1alpha1.BGPAdvertisementList
	if err := a.Client.List(ctx, &haveAdvs, client.InNamespace(shard.Namespace),
		client.MatchingLabels{LabelExitUnicastShard: shard.Name}); err != nil {
		return fmt.Errorf("list unicast exit BGPAdvertisements of shard %s: %w", shard.Name, err)
	}

	var errs []error
	errs = append(errs, a.writeUnicastRoutes(ctx, shard, routes, haveRoutes.Items)...)
	errs = append(errs, a.writeUnicastAdvertisements(ctx, shard, advs, haveAdvs.Items)...)
	// What is no longer wanted goes last, and only when every write succeeded.
	// The advertisement goes before the route it announces, so the router never
	// originates a prefix it has no route for.
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	for i := range haveAdvs.Items {
		obj := &haveAdvs.Items[i]
		if _, keep := advs[obj.Name]; keep {
			continue
		}
		if err := a.Client.Delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw unicast BGPAdvertisement %s: %w", obj.Name, err))
		}
	}
	for i := range haveRoutes.Items {
		obj := &haveRoutes.Items[i]
		if _, keep := routes[obj.Name]; keep {
			continue
		}
		if err := a.Client.Delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw BGPStaticRoute %s: %w", obj.Name, err))
		}
	}
	return errors.Join(errs...)
}

// desiredUnicast works out the static routes and advertisements the shard should
// hold for prefixes, by object name. A node with no fabric router holds none.
func (a *ExitAdvertiser) desiredUnicast(ctx context.Context, shard ExitShard, prefixes []netip.Prefix) (
	map[string]bgpv1alpha1.BGPStaticRouteSpec, map[string]bgpv1alpha1.BGPAdvertisementSpec, error,
) {
	routes := map[string]bgpv1alpha1.BGPStaticRouteSpec{}
	advs := map[string]bgpv1alpha1.BGPAdvertisementSpec{}
	if len(prefixes) == 0 {
		return routes, advs, nil
	}
	routerName, err := fabricRouterNameForNode(ctx, a.Client, shard.Namespace, a.NodeName)
	if err != nil {
		return nil, nil, err
	}
	if routerName == "" {
		// The BGPRouter watch runs the control loop again once one exists.
		slog.Info("Exit prefixes are not originated yet: this node has no fabric router", "node", a.NodeName)
		return routes, advs, nil
	}
	ref := bgpv1alpha1.RouterRef{Name: routerName}
	byFamily := map[bool][]netip.Prefix{}
	for _, p := range prefixes {
		routes[exitUnicastRouteName(shard.Name, p)] = bgpv1alpha1.BGPStaticRouteSpec{
			RouterRef: ref, AddressFamily: afiOf(p), Destination: p.String(),
			Action: bgpv1alpha1.BGPStaticRouteDiscard,
		}
		byFamily[p.Addr().Is6()] = append(byFamily[p.Addr().Is6()], p)
	}
	for ipv6, group := range byFamily {
		for n, chunk := range slices.Collect(slices.Chunk(group, maxAdvertisedPrefixes)) {
			list := make([]bgpv1alpha1.Prefix, len(chunk))
			for i, p := range chunk {
				list[i] = bgpv1alpha1.Prefix(p.String())
			}
			advs[exitUnicastAdvertisementName(shard.Name, ipv6, n)] = bgpv1alpha1.BGPAdvertisementSpec{
				RouterRef:     ref,
				AddressFamily: bgpv1alpha1.AddressFamily{AFI: afiOf(chunk[0]), SAFI: bgpv1alpha1.SAFIUnicast},
				Prefixes:      list,
			}
		}
	}
	return routes, advs, nil
}

// writeUnicastRoutes creates the routes that are missing and updates the ones
// that differ, and returns the errors of the writes that failed.
func (a *ExitAdvertiser) writeUnicastRoutes(ctx context.Context, shard ExitShard,
	want map[string]bgpv1alpha1.BGPStaticRouteSpec, have []bgpv1alpha1.BGPStaticRoute,
) []error {
	cur := map[string]*bgpv1alpha1.BGPStaticRoute{}
	for i := range have {
		cur[have[i].Name] = &have[i]
	}
	owner := exitOwnerReferences(shard)
	var errs []error
	for name, spec := range want {
		existing, ok := cur[name]
		switch {
		case !ok:
			obj := &bgpv1alpha1.BGPStaticRoute{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: shard.Namespace, Name: name, OwnerReferences: owner,
					Labels: map[string]string{LabelExitUnicastShard: shard.Name},
				},
				Spec: spec,
			}
			if err := a.Client.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
				errs = append(errs, fmt.Errorf("create BGPStaticRoute %s: %w", name, err))
			}
		case !routeCurrent(existing, spec, owner):
			upd := existing.DeepCopy()
			upd.Spec = spec
			upd.OwnerReferences = owner
			if err := a.Client.Update(ctx, upd); err != nil {
				errs = append(errs, fmt.Errorf("update BGPStaticRoute %s: %w", name, err))
			}
		}
	}
	return errs
}

// writeUnicastAdvertisements creates the advertisements that are missing and
// updates the ones that differ, and returns the errors of the writes that
// failed.
func (a *ExitAdvertiser) writeUnicastAdvertisements(ctx context.Context, shard ExitShard,
	want map[string]bgpv1alpha1.BGPAdvertisementSpec, have []bgpv1alpha1.BGPAdvertisement,
) []error {
	cur := map[string]*bgpv1alpha1.BGPAdvertisement{}
	for i := range have {
		cur[have[i].Name] = &have[i]
	}
	owner := exitOwnerReferences(shard)
	var errs []error
	for name, spec := range want {
		existing, ok := cur[name]
		switch {
		case !ok:
			obj := &bgpv1alpha1.BGPAdvertisement{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: shard.Namespace, Name: name, OwnerReferences: owner,
					Labels: map[string]string{LabelExitUnicastShard: shard.Name},
				},
				Spec: spec,
			}
			if err := a.Client.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
				errs = append(errs, fmt.Errorf("create unicast BGPAdvertisement %s: %w", name, err))
			}
		case !unicastAdvertisementCurrent(existing, spec, owner):
			upd := existing.DeepCopy()
			upd.Spec.RouterRef, upd.Spec.AddressFamily = spec.RouterRef, spec.AddressFamily
			upd.Spec.Prefixes, upd.Spec.ExpiresAt = spec.Prefixes, nil
			upd.OwnerReferences = owner
			if err := a.Client.Update(ctx, upd); err != nil {
				errs = append(errs, fmt.Errorf("update unicast BGPAdvertisement %s: %w", name, err))
			}
		}
	}
	return errs
}

func routeCurrent(cur *bgpv1alpha1.BGPStaticRoute, want bgpv1alpha1.BGPStaticRouteSpec,
	owner []metav1.OwnerReference,
) bool {
	return cur.Spec.RouterRef == want.RouterRef && cur.Spec.AddressFamily == want.AddressFamily &&
		cur.Spec.Destination == want.Destination && cur.Spec.Action == want.Action &&
		kptr.Equal(cur.Spec.NextHop, want.NextHop) && slices.Equal(cur.OwnerReferences, owner)
}

// unicastAdvertisementCurrent reports whether cur already carries want and the
// owner. A unicast advertisement has no lease, so one that still has an
// expiresAt, from an earlier build, is not current and loses it.
func unicastAdvertisementCurrent(cur *bgpv1alpha1.BGPAdvertisement, want bgpv1alpha1.BGPAdvertisementSpec,
	owner []metav1.OwnerReference,
) bool {
	return cur.Spec.ExpiresAt == nil && cur.Spec.RouterRef == want.RouterRef &&
		cur.Spec.AddressFamily == want.AddressFamily && slices.Equal(cur.Spec.Prefixes, want.Prefixes) &&
		kptr.Equal(cur.Spec.LocalPreference, want.LocalPreference) && kptr.Equal(cur.Spec.MED, want.MED) &&
		slices.Equal(cur.OwnerReferences, owner)
}
