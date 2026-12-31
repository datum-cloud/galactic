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
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kptr "k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/exitplacement"
)

const (
	// exitOwnerKind is the kind that owns a shard's exit objects.
	exitOwnerKind = "EgressShard"

	// LabelExitAdvertisementShard marks a BGPAdvertisement that carries a shard's
	// dedicated exit prefixes, and names the shard. It is how the advertiser finds
	// the objects it owns to update or withdraw them.
	LabelExitAdvertisementShard = "galactic.datumapis.com/egress-exit-shard"

	// maxAdvertisedPrefixes is the CRD's limit on prefixes in one advertisement.
	maxAdvertisedPrefixes = 256

	// ExitLeaseTTL is how long an exit advertisement lives without renewal, and
	// ExitLeaseRenew how often the control loop renews it while it is healthy.
	ExitLeaseTTL   = exitplacement.LeaseTTL
	ExitLeaseRenew = exitplacement.LeaseRenew
)

// ExitAdvertiser advertises a shard's dedicated exit prefixes into the fabric
// through BGPAdvertisements, the mechanism the shard's own SID and address use:
// an EVPN plain-reachability advertisement on this node's BGPRouter, which
// galactic-router turns into routes. The prefixes of rank i go out at
// exitplacement.PreferenceLadder[i], in separate advertisements because the
// preference is an advertisement-wide setting. Each also carries the rung's MED
// from exitplacement.MEDLadder, which orders the shards the same way across an
// eBGP border.
//
// Each object is owned by its EgressShard, so deleting the shard deletes its
// routes. It carries the shard label, so a cleanup finds it without the shard,
// and holds a lease (spec.expiresAt) that Apply renews while the control loop
// runs. A galactic-nat that hangs stops renewing, and the router withdraws the
// routes when the lease ends, so a stuck shard cannot keep attracting replies
// it no longer serves.
//
// It takes no type from the exit rule package: galactic-nat adapts it to
// exitrule.Advertiser. The package imports the NAT datapath's generated eBPF
// bindings, which the router and gateway binaries, built from this package, must
// not link.
type ExitAdvertiser struct {
	Client   client.Client
	NodeName string
	// OriginateUnicast also originates each prefix toward the border: a Discard
	// BGPStaticRoute and a unicast BGPAdvertisement on the node's fabric router
	// (see applyUnicast). Off by default; while off, Apply removes any it wrote.
	OriginateUnicast bool
	// Now is the clock; nil reads the system clock.
	Now func() time.Time
}

// ExitShard names the shard an ExitAdvertiser advertises for. UID owns the
// objects; empty leaves them without an owner, for a caller that has none.
type ExitShard struct {
	Name, Namespace string
	UID             types.UID
}

func exitAdvertisementName(shard string, rank, n int) string {
	return fmt.Sprintf("%s-exit-r%d-%d", shard, rank, n)
}

func (a *ExitAdvertiser) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Apply makes the shard's exit advertisements exactly ranks, where ranks[i]
// advertises at exitplacement.PreferenceLadder[i] and a rank beyond the ladder
// is ignored. It creates and updates first and deletes what is no longer wanted
// last, so a prefix moving between ranks or objects is never withdrawn in
// between, and it leaves objects that match and whose lease is fresh alone.
// Withdrawing is deleting the advertisement, which galactic-router turns into a
// BGP withdraw.
func (a *ExitAdvertiser) Apply(ctx context.Context, shard ExitShard, ranks [][]netip.Prefix) error {
	return errors.Join(a.applyOverlay(ctx, shard, ranks), a.applyUnicast(ctx, shard, ranks))
}

// applyOverlay is the EVPN half of Apply: the advertisements inside the overlay.
func (a *ExitAdvertiser) applyOverlay(ctx context.Context, shard ExitShard, ranks [][]netip.Prefix) error {
	desired := map[string]bgpv1alpha1.BGPAdvertisementSpec{}
	total := 0
	for _, r := range ranks {
		total += len(r)
	}
	if total > 0 {
		routerName, err := routerNameForNode(ctx, a.Client, shard.Namespace, a.NodeName)
		if err != nil {
			return fmt.Errorf("look up BGPRouter for node %s: %w", a.NodeName, err)
		}
		if routerName == "" {
			// The BGPRouter watch runs the control loop again once one exists.
			slog.Info("Exit prefixes are not advertised yet: this node has no BGPRouter", "node", a.NodeName)
		} else {
			for rank, group := range ranks {
				if rank >= len(exitplacement.PreferenceLadder) {
					break
				}
				for n, chunk := range slices.Collect(slices.Chunk(group, maxAdvertisedPrefixes)) {
					prefixes := make([]bgpv1alpha1.Prefix, len(chunk))
					for i, p := range chunk {
						prefixes[i] = bgpv1alpha1.Prefix(p.Masked().String())
					}
					desired[exitAdvertisementName(shard.Name, rank, n)] = bgpv1alpha1.BGPAdvertisementSpec{
						RouterRef:       bgpv1alpha1.RouterRef{Name: routerName},
						AddressFamily:   bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
						Prefixes:        prefixes,
						LocalPreference: kptr.To(exitplacement.PreferenceLadder[rank]),
						MED:             kptr.To(exitplacement.MEDLadder[rank]),
					}
				}
			}
		}
	}

	var existing bgpv1alpha1.BGPAdvertisementList
	if err := a.Client.List(ctx, &existing, client.InNamespace(shard.Namespace),
		client.MatchingLabels{LabelExitAdvertisementShard: shard.Name}); err != nil {
		return fmt.Errorf("list exit BGPAdvertisements of shard %s: %w", shard.Name, err)
	}
	have := map[string]*bgpv1alpha1.BGPAdvertisement{}
	for i := range existing.Items {
		have[existing.Items[i].Name] = &existing.Items[i]
	}
	now := a.now()
	expires := metav1.NewTime(now.Add(ExitLeaseTTL))
	owner := exitOwnerReferences(shard)
	var errs []error
	for name, spec := range desired {
		spec.ExpiresAt = &expires
		cur, ok := have[name]
		switch {
		case !ok:
			adv := &bgpv1alpha1.BGPAdvertisement{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: shard.Namespace, Name: name,
					Labels:          map[string]string{LabelExitAdvertisementShard: shard.Name},
					OwnerReferences: owner,
				},
				Spec: spec,
			}
			if err := a.Client.Create(ctx, adv); err != nil && !apierrors.IsAlreadyExists(err) {
				// An existing object the cache has not seen yet is updated by
				// the pass the event that follows runs.
				errs = append(errs, fmt.Errorf("create BGPAdvertisement %s: %w", name, err))
			}
		case !exitAdvertisementCurrent(cur, spec, owner, now):
			upd := cur.DeepCopy()
			upd.Spec.RouterRef, upd.Spec.AddressFamily = spec.RouterRef, spec.AddressFamily
			upd.Spec.Prefixes, upd.Spec.LocalPreference = spec.Prefixes, spec.LocalPreference
			upd.Spec.MED = spec.MED
			upd.Spec.ExpiresAt = spec.ExpiresAt
			upd.OwnerReferences = owner
			if err := a.Client.Update(ctx, upd); err != nil {
				errs = append(errs, fmt.Errorf("update BGPAdvertisement %s: %w", name, err))
			}
		}
	}
	// What is no longer wanted goes last, and only when every create and update
	// succeeded, so a failed write never leaves a prefix with no route at all.
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	for name, adv := range have {
		if _, keep := desired[name]; keep {
			continue
		}
		if err := a.Client.Delete(ctx, adv); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw BGPAdvertisement %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// WithdrawAll deletes every exit advertisement on this node's BGPRouters, for
// whichever shard it names. It is what the node does when it has no shard of
// its own to name: the shard was deleted, or a second one targets the node and
// none may translate. The label finds the objects without the shard.
func (a *ExitAdvertiser) WithdrawAll(ctx context.Context) error {
	var routers bgpv1alpha1.BGPRouterList
	if err := a.Client.List(ctx, &routers); err != nil {
		return fmt.Errorf("list BGPRouters: %w", err)
	}
	mine := map[types.NamespacedName]struct{}{}
	for i := range routers.Items {
		r := &routers.Items[i]
		if r.Spec.TargetRef.Name == a.NodeName {
			mine[types.NamespacedName{Namespace: r.Namespace, Name: r.Name}] = struct{}{}
		}
	}
	if len(mine) == 0 {
		return nil
	}
	var advs bgpv1alpha1.BGPAdvertisementList
	if err := a.Client.List(ctx, &advs, client.HasLabels{LabelExitAdvertisementShard}); err != nil {
		return fmt.Errorf("list exit BGPAdvertisements: %w", err)
	}
	var errs []error
	for i := range advs.Items {
		adv := &advs.Items[i]
		if _, ok := mine[types.NamespacedName{Namespace: adv.Namespace, Name: adv.Spec.RouterRef.Name}]; !ok {
			continue
		}
		if err := a.Client.Delete(ctx, adv); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw BGPAdvertisement %s: %w", adv.Name, err))
		}
	}
	var uadvs bgpv1alpha1.BGPAdvertisementList
	if err := a.Client.List(ctx, &uadvs, client.HasLabels{LabelExitUnicastShard}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("list unicast exit BGPAdvertisements: %w", err))...)
	}
	for i := range uadvs.Items {
		adv := &uadvs.Items[i]
		if _, ok := mine[types.NamespacedName{Namespace: adv.Namespace, Name: adv.Spec.RouterRef.Name}]; !ok {
			continue
		}
		if err := a.Client.Delete(ctx, adv); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw unicast BGPAdvertisement %s: %w", adv.Name, err))
		}
	}
	var routes bgpv1alpha1.BGPStaticRouteList
	if err := a.Client.List(ctx, &routes, client.HasLabels{LabelExitUnicastShard}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("list exit BGPStaticRoutes: %w", err))...)
	}
	for i := range routes.Items {
		rt := &routes.Items[i]
		if _, ok := mine[types.NamespacedName{Namespace: rt.Namespace, Name: rt.Spec.RouterRef.Name}]; !ok {
			continue
		}
		if err := a.Client.Delete(ctx, rt); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw BGPStaticRoute %s: %w", rt.Name, err))
		}
	}
	return errors.Join(errs...)
}

// withdrawExitAdvertisements deletes the exit advertisements of the shard named
// shardName, found by label, so it works once the shard object is gone.
func withdrawExitAdvertisements(ctx context.Context, c client.Client, namespace, shardName string) error {
	var advs bgpv1alpha1.BGPAdvertisementList
	if err := c.List(ctx, &advs, client.InNamespace(namespace),
		client.MatchingLabels{LabelExitAdvertisementShard: shardName}); err != nil {
		return fmt.Errorf("list exit BGPAdvertisements of shard %s: %w", shardName, err)
	}
	var errs []error
	for i := range advs.Items {
		if err := c.Delete(ctx, &advs.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw BGPAdvertisement %s: %w", advs.Items[i].Name, err))
		}
	}
	var unicast bgpv1alpha1.BGPAdvertisementList
	if err := c.List(ctx, &unicast, client.InNamespace(namespace),
		client.MatchingLabels{LabelExitUnicastShard: shardName}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("list unicast exit BGPAdvertisements of shard %s: %w", shardName, err))...)
	}
	for i := range unicast.Items {
		if err := c.Delete(ctx, &unicast.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw unicast BGPAdvertisement %s: %w", unicast.Items[i].Name, err))
		}
	}
	var routes bgpv1alpha1.BGPStaticRouteList
	if err := c.List(ctx, &routes, client.InNamespace(namespace),
		client.MatchingLabels{LabelExitUnicastShard: shardName}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("list exit BGPStaticRoutes of shard %s: %w", shardName, err))...)
	}
	for i := range routes.Items {
		if err := c.Delete(ctx, &routes.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("withdraw BGPStaticRoute %s: %w", routes.Items[i].Name, err))
		}
	}
	return errors.Join(errs...)
}

func exitOwnerReferences(shard ExitShard) []metav1.OwnerReference {
	if shard.UID == "" {
		return nil
	}
	return []metav1.OwnerReference{{
		APIVersion: bgpv1alpha1.GroupVersion.String(), Kind: exitOwnerKind, Name: shard.Name, UID: shard.UID,
	}}
}

// exitAdvertisementCurrent reports whether cur already carries want, the owner
// and a lease that needs no renewal yet: a renewal is due once a renewal period
// has passed, so a loop that runs every ExitLeaseRenew always renews in time.
func exitAdvertisementCurrent(cur *bgpv1alpha1.BGPAdvertisement, want bgpv1alpha1.BGPAdvertisementSpec,
	owner []metav1.OwnerReference, now time.Time,
) bool {
	if cur.Spec.ExpiresAt == nil || cur.Spec.ExpiresAt.Sub(now) < ExitLeaseTTL-ExitLeaseRenew {
		return false
	}
	return cur.Spec.RouterRef == want.RouterRef && cur.Spec.AddressFamily == want.AddressFamily &&
		slices.Equal(cur.Spec.Prefixes, want.Prefixes) &&
		kptr.Equal(cur.Spec.LocalPreference, want.LocalPreference) &&
		kptr.Equal(cur.Spec.MED, want.MED) &&
		slices.Equal(cur.OwnerReferences, owner)
}
