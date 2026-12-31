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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	exitTestFabricRouter = "node-a-fabric"
	exitTestPrefixV6     = "2001:db8:b::/96"
	exitTestPrefixV4     = "203.0.113.0/24"
	exitTestPrefixHost   = "198.51.100.7/32"
)

func exitFabricRouter(name string) *bgpv1alpha1.BGPRouter {
	return &bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNAT66Namespace, Name: name},
		Spec: bgpv1alpha1.BGPRouterSpec{
			TargetRef:       bgpv1alpha1.TargetRef{Kind: bindingTargetKind, Name: testNAT66NodeA},
			RouterClassName: ptr("fabric-frr"),
			Plane:           ptr(bgpv1alpha1.BGPRoutingPlaneUnderlay),
		},
	}
}

// originatingAdvertiser is the fixture with the option on and a fabric router
// next to the node's EVPN router.
func originatingAdvertiser(t *testing.T, objs ...client.Object) (*ExitAdvertiser, client.Client, ExitShard) {
	t.Helper()
	a, c, shard := exitAdvertiserFixture(t, append(objs, exitFabricRouter(exitTestFabricRouter))...)
	a.OriginateUnicast = true
	return a, c, shard
}

func exitUnicastObjects(t *testing.T, c client.Client) (map[string]bgpv1alpha1.BGPStaticRoute,
	map[string]bgpv1alpha1.BGPAdvertisement,
) {
	t.Helper()
	var routes bgpv1alpha1.BGPStaticRouteList
	byShard := client.MatchingLabels{LabelExitUnicastShard: exitTestShard}
	if err := c.List(context.Background(), &routes, byShard); err != nil {
		t.Fatal(err)
	}
	var advs bgpv1alpha1.BGPAdvertisementList
	if err := c.List(context.Background(), &advs, byShard); err != nil {
		t.Fatal(err)
	}
	r := map[string]bgpv1alpha1.BGPStaticRoute{}
	for _, x := range routes.Items {
		r[x.Spec.Destination] = x
	}
	a := map[string]bgpv1alpha1.BGPAdvertisement{}
	for _, x := range advs.Items {
		a[x.Name] = x
	}
	return r, a
}

// A route is created on the serving node's fabric router for each rule prefix,
// IPv4 and IPv6: a Discard BGPStaticRoute, and a unicast BGPAdvertisement of the
// same prefixes per family. Nothing lands on the node's EVPN router.
func TestExitAdvertiserOriginatesEachPrefixOnTheFabricRouter(t *testing.T) {
	a, c, shard := originatingAdvertiser(t)
	ranks := [][]netip.Prefix{prefixes(exitTestPrefixV4, exitTestPrefixHost, exitTestPrefixV6)}
	if err := a.Apply(context.Background(), shard, ranks); err != nil {
		t.Fatal(err)
	}
	routes, advs := exitUnicastObjects(t, c)
	if len(routes) != 3 {
		t.Fatalf("static routes = %d, want one per prefix", len(routes))
	}
	for dest, afi := range map[string]bgpv1alpha1.AFI{
		exitTestPrefixV4: bgpv1alpha1.AFIIPv4, exitTestPrefixHost: bgpv1alpha1.AFIIPv4, exitTestPrefixV6: bgpv1alpha1.AFIIPv6,
	} {
		r, ok := routes[dest]
		if !ok {
			t.Fatalf("no static route for %s", dest)
		}
		if r.Spec.RouterRef.Name != exitTestFabricRouter || r.Spec.AddressFamily != afi ||
			r.Spec.Action != bgpv1alpha1.BGPStaticRouteDiscard || r.Spec.NextHop != nil {
			t.Errorf("route %s = %+v, want a Discard route on the fabric router", dest, r.Spec)
		}
		if len(r.OwnerReferences) != 1 || r.OwnerReferences[0].Kind != exitOwnerKind ||
			r.OwnerReferences[0].UID != exitTestUID {
			t.Errorf("route %s owners = %v, want the EgressShard", dest, r.OwnerReferences)
		}
	}
	if len(advs) != 2 {
		t.Fatalf("unicast advertisements = %d, want one per family", len(advs))
	}
	for name, want := range map[string][]bgpv1alpha1.Prefix{
		exitUnicastAdvertisementName(exitTestShard, false, 0): {exitTestPrefixHost, exitTestPrefixV4},
		exitUnicastAdvertisementName(exitTestShard, true, 0):  {exitTestPrefixV6},
	} {
		adv, ok := advs[name]
		if !ok {
			t.Fatalf("no advertisement %s in %v", name, advs)
		}
		if adv.Spec.RouterRef.Name != exitTestFabricRouter || adv.Spec.AddressFamily.SAFI != bgpv1alpha1.SAFIUnicast ||
			!slices.Equal(adv.Spec.Prefixes, want) || adv.Spec.ExpiresAt != nil {
			t.Errorf("%s = %+v, want unicast %v on the fabric router and no lease", name, adv.Spec, want)
		}
	}
	if overlay := exitAdvertisements(t, c); len(overlay) != 1 {
		t.Errorf("EVPN advertisements = %d, want the one overlay advertisement untouched", len(overlay))
	}
}

// A unicast advertisement carries no lease, so renewing the EVPN advertisements
// every minute leaves it untouched. Writing a lease would change the object the
// fabric revision digest covers, and cut a new revision on every node each time.
// One that an earlier build left with a lease loses it.
func TestExitAdvertiserUnicastAdvertisementsNeverCarryALease(t *testing.T) {
	a, c, shard, now := exitAdvertiserWith(t, interceptor.Funcs{}, exitFabricRouter(exitTestFabricRouter))
	a.OriginateUnicast = true
	ctx := context.Background()
	ranks := [][]netip.Prefix{prefixes(exitTestPrefixV4)}
	if err := a.Apply(ctx, shard, ranks); err != nil {
		t.Fatal(err)
	}
	name := exitUnicastAdvertisementName(exitTestShard, false, 0)
	_, advs := exitUnicastObjects(t, c)
	before := advs[name]
	for range 5 {
		*now = now.Add(ExitLeaseRenew)
		if err := a.Apply(ctx, shard, ranks); err != nil {
			t.Fatal(err)
		}
	}
	_, advs = exitUnicastObjects(t, c)
	after := advs[name]
	if after.ResourceVersion != before.ResourceVersion || after.Spec.ExpiresAt != nil {
		t.Errorf("after five renewal periods: resourceVersion %s -> %s, expiresAt %v; want the object untouched",
			before.ResourceVersion, after.ResourceVersion, after.Spec.ExpiresAt)
	}

	stale := after.DeepCopy()
	lease := metav1.NewTime(now.Add(ExitLeaseTTL))
	stale.Spec.ExpiresAt = &lease
	if err := c.Update(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, shard, ranks); err != nil {
		t.Fatal(err)
	}
	if _, advs = exitUnicastObjects(t, c); advs[name].Spec.ExpiresAt != nil {
		t.Errorf("a leftover lease was kept: %v", advs[name].Spec.ExpiresAt)
	}
}

// Each prefix is withdrawn when the loop stops handing it over: a deleted rule,
// a suspended prefix and a shard that stops serving all reach the advertiser as
// a smaller set, and an empty set when the shard serves nothing.
func TestExitAdvertiserWithdrawsUnicastWhenAPrefixLeaves(t *testing.T) {
	a, c, shard := originatingAdvertiser(t)
	ctx := context.Background()
	all := prefixes(exitTestPrefixV4, exitTestPrefixV6, exitTestPrefixHost)
	if err := a.Apply(ctx, shard, [][]netip.Prefix{all}); err != nil {
		t.Fatal(err)
	}
	// One prefix leaves (a suspended prefix or a deleted rule): its route goes,
	// the rest stay.
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes(exitTestPrefixV4, exitTestPrefixV6)}); err != nil {
		t.Fatal(err)
	}
	routes, advs := exitUnicastObjects(t, c)
	if _, ok := routes[exitTestPrefixHost]; ok || len(routes) != 2 {
		t.Errorf("routes = %v, want only the two prefixes still served", routes)
	}
	v4 := advs[exitUnicastAdvertisementName(exitTestShard, false, 0)]
	if !slices.Equal(v4.Spec.Prefixes, []bgpv1alpha1.Prefix{exitTestPrefixV4}) {
		t.Errorf("IPv4 advertisement prefixes = %v, want only 203.0.113.0/24", v4.Spec.Prefixes)
	}
	// The shard stops serving the rule (deselected, failed over, gate off): the
	// loop applies an empty set and every unicast object goes.
	if err := a.Apply(ctx, shard, nil); err != nil {
		t.Fatal(err)
	}
	routes, advs = exitUnicastObjects(t, c)
	if len(routes) != 0 || len(advs) != 0 {
		t.Errorf("after the shard stopped serving: routes = %d, advertisements = %d, want none", len(routes), len(advs))
	}
}

// An advertisement is deleted before the route it announces, and neither is
// deleted when a write failed, so a prefix that stays is never left unrouted.
func TestExitAdvertiserUnicastWritesBeforeItDeletes(t *testing.T) {
	var deleted []string
	a, c, shard, _ := exitAdvertiserWith(t, interceptor.Funcs{
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			deleted = append(deleted, fmt.Sprintf("%T", obj))
			return cl.Delete(ctx, obj, opts...)
		},
	}, exitFabricRouter(exitTestFabricRouter))
	a.OriginateUnicast = true
	ctx := context.Background()
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes(exitTestPrefixV4)}); err != nil {
		t.Fatal(err)
	}
	deleted = nil
	if err := a.applyUnicast(ctx, shard, nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"*v1alpha1.BGPAdvertisement", "*v1alpha1.BGPStaticRoute"}; !slices.Equal(deleted, want) {
		t.Fatalf("deletes = %v, want %v: the advertisement goes before the route it announces", deleted, want)
	}
	if routes, advs := exitUnicastObjects(t, c); len(routes)+len(advs) != 0 {
		t.Errorf("objects left: %d routes, %d advertisements", len(routes), len(advs))
	}

	// A failed write leaves what is there: nothing is deleted.
	fail := errors.New("write refused")
	a2, c2, shard2, _ := exitAdvertiserWith(t, interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			refused := exitUnicastRouteName(exitTestShard, netip.MustParsePrefix("198.51.100.0/24"))
			if _, ok := obj.(*bgpv1alpha1.BGPStaticRoute); ok && obj.GetName() == refused {
				return fail
			}
			return cl.Create(ctx, obj, opts...)
		},
	}, exitFabricRouter(exitTestFabricRouter))
	a2.OriginateUnicast = true
	if err := a2.Apply(ctx, shard2, [][]netip.Prefix{prefixes(exitTestPrefixV4)}); err != nil {
		t.Fatal(err)
	}
	if err := a2.Apply(ctx, shard2, [][]netip.Prefix{prefixes("198.51.100.0/24")}); !errors.Is(err, fail) {
		t.Fatalf("Apply error = %v, want the refused write", err)
	}
	if routes, _ := exitUnicastObjects(t, c2); len(routes) != 1 || routes[exitTestPrefixV4].Name == "" {
		t.Errorf("routes = %v, want the old route kept after a failed write", routes)
	}
}

// Nothing is originated with the option off, however many prefixes the shard
// serves, and leftovers from an earlier run with it on are removed.
func TestExitAdvertiserOriginatesNothingWithTheOptionOff(t *testing.T) {
	a, c, shard := originatingAdvertiser(t)
	ctx := context.Background()
	ranks := [][]netip.Prefix{prefixes(exitTestPrefixV4, exitTestPrefixV6)}
	if err := a.Apply(ctx, shard, ranks); err != nil {
		t.Fatal(err)
	}
	if routes, advs := exitUnicastObjects(t, c); len(routes) != 2 || len(advs) != 2 {
		t.Fatalf("with the option on: %d routes, %d advertisements, want 2 and 2", len(routes), len(advs))
	}
	a.OriginateUnicast = false
	if err := a.Apply(ctx, shard, ranks); err != nil {
		t.Fatal(err)
	}
	if routes, advs := exitUnicastObjects(t, c); len(routes) != 0 || len(advs) != 0 {
		t.Errorf("with the option off: %d routes, %d advertisements, want none", len(routes), len(advs))
	}
	if overlay := exitAdvertisements(t, c); len(overlay) != 1 {
		t.Errorf("EVPN advertisements = %d, want the overlay advertisement kept", len(overlay))
	}

	// And a fresh advertiser with the option off never creates any.
	b, c2, shard2 := exitAdvertiserFixture(t, exitFabricRouter(exitTestFabricRouter))
	if err := b.Apply(ctx, shard2, ranks); err != nil {
		t.Fatal(err)
	}
	if routes, advs := exitUnicastObjects(t, c2); len(routes) != 0 || len(advs) != 0 {
		t.Errorf("default advertiser: %d routes, %d advertisements, want none", len(routes), len(advs))
	}
}

// The route goes on the fabric router, never on the node's EVPN router, which
// would accept the objects and ignore them. A node with only the EVPN router
// originates nothing, and one with two fabric routers reports it.
func TestExitAdvertiserPicksOnlyTheFabricRouter(t *testing.T) {
	ctx := context.Background()
	ranks := [][]netip.Prefix{prefixes(exitTestPrefixV4)}

	a, c, shard := exitAdvertiserFixture(t) // the EVPN router only
	a.OriginateUnicast = true
	if err := a.Apply(ctx, shard, ranks); err != nil {
		t.Fatal(err)
	}
	if routes, advs := exitUnicastObjects(t, c); len(routes)+len(advs) != 0 {
		t.Errorf("a node with no fabric router got %d routes, %d advertisements", len(routes), len(advs))
	}

	other := exitFabricRouter("node-a-fabric-two")
	b, _, shardB := originatingAdvertiser(t, other)
	if err := b.Apply(ctx, shardB, ranks); !errors.Is(err, errAmbiguousFabricRouter) {
		t.Errorf("two fabric routers: error = %v, want an ambiguity error", err)
	}

	overlayOnly := exitFabricRouter("not-fabric")
	overlayOnly.Spec.Plane = ptr(bgpv1alpha1.BGPRoutingPlaneOverlay)
	d, c4, shardD := exitAdvertiserFixture(t, overlayOnly)
	d.OriginateUnicast = true
	if err := d.Apply(ctx, shardD, ranks); err != nil {
		t.Fatal(err)
	}
	if routes, _ := exitUnicastObjects(t, c4); len(routes) != 0 {
		t.Errorf("a classed router on the Overlay plane got %d routes, want none", len(routes))
	}
}

// WithdrawAll and the cleanup after a deleted shard remove the unicast objects
// with the EVPN ones.
func TestExitAdvertiserWithdrawAllRemovesUnicastObjects(t *testing.T) {
	a, c, shard := originatingAdvertiser(t)
	ctx := context.Background()
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes(exitTestPrefixV4, exitTestPrefixV6)}); err != nil {
		t.Fatal(err)
	}
	if err := a.WithdrawAll(ctx); err != nil {
		t.Fatal(err)
	}
	if routes, advs := exitUnicastObjects(t, c); len(routes)+len(advs) != 0 {
		t.Errorf("WithdrawAll left %d routes, %d advertisements", len(routes), len(advs))
	}

	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes(exitTestPrefixV4)}); err != nil {
		t.Fatal(err)
	}
	if err := withdrawExitAdvertisements(ctx, c, testNAT66Namespace, exitTestShard); err != nil {
		t.Fatal(err)
	}
	if routes, advs := exitUnicastObjects(t, c); len(routes)+len(advs) != 0 {
		t.Errorf("withdrawing the shard left %d routes, %d advertisements", len(routes), len(advs))
	}
}

// Route names stay valid object names for IPv6 and are distinct per prefix.
func TestExitUnicastRouteNameIsUniquePerPrefix(t *testing.T) {
	seen := map[string]netip.Prefix{}
	for _, s := range []string{exitTestPrefixV4, "203.0.113.0/25", exitTestPrefixV6, "2001:db8::b/128", "::/0"} {
		p := netip.MustParsePrefix(s)
		n := exitUnicastRouteName("shard-a", p)
		if prev, dup := seen[n]; dup {
			t.Errorf("%s and %s share the name %s", prev, p, n)
		}
		seen[n] = p
	}
}
