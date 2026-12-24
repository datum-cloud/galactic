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
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/exitplacement"
)

const (
	exitTestShard      = "shard-a"
	exitTestOtherShard = "shard-b"
	exitTestUID        = "uid-shard-a"
)

var exitTestNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func exitAdvertiserWith(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) (
	*ExitAdvertiser, client.Client, ExitShard, *time.Time,
) {
	t.Helper()
	c := newIndexedClientBuilder(nat66TestScheme(t)).WithInterceptorFuncs(funcs).
		WithObjects(append(objs, newTestNAT66Router())...).Build()
	now := exitTestNow
	return &ExitAdvertiser{Client: c, NodeName: testNAT66NodeA, Now: func() time.Time { return now }}, c,
		ExitShard{Name: exitTestShard, Namespace: testNAT66Namespace, UID: exitTestUID}, &now
}

func exitAdvertiserFixture(t *testing.T, objs ...client.Object) (*ExitAdvertiser, client.Client, ExitShard) {
	t.Helper()
	a, c, shard, _ := exitAdvertiserWith(t, interceptor.Funcs{}, objs...)
	return a, c, shard
}

func exitAdvertisements(t *testing.T, c client.Client) map[string]bgpv1alpha1.BGPAdvertisement {
	t.Helper()
	var list bgpv1alpha1.BGPAdvertisementList
	if err := c.List(context.Background(), &list, client.InNamespace(testNAT66Namespace),
		client.MatchingLabels{LabelExitAdvertisementShard: exitTestShard}); err != nil {
		t.Fatal(err)
	}
	out := map[string]bgpv1alpha1.BGPAdvertisement{}
	for _, a := range list.Items {
		out[a.Name] = a
	}
	return out
}

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s))
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// Each rank of the ladder goes out in its own advertisement at its own
// preference, strictly lower than the rank before, as an EVPN plain
// reachability advertisement on the node's router, like the shard's own.
func TestExitAdvertiserAdvertisesEveryRankAtItsPreference(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	ranks := [][]netip.Prefix{
		prefixes("192.0.2.0/24", "2001:db8:1::5/128"), prefixes("198.51.100.7/32"), prefixes("203.0.113.9/32"),
		prefixes("203.0.113.10/32"), prefixes("203.0.113.11/32"),
	}
	if err := a.Apply(context.Background(), shard, ranks); err != nil {
		t.Fatal(err)
	}
	got := exitAdvertisements(t, c)
	if len(got) != len(exitplacement.PreferenceLadder) {
		t.Fatalf("advertisements = %d, want one per rung, %d; a rank past the ladder is ignored",
			len(got), len(exitplacement.PreferenceLadder))
	}
	last := int32(1 << 30)
	for rank, want := range exitplacement.PreferenceLadder {
		adv := got[exitAdvertisementName(exitTestShard, rank, 0)]
		if adv.Spec.LocalPreference == nil || *adv.Spec.LocalPreference != want || want >= last {
			t.Fatalf("rank %d preference = %v, want %d below %d", rank, adv.Spec.LocalPreference, want, last)
		}
		last = want
		if !slices.Equal(adv.Spec.Prefixes, bgpPrefixes(ranks[rank])) {
			t.Fatalf("rank %d prefixes = %v, want %v", rank, adv.Spec.Prefixes, ranks[rank])
		}
		if adv.Spec.RouterRef.Name != testNAT66RouterName || adv.Spec.AddressFamily.AFI != bgpv1alpha1.AFIL2VPN ||
			adv.Spec.AddressFamily.SAFI != bgpv1alpha1.SAFIEVPN || adv.Spec.VRFID != nil {
			t.Errorf("%s has spec %+v, want a plain EVPN advertisement on the node's router", adv.Name, adv.Spec)
		}
	}
}

func bgpPrefixes(in []netip.Prefix) []bgpv1alpha1.Prefix {
	out := make([]bgpv1alpha1.Prefix, len(in))
	for i, p := range in {
		out[i] = bgpv1alpha1.Prefix(p.Masked().String())
	}
	return out
}

// Each object is owned by its EgressShard and labelled with it, so the
// garbage collector and a cleanup by label both find it.
func TestExitAdvertiserOwnsEachObjectByItsShard(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	if err := a.Apply(context.Background(), shard, [][]netip.Prefix{prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	for _, adv := range exitAdvertisements(t, c) {
		if len(adv.OwnerReferences) != 1 {
			t.Fatalf("%s owners = %v", adv.Name, adv.OwnerReferences)
		}
		o := adv.OwnerReferences[0]
		if o.Kind != "EgressShard" || o.Name != exitTestShard || o.UID != exitTestUID ||
			o.APIVersion != bgpv1alpha1.GroupVersion.String() {
			t.Errorf("%s owner = %+v, want the EgressShard", adv.Name, o)
		}
		if adv.Labels[LabelExitAdvertisementShard] != exitTestShard {
			t.Errorf("%s labels = %v", adv.Name, adv.Labels)
		}
	}
}

// An object written before it was owned gets its owner on the next pass.
func TestExitAdvertiserAdoptsAnObjectWithoutAnOwner(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	ctx := context.Background()
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	name := exitAdvertisementName(exitTestShard, 0, 0)
	adv := exitAdvertisements(t, c)[name]
	adv.OwnerReferences = nil
	if err := c.Update(ctx, &adv); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	if got := exitAdvertisements(t, c)[name]; len(got.OwnerReferences) != 1 {
		t.Fatalf("owners after the pass = %v", got.OwnerReferences)
	}
}

// Moving a prefix between ranks, shrinking the set and withdrawing all of it
// update and delete the objects, and an unchanged call writes nothing.
func TestExitAdvertiserUpdatesAndWithdraws(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	ctx := context.Background()
	one := [][]netip.Prefix{prefixes("192.0.2.0/24")}
	if err := a.Apply(ctx, shard, one); err != nil {
		t.Fatal(err)
	}
	name := exitAdvertisementName(exitTestShard, 0, 0)
	before := exitAdvertisements(t, c)[name]

	if err := a.Apply(ctx, shard, one); err != nil {
		t.Fatal(err)
	}
	if after := exitAdvertisements(t, c)[name]; after.ResourceVersion != before.ResourceVersion {
		t.Fatalf("an unchanged call wrote the advertisement: %s -> %s", before.ResourceVersion, after.ResourceVersion)
	}

	// Takeover from the other side: the same prefix now at the lower rank.
	if err := a.Apply(ctx, shard, [][]netip.Prefix{nil, prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	got := exitAdvertisements(t, c)
	if len(got) != 1 || got[exitAdvertisementName(exitTestShard, 1, 0)].Name == "" {
		t.Fatalf("advertisements = %v, want only the second rank's", got)
	}

	if err := a.Apply(ctx, shard, nil); err != nil {
		t.Fatal(err)
	}
	if got := exitAdvertisements(t, c); len(got) != 0 {
		t.Fatalf("advertisements after a withdraw = %v, want none", got)
	}
}

// Create and update come before delete, so a prefix that moves from one object
// to another is advertised throughout, and a failed create leaves the old
// route in place.
func TestExitAdvertiserWritesBeforeItDeletes(t *testing.T) {
	var calls []string
	failCreate := false
	a, c, shard, _ := exitAdvertiserWith(t, interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			calls = append(calls, "create "+obj.GetName())
			if failCreate {
				return errors.New("create refused")
			}
			return cl.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			calls = append(calls, "update "+obj.GetName())
			return cl.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			calls = append(calls, "delete "+obj.GetName())
			return cl.Delete(ctx, obj, opts...)
		},
	})
	ctx := context.Background()
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	calls = nil
	// The prefix moves from rank 0 to rank 1.
	if err := a.Apply(ctx, shard, [][]netip.Prefix{nil, prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"create " + exitAdvertisementName(exitTestShard, 1, 0),
		"delete " + exitAdvertisementName(exitTestShard, 0, 0)}; !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}

	failCreate = true
	calls = nil
	if err := a.Apply(ctx, shard, [][]netip.Prefix{prefixes("192.0.2.0/24")}); err == nil {
		t.Fatal("a refused create was not reported")
	}
	if slices.ContainsFunc(calls, func(s string) bool { return s[:6] == "delete" }) {
		t.Fatalf("calls = %v: the old route was deleted although the new one was not written", calls)
	}
	if got := exitAdvertisements(t, c); len(got) != 1 {
		t.Fatalf("advertisements = %v, want the old one kept", got)
	}
}

// Every object carries a lease, and a pass renews it before it runs out, so a
// healthy loop keeps its routes and a hung one lets them age out.
func TestExitAdvertiserLeasesAndRenewsEachObject(t *testing.T) {
	a, c, shard, now := exitAdvertiserWith(t, interceptor.Funcs{})
	ctx := context.Background()
	one := [][]netip.Prefix{prefixes("192.0.2.0/24")}
	if err := a.Apply(ctx, shard, one); err != nil {
		t.Fatal(err)
	}
	name := exitAdvertisementName(exitTestShard, 0, 0)
	first := exitAdvertisements(t, c)[name]
	if first.Spec.ExpiresAt == nil || !first.Spec.ExpiresAt.Time.Equal(exitTestNow.Add(ExitLeaseTTL)) {
		t.Fatalf("lease = %v, want %v", first.Spec.ExpiresAt, exitTestNow.Add(ExitLeaseTTL))
	}
	if ExitLeaseTTL < 3*ExitLeaseRenew {
		t.Fatalf("the lease %v is not several renewal periods of %v", ExitLeaseTTL, ExitLeaseRenew)
	}

	// Inside the renewal period nothing is written.
	*now = now.Add(ExitLeaseRenew - time.Second)
	if err := a.Apply(ctx, shard, one); err != nil {
		t.Fatal(err)
	}
	if got := exitAdvertisements(t, c)[name]; got.ResourceVersion != first.ResourceVersion {
		t.Fatal("a call inside the renewal period rewrote the lease")
	}

	// A renewal period on, the lease is extended.
	*now = now.Add(2 * time.Second)
	if err := a.Apply(ctx, shard, one); err != nil {
		t.Fatal(err)
	}
	got := exitAdvertisements(t, c)[name]
	if want := now.Add(ExitLeaseTTL); got.Spec.ExpiresAt == nil || !got.Spec.ExpiresAt.Time.Equal(want) {
		t.Fatalf("renewed lease = %v, want %v", got.Spec.ExpiresAt, want)
	}

	// A loop that stops calling Apply leaves the last lease to run out.
	*now = now.Add(ExitLeaseTTL + time.Second)
	if got := exitAdvertisements(t, c)[name]; !got.Spec.ExpiresAt.Time.Before(*now) {
		t.Fatalf("the lease %v did not run out by %v with no renewal", got.Spec.ExpiresAt, *now)
	}
}

// One advertisement carries at most 256 prefixes, so a larger set is split.
func TestExitAdvertiserSplitsALargeSet(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	all := make([]netip.Prefix, 0, 300)
	for i := range 300 {
		all = append(all, netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)))
	}
	if err := a.Apply(context.Background(), shard, [][]netip.Prefix{all}); err != nil {
		t.Fatal(err)
	}
	got := exitAdvertisements(t, c)
	if len(got) != 2 {
		t.Fatalf("advertisements = %d, want 2", len(got))
	}
	total := 0
	for _, adv := range got {
		total += len(adv.Spec.Prefixes)
	}
	if total != 300 {
		t.Fatalf("prefixes advertised = %d, want 300", total)
	}
}

// Another shard's exit advertisements and the shard's own SID advertisement are
// not this call's to touch.
func TestExitAdvertiserLeavesOtherAdvertisementsAlone(t *testing.T) {
	other := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testNAT66Namespace, Name: "shard-b-exit-r0-0",
		Labels: map[string]string{LabelExitAdvertisementShard: exitTestOtherShard},
	}}
	sid := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testNAT66Namespace, Name: shardAdvertisementName(exitTestShard),
	}}
	a, c, shard := exitAdvertiserFixture(t, other, sid)
	if err := a.Apply(context.Background(), shard, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{other.Name, sid.Name} {
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: testNAT66Namespace, Name: name},
			&bgpv1alpha1.BGPAdvertisement{}); err != nil {
			t.Errorf("%s was removed: %v", name, err)
		}
	}
}

// With no shard to name, as when the node's shard was deleted or a second one
// targets the node, the node clears every exit advertisement on its router by
// label, and leaves another node's alone.
func TestExitAdvertiserWithdrawAllClearsTheNodesExitAdvertisementsByLabel(t *testing.T) {
	mk := func(name, shard, router string) *bgpv1alpha1.BGPAdvertisement {
		return &bgpv1alpha1.BGPAdvertisement{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testNAT66Namespace, Name: name,
				Labels: map[string]string{LabelExitAdvertisementShard: shard},
			},
			Spec: bgpv1alpha1.BGPAdvertisementSpec{RouterRef: bgpv1alpha1.RouterRef{Name: router}},
		}
	}
	mine := mk("gone-exit-r0-0", "gone", testNAT66RouterName)
	mine2 := mk("also-gone-exit-r1-0", "also-gone", testNAT66RouterName)
	theirs := mk("far-exit-r0-0", "far", "router-on-another-node")
	plain := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testNAT66Namespace, Name: "gone-sid",
	}, Spec: bgpv1alpha1.BGPAdvertisementSpec{RouterRef: bgpv1alpha1.RouterRef{Name: testNAT66RouterName}}}
	a, c, _ := exitAdvertiserFixture(t, mine, mine2, theirs, plain)
	if err := a.WithdrawAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var left bgpv1alpha1.BGPAdvertisementList
	if err := c.List(context.Background(), &left); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(left.Items))
	for _, adv := range left.Items {
		names = append(names, adv.Name)
	}
	slices.Sort(names)
	if want := []string{"far-exit-r0-0", "gone-sid"}; !slices.Equal(names, want) {
		t.Fatalf("left = %v, want %v: only this node's exit advertisements go", names, want)
	}
}

// Deleting the shard withdraws its exit advertisements, found by label, even
// though the object that would name them is gone.
func TestEgressShardReconcilerWithdrawsExitAdvertisementsOfADeletedShard(t *testing.T) {
	adv := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testNAT66Namespace, Name: exitAdvertisementName(testNAT66ShardName, 0, 0),
		Labels: map[string]string{LabelExitAdvertisementShard: testNAT66ShardName},
	}}
	keep := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testNAT66Namespace, Name: exitAdvertisementName("other-shard", 0, 0),
		Labels: map[string]string{LabelExitAdvertisementShard: "other-shard"},
	}}
	scheme := nat66TestScheme(t)
	c := newIndexedClientBuilder(scheme).WithObjects(adv, keep, newTestNAT66Router()).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{})
	if _, err := r.Reconcile(context.Background(), reconcileReq(testNAT66ShardName)); err != nil {
		t.Fatal(err)
	}
	var left bgpv1alpha1.BGPAdvertisementList
	if err := c.List(context.Background(), &left); err != nil {
		t.Fatal(err)
	}
	if len(left.Items) != 1 || left.Items[0].Name != keep.Name {
		t.Fatalf("left = %v, want only the other shard's", left.Items)
	}
}

// The shard publishes its own configured hold on its status, which is what
// nodes and the advertisement read.
func TestEgressShardReconcilerPublishesTheDrainHold(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard, newTestNAT66Router()).
		WithStatusSubresource(&bgpv1alpha1.EgressShard{}).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{})
	r.DrainHold = 7 * time.Minute
	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status.DrainHold == nil || got.Status.DrainHold.Duration != 7*time.Minute {
		t.Fatalf("published hold = %v, want 7m", got.Status.DrainHold)
	}
	r.DrainHold = 0
	got, err = reconcileShard(t, r, c)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status.DrainHold != nil {
		t.Fatalf("an unset hold is published as %v", got.Status.DrainHold)
	}
}

// Without a BGPRouter on the node nothing can be advertised yet; that is not an
// error, since the router watch runs the loop again.
func TestExitAdvertiserWaitsForTheNodesRouter(t *testing.T) {
	c := newIndexedClientBuilder(nat66TestScheme(t)).Build()
	a := &ExitAdvertiser{Client: c, NodeName: testNAT66NodeA}
	shard := ExitShard{Name: exitTestShard, Namespace: testNAT66Namespace}
	if err := a.Apply(context.Background(), shard, [][]netip.Prefix{prefixes("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	if got := exitAdvertisements(t, c); len(got) != 0 {
		t.Fatalf("advertisements = %v, want none without a router", got)
	}
}

// Each rung carries a MED beside its local preference, and the MED orders the
// rungs the same way: the lower MED is the higher preference, so a router that
// ignores local preference, as one across an eBGP border does, picks the same
// shard.
func TestExitAdvertiserCarriesAMEDThatOrdersRungsLikePreference(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	ranks := [][]netip.Prefix{
		prefixes("192.0.2.1/32"), prefixes("192.0.2.2/32"), prefixes("192.0.2.3/32"), prefixes("192.0.2.4/32"),
	}
	if err := a.Apply(context.Background(), shard, ranks); err != nil {
		t.Fatal(err)
	}
	got := exitAdvertisements(t, c)
	for rank := range ranks {
		adv := got[exitAdvertisementName(exitTestShard, rank, 0)]
		if adv.Spec.MED == nil || *adv.Spec.MED != exitplacement.MEDLadder[rank] {
			t.Fatalf("rank %d MED = %v, want %d", rank, adv.Spec.MED, exitplacement.MEDLadder[rank])
		}
		for other := rank + 1; other < len(ranks); other++ {
			next := got[exitAdvertisementName(exitTestShard, other, 0)]
			if *adv.Spec.MED >= *next.Spec.MED || *adv.Spec.LocalPreference <= *next.Spec.LocalPreference {
				t.Errorf("rank %d does not beat rank %d on both MED and preference", rank, other)
			}
		}
	}
}

// An advertisement written before the MED existed is updated to carry it, not
// left as it is because its prefixes and preference already match.
func TestExitAdvertiserAddsTheMEDToAnAdvertisementWithout(t *testing.T) {
	a, c, shard := exitAdvertiserFixture(t)
	ranks := [][]netip.Prefix{prefixes("192.0.2.1/32")}
	if err := a.Apply(context.Background(), shard, ranks); err != nil {
		t.Fatal(err)
	}
	name := exitAdvertisementName(exitTestShard, 0, 0)
	var adv bgpv1alpha1.BGPAdvertisement
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: shard.Namespace, Name: name}, &adv); err != nil {
		t.Fatal(err)
	}
	adv.Spec.MED = nil
	if err := c.Update(context.Background(), &adv); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), shard, ranks); err != nil {
		t.Fatal(err)
	}
	got := exitAdvertisements(t, c)[name]
	if got.Spec.MED == nil || *got.Spec.MED != exitplacement.MEDLadder[0] {
		t.Fatalf("MED = %v, want %d", got.Spec.MED, exitplacement.MEDLadder[0])
	}
}
