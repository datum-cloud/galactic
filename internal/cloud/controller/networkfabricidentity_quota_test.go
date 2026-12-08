/*
Copyright © 2026 Datum Technology, Inc. All rights reserved.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package controller

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	ipamv1alpha1 "go.miloapis.com/ipam/pkg/apis/ipam/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
)

// Every network claims its identity in the platform's one project, under that
// project's quota on claims. A claim kept after its network is gone holds a
// unit forever, so the quota can only fill, and then no new network anywhere
// gets an identity.
func TestAGoneNetworkGivesItsQuotaUnitBack(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.ipam.limit = 1
	f.reconcile()

	f.deleteNetwork()
	f.reconcile()

	f.addNetwork("next", "us-central-1")
	if err := f.reconcileNamed("next"); err != nil {
		t.Fatalf("a new network must get an identity once the old one is gone: %v", err)
	}
	if n := f.liveClaims(); n != 1 {
		t.Fatalf("only the new network may hold a claim, got %d", n)
	}
}

// Giving the quota unit back must not give the identity back. The block stays
// retained under the network's name, so a network of that name returns to the
// same identity and no other network can ever be handed it.
func TestAReturningNetworkAdoptsTheBlockItGaveUp(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.ipam.limit = 1
	f.reconcile()

	before, ok := f.published()
	if !ok {
		t.Fatal("expected an identity to start from")
	}

	f.deleteNetwork()
	f.reconcile()
	f.createNetwork()
	f.reconcile()

	after, ok := f.published()
	if !ok {
		t.Fatal("the identity must be republished when the network comes back")
	}
	if after.Spec.Identity != before.Spec.Identity {
		t.Fatalf("a returning network must adopt its retained block, got %d then %d",
			before.Spec.Identity, after.Spec.Identity)
	}
}

func (f *identityFixture) reconcileNamed(name string) error {
	f.t.Helper()
	_, err := f.reconciler.Reconcile(f.ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: name},
	})
	return err
}

func (f *identityFixture) liveClaims() int {
	f.t.Helper()
	var live ipamv1alpha1.IPClaimList
	if err := f.ipam.client.List(f.ctx, &live, client.InNamespace("default")); err != nil {
		f.t.Fatalf("list the claims: %v", err)
	}
	return len(live.Items)
}

// A release refused once, by an identity not yet granted delete on claims, is
// retried by the next reconcile of the same network, although the identity it
// would start from is already gone.
func TestARefusedReleaseIsRetriedByTheNextReconcile(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()

	f.deleteNetwork()
	f.ipam.refuseDelete = true
	if err := f.reconcileNamed(testNetworkName); err == nil {
		t.Fatal("a refused release must fail the reconcile, so it is retried")
	}
	if _, ok := f.published(); ok {
		t.Fatal("the identity is collected before the release is tried")
	}

	f.ipam.refuseDelete = false
	if err := f.reconcileNamed(testNetworkName); err != nil {
		t.Fatalf("the retry must release the claim: %v", err)
	}
	if n := f.liveClaims(); n != 0 {
		t.Fatalf("the retry must leave no claim, got %d", n)
	}
}

// The network is read from the hub's cache. A network deleted and recreated
// under the same name can still read as gone there, while it lives. Its claim
// must not be released on that read, or the network would hold its block with
// no claim, uncounted by the quota for as long as it lives.
func TestALiveNetworkThatReadsGoneKeepsItsClaim(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()

	f.reconciler.Networks = staleGetter{Client: f.networks}
	if err := f.reconcileNamed(testNetworkName); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := f.liveClaims(); n != 1 {
		t.Fatalf("a network that lives must keep its claim, got %d claims", n)
	}

	f.reconciler.Networks = f.networks
	f.reconcile()
	if _, ok := f.published(); !ok {
		t.Fatal("the next reconcile must publish the identity again")
	}
}

// staleGetter stands in for a cache that has not seen a network come back:
// every network reads as gone.
type staleGetter struct {
	client.Client
}

func (staleGetter) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewNotFound(schema.GroupResource{Group: "networking.datumapis.com", Resource: "networks"}, key.Name)
}

// A direct read that fails cannot confirm the network is gone, so the claim is
// kept and the reconcile fails, to be retried.
func TestAnUnconfirmedGoneNetworkKeepsItsClaim(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()

	f.reconciler.Networks = staleGetter{Client: f.networks}
	f.reconciler.NetworkReader = failingGetter{Client: f.networks}
	if err := f.reconcileNamed(testNetworkName); err == nil {
		t.Fatal("a release that cannot confirm the network is gone must fail the reconcile")
	}
	if n := f.liveClaims(); n != 1 {
		t.Fatalf("an unconfirmed release must keep the claim, got %d claims", n)
	}
}

// The block is kept from reissue by the policy the address service recorded on
// the allocation when the claim bound, not by the claim's own. A claim whose
// allocation is recorded as anything but Retain is kept: deleting it would put
// the network's identity back in the pool for another network.
func TestAClaimWhoseAllocationIsNotRetainedIsKept(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.ipam.recordPolicy = ipamv1alpha1.ReclaimDelete
	f.reconcile()

	f.deleteNetwork()
	if err := f.reconcileNamed(testNetworkName); err == nil {
		t.Fatal("a claim that would free its block must fail the reconcile, so the log names it")
	}
	if n := f.liveClaims(); n != 1 {
		t.Fatalf("a claim whose allocation is not retained must be kept, got %d claims", n)
	}
}

// A network the cache reads as gone while it lives is not collected at all: its
// identity, its placement and its claim all wait for a read past the cache.
func TestALiveNetworkThatReadsGoneIsNotCollected(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()
	before, _ := f.placement()

	f.reconciler.Networks = staleGetter{Client: f.networks}
	if err := f.reconcileNamed(testNetworkName); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, ok := f.published(); !ok {
		t.Fatal("a network that lives must keep its identity")
	}
	if after, placed := f.placement(); !placed || len(after) != len(before) {
		t.Fatalf("a network that lives must keep its placement, got %v then %v", before, after)
	}
	if n := f.liveClaims(); n != 1 {
		t.Fatalf("a network that lives must keep its claim, got %d claims", n)
	}
}

// work builds the Karmada Work a member keeps for the identity until it has
// applied the identity's deletion.
func identityWork(member string) *unstructured.Unstructured {
	work := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"workload": map[string]any{"manifests": []any{
			map[string]any{
				"apiVersion": cloudv1alpha1.GroupVersion.String(),
				"kind":       fabricIdentityKind,
				"metadata":   map[string]any{"namespace": testNamespace, "name": testNetworkName},
			},
		}}},
	}}
	work.SetGroupVersionKind(workGVK)
	work.SetNamespace(memberExecutionNamespacePrefix + member)
	work.SetName("work-" + member)
	return work
}

func (f *identityFixture) reconcileGone() ctrl.Result {
	f.t.Helper()
	result, err := f.reconciler.Reconcile(f.ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testNetworkName},
	})
	if err != nil {
		f.t.Fatalf("reconcile: %v", err)
	}
	return result
}

// A cell that is unreachable when its network is deleted keeps its Work, so
// the claim stays until the cell has dropped the identity, and the hold is
// reported through the gauge.
func TestTheClaimStaysUntilEveryMemberDropsTheIdentity(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()
	for _, member := range []string{"cell-a", "cell-b"} {
		if err := f.hub.Create(f.ctx, identityWork(member)); err != nil {
			t.Fatalf("create the work for %q: %v", member, err)
		}
	}

	f.deleteNetwork()
	result := f.reconcileGone()
	if f.liveClaims() != 1 {
		t.Fatal("members still carry the identity, so the claim must stay")
	}
	if result.RequeueAfter == 0 {
		t.Fatal("a held release must be looked at again")
	}
	if got := testutil.CollectAndCount(releasePendingAge); got != 2 {
		t.Fatalf("each holding member needs a series, got %d", got)
	}

	// cell-a applies the deletion; cell-b is still unreachable.
	if err := f.hub.Delete(f.ctx, identityWork("cell-a")); err != nil {
		t.Fatalf("delete the work: %v", err)
	}
	f.reconcileGone()
	if f.liveClaims() != 1 {
		t.Fatal("one member still carries the identity, so the claim must stay")
	}
	if got := testutil.CollectAndCount(releasePendingAge); got != 1 {
		t.Fatalf("only cell-b still holds, got %d series", got)
	}

	// cell-b recovers.
	if err := f.hub.Delete(f.ctx, identityWork("cell-b")); err != nil {
		t.Fatalf("delete the work: %v", err)
	}
	if result := f.reconcileGone(); result.RequeueAfter != 0 {
		t.Fatal("nothing is held any more")
	}
	if f.liveClaims() != 0 {
		t.Fatal("every member has dropped the identity, so the claim must be released")
	}
	if got := testutil.CollectAndCount(releasePendingAge); got != 0 {
		t.Fatalf("a released claim must leave no series, got %d", got)
	}
}

// The hub's Work grows with everything it propagates and each one carries its
// manifests, so reading it in one response exhausts the controller's memory.
// The hold must read Work a page at a time, and must keep reading until the
// last page: the member still carrying the identity may be on any of them.
func TestTheHoldReadsEveryPageOfWork(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()
	for i := range 5 {
		other := identityWork(fmt.Sprintf("cell-%d", i))
		other.SetName(fmt.Sprintf("other-%d", i))
		unstructured.RemoveNestedField(other.Object, "spec")
		if err := f.hub.Create(f.ctx, other); err != nil {
			t.Fatalf("create an unrelated work: %v", err)
		}
	}
	// Sorted by namespace, this lands after every unrelated Work.
	if err := f.hub.Create(f.ctx, identityWork("cell-z")); err != nil {
		t.Fatalf("create the work: %v", err)
	}
	pages := 0
	f.reconciler.Hub = pagedWork(t, f.hub, 2, &pages)

	f.deleteNetwork()
	f.reconcileGone()
	if f.liveClaims() != 1 {
		t.Fatal("a member on the last page still carries the identity, so the claim must stay")
	}
	if pages < 3 {
		t.Fatalf("every page of Work must be read, read %d", pages)
	}

	if err := f.hub.Delete(f.ctx, identityWork("cell-z")); err != nil {
		t.Fatalf("delete the work: %v", err)
	}
	f.reconcileGone()
	if f.liveClaims() != 0 {
		t.Fatal("no member carries the identity, so the claim must be released")
	}
}

// pagedWork serves Work the way an API server may: only to a bounded request,
// and in pages no larger than pageSize whatever limit is asked for.
func pagedWork(t *testing.T, hub client.Client, pageSize int, pages *int) client.Client {
	t.Helper()
	return interceptor.NewClient(hub.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			works, ok := list.(*unstructured.UnstructuredList)
			if !ok || works.GroupVersionKind().Kind != "WorkList" {
				return c.List(ctx, list, opts...)
			}
			options := (&client.ListOptions{}).ApplyOptions(opts)
			if options.Limit <= 0 {
				t.Errorf("Work must be listed with a limit")
			}
			all := &unstructured.UnstructuredList{}
			all.SetGroupVersionKind(works.GroupVersionKind())
			if err := c.List(ctx, all); err != nil {
				return err
			}
			sort.Slice(all.Items, func(i, j int) bool {
				a, b := all.Items[i], all.Items[j]
				return a.GetNamespace()+"/"+a.GetName() < b.GetNamespace()+"/"+b.GetName()
			})
			start := 0
			if options.Continue != "" {
				var err error
				if start, err = strconv.Atoi(options.Continue); err != nil {
					return fmt.Errorf("bad continue token %q: %w", options.Continue, err)
				}
			}
			end := min(start+pageSize, len(all.Items))
			works.Items = all.Items[start:end]
			works.SetContinue("")
			if end < len(all.Items) {
				works.SetContinue(strconv.Itoa(end))
			}
			*pages++
			return nil
		},
	})
}

// freshReconciler is what a restart or a leader change gives: the same hub and
// address service, and none of the old process's memory, metrics included.
func (f *identityFixture) freshReconciler() *NetworkFabricIdentityReconciler {
	releasePendingAge.Reset()
	old := f.reconciler
	return &NetworkFabricIdentityReconciler{
		Networks:          old.Networks,
		NetworkReader:     old.NetworkReader,
		Hub:               old.Hub,
		IPAM:              old.IPAM,
		IdentityClass:     old.IdentityClass,
		IdentityNamespace: old.IdentityNamespace,
	}
}

// resync returns what the reconciler would enqueue, as the controller would
// receive it.
func resync(t *testing.T, r *NetworkFabricIdentityReconciler) []types.NamespacedName {
	t.Helper()
	var keys []types.NamespacedName
	if err := r.resyncReleases(context.Background(), func(key types.NamespacedName) {
		keys = append(keys, key)
	}); err != nil {
		t.Fatalf("resync: %v", err)
	}
	return keys
}

// A hold is not remembered by the process that made it. A new leader, with no
// delayed request and no hold map, must still find the gone network from its
// claim and release it once the last member drops the identity, without
// anything re-enqueuing the deleted network.
func TestAHeldReleaseSurvivesARestart(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()
	if err := f.hub.Create(f.ctx, identityWork("cell-a")); err != nil {
		t.Fatalf("create the work: %v", err)
	}

	f.deleteNetwork()
	f.reconcileGone()
	if f.liveClaims() != 1 {
		t.Fatal("the member still carries the identity, so the claim must stay")
	}

	// The process that held it is gone. Its requeue and hold map go with it.
	fresh := f.freshReconciler()
	key := types.NamespacedName{Namespace: testNamespace, Name: testNetworkName}

	// The member is still holding on: the new leader finds the claim, holds it
	// again and reports it.
	keys := resync(t, fresh)
	if len(keys) != 1 || keys[0] != key {
		t.Fatalf("the gone network's claim must be found from the claim alone, got %v", keys)
	}
	if result, err := fresh.Reconcile(f.ctx, ctrl.Request{NamespacedName: keys[0]}); err != nil || result.RequeueAfter == 0 {
		t.Fatalf("the new leader must hold the claim and look again, got %+v, %v", result, err)
	}
	if f.liveClaims() != 1 {
		t.Fatal("the claim must stay while the member still carries the identity")
	}
	if got := testutil.CollectAndCount(releasePendingAge); got != 1 {
		t.Fatalf("the new leader must report the hold, got %d series", got)
	}

	// The member recovers while no process is waiting on it. The next resync
	// is what notices.
	if err := f.hub.Delete(f.ctx, identityWork("cell-a")); err != nil {
		t.Fatalf("delete the work: %v", err)
	}
	other := f.freshReconciler()
	keys = resync(t, other)
	if len(keys) != 1 || keys[0] != key {
		t.Fatalf("a claim still outstanding must be found again, got %v", keys)
	}
	if _, err := other.Reconcile(f.ctx, ctrl.Request{NamespacedName: keys[0]}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if f.liveClaims() != 0 {
		t.Fatal("every member has dropped the identity, so the claim must be released")
	}
	if got := testutil.CollectAndCount(releasePendingAge); got != 0 {
		t.Fatalf("a released claim must leave no series, got %d", got)
	}
	if keys := resync(t, other); len(keys) != 0 {
		t.Fatalf("a released claim must not be found again, got %v", keys)
	}
}

// A network that still exists keeps its claim, so the resync leaves it alone.
func TestTheResyncLeavesALiveNetworksClaim(t *testing.T) {
	f := newIdentityFixture(t, "us-central-1")
	f.reconcile()

	if keys := resync(t, f.freshReconciler()); len(keys) != 0 {
		t.Fatalf("a live network's claim is not a pending release, got %v", keys)
	}
}
