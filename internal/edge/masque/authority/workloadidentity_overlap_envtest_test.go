// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
)

// overlapFixture is a wiFixture with the controller of the authorized keys
// beside the one of the workload identity, and one network's pool written.
type overlapFixture struct {
	*wiFixture
	keys     *AuthorizedKeyController
	network  *galacticv1alpha1.NetworkWorkloadIdentity
	revision int64
}

func startOverlapFixture(t *testing.T) *overlapFixture {
	f := &overlapFixture{wiFixture: startWIFixture(t), network: networkWorkloadIdentity("network"), revision: 3}
	f.keys = &AuthorizedKeyController{Client: f.admin, Namespace: testNS, Provider: testProvider, Cell: testCell}
	endpoint := scopedEndpoint()
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(endpoint), endpoint); err != nil {
		t.Fatal(err)
	}
	putFence(t, f.admin, endpoint, 0)
	f.create(f.network)
	f.sync()
	f.expectReason(f.network, ReasonApplied)
	return f
}

// overlapping is a key whose assigned prefix lies inside the network's pool.
func overlapping(name string) *galacticv1alpha1.MASQUEAuthorizedKey {
	return assign(authorizedKey(name, "", publicHex(seededKey(21))), "fd20:a1b:2c3d:20:1:5::/96", freePool)
}

func (f *overlapFixture) syncKeys() {
	f.t.Helper()
	if err := f.keys.Sync(context.Background()); err != nil {
		f.t.Fatalf("sync of the keys: %v", err)
	}
}

func (f *overlapFixture) expectKey(key *galacticv1alpha1.MASQUEAuthorizedKey, reason, says string) {
	f.t.Helper()
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(key), key); err != nil {
		f.t.Fatal(err)
	}
	c := meta.FindStatusCondition(key.Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition)
	if c == nil || c.Reason != reason || !strings.Contains(c.Message, says) {
		f.t.Fatalf("%s Ready = %+v, want %s naming %q", key.Name, c, reason, says)
	}
}

// expectChange changes the network's settings and fails unless the next sync
// writes them, on the pool that was there.
func (f *overlapFixture) expectChange() {
	f.t.Helper()
	before, _ := f.written()
	f.revision++
	configuration := strings.Replace(wiConfiguration, `"revision": 3`, fmt.Sprintf(`"revision": %d`, f.revision), 1)
	f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Configuration = configuration })
	f.sync()
	f.expectReason(f.network, ReasonApplied)
	f.expectWrittenStatus(f.network, f.revision)
	pool, cm := f.written()
	if want := fmt.Sprintf(`"revision": %d`, f.revision); cm == nil ||
		!strings.Contains(cm.Data[tokenauth.ConfigKey], want) {
		f.t.Fatalf("configuration in the cell %+v, want %s", cm, want)
	}
	if before == nil || pool == nil || pool.UID != before.UID || pool.Generation != before.Generation {
		f.t.Fatalf("the pool changed from %+v to %+v", before, pool)
	}
}

func (f *overlapFixture) remove(obj client.Object) {
	f.t.Helper()
	if err := f.admin.Delete(context.Background(), obj); err != nil {
		f.t.Fatal(err)
	}
}

// TestAKeyOverAWrittenPoolIsRefused adds a key whose ranges overlap a network's
// pool: the key is refused, and the network goes on taking changes. Its ranges
// are free once the network is disabled, and the network then waits for the key.
func TestAKeyOverAWrittenPoolIsRefused(t *testing.T) {
	f := startOverlapFixture(t)
	key := overlapping("late")
	f.create(key)
	f.syncKeys()
	f.expectKey(key, ReasonPrefixConflict, "workload identity pool of VPC "+tenantNS+"/"+vpcName)
	f.expectChange()
	if detail := f.ready(f.network).Message; strings.Contains(detail, "overlaps") {
		t.Fatalf("a refused key counts as an overlap: %s", detail)
	}

	f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.expectNothingWritten("disabled")
	f.syncKeys()
	f.expectKey(key, ReasonAuthorized, "")
	f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
	f.sync()
	f.expectReason(f.network, ReasonPrefixConflict)
	f.expectNothingWritten("a key was there first")
}

// TestAWrittenPoolTakesChangesDuringAnOverlap covers the overlaps nothing
// refuses in time: whatever comes to hold a written pool's ranges, the network
// goes on taking changes, and says what overlaps it.
func TestAWrittenPoolTakesChangesDuringAnOverlap(t *testing.T) {
	f := startOverlapFixture(t)
	vpc := VPCRef{Namespace: tenantNS, Name: vpcName, UID: string(f.vpc.UID)}
	expectNamed := func(what string) {
		t.Helper()
		if detail := f.ready(f.network).Message; !strings.Contains(detail, what) {
			t.Fatalf("Ready says %q, want it to name %q", detail, what)
		}
	}

	t.Run("a key authorized as the pool was written", func(t *testing.T) {
		// Its sync read the pools before this one was there.
		direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
		if err != nil {
			t.Fatal(err)
		}
		f.keys.Client = interceptor.NewClient(direct, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*galacticv1alpha1.EdgeServiceList); ok {
					return nil
				}
				return c.List(ctx, list, opts...)
			},
		})
		key := overlapping("raced")
		f.create(key)
		f.syncKeys()
		f.keys.Client = f.admin
		f.expectKey(key, ReasonAuthorized, "")
		f.expectChange()
		expectNamed("the key " + key.Spec.PublicKey)
		f.syncKeys()
		f.expectKey(key, ReasonPrefixConflict, "workload identity pool")
		f.expectChange()
		f.remove(key)
		f.syncKeys()
	})
	for name, tc := range map[string]struct{ data, says string }{
		"a ledger written without ledger init": {fmt.Sprintf(
			`{"vpc": {"namespace": %q, "name": %q, "uid": %q}, "cell": %q, "connectors": %q, "pools": %q, "entries": []}`,
			vpc.Namespace, vpc.Name, vpc.UID, cell2, wiPoolPrefix, "fd20:a1b:2c3d:20:3::/80"),
			"allocation ledger in cell " + cell2},
		"a ledger that cannot be read": {"{", "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			ledger := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: LedgerName(vpc.UID, cell2),
				Labels: map[string]string{LabelLedger: yes}}, Data: map[string]string{ledgerKey: tc.data}}
			f.create(ledger)
			f.expectChange()
			expectNamed(tc.says)

			// Only a pool already written is past the check.
			f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
			f.sync()
			f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
			f.sync()
			f.expectReason(f.network, ReasonPrefixConflict)
			f.expectNothingWritten("a new pool over the ledger")
			f.remove(ledger)
			f.sync()
			f.expectReason(f.network, ReasonApplied)
		})
	}
	t.Run("ledgers that cannot be listed", func(t *testing.T) {
		direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
		if err != nil {
			t.Fatal(err)
		}
		f.c.Client = interceptor.NewClient(direct, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				options := client.ListOptions{}
				options.ApplyOptions(opts)
				if _, ok := list.(*corev1.ConfigMapList); ok && options.Namespace == testNS {
					return errors.New("ledgers unavailable")
				}
				return c.List(ctx, list, opts...)
			},
		})
		f.expectChange()

		// A new pool waits until they can be.
		f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
		f.sync()
		f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
		if err := f.c.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "ledgers unavailable") {
			t.Fatalf("Sync of a new pool without the ledgers = %v", err)
		}
		f.expectNothingWritten("a new pool without the ledgers")
		f.c.Client = f.admin
		f.sync()
		f.expectReason(f.network, ReasonApplied)
	})
	t.Run("new ranges are judged", func(t *testing.T) {
		before, _ := f.written()
		for _, pool := range []galacticv1alpha1.NetworkWorkloadIdentityPool{
			{Prefix: testConnectors.String(), ClientPool: wiClientPool},
			{Prefix: wiPoolPrefix, ClientPool: "fd20:a1b:2c3d:10:2::/120"}, // inside testPools
		} {
			f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Pool = pool })
			f.sync()
			f.expectReason(f.network, ReasonPrefixConflict)
			if kept, cm := f.written(); kept == nil || cm == nil || kept.UID != before.UID ||
				kept.Generation != before.Generation {
				t.Fatalf("pool %+v after a move to %+v, want the one written before", kept, pool)
			}
		}
	})
}

// TestSettingsDontWaitForARefusedPool changes a network's settings together
// with its ranges: the new ranges are refused, and the settings still reach
// the cell, beside the pool that was there.
func TestSettingsDontWaitForARefusedPool(t *testing.T) {
	f := startOverlapFixture(t)
	before, _ := f.written()
	for i, tc := range []struct {
		name, reason string
		pool         galacticv1alpha1.NetworkWorkloadIdentityPool
	}{
		{"over a ledger", ReasonPrefixConflict,
			galacticv1alpha1.NetworkWorkloadIdentityPool{Prefix: testConnectors.String(), ClientPool: wiClientPool}},
		{"outside the VPC", ReasonInvalidSpec,
			galacticv1alpha1.NetworkWorkloadIdentityPool{Prefix: "fd99::/80", ClientPool: wiClientPool}},
		{"over each other", ReasonInvalidSpec,
			galacticv1alpha1.NetworkWorkloadIdentityPool{Prefix: wiPoolPrefix, ClientPool: "fd20:a1b:2c3d:20:1::/120"}},
	} {
		revision := f.revision + int64(i) + 1
		want := fmt.Sprintf(`"revision": %d`, revision)
		f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Pool = tc.pool
			w.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, want, 1)
		})
		f.sync()
		f.expectReason(f.network, tc.reason)
		f.expectWrittenStatus(f.network, revision)
		pool, cm := f.written()
		if cm == nil || !strings.Contains(cm.Data[tokenauth.ConfigKey], want) {
			t.Fatalf("%s: configuration in the cell %+v, want %s", tc.name, cm, want)
		}
		if pool == nil || pool.UID != before.UID || pool.Generation != before.Generation {
			t.Fatalf("%s: the pool changed from %+v to %+v", tc.name, before, pool)
		}
	}

	// Another resource for the VPC, whose ranges are refused, never writes over
	// the settings of the one that holds it.
	_, held := f.written()
	rival := networkWorkloadIdentity("rival")
	free := rival.Spec.Pool
	rival.Spec.Pool.Prefix = testConnectors.String()
	rival.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, `"revision": 90`, 1)
	f.create(rival)
	f.sync()
	f.expectReason(rival, ReasonPrefixConflict)
	f.expectWrittenStatus(rival, 0)
	if _, cm := f.written(); cm == nil || cm.ResourceVersion != held.ResourceVersion {
		t.Fatalf("the settings changed from %+v to %+v", held, cm)
	}
	f.remove(rival)

	// Nor does one that holds only the pool, or only the settings.
	refused := f.network.Spec.Pool
	ask := func(pool galacticv1alpha1.NetworkWorkloadIdentityPool, revision int, reason string) {
		t.Helper()
		f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Pool = pool
			w.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, fmt.Sprintf(`"revision": %d`, revision), 1)
		})
		f.sync()
		f.expectReason(f.network, reason)
	}
	for i := range 2 {
		ask(free, 80+i, ReasonApplied)
		pool, cm := f.written()
		other := []client.Object{pool, cm}[i]
		other.GetAnnotations()[AnnotationWorkloadIdentityOwner] = "another"
		if err := f.admin.Update(context.Background(), other); err != nil {
			t.Fatal(err)
		}
		ask(refused, 90, ReasonInvalidSpec)
		if _, cm := f.written(); cm != nil && strings.Contains(cm.Data[tokenauth.ConfigKey], `"revision": 90`) {
			t.Fatalf("settings written beside a %T of another owner", other)
		}
	}
	ask(free, 82, ReasonApplied)
	ask(refused, 83, ReasonInvalidSpec)
	_, held = f.written()

	// Settings being deleted are written once they are gone, not beside a
	// refused pool.
	held.Finalizers = []string{"example.com/hold"}
	if err := f.admin.Update(context.Background(), held); err != nil {
		t.Fatal(err)
	}
	f.remove(held)
	f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, `"revision": 91`, 1)
	})
	f.sync()
	f.expectReason(f.network, ReasonInvalidSpec)
	if _, cm := f.written(); cm == nil || strings.Contains(cm.Data[tokenauth.ConfigKey], `"revision": 91`) ||
		f.network.Status.Revision == 91 {
		t.Fatalf("settings %+v written, or reported in %+v, while being deleted", cm, f.network.Status)
	}
}

// TestPoliciesComeFirstBesideARefusedPool asks for ranges that are refused, a
// stricter traffic policy and new settings at once: the settings are never
// written without the policy they came with, and the pool stays as it was.
func TestPoliciesComeFirstBesideARefusedPool(t *testing.T) {
	f := startOverlapFixture(t)
	before, _ := f.written()
	change := func(revision int64, action galacticv1alpha1.RuleAction) {
		t.Helper()
		configuration := strings.Replace(wiConfiguration, `"revision": 3`, fmt.Sprintf(`"revision": %d`, revision), 1)
		f.update(f.network, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Pool.Prefix = testConnectors.String()
			w.Spec.TrafficPolicy.Ingress.Rules[0].Action = action
			w.Spec.Configuration = configuration
		})
	}
	expect := func(revision int64, reason string, action galacticv1alpha1.RuleAction) {
		t.Helper()
		f.expectReason(f.network, reason)
		f.expectWrittenStatus(f.network, revision)
		want := fmt.Sprintf(`"revision": %d`, revision)
		pool, cm := f.written()
		if cm == nil || !strings.Contains(cm.Data[tokenauth.ConfigKey], want) {
			t.Fatalf("configuration in the cell %+v, want %s", cm, want)
		}
		if p := f.poolPolicy(policyIngress); p == nil || p.Spec.Rules[0].Action != action {
			t.Fatalf("ingress policy %+v, want %s", p, action)
		}
		if pool == nil || pool.UID != before.UID || pool.Generation != before.Generation {
			t.Fatalf("the pool changed from %+v to %+v", before, pool)
		}
	}

	change(4, galacticv1alpha1.ActionDeny)
	f.sync()
	expect(4, ReasonPrefixConflict, galacticv1alpha1.ActionDeny)

	ingress := f.poolPolicy(policyIngress)
	f.hold(ingress, false)
	f.remove(ingress)
	change(5, galacticv1alpha1.ActionAllow)
	if err := f.c.Sync(context.Background()); err == nil {
		t.Fatal("the settings didn't wait on the policy being deleted")
	}
	expect(4, ReasonTrafficPolicyFailed, galacticv1alpha1.ActionDeny)

	f.hold(f.poolPolicy(policyIngress), true)
	f.sync()
	expect(5, ReasonPrefixConflict, galacticv1alpha1.ActionAllow)
}
