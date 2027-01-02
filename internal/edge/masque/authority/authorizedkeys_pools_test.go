// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

// workloadPool is a workload identity pool of the VPC with UID vpcUID, as an
// operator would apply it.
func workloadPool(name, vpcUID, prefix, clientPool string) *galacticv1alpha1.EdgeService {
	return &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: name,
			Labels: map[string]string{tokenauth.LabelKey: tokenauth.LabelPool}},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: vpcName, UID: vpcUID},
			Prefixes:    []string{prefix}, ClientPool: clientPool,
		},
	}
}

// TestAssignedRangesOverAWorkloadPool covers a key whose writer assigned it
// ranges a workload identity pool of its VPC carries.
func TestAssignedRangesOverAWorkloadPool(t *testing.T) {
	const poolPrefix, poolClients = "fd20:a1b:2c3d:30::/80", "fd20:a1b:2c3d:31::/120"
	ctx := context.Background()
	key := publicHex(seededKey(22))
	conflicts := func(e *keyEnv, k *galacticv1alpha1.MASQUEAuthorizedKey) {
		t.Helper()
		e.wantReason(k, metav1.ConditionFalse, ReasonPrefixConflict)
		if says := e.ready(k).Message; !strings.Contains(says, "workload identity pool of VPC "+tenantNS+"/"+vpcName) {
			t.Fatalf("the refusal says %q", says)
		}
		if !e.ctl.overlapped || e.ctl.waiting {
			t.Fatalf("overlapped %t, waiting %t, want only the slow resync due", e.ctl.overlapped, e.ctl.waiting)
		}
	}

	for name, ranges := range map[string][2]string{
		"a prefix inside the pool's":             {"fd20:a1b:2c3d:30:0:1::/96", freePool},
		"a client pool around the pool's":        {freePrefix, "fd20:a1b:2c3d:31::/96"},
		"a client pool inside the pool's prefix": {freePrefix, "fd20:a1b:2c3d:30:0:2::/120"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newKeyEnv(t)
			pool := workloadPool("pool", e.vpcUID, poolPrefix, poolClients)
			e.create(pool)
			k := assign(authorizedKey("key", "eeeeeeee-0000-4000-8000-000000000001", key), ranges[0], ranges[1])
			e.create(k)
			e.sync()
			conflicts(e, k)
			if e.record(key) != nil {
				t.Fatal("the refused key has a record")
			}
			if err := e.c.Delete(ctx, pool); err != nil {
				t.Fatal(err)
			}
			e.sync()
			e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
			if e.ctl.overlapped {
				t.Fatal("a resync is still due once the pool is gone")
			}
		})
	}
	t.Run("another VPC's pool holds nothing here", func(t *testing.T) {
		e := newKeyEnv(t)
		e.create(workloadPool("pool", "22222222-2222-2222-2222-222222222222", poolPrefix, poolClients))
		k := assign(authorizedKey("key", "eeeeeeee-0000-4000-8000-000000000001", key), "fd20:a1b:2c3d:30:0:1::/96", freePool)
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
	})
	t.Run("a pool outside the VPC's namespace holds nothing here", func(t *testing.T) {
		e := newKeyEnv(t)
		stray := workloadPool("stray", e.vpcUID, poolPrefix, poolClients)
		stray.Namespace = "another-tenant"
		e.create(stray)
		k := assign(authorizedKey("key", "eeeeeeee-0000-4000-8000-000000000001", key), "fd20:a1b:2c3d:30:0:1::/96", freePool)
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
	})
	t.Run("a failed read of the pools stops new assignments, not revocations", func(t *testing.T) {
		e := newKeyEnv(t)
		gone := assign(authorizedKey("gone", "eeeeeeee-0000-4000-8000-000000000001", key), assignedPrefix, assignedPool)
		e.create(gone)
		e.sync()
		e.wantReason(gone, metav1.ConditionTrue, ReasonAuthorized)
		if err := e.c.Delete(ctx, e.read(gone)); err != nil {
			t.Fatal(err)
		}
		fresh := publicHex(seededKey(23))
		e.create(assign(authorizedKey("fresh", "eeeeeeee-0000-4000-8000-000000000002", fresh), freePrefix, freePool))
		e.ctl.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*galacticv1alpha1.EdgeServiceList); ok {
					return errors.New("pools unavailable")
				}
				return c.List(ctx, list, opts...)
			},
		})
		if err := e.ctl.Sync(ctx); err == nil || !strings.Contains(err.Error(), "pools unavailable") {
			t.Fatalf("Sync without the pools = %v", err)
		}
		if e.record(key) != nil || e.record(fresh) != nil {
			t.Fatal("want the deleted key's record gone and none for the new key")
		}
	})
}

// TestAKeyTakesItsChangesDuringAnOverlap covers a key whose record was written
// before something came to hold its ranges: the key reports the conflict, and a
// traffic rule and a route it changes are still applied to that record.
func TestAKeyTakesItsChangesDuringAnOverlap(t *testing.T) {
	const prefix = "fd20:a1b:2c3d:30:0:1::/96"
	ctx := context.Background()
	key := publicHex(seededKey(25))
	written := func(t *testing.T) (*keyEnv, *galacticv1alpha1.MASQUEAuthorizedKey, int64) {
		t.Helper()
		e := newKeyEnv(t)
		k := assign(authorizedKey("key", "eeeeeeee-0000-4000-8000-000000000004", key), prefix, freePool)
		k.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Egress: allowPrivate("out")}
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
		return e, k, e.record(key).Revision
	}
	change := func(e *keyEnv, k *galacticv1alpha1.MASQUEAuthorizedKey) {
		e.update(k, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.TrafficPolicy.Egress.Rules[0].Action = galacticv1alpha1.ActionDeny
			k.Spec.Routes = []string{changedRoute}
		})
	}
	applied := func(t *testing.T, e *keyEnv, revision int64) {
		t.Helper()
		r := e.record(key)
		if r == nil || r.Revision != revision || r.Assigned.Prefix.String() != prefix ||
			len(r.Routes) != 1 || r.Routes[0].String() != changedRoute {
			t.Fatalf("record %+v, want revision %d with route %s", r, revision, changedRoute)
		}
		var p galacticv1alpha1.TrafficPolicy
		if err := e.c.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: PolicyName(r.Connector, policyEgress)},
			&p); err != nil || p.Spec.Rules[0].Action != galacticv1alpha1.ActionDeny {
			t.Fatalf("egress policy %+v, %v, want the changed rule", p.Spec, err)
		}
	}

	for name, overlap := range map[string]func(e *keyEnv) client.Object{
		"a pool": func(e *keyEnv) client.Object {
			return workloadPool("pool", e.vpcUID, "fd20:a1b:2c3d:30::/80", "fd20:a1b:2c3d:31::/120")
		},
		"a ledger that cannot be read": func(e *keyEnv) client.Object {
			return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: LedgerName(e.vpcUID, cell2),
				Labels: map[string]string{LabelLedger: yes}}, Data: map[string]string{ledgerKey: "{"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, k, revision := written(t)
			e.create(overlap(e))
			change(e, k)
			e.sync()
			e.wantReason(k, metav1.ConditionFalse, ReasonPrefixConflict)
			applied(t, e, revision)
		})
		for how, end := range map[string]func(t *testing.T, e *keyEnv){
			"revoked and enabled again": func(t *testing.T, e *keyEnv) {
				e.endpoint.Spec.Revision = 3
				if err := e.c.Update(ctx, e.endpoint); err != nil {
					t.Fatal(err)
				}
				putFence(t, e.c, e.endpoint, 2)
			},
			"replaced by one at another hostname": func(t *testing.T, e *keyEnv) {
				if err := e.c.Delete(ctx, e.endpoint); err != nil {
					t.Fatal(err)
				}
				e.endpoint = scopedEndpoint()
				e.endpoint.Spec.Hostname = "replacement.example.com"
				e.create(e.endpoint)
				putFence(t, e.c, e.endpoint, 0)
			},
		} {
			t.Run(name+", its endpoint "+how, func(t *testing.T) {
				e, k, revision := written(t)
				a := &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
				if err := a.endpoint(ctx, e.record(key)); err != nil {
					t.Fatalf("the endpoint before that: %v", err)
				}
				held := overlap(e)
				e.create(held)
				end(t, e)
				change(e, k)
				e.sync()
				e.wantReason(k, metav1.ConditionFalse, ReasonPrefixConflict)
				applied(t, e, revision)
				if err := a.endpoint(ctx, e.record(key)); !errors.Is(err, connectip.ErrForbidden) {
					t.Fatalf("a key in conflict on a grant its endpoint ended: %v, want ErrForbidden", err)
				}
				if err := e.c.Delete(ctx, held); err != nil {
					t.Fatal(err)
				}
				e.sync()
				e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
				applied(t, e, revision+1)
				if err := a.endpoint(ctx, e.record(key)); err != nil {
					t.Fatalf("the endpoint once the conflict is over: %v", err)
				}
			})
		}
	}
	t.Run("another key with its ranges doesn't take over its record", func(t *testing.T) {
		e, k, _ := written(t)
		e.create(workloadPool("pool", e.vpcUID, "fd20:a1b:2c3d:30::/80", "fd20:a1b:2c3d:31::/120"))
		rival := assign(authorizedKey("rival", "eeeeeeee-0000-4000-8000-000000000005", key), prefix, freePool)
		e.create(rival)
		e.update(k, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		e.sync()
		e.wantReason(k, metav1.ConditionFalse, ReasonDisabled)
		e.wantReason(rival, metav1.ConditionFalse, ReasonPrefixConflict)
		if r := e.record(key); r != nil {
			t.Fatalf("the rival took over the record %+v", r)
		}
	})
	t.Run("pools that cannot be listed", func(t *testing.T) {
		e, k, revision := written(t)
		change(e, k)
		e.ctl.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*galacticv1alpha1.EdgeServiceList); ok {
					return errors.New("pools unavailable")
				}
				return c.List(ctx, list, opts...)
			},
		})
		if err := e.ctl.Sync(ctx); err == nil || !strings.Contains(err.Error(), "pools unavailable") {
			t.Fatalf("Sync without the pools = %v", err)
		}
		applied(t, e, revision)
	})
	t.Run("new ranges over a pool are refused, whatever else changed", func(t *testing.T) {
		e, k, _ := written(t)
		e.create(workloadPool("pool", e.vpcUID, "fd20:a1b:2c3d:32::/80", "fd20:a1b:2c3d:33::/120"))
		e.endpoint.Spec.Revision = 2
		if err := e.c.Update(ctx, e.endpoint); err != nil {
			t.Fatal(err)
		}
		putFence(t, e.c, e.endpoint, 1)
		e.update(k, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = "fd20:a1b:2c3d:32:0:1::/96" })
		e.sync()
		e.wantReason(k, metav1.ConditionFalse, ReasonPrefixConflict)
		if r := e.record(key); r != nil {
			t.Fatalf("a key moved onto a pool keeps the record %+v", r)
		}
	})
}

// TestAKeyWaitsForAPoolWithoutRetrying runs the controller with a key a
// workload identity pool keeps out: it doesn't sync by backoff, and it finds
// at the next resync that the pool is gone.
func TestAKeyWaitsForAPoolWithoutRetrying(t *testing.T) {
	refused := func(t *testing.T, poolResync time.Duration, reads *atomic.Int64) (*keyEnv, client.Object,
		*galacticv1alpha1.MASQUEAuthorizedKey) {
		t.Helper()
		e := newKeyEnv(t)
		e.ctl.poolResync = poolResync
		e.ctl.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				reads.Add(1)
				return c.List(ctx, list, opts...)
			},
		})
		pool := workloadPool("pool", e.vpcUID, "fd20:a1b:2c3d:30::/80", "fd20:a1b:2c3d:31::/120")
		e.create(pool)
		runKeys(t, e, wake.Backoff{Min: 20 * time.Millisecond, Max: 20 * time.Millisecond})
		k := assign(authorizedKey("key", "eeeeeeee-0000-4000-8000-000000000003", publicHex(seededKey(24))),
			"fd20:a1b:2c3d:30:0:1::/96", freePool)
		e.create(k)
		awaitEvent(t, "the key to be refused", func() bool {
			c := e.ready(k)
			return c != nil && c.Reason == ReasonPrefixConflict
		})
		// Let the syncs the start of the watches causes settle, so that only
		// the resync can be what follows.
		time.Sleep(500 * time.Millisecond)
		return e, pool, k
	}
	t.Run("no sync by backoff", func(t *testing.T) {
		var reads atomic.Int64
		refused(t, time.Hour, &reads)
		before := reads.Load()
		time.Sleep(time.Second)
		if n := reads.Load() - before; n != 0 {
			t.Fatalf("the controller listed %d times in 1s while a key waits for a pool", n)
		}
	})
	t.Run("the next resync finds the pool gone", func(t *testing.T) {
		var reads atomic.Int64
		e, pool, k := refused(t, 50*time.Millisecond, &reads)
		if err := e.c.Delete(context.Background(), pool); err != nil {
			t.Fatal(err)
		}
		awaitEvent(t, "the key to be authorized", func() bool {
			c := e.ready(k)
			return c != nil && c.Reason == ReasonAuthorized
		})
	})
}

// TestLedgerInitOverAWorkloadPool refuses a ledger whose ranges a workload
// identity pool of its VPC carries, and only then.
func TestLedgerInitOverAWorkloadPool(t *testing.T) {
	l, ref := fakeLedgers(t)
	ctx := context.Background()
	other := workloadPool("other-vpc", "22222222-2222-2222-2222-222222222222", "fd20:a1b:2c3d:32::/80",
		"fd20:a1b:2c3d:33::/120")
	stray := workloadPool("stray", ref.UID, "fd20:a1b:2c3d:32::/80", "fd20:a1b:2c3d:33::/120")
	stray.Namespace = "another-tenant"
	for _, pool := range []*galacticv1alpha1.EdgeService{other, stray,
		workloadPool("pool", ref.UID, "fd20:a1b:2c3d:30::/96", "fd20:a1b:2c3d:31::/120")} {
		if err := l.Client.Create(ctx, pool); err != nil {
			t.Fatal(err)
		}
	}
	over, clear := netip.MustParsePrefix("fd20:a1b:2c3d:30::/80"), netip.MustParsePrefix("fd20:a1b:2c3d:32::/80")
	overClients, clearToo := netip.MustParsePrefix("fd20:a1b:2c3d:31::/80"), netip.MustParsePrefix("fd20:a1b:2c3d:33::/80")
	for name, ranges := range map[string][2]netip.Prefix{
		"connectors over the pool's prefix":  {over, clear},
		"pools over the pool's client range": {clear, overClients},
	} {
		if err := l.Init(ctx, ref, cell2, ranges[0], ranges[1]); err == nil ||
			!strings.Contains(err.Error(), "workload identity pool of VPC "+ref.Selector()) {
			t.Errorf("%s: Init = %v, want it refused", name, err)
		}
	}
	if err := l.Init(ctx, ref, cell2, clear, clearToo); err != nil {
		t.Fatalf("Init over another VPC's pool and one outside the VPC's namespace: %v", err)
	}
}

// TestHolderNamesTheSameRecordEachTime keeps the message that names what
// overlaps a pool from changing between syncs when several records do.
func TestHolderNamesTheSameRecordEachTime(t *testing.T) {
	h := &heldRanges{live: map[string]bool{"owner": true}}
	records := map[string]*Record{}
	for _, name := range []string{"a", "b", "c", "d"} {
		records[name] = &Record{Owner: "owner", PublicKey: name, VPC: VPCRef{UID: "vpc"}, Assigned: &Assignment{
			Prefix: netip.MustParsePrefix(assignedPrefix), Pool: netip.MustParsePrefix(assignedPool)}}
	}
	probe := &Record{VPC: VPCRef{UID: "vpc"}, Assigned: records["a"].Assigned}
	first := h.holder(probe, "", records)
	for range 50 {
		if got := h.holder(probe, "", records); got != first {
			t.Fatalf("holder says %q, then %q", first, got)
		}
	}
}
