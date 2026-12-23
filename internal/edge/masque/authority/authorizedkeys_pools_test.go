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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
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
	t.Run("a record from before the pool stays", func(t *testing.T) {
		e := newKeyEnv(t)
		k := assign(authorizedKey("key", "eeeeeeee-0000-4000-8000-000000000001", key), "fd20:a1b:2c3d:30:0:1::/96", freePool)
		e.create(k)
		e.sync()
		revision := e.record(key).Revision
		e.create(workloadPool("pool", e.vpcUID, poolPrefix, poolClients))
		e.sync()
		conflicts(e, k)
		if r := e.record(key); r == nil || r.Revision != revision {
			t.Fatalf("record %+v, want revision %d", r, revision)
		}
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
	for _, pool := range []*galacticv1alpha1.EdgeService{other,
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
		t.Fatalf("Init over another VPC's pool: %v", err)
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
