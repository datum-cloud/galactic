// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	testNS   = "masque-system"
	tenantNS = "tenant"
	testCell = "cell-1"
	vpcName  = "vpc"
	cell2    = "cell-2"
)

var (
	testConnectors = netip.MustParsePrefix("fd20:a1b:2c3d:10:1::/80")
	testPools      = netip.MustParsePrefix("fd20:a1b:2c3d:10:2::/80")
)

func testScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(s))
	utilruntime.Must(galacticv1alpha1.AddToScheme(s))
	utilruntime.Must(cloudv1alpha1.AddToScheme(s))
	return s
}

// testVPC returns the VPC the ledgers under test belong to.
func testVPC() *cloudv1alpha1.VPC {
	return &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: vpcName, UID: "11111111-1111-1111-1111-111111111111"},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd20:a1b:2c3d::/48"}},
	}
}

func fakeLedgers(t *testing.T) (Ledgers, VPCRef) {
	t.Helper()
	vpc := testVPC()
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(vpc).Build()
	l := Ledgers{Client: c, Namespace: testNS, Now: time.Now}
	ref := VPCRef{Namespace: tenantNS, Name: vpcName, UID: string(vpc.UID)}
	if err := l.Init(context.Background(), ref, testCell, testConnectors, testPools); err != nil {
		t.Fatal(err)
	}
	return l, ref
}

func TestLedgerInitValidates(t *testing.T) {
	l, ref := fakeLedgers(t)
	ctx := context.Background()
	other := VPCRef{Namespace: tenantNS, Name: vpcName, UID: "22222222-2222-2222-2222-222222222222"}
	for name, tc := range map[string]struct {
		vpc               VPCRef
		cell              string
		connectors, pools netip.Prefix
	}{
		"exists":      {ref, testCell, testConnectors, testPools},
		"wrong UID":   {other, cell2, testConnectors, testPools},
		"not a /80":   {ref, cell2, netip.MustParsePrefix("fd20:a1b:2c3d:10:1::/96"), testPools},
		"unmasked":    {ref, cell2, netip.MustParsePrefix("fd20:a1b:2c3d:10:1:1::/80"), testPools},
		"outside VPC": {ref, cell2, netip.MustParsePrefix("fd99::/80"), testPools},
		"overlapping": {ref, cell2, testConnectors, testConnectors},
		"bad cell":    {ref, "Cell_2", testConnectors, testPools},
		"IPv4":        {ref, cell2, netip.MustParsePrefix("10.0.0.0/8"), testPools},
	} {
		if err := l.Init(ctx, tc.vpc, tc.cell, tc.connectors, tc.pools); err == nil {
			t.Errorf("%s: Init succeeded, want an error", name)
		}
	}
}

func TestLedgerInitAcrossCells(t *testing.T) {
	l, ref := fakeLedgers(t)
	ctx := context.Background()
	c2 := netip.MustParsePrefix("fd20:a1b:2c3d:20:1::/80")
	p2 := netip.MustParsePrefix("fd20:a1b:2c3d:20:2::/80")
	if err := l.Init(ctx, ref, cell2, testConnectors, p2); err == nil {
		t.Error("a second cell sharing a connector range was accepted")
	}
	if err := l.Init(ctx, ref, cell2, c2, testPools); err == nil {
		t.Error("a second cell sharing a pool range was accepted")
	}
	if err := l.Init(ctx, ref, cell2, p2, c2); err != nil {
		t.Fatalf("a second cell with disjoint ranges: %v", err)
	}
	if err := l.Init(ctx, ref, "cell-3", c2, p2); err == nil {
		t.Error("a third cell reusing the second cell's ranges was accepted")
	}
}

func TestLedgerAllocates(t *testing.T) {
	l, ref := fakeLedgers(t)
	ctx := context.Background()
	a, err := l.Allocate(ctx, ref.UID, testCell, "a")
	if err != nil {
		t.Fatal(err)
	}
	if a.Prefix != netip.MustParsePrefix("fd20:a1b:2c3d:10:1:1::/96") ||
		a.Pool != netip.MustParsePrefix("fd20:a1b:2c3d:10:2::100/120") || a.Allocation == "" {
		t.Fatalf("first allocation %+v", a)
	}
	again, err := l.Allocate(ctx, ref.UID, testCell, "a")
	if err != nil || again != a {
		t.Fatalf("allocating again = %+v, %v; want the same %+v", again, err, a)
	}
	if err := l.Retire(ctx, ref.UID, testCell, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Allocate(ctx, ref.UID, testCell, "a"); err == nil {
		t.Fatal("allocating a retired connector succeeded")
	}
	b, err := l.Allocate(ctx, ref.UID, testCell, "b")
	if err != nil {
		t.Fatal(err)
	}
	if b.Prefix == a.Prefix || b.Pool == a.Pool || b.Prefix != netip.MustParsePrefix("fd20:a1b:2c3d:10:1:2::/96") {
		t.Fatalf("allocation after a tombstone %+v reuses or skips %+v", b, a)
	}
	if _, err := l.Allocate(ctx, ref.UID, "cell-9", "c"); !errors.Is(err, ErrLedgerMissing) {
		t.Fatalf("allocating without a ledger = %v, want %v", err, ErrLedgerMissing)
	}
}

// fillLedger appends n entries to the ledger of ref in testCell in one write,
// as n allocations would.
func fillLedger(t *testing.T, l Ledgers, ref VPCRef, n int) {
	t.Helper()
	lg, cm, err := l.Read(t.Context(), ref.UID, testCell)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		lg.Entries = append(lg.Entries, lg.next(fmt.Sprint("seeded-", i), time.Now()))
	}
	if err := encodeLedger(cm, lg); err != nil {
		t.Fatal(err)
	}
	if err := l.Client.Update(t.Context(), cm); err != nil {
		t.Fatal(err)
	}
}

// refusals returns ledgerRefusalsTotal for cell and reason.
func refusals(cell, reason string) float64 {
	return testutil.ToFloat64(ledgerRefusalsTotal.WithLabelValues(cell, reason))
}

// TestLedgerFull: the last entry is allocated, and the next connector is
// refused and counted as full. The ledger is filled in one write rather
// than MaxEntries allocations, each of which rereads and rewrites it.
func TestLedgerFull(t *testing.T) {
	l, ref := fakeLedgers(t)
	ctx := context.Background()
	fillLedger(t, l, ref, MaxEntries-2)
	for i := range 2 {
		if _, err := l.Allocate(ctx, ref.UID, testCell, strconv.Itoa(i)); err != nil {
			t.Fatalf("allocation %d: %v", MaxEntries-2+i, err)
		}
	}
	last, err := l.Allocate(ctx, ref.UID, testCell, "1")
	if err != nil {
		t.Fatalf("the last entry's connector is refused once the ledger is full: %v", err)
	}
	if want := netip.MustParsePrefix(fmt.Sprintf("fd20:a1b:2c3d:10:1:%x::/96", MaxEntries)); last.Prefix != want {
		t.Fatalf("the last entry holds %s, want %s", last.Prefix, want)
	}
	before := refusals(testCell, refusalFull)
	_, err = l.Allocate(ctx, ref.UID, testCell, "one-more")
	if err == nil || !allocationRefused(err) {
		t.Fatalf("allocating past MaxEntries = %v, want a refusal", err)
	}
	if got := refusals(testCell, refusalFull) - before; got != 1 {
		t.Fatalf("a full ledger counted %v full refusals, want 1", got)
	}
}

// TestLedgerWorstCaseFits: MaxEntries entries of the longest form an entry
// takes still encode within maxLedgerBytes, so a full ledger is refused as
// full and never as too large. Each /80 spells every group in four digits,
// every entry is retired, connectors are UUIDs as both kinds of connector
// are, and the VPC's namespace, name and cell are as long as Kubernetes
// allows.
func TestLedgerWorstCaseFits(t *testing.T) {
	l := &Ledger{
		VPC: VPCRef{Namespace: strings.Repeat("n", validation.DNS1123LabelMaxLength),
			Name: strings.Repeat("v", validation.DNS1123SubdomainMaxLength), UID: uuid.NewString()},
		Cell:       strings.Repeat("c", validation.DNS1123LabelMaxLength),
		Connectors: netip.MustParsePrefix("fdff:ffff:ffff:ffff:fffe::/80"),
		Pools:      netip.MustParsePrefix("fdff:ffff:ffff:ffff:ffff::/80"),
	}
	created := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	for range MaxEntries {
		e := l.next(KeyGrantID(strings.Repeat("a", 64), l.VPC.UID, l.Cell, "endpoint"), created)
		e.Retired = true
		l.Entries = append(l.Entries, e)
	}
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxLedgerBytes {
		t.Fatalf("%d worst-case entries encode to %d bytes, over the %d limit", MaxEntries, len(b), maxLedgerBytes)
	}
	t.Logf("%d worst-case entries encode to %d of %d bytes", MaxEntries, len(b), maxLedgerBytes)
	if err := encodeLedger(&corev1.ConfigMap{}, l); err != nil {
		t.Fatal(err)
	}
}

// TestLedgerRefusalReasons: each refusal Allocate returns is counted under
// its reason and the allocation's cell, and a passing error is not counted.
func TestLedgerRefusalReasons(t *testing.T) {
	ctx := context.Background()
	t.Run("missing", func(t *testing.T) {
		l, ref := fakeLedgers(t)
		before := refusals("cell-9", refusalMissing)
		if _, err := l.Allocate(ctx, ref.UID, "cell-9", "a"); !errors.Is(err, ErrLedgerMissing) {
			t.Fatalf("allocating without a ledger = %v, want %v", err, ErrLedgerMissing)
		}
		if got := refusals("cell-9", refusalMissing) - before; got != 1 {
			t.Fatalf("counted %v missing refusals, want 1", got)
		}
	})
	t.Run("retired", func(t *testing.T) {
		l, ref := fakeLedgers(t)
		if _, err := l.Allocate(ctx, ref.UID, testCell, "a"); err != nil {
			t.Fatal(err)
		}
		if err := l.Retire(ctx, ref.UID, testCell, "a"); err != nil {
			t.Fatal(err)
		}
		before := refusals(testCell, refusalRetired)
		if _, err := l.Allocate(ctx, ref.UID, testCell, "a"); err == nil {
			t.Fatal("allocating a retired connector succeeded")
		}
		if got := refusals(testCell, refusalRetired) - before; got != 1 {
			t.Fatalf("counted %v retired refusals, want 1", got)
		}
	})
	t.Run("malformed", func(t *testing.T) {
		l, ref := fakeLedgers(t)
		_, cm, err := l.Read(ctx, ref.UID, testCell)
		if err != nil {
			t.Fatal(err)
		}
		cm.Data[ledgerKey] = "{"
		if err := l.Client.Update(ctx, cm); err != nil {
			t.Fatal(err)
		}
		before := refusals(testCell, refusalMalformed)
		if _, err := l.Allocate(ctx, ref.UID, testCell, "a"); !allocationRefused(err) {
			t.Fatalf("allocating from an undecodable ledger = %v, want a refusal", err)
		}
		if got := refusals(testCell, refusalMalformed) - before; got != 1 {
			t.Fatalf("counted %v malformed refusals, want 1", got)
		}
	})
	t.Run("forbidden and passing errors", func(t *testing.T) {
		vpc := testVPC()
		var fail error
		c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(vpc).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
					opts ...client.GetOption) error {
					if _, ok := obj.(*corev1.ConfigMap); ok && fail != nil {
						return fail
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).Build()
		l := Ledgers{Client: c, Namespace: testNS, Now: time.Now}
		ref := VPCRef{Namespace: tenantNS, Name: vpcName, UID: string(vpc.UID)}
		if err := l.Init(ctx, ref, testCell, testConnectors, testPools); err != nil {
			t.Fatal(err)
		}
		fail = apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "l", errors.New("no role"))
		before := refusals(testCell, refusalForbidden)
		if _, err := l.Allocate(ctx, ref.UID, testCell, "a"); err == nil {
			t.Fatal("a forbidden ledger read allocated")
		}
		if got := refusals(testCell, refusalForbidden) - before; got != 1 {
			t.Fatalf("counted %v forbidden refusals, want 1", got)
		}
		fail = apierrors.NewServiceUnavailable("down")
		if _, err := l.Allocate(ctx, ref.UID, testCell, "a"); err == nil || refusalReason(err) != "" {
			t.Fatalf("a passing error = %v with reason %q, want an error with none", err, refusalReason(err))
		}
	})
}

// TestFullest: the fill gauge follows the fullest ledger of the cell alone.
func TestFullest(t *testing.T) {
	ledgers := []Ledger{
		{Cell: testCell, Entries: make([]Entry, 10)},
		{Cell: testCell, Entries: make([]Entry, MaxEntries/2)},
		{Cell: cell2, Entries: make([]Entry, MaxEntries)},
	}
	if got := fullest(ledgers, testCell); got != 0.5 {
		t.Fatalf("fullest = %v, want 0.5", got)
	}
	if got := fullest(ledgers, "cell-9"); got != 0 {
		t.Fatalf("fullest of a cell without ledgers = %v, want 0", got)
	}
}

// TestLedgerConcurrentAllocations: concurrent writers conflict on the
// resourceVersion and retry from a fresh read, so no two connectors share a
// /96 or pool.
func TestLedgerConcurrentAllocations(t *testing.T) {
	l, ref := fakeLedgers(t)
	ctx := context.Background()
	const n = 8
	var wg sync.WaitGroup
	got := make([]Entry, n)
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { got[i], errs[i] = l.Allocate(ctx, ref.UID, testCell, fmt.Sprint("c", i)) })
	}
	wg.Wait()
	prefixes, pools := map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
	for i := range n {
		if errs[i] != nil {
			// A writer can lose every retry; it must not have
			// allocated.
			continue
		}
		if prefixes[got[i].Prefix] || pools[got[i].Pool] {
			t.Fatalf("allocation %+v duplicates another", got[i])
		}
		prefixes[got[i].Prefix], pools[got[i].Pool] = true, true
	}
	lg, _, err := l.Read(ctx, ref.UID, testCell)
	if err != nil {
		t.Fatal(err)
	}
	if len(lg.Entries) != len(prefixes) {
		t.Fatalf("ledger holds %d entries, %d allocations succeeded", len(lg.Entries), len(prefixes))
	}
}

func TestWithIndex(t *testing.T) {
	base := netip.MustParseAddr("fd00::ffff:ffff:ff00")
	if got := withIndex(base, 0x100); got != netip.MustParseAddr("fd00::1:0:0:0") {
		t.Fatalf("withIndex carries to %s", got)
	}
}

func TestRecordRoutesBounded(t *testing.T) {
	r := Record{Connector: "6f1c0a3e-8f43-4f6e-9a55-1f6f1f0b5c2d", Cell: testCell, Revision: 1,
		VPC: VPCRef{Namespace: tenantNS, Name: vpcName, UID: "u"}, Digest: Digest(NewCredential()),
		Expires: time.Now().Add(time.Hour)}
	for i := range MaxRoutes + 1 {
		r.Routes = append(r.Routes, netip.PrefixFrom(withIndex(netip.MustParseAddr("fd00::"), uint64(i)<<16), 112))
	}
	if err := r.validate(); err == nil {
		t.Fatalf("a record with %d routes validated", len(r.Routes))
	}
	r.Routes = r.Routes[:MaxRoutes]
	if err := r.validate(); err != nil {
		t.Fatalf("a record with %d routes: %v", MaxRoutes, err)
	}
}

// TestLedgerShow: Show reports each entry with its grant record and the
// present keys that map to it, and the key sync exports the cell's fill.
func TestLedgerShow(t *testing.T) {
	e := newKeyEnv(t)
	ctx := t.Context()
	key := publicHex(seededKey(40))
	enabled := authorizedKey("enabled", "eeeeeeee-0000-4000-8000-000000000040", key)
	e.create(enabled)
	disabledKey := publicHex(seededKey(41))
	disabled := authorizedKey("disabled", "eeeeeeee-0000-4000-8000-000000000041", disabledKey)
	e.create(disabled)
	e.sync()
	e.update(disabled, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
	// A key of another VPC maps to nothing here.
	other := authorizedKey("other-vpc", "eeeeeeee-0000-4000-8000-000000000042", key)
	other.Spec.VPCRef.Name = "other"
	e.create(other)
	e.sync()
	g := Grants{Client: e.c, Namespace: testNS, Cell: testCell, Now: time.Now}
	ref := VPCRef{Namespace: tenantNS, Name: vpcName}
	retired, err := g.Create(ctx, CreateRequest{VPC: ref, Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Retire(ctx, retired.Connector); err != nil {
		t.Fatal(err)
	}
	// An orphan: an entry with neither a record nor a key.
	if _, err := e.ctl.ledgers().Allocate(ctx, e.vpcUID, testCell, "orphan"); err != nil {
		t.Fatal(err)
	}
	r, err := e.ctl.ledgers().Show(ctx, ref, testCell)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != LedgerName(e.vpcUID, testCell) || r.Limit != MaxEntries || r.VPC.UID != e.vpcUID ||
		r.Connectors != testConnectors || r.Pools != testPools {
		t.Fatalf("report header %+v", r)
	}
	got := map[string]EntryReport{}
	for _, entry := range r.Entries {
		got[entry.Connector] = entry
	}
	want := map[string]EntryReport{
		KeyGrantID(key, e.vpcUID, testCell, e.endpoint.Name): {Record: true,
			Keys: []KeyReport{{Name: "enabled", Enabled: true}}},
		KeyGrantID(disabledKey, e.vpcUID, testCell, e.endpoint.Name): {
			Keys: []KeyReport{{Name: "disabled"}}},
		retired.Connector: {Record: true, Retired: true},
		"orphan":          {},
	}
	if len(got) != len(want) {
		t.Fatalf("report holds %d entries, want %d: %+v", len(got), len(want), r.Entries)
	}
	for connector, w := range want {
		entry, ok := got[connector]
		if !ok || entry.Record != w.Record || entry.Retired != w.Retired ||
			fmt.Sprint(entry.Keys) != fmt.Sprint(w.Keys) || !entry.Prefix.IsValid() || !entry.Pool.IsValid() ||
			entry.Created.IsZero() {
			t.Errorf("entry %s = %+v, want record %t, retired %t, keys %v", connector, entry, w.Record, w.Retired,
				w.Keys)
		}
	}
	e.sync()
	if got, want := testutil.ToFloat64(ledgerFillRatio.WithLabelValues(testCell)),
		float64(len(want))/MaxEntries; got != want {
		t.Fatalf("fill ratio = %v, want %v", got, want)
	}
	if _, err := e.ctl.ledgers().Show(ctx, VPCRef{Namespace: tenantNS, Name: vpcName + "-gone"}, testCell); err == nil {
		t.Fatal("Show of an absent VPC succeeded")
	}
}
