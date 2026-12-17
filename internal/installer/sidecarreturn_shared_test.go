// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/srv6"
	"go.datum.net/galactic/internal/plumbing/vrf"
)

// The VPC, Argument and host VRF table the tests below share a gateway with.
const (
	sharedVPC      = "2"
	sharedArgument = 2
	sharedHost     = uint32(4)
	sharedBlock    = uint64(0xfc0000010000)
)

// gatewayInstance builds the node's BGPVRFInstance for vpc, holding argument,
// named the way crdnames does it.
func gatewayInstance(vpc, node string, argument int32) *bgpv1alpha1.BGPVRFInstance {
	return &bgpv1alpha1.BGPVRFInstance{
		ObjectMeta: metav1.ObjectMeta{Name: crdnames.BGPVRFInstanceName(vpc, node), Namespace: testNamespace},
		Spec: bgpv1alpha1.BGPVRFInstanceSpec{
			RouterTarget: bgpv1alpha1.RouterTarget{RouterRef: &bgpv1alpha1.RouterRef{Name: node}},
			VRFID:        argument,
		},
	}
}

// sharedGatewayObjects is a node with an SRv6 identity whose sidecar
// advertises a gateway for sharedVPC under sharedArgument, which the node's
// BGPVRFInstance for that VPC holds.
func sharedGatewayObjects() []client.Object {
	return []client.Object{
		gatewayAdv(sharedVPC, testSidecarNode, testReturnAddr2+"/128", sharedArgument),
		gatewayInstance(sharedVPC, testSidecarNode, sharedArgument),
		router(testSidecarNode, testLocator, 6),
	}
}

func dedicatedTable(t *testing.T, argument uint16) uint32 {
	t.Helper()
	table, err := sidecarReturnTableID(argument)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// fakeVRFRows is an in-memory vrf_table that counts writes.
type fakeVRFRows struct {
	rows   map[usidmap.VRFKey]usidmap.VRFEntry
	writes int
	getErr error
}

func newFakeVRFRows() *fakeVRFRows {
	return &fakeVRFRows{rows: map[usidmap.VRFKey]usidmap.VRFEntry{}}
}

func (f *fakeVRFRows) Get(block uint64, argument uint16) (usidmap.VRFEntry, bool, error) {
	if f.getErr != nil {
		return usidmap.VRFEntry{}, false, f.getErr
	}
	e, ok := f.rows[usidmap.VRFKey{Block: block, Argument: argument}]
	return e, ok, nil
}

func (f *fakeVRFRows) Register(block uint64, argument uint16, table, kind uint32) error {
	key := usidmap.VRFKey{Block: block, Argument: argument}
	f.rows[key] = usidmap.VRFEntry{VRFKey: key, VRFTableID: table, EgressKind: kind}
	f.writes++
	return nil
}

// table returns the table the row for the shared key names, or 0.
func (f *fakeVRFRows) table() uint32 {
	return f.rows[usidmap.VRFKey{Block: sharedBlock, Argument: sharedArgument}].VRFTableID
}

// hostVRFWriter stands in for the writers that point the Argument's entry at
// the host VRF's table whenever it differs (CNI ADD, the edge agent's
// ensureVRFRow and the eBPF GC repair).
func hostVRFWriter(t *testing.T, rows *fakeVRFRows) {
	t.Helper()
	if rows.table() == sharedHost {
		return
	}
	if err := rows.Register(sharedBlock, sharedArgument, sharedHost, usidmap.EgressKindVeth); err != nil {
		t.Fatal(err)
	}
}

// runSidecarPass runs one sidecar return pass against objs and applies the
// vrf_table write the installed endpoint asks for to rows, as the kernel
// datapath's install would. It returns the table the endpoint was given.
func runSidecarPass(t *testing.T, h *sidecarReturnHarness, rows *fakeVRFRows, objs []client.Object) uint32 {
	t.Helper()
	h.dp.tables = nil
	if err := ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, nil, objs...),
		testNamespace, testSidecarNode, nil, time.Now); err != nil {
		t.Fatalf("pass: %v", err)
	}
	table, ok := h.dp.tables[testReturnAddr2]
	if !ok {
		t.Fatalf("pass installed nothing for %s", testReturnAddr2)
	}
	if err := ensureSidecarReturnRow(rows, sharedBlock, sharedArgument, table); err != nil {
		t.Fatal(err)
	}
	return table
}

// TestSidecarReturn_SharesTheHostVRFTable is the conflict the sweep used to
// cause: with a host VRF for the gateway's VPC on the node, the host VRF's
// writers and the sweep both write the Argument's vrf_table entry. Each sweep
// pointed it at the dedicated table, which holds only the gateway's route, so
// the VPC's own replies failed the FIB lookup until the next host-side
// repair. Now the sweep puts the gateway's route in the host table, and the
// entry keeps the one value both sides need.
func TestSidecarReturn_SharesTheHostVRFTable(t *testing.T) {
	h := newSidecarReturnHarness(t)
	h.hostVRFs[sharedVPC] = sharedHost
	rows := newFakeVRFRows()
	hostVRFWriter(t, rows)
	writes := rows.writes

	for pass := range 3 {
		if got := runSidecarPass(t, h, rows, sharedGatewayObjects()); got != sharedHost {
			t.Fatalf("pass %d: return route table = %d, want the host VRF table %d", pass, got, sharedHost)
		}
		if got := rows.table(); got != sharedHost {
			t.Fatalf("pass %d: vrf_table entry = table %d, want the host VRF table %d", pass, got, sharedHost)
		}
		hostVRFWriter(t, rows)
	}
	if rows.writes != writes {
		t.Errorf("vrf_table writes after the host VRF's = %d, want none", rows.writes-writes)
	}
	want := map[uint32]netip.Addr{sharedHost: netip.MustParseAddr(testReturnAddr2)}
	if len(h.routeLive) != 1 || h.routeLive[sharedHost] != want[sharedHost] {
		t.Errorf("route prune live = %v, want %v, so the dedicated table's route is removed", h.routeLive, want)
	}
}

// TestSidecarReturn_HostVRFCreatedLater: the sweep held the entry on its own
// table, then a host VRF for the VPC appeared. The next pass moves the route
// to the host table and leaves the dedicated table's route to the prune, and
// the entry settles on the host table without flipping again.
func TestSidecarReturn_HostVRFCreatedLater(t *testing.T) {
	h := newSidecarReturnHarness(t)
	rows := newFakeVRFRows()
	dedicated := dedicatedTable(t, sharedArgument)

	if got := runSidecarPass(t, h, rows, sharedGatewayObjects()); got != dedicated {
		t.Fatalf("without a host VRF: table = %d, want the dedicated table %d", got, dedicated)
	}
	if got := rows.table(); got != dedicated {
		t.Fatalf("without a host VRF: vrf_table entry = %d, want %d", got, dedicated)
	}

	// The host VRF is created, and its writer takes the entry.
	h.hostVRFs[sharedVPC] = sharedHost
	hostVRFWriter(t, rows)
	writes := rows.writes

	for pass := range 2 {
		if got := runSidecarPass(t, h, rows, sharedGatewayObjects()); got != sharedHost {
			t.Fatalf("pass %d after the host VRF: table = %d, want %d", pass, got, sharedHost)
		}
		if _, kept := h.routeLive[dedicated]; kept {
			t.Errorf("pass %d: route prune keeps the dedicated table %d, want its route removed", pass, dedicated)
		}
		hostVRFWriter(t, rows)
	}
	if rows.table() != sharedHost || rows.writes != writes {
		t.Errorf("vrf_table entry = %d after %d more writes, want %d and none",
			rows.table(), rows.writes-writes, sharedHost)
	}
}

// TestSidecarReturn_HostVRFCreatedBeforeItsWriter: the host VRF appeared but
// its writer has not reached the entry yet, which still names the dedicated
// table. The pass moves the entry itself, to the value that writer will also
// want, so the route and the entry never name different tables.
func TestSidecarReturn_HostVRFCreatedBeforeItsWriter(t *testing.T) {
	h := newSidecarReturnHarness(t)
	rows := newFakeVRFRows()
	runSidecarPass(t, h, rows, sharedGatewayObjects())

	h.hostVRFs[sharedVPC] = sharedHost
	runSidecarPass(t, h, rows, sharedGatewayObjects())
	if got := rows.table(); got != sharedHost {
		t.Fatalf("vrf_table entry = %d, want the host VRF table %d", got, sharedHost)
	}
	writes := rows.writes
	hostVRFWriter(t, rows)
	if rows.writes != writes {
		t.Errorf("the host VRF's writer rewrote the entry, want it already agreeing")
	}
}

// TestSidecarReturn_HostVRFRemoved: the host VRF went away while the sidecar
// still advertises. Its table, and the gateway's route in it, are gone, and
// no host-side writer remains, so the sweep takes the entry back onto its own
// table and the host table's route is left to the prune.
func TestSidecarReturn_HostVRFRemoved(t *testing.T) {
	h := newSidecarReturnHarness(t)
	h.hostVRFs[sharedVPC] = sharedHost
	rows := newFakeVRFRows()
	hostVRFWriter(t, rows)
	runSidecarPass(t, h, rows, sharedGatewayObjects())

	delete(h.hostVRFs, sharedVPC)
	dedicated := dedicatedTable(t, sharedArgument)
	if got := runSidecarPass(t, h, rows, sharedGatewayObjects()); got != dedicated {
		t.Fatalf("table = %d, want the dedicated table %d", got, dedicated)
	}
	if got := rows.table(); got != dedicated {
		t.Errorf("vrf_table entry = %d, want the dedicated table %d", got, dedicated)
	}
	if _, kept := h.routeLive[sharedHost]; kept {
		t.Errorf("route prune keeps the old host table %d, want its route removed", sharedHost)
	}
}

// TestSidecarReturn_UnconfirmedVPCKeepsTheDedicatedTable: the host table is
// shared only when the node's BGPVRFInstance for the VPC the advertisement
// names holds the advertised Argument. Otherwise the Argument may not be that
// VPC's, and sharing would deliver it into another VPC's VRF.
func TestSidecarReturn_UnconfirmedVPCKeepsTheDedicatedTable(t *testing.T) {
	adv := gatewayAdv(sharedVPC, testSidecarNode, testReturnAddr2+"/128", sharedArgument)
	withRouter := router(testSidecarNode, testLocator, 6)
	for _, tc := range []struct {
		name string
		objs []client.Object
	}{
		{"no BGPVRFInstance", []client.Object{adv, withRouter}},
		{"the instance holds another Argument",
			[]client.Object{adv, gatewayInstance(sharedVPC, testSidecarNode, sharedArgument+1), withRouter}},
		{"the instance targets another router", []client.Object{adv, func() client.Object {
			inst := gatewayInstance(sharedVPC, testSidecarNode, sharedArgument)
			inst.Spec.RouterRef = &bgpv1alpha1.RouterRef{Name: "elsewhere"}
			return inst
		}(), withRouter}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSidecarReturnHarness(t)
			h.hostVRFs[sharedVPC] = sharedHost
			rows := newFakeVRFRows()
			if got, want := runSidecarPass(t, h, rows, tc.objs), dedicatedTable(t, sharedArgument); got != want {
				t.Errorf("table = %d, want the dedicated table %d", got, want)
			}
		})
	}
}

// TestSidecarReturn_HostVRFLookupFailure: a pass that cannot tell whether a
// VPC has a host VRF fails that endpoint and skips the route prune, since it
// cannot know which table holds the route it must keep. Other endpoints
// still install.
func TestSidecarReturn_HostVRFLookupFailure(t *testing.T) {
	h := newSidecarReturnHarness(t)
	h.hostVRFErr = errSidecarReturnTest
	objs := append(sharedGatewayObjects(),
		gatewayAdv("3", testSidecarNode, testReturnAddr3+"/128", 3))
	err := ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, nil, objs...),
		testNamespace, testSidecarNode, nil, time.Now)
	if !errors.Is(err, errHostVRFLookup) {
		t.Fatalf("error = %v, want errHostVRFLookup", err)
	}
	if h.routePrunes != 0 {
		t.Errorf("route prune ran %d times, want it skipped", h.routePrunes)
	}
	if _, ok := h.dp.tables[testReturnAddr2]; ok {
		t.Errorf("installed %s with an unknown table", testReturnAddr2)
	}
	if got, want := h.dp.tables[testReturnAddr3], dedicatedTable(t, 3); got != want {
		t.Errorf("unaffected endpoint table = %d, want %d", got, want)
	}
}

// TestSidecarReturnTable_RejectsTablesOutsideTheHostRange: a host VRF table
// the prune would never look in is refused rather than used.
func TestSidecarReturnTable_RejectsTablesOutsideTheHostRange(t *testing.T) {
	h := newSidecarReturnHarness(t)
	e := sidecarEndpoint{addr: netip.MustParseAddr(testReturnAddr2), vrfID: sharedArgument, vpc: sharedVPC}
	for _, table := range []uint32{254, vrf.HostTableIDMax + 1, sidecarReturnTableBase} {
		h.hostVRFs[sharedVPC] = table
		if _, err := sidecarReturnTable(e); err == nil {
			t.Errorf("host table %d: error = nil, want an error", table)
		}
	}
	h.hostVRFs[sharedVPC] = vrf.HostTableIDMax
	if got, err := sidecarReturnTable(e); err != nil || got != vrf.HostTableIDMax {
		t.Errorf("host table %d: got %d, %v", vrf.HostTableIDMax, got, err)
	}
}

// TestEnsureSidecarReturnRow covers the single vrf_table write: none when the
// entry already names the table, the veth kind for a new entry, and the
// existing kind kept when the entry moves.
func TestEnsureSidecarReturnRow(t *testing.T) {
	dedicated := dedicatedTable(t, sharedArgument)
	for _, tc := range []struct {
		name               string
		existing           *usidmap.VRFEntry
		table              uint32
		wantWrite          bool
		wantKind           uint32
		wantTable          uint32
		getErr, wantAnyErr bool
	}{
		{name: "already on the host table", table: sharedHost, wantTable: sharedHost,
			existing: &usidmap.VRFEntry{VRFTableID: sharedHost, EgressKind: usidmap.EgressKindTap},
			wantKind: usidmap.EgressKindTap},
		{name: "missing", table: dedicated, wantWrite: true, wantTable: dedicated, wantKind: usidmap.EgressKindVeth},
		{name: "moves to the host table", table: sharedHost, wantWrite: true, wantTable: sharedHost,
			existing: &usidmap.VRFEntry{VRFTableID: dedicated, EgressKind: usidmap.EgressKindTap},
			wantKind: usidmap.EgressKindTap},
		{name: "takes back a removed host table", table: dedicated, wantWrite: true, wantTable: dedicated,
			existing: &usidmap.VRFEntry{VRFTableID: sharedHost}, wantKind: usidmap.EgressKindVeth},
		{name: "unreadable", table: dedicated, getErr: true, wantAnyErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := newFakeVRFRows()
			if tc.existing != nil {
				key := usidmap.VRFKey{Block: sharedBlock, Argument: sharedArgument}
				e := *tc.existing
				e.VRFKey = key
				rows.rows[key] = e
			}
			if tc.getErr {
				rows.getErr = errSidecarReturnTest
			}
			err := ensureSidecarReturnRow(rows, sharedBlock, sharedArgument, tc.table)
			if (err != nil) != tc.wantAnyErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantAnyErr)
			}
			if got := rows.writes > 0; got != tc.wantWrite {
				t.Errorf("wrote = %v, want %v", got, tc.wantWrite)
			}
			if tc.wantAnyErr {
				return
			}
			got := rows.rows[usidmap.VRFKey{Block: sharedBlock, Argument: sharedArgument}]
			if got.VRFTableID != tc.wantTable || got.EgressKind != tc.wantKind {
				t.Errorf("entry = table %d kind %d, want table %d kind %d",
					got.VRFTableID, got.EgressKind, tc.wantTable, tc.wantKind)
			}
		})
	}
}

// TestStaleSidecarReturnRoute_HostTables: in a host VRF table, which other
// components write, only a route carrying this file's protocol mark is ever
// a candidate, and it is kept only while a live endpoint puts that address
// in that table.
func TestStaleSidecarReturnRoute_HostTables(t *testing.T) {
	keep := netip.MustParseAddr(testReturnAddr2)
	live := map[uint32]netip.Addr{sharedHost: keep}
	marked := func(dst string, table int) netlink.Route {
		r := returnRoute(dst, table)
		r.Protocol = sidecarReturnRouteProtocol
		return r
	}
	for _, tc := range []struct {
		name  string
		route netlink.Route
		want  bool
	}{
		{"the live gateway route", marked(testReturnAddr2+"/128", int(sharedHost)), false},
		{"another address in the live host table", marked(testReturnAddr3+"/128", int(sharedHost)), true},
		{"a host table no endpoint uses any more", marked(testReturnAddr2+"/128", int(sharedHost)+1), true},
		{"an unmarked route in a host table", returnRoute(testReturnAddr3+"/128", int(sharedHost)+1), false},
		{"a route marked by someone else", func() netlink.Route {
			r := returnRoute(testReturnAddr3+"/128", int(sharedHost)+1)
			r.Protocol = srv6.PlainRouteProtocol
			return r
		}(), false},
		{"a marked route in the main table", marked(testReturnAddr3+"/128", unix.RT_TABLE_MAIN), false},
		{"a marked route past both ranges", marked(testReturnAddr3+"/128", sidecarReturnTableMax+1), false},
		{"a marked route in the local table", marked(testReturnAddr3+"/128", unix.RT_TABLE_LOCAL), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := staleSidecarReturnRoute(tc.route, live, nil); got != tc.want {
				t.Errorf("staleSidecarReturnRoute(%v, table %d) = %v, want %v",
					tc.route.Dst, tc.route.Table, got, tc.want)
			}
		})
	}
}

// TestAdvertisedVPC: the VPC is taken from an advertisement name only when
// the name is exactly what crdnames renders for it on this node and the
// node's instance for it holds the advertised Argument.
func TestAdvertisedVPC(t *testing.T) {
	name := crdnames.BGPAdvertisementName(sharedVPC, crdnames.IngressAttachment, testSidecarNode)
	inst := crdnames.BGPVRFInstanceName(sharedVPC, testSidecarNode)
	for _, tc := range []struct {
		name, adv  string
		argumentOf map[string]int32
		want       string
	}{
		{"confirmed", name, map[string]int32{inst: sharedArgument}, sharedVPC},
		{"instance holds another Argument", name, map[string]int32{inst: sharedArgument + 1}, ""},
		{"no instance", name, nil, ""},
		{"another node's name", crdnames.BGPAdvertisementName(sharedVPC, crdnames.IngressAttachment, "other"),
			map[string]int32{inst: sharedArgument}, ""},
		{"a hashed segment", "x0123456789ab-ingress-" + testSidecarNode, map[string]int32{inst: sharedArgument}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := advertisedVPC(tc.adv, testSidecarNode, sharedArgument, tc.argumentOf); got != tc.want {
				t.Errorf("advertisedVPC(%q) = %q, want %q", tc.adv, got, tc.want)
			}
		})
	}
}
