// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachreg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/ifindexvrfmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// memTable is an in-memory usidmap.Table keyed by any comparable key.
type memTable map[any]any

func (m memTable) Put(key, value any) error { m[key] = value; return nil }

func (m memTable) Lookup(key, valueOut any) error {
	v, ok := m[key]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	reflect.ValueOf(valueOut).Elem().Set(reflect.ValueOf(v))
	return nil
}

func (m memTable) Delete(key any) error {
	if _, ok := m[key]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(m, key)
	return nil
}

func (m memTable) Iterate() usidmap.Iterator {
	it := &memIterator{}
	for k, v := range m {
		it.keys = append(it.keys, k)
		it.values = append(it.values, v)
	}
	return it
}

// memIterator walks a snapshot of a memTable's entries.
type memIterator struct {
	keys, values []any
	idx          int
}

func (it *memIterator) Next(keyOut, valueOut any) bool {
	if it.idx >= len(it.keys) {
		return false
	}
	reflect.ValueOf(keyOut).Elem().Set(reflect.ValueOf(it.keys[it.idx]))
	reflect.ValueOf(valueOut).Elem().Set(reflect.ValueOf(it.values[it.idx]))
	it.idx++
	return true
}

func (it *memIterator) Err() error { return nil }

// newMemMaps returns Maps over empty memTables, without the optional
// ifindex_egress_kind_table and tenant_gw_table when withOptional is false.
func newMemMaps(withOptional bool) *Maps {
	m := &Maps{
		Registry: &usidmap.Registry{
			VRF:            usidmap.NewVRFTable(memTable{}),
			Locator:        usidmap.NewLocatorTable(memTable{}),
			Function:       usidmap.NewFunctionTable(memTable{}),
			VPCAttribution: usidmap.NewVPCAttributionTable(memTable{}),
		},
		IfindexVRF:   ifindexvrfmap.NewIfindexVRFTable(memTable{}),
		EgressRoute:  egressroutemap.NewEgressRouteTable(memTable{}),
		NodeSource:   egressroutemap.NewNodeSourceAddress(memTable{}),
		PublicUplink: egressroutemap.NewPublicUplink(memTable{}, memTable{}),
	}
	if withOptional {
		m.EgressKind = ifindexvrfmap.NewEgressKindTable(memTable{})
		m.Gateway = ifindexvrfmap.NewGatewayTable(memTable{})
		m.FabricUplink = egressroutemap.NewFabricUplink(memTable{})
	}
	return m
}

const testBlock = uint64(0x2001_0db8_0001)

func testAttachment() Attachment {
	return Attachment{
		VPC: "jU", VPCAttachment: "abc", HostIfindex: 11, Block: testBlock, Argument: 0x21, VRFTableID: 7,
		InterfaceType: InterfaceTypeVeth,
		LocalPrefixes: []string{"fd20:30:ff01::/96", "fd20:30::1/128"},
		Gateways:      &Gateways{IPv6: net.ParseIP("fd20:30::1")},
	}
}

// TestFillVRF_ShardRoutesFillOnlyMissing checks the VRF's shard routes are
// built from the egress config with the attachment's Argument written into
// the shard SID, and that a route already present is not rewritten.
func TestFillVRF_ShardRoutesFillOnlyMissing(t *testing.T) {
	calls := recordRouteAdds(t, nil)
	m := newMemMaps(true)
	egress := EgressConfig{ShardSIDs: "2001:db8:ff01:9:e001::", NAT64Prefix: testNAT64Prefix}

	// Stand in for a ::/0 route ADD already installed.
	if err := m.EgressRoute.RegisterPassThrough(7, egressroutemap.DefaultPrefix); err != nil {
		t.Fatalf("seed ::/0: %v", err)
	}

	written, err := m.FillVRF(testAttachment(), egress)
	if err != nil {
		t.Fatalf("FillVRF: %v", err)
	}
	if written.ShardEgressRoutes != 1 || len(*calls) != 1 {
		t.Fatalf("shard routes written %d, calls %+v; want only the missing NAT64 route", written.ShardEgressRoutes,
			*calls)
	}
	c := (*calls)[0]
	wantSID := net.ParseIP("2001:db8:ff01:9:e021::")
	if c.table != 7 || c.prefix != testNAT64Prefix || len(c.sids) != 1 || !c.sids[0].Equal(wantSID) {
		t.Errorf("shard route = %+v, want table 7, 64:ff9b::/96 toward %s", c, wantSID)
	}
	if written.VRF != 1 || written.VPCAttribution != 1 || written.LocalEgressRoutes != 2 {
		t.Errorf("written = %+v, want the vrf_table, vpc_attribution_table and both local rows", written)
	}
}

func TestFillVRF_RejectsSidecarBlock(t *testing.T) {
	m := newMemMaps(true)
	a := testAttachment()
	a.Block = uformat.BlockIngressSidecar
	if _, err := m.FillVRF(a, EgressConfig{}); err == nil {
		t.Error("FillVRF under the ingress sidecar's Block = nil error, want a refusal")
	}
	if _, err := m.FillInterface(a); err == nil {
		t.Error("FillInterface under the ingress sidecar's Block = nil error, want a refusal")
	}
}

// TestFillInterface_WithoutOptionalMaps covers a datapath that predates
// ifindex_egress_kind_table and tenant_gw_table.
func TestFillInterface_WithoutOptionalMaps(t *testing.T) {
	m := newMemMaps(false)
	written, err := m.FillInterface(testAttachment())
	if err != nil {
		t.Fatalf("FillInterface: %v", err)
	}
	if want := (Counts{IfindexVRF: 1}); written != want {
		t.Errorf("written = %+v, want %+v", written, want)
	}
	if err := m.RemoveInterfaceRows(11, Counts{IfindexVRF: 1, EgressKind: 1, TenantGateway: 1}); err != nil {
		t.Errorf("RemoveInterfaceRows: %v", err)
	}
	if _, ok, _ := m.IfindexVRF.Get(11); ok {
		t.Error("ifindex_vrf_table row still present after RemoveInterfaceRows")
	}
}

func TestRemoveInterfaceRows_OnlyRemovesWhatWasWritten(t *testing.T) {
	m := newMemMaps(true)
	a := testAttachment()
	if err := m.EgressKind.Register(a.HostIfindex, usidmap.EgressKindTap); err != nil {
		t.Fatalf("seed egress kind: %v", err)
	}
	written, err := m.FillInterface(a)
	if err != nil {
		t.Fatalf("FillInterface: %v", err)
	}
	if err := m.RemoveInterfaceRows(a.HostIfindex, written); err != nil {
		t.Fatalf("RemoveInterfaceRows: %v", err)
	}
	if kind, ok, _ := m.EgressKind.Get(a.HostIfindex); !ok || kind != usidmap.EgressKindTap {
		t.Errorf("egress kind = %d ok %v, want the pre-existing tap row kept", kind, ok)
	}
	if _, _, ok, _ := m.Gateway.Get(a.HostIfindex); ok {
		t.Error("tenant_gw_table row still present, want the written row removed")
	}
}

// TestFillVRF_UnresolvableShardsTriedOncePerPass stands in for a fabric
// outage: every shard attempt waits out its neighbor solicitation and fails.
// Only the first VRF's attempt may pay that wait; later VRFs on the same Maps
// skip their shard routes, so a pass over many VRFs stays bounded, and their
// local rows are still written.
func TestFillVRF_UnresolvableShardsTriedOncePerPass(t *testing.T) {
	const resolveWait = 50 * time.Millisecond
	original := egressPrefixRouteAddFn
	t.Cleanup(func() { egressPrefixRouteAddFn = original })
	var attempts int
	egressPrefixRouteAddFn = func(*egressroutemap.EgressRouteTable, uint32, *net.IPNet, []net.IP, netip.Addr) error {
		attempts++
		time.Sleep(resolveWait)
		return fmt.Errorf("%w yet for ::/0", srv6.ErrNoShardResolvable)
	}

	m := newMemMaps(true)
	egress := EgressConfig{ShardSIDs: "2001:db8:ff01:9:e001::,2001:db8:ff02:9:e001::", NAT64Prefix: testNAT64Prefix}
	start := time.Now()
	for i := range 20 {
		a := testAttachment()
		a.Argument = uint16(0x21 + i)
		a.VRFTableID = uint32(7 + i)
		written, err := m.FillVRF(a, egress)
		if i == 0 && !errors.Is(err, srv6.ErrNoShardResolvable) {
			t.Errorf("first FillVRF error = %v, want the unresolvable shard reported", err)
		}
		if i > 0 && err != nil {
			t.Errorf("FillVRF %d error = %v, want shard routes skipped without a further error", i, err)
		}
		if written.VRF != 1 || written.LocalEgressRoutes != 2 {
			t.Errorf("FillVRF %d wrote %+v, want its vrf_table and local rows regardless", i, written.Counts)
		}
	}
	if attempts != 1 {
		t.Errorf("shard route attempts = %d, want 1 for the whole pass", attempts)
	}
	if elapsed := time.Since(start); elapsed > 10*resolveWait {
		t.Errorf("pass over 20 VRFs took %v, want it bounded by about one resolution wait", elapsed)
	}
}

func TestFillNode_NotConfiguredWritesNothing(t *testing.T) {
	m := newMemMaps(true)
	resolve := func() ([]egressroutemap.UplinkRow, error) {
		t.Fatal("resolver called for a node with no SRv6 identity")
		return nil, nil
	}
	resolveFabric := func() (int, net.HardwareAddr, net.HardwareAddr, error) {
		t.Fatal("fabric resolver called for a node with no SRv6 identity")
		return 0, nil, nil, nil
	}
	written, uplinkErr, err := m.FillNode(Node{}, UplinkResolvers{Public: resolve, Fabric: resolveFabric})
	if written.Total() != 0 || uplinkErr != nil || err != nil {
		t.Errorf("FillNode(zero) = %+v, %v, %v; want nothing", written, uplinkErr, err)
	}
}

// TestFillNode_PublicUplinkFollowsTheResolvedUplink checks a backend node's
// reply next hops follow its uplinks: a second uplink gets its own row, a row
// whose uplink is lost goes down while the other stays, rows are left alone
// while they match, and a pass that resolves nothing keeps them.
func TestFillNode_PublicUplinkFollowsTheResolvedUplink(t *testing.T) {
	m := newMemMaps(true)
	node := Node{Locator: "2001:db8:1::/48", NodeID: 5}
	smac := net.HardwareAddr{0xbb, 0, 0, 0, 0, 0x01}
	first := egressroutemap.UplinkRow{LinkIndex: 3, DMAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x01}, SMAC: smac}
	second := egressroutemap.UplinkRow{LinkIndex: 4, DMAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x02}, SMAC: smac}
	down := egressroutemap.UplinkRow{}
	resolveTo := func(rows ...egressroutemap.UplinkRow) UplinkResolver {
		return func() ([]egressroutemap.UplinkRow, error) { return rows, nil }
	}
	steps := []struct {
		name        string
		resolve     UplinkResolver
		wantWritten int
		wantRows    []egressroutemap.UplinkRow
		wantErr     bool
	}{
		{name: "first uplink", resolve: resolveTo(first), wantWritten: 1, wantRows: []egressroutemap.UplinkRow{first}},
		{name: "unchanged", resolve: resolveTo(first), wantRows: []egressroutemap.UplinkRow{first}},
		{
			name: "second uplink", resolve: resolveTo(first, second), wantWritten: 1,
			wantRows: []egressroutemap.UplinkRow{first, second},
		},
		{
			name: "first uplink lost", resolve: resolveTo(down, second), wantWritten: 1,
			wantRows: []egressroutemap.UplinkRow{down, second},
		},
		{
			name: "nothing resolves",
			resolve: func() ([]egressroutemap.UplinkRow, error) {
				return nil, errors.New("no carrier")
			},
			wantRows: []egressroutemap.UplinkRow{down, second}, wantErr: true,
		},
	}
	for _, step := range steps {
		written, uplinkErr, err := m.FillNode(node, UplinkResolvers{Public: step.resolve})
		if err != nil {
			t.Fatalf("%s: FillNode: %v", step.name, err)
		}
		if (uplinkErr != nil) != step.wantErr {
			t.Errorf("%s: uplinkErr = %v, want error %v", step.name, uplinkErr, step.wantErr)
		}
		if written.PublicUplink != step.wantWritten {
			t.Errorf("%s: wrote public_uplink_table %d times, want %d", step.name, written.PublicUplink,
				step.wantWritten)
		}
		rows, _, err := m.PublicUplink.Rows()
		if err != nil {
			t.Fatalf("%s: public_uplink_table Rows: %v", step.name, err)
		}
		for i, got := range rows {
			want := down
			if i < len(step.wantRows) {
				want = step.wantRows[i]
			}
			if got.LinkIndex != want.LinkIndex || got.DMAC.String() != want.DMAC.String() {
				t.Errorf("%s: row %d = %d %s, want %d %s", step.name, i, got.LinkIndex, got.DMAC, want.LinkIndex,
					want.DMAC)
			}
		}
	}
}

// TestFillNode_FabricUplinkIsItsOwnRow checks fabric_uplink_table is filled
// from its own resolver, so a node whose DSR replies leave through the public
// side keeps its private-service tunnels on the fabric, that a fabric failure
// is reported without touching the public row, and that a datapath without
// the map is skipped.
func TestFillNode_FabricUplinkIsItsOwnRow(t *testing.T) {
	node := Node{Locator: "2001:db8:1::/48", NodeID: 5}
	smac := net.HardwareAddr{0xbb, 0, 0, 0, 0, 0x01}
	public := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x01}
	fabric := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x02}
	resolveTo := func(index int, dmac net.HardwareAddr, err error) FabricUplinkResolver {
		return func() (int, net.HardwareAddr, net.HardwareAddr, error) { return index, dmac, smac, err }
	}
	resolvePublic := func(index int, dmac net.HardwareAddr) UplinkResolver {
		return func() ([]egressroutemap.UplinkRow, error) {
			return []egressroutemap.UplinkRow{{LinkIndex: index, DMAC: dmac, SMAC: smac}}, nil
		}
	}

	m := newMemMaps(true)
	written, uplinkErr, err := m.FillNode(node, UplinkResolvers{
		Public: resolvePublic(7, public), Fabric: resolveTo(3, fabric, nil),
	})
	if err != nil || uplinkErr != nil {
		t.Fatalf("FillNode: uplinkErr %v, err %v", uplinkErr, err)
	}
	if written.PublicUplink != 1 || written.FabricUplink != 1 {
		t.Errorf("wrote public %d, fabric %d; want 1 each", written.PublicUplink, written.FabricUplink)
	}
	if rows, _, _ := m.PublicUplink.Rows(); rows[0].LinkIndex != 7 || rows[0].DMAC.String() != public.String() {
		t.Errorf("public_uplink_table row 0 = %d %s, want 7 %s", rows[0].LinkIndex, rows[0].DMAC, public)
	}
	if index, dmac, _, _, _ := m.FabricUplink.Get(); index != 3 || dmac.String() != fabric.String() {
		t.Errorf("fabric_uplink_table = %d %s, want 3 %s", index, dmac, fabric)
	}

	written, uplinkErr, err = m.FillNode(node, UplinkResolvers{
		Public: resolvePublic(7, public), Fabric: resolveTo(0, nil, errors.New("no neighbor")),
	})
	if err != nil || uplinkErr == nil || !strings.Contains(uplinkErr.Error(), "fabric uplink") {
		t.Errorf("fabric failure: uplinkErr %v, err %v; want the fabric uplink reported", uplinkErr, err)
	}
	if written.PublicUplink != 0 || written.FabricUplink != 0 {
		t.Errorf("fabric failure wrote %+v, want nothing", written)
	}
	if index, _, _, ok, _ := m.FabricUplink.Get(); !ok || index != 3 {
		t.Errorf("fabric_uplink_table after failure = %d, %v; want the stored row kept", index, ok)
	}

	written, _, err = m.FillNode(node, UplinkResolvers{
		Fabric: resolveTo(0, nil, fmt.Errorf("%w: no neighbor", srv6.ErrNoFabricUplink)),
	})
	if err != nil || written.FabricUplink != 1 {
		t.Errorf("no fabric uplink with a public side: wrote %d, err %v; want the none row written",
			written.FabricUplink, err)
	}
	if index, _, _, _, _ := m.FabricUplink.Get(); uint32(index) != egressroutemap.NoUplink {
		t.Errorf("fabric_uplink_table = %d, want NoUplink so tunnels drop rather than leave the public side", index)
	}

	old := newMemMaps(false)
	if _, uplinkErr, err := old.FillNode(node, UplinkResolvers{
		Public: resolvePublic(7, public), Fabric: resolveTo(3, fabric, nil),
	}); err != nil || uplinkErr != nil {
		t.Errorf("datapath without fabric_uplink_table: uplinkErr %v, err %v", uplinkErr, err)
	}
}

// memCounterTable is memTable as a usidmap.CounterTable, creating a row only
// when it is absent.
type memCounterTable struct{ memTable }

func (m memCounterTable) Create(key, value any) error {
	if _, ok := m.memTable[key]; ok {
		return ebpf.ErrKeyExist
	}
	m.memTable[key] = value
	return nil
}

// TestFillVRF_TrafficRowFollowsVRFRow checks the datapath repair creates a
// VRF's vrf_traffic_counters row with its vrf_table row, and that removing the
// VRF's rows removes it too.
func TestFillVRF_TrafficRowFollowsVRFRow(t *testing.T) {
	recordRouteAdds(t, nil)
	m := newMemMaps(true)
	traffic := memCounterTable{memTable{}}
	m.Registry.VRF.WithTraffic(usidmap.NewVRFTrafficTable(traffic))
	a := testAttachment()

	written, err := m.FillVRF(a, EgressConfig{})
	if err != nil {
		t.Fatalf("FillVRF: %v", err)
	}
	key, err := uformat.NewVRFKey(a.Block, a.Argument)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := traffic.memTable[uint64(key)]; !ok || len(traffic.memTable) != 1 {
		t.Fatalf("traffic rows after FillVRF = %v, want one row for the VRF", traffic.memTable)
	}

	if err := m.RemoveVRFRows(a, written, nil, false); err != nil {
		t.Fatalf("RemoveVRFRows: %v", err)
	}
	if len(traffic.memTable) != 0 {
		t.Errorf("traffic rows after RemoveVRFRows = %v, want none", traffic.memTable)
	}
}

// TestReleaseArgumentRows releases an Argument this VPC's BGPVRFInstance
// left. Rows still routing to this VPC go; rows another VPC wrote after
// taking the Argument stay.
func TestReleaseArgumentRows(t *testing.T) {
	const (
		argument   = uint16(0x21)
		ownTable   = uint32(7)
		ownVRF     = "Gvrf-own"
		otherVRF   = "Gvrf-other"
		otherTable = uint32(9)
	)
	tests := []struct {
		name              string
		table             uint32
		vrfIface          string
		wantVRF, wantAttr bool
	}{
		{name: "rows still ours", table: ownTable, vrfIface: ownVRF},
		{name: "rows overwritten by the new holder", table: otherTable, vrfIface: otherVRF, wantVRF: true, wantAttr: true},
		{name: "only vrf_table overwritten", table: otherTable, vrfIface: ownVRF, wantVRF: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemMaps(false)
			if err := m.Registry.VRF.Register(testBlock, argument, tt.table, 0); err != nil {
				t.Fatal(err)
			}
			if err := m.Registry.VPCAttribution.Register(testBlock, argument, 1, 1, tt.vrfIface); err != nil {
				t.Fatal(err)
			}
			if err := releaseArgumentRows(m.Registry, testBlock, argument, ownTable, ownVRF); err != nil {
				t.Fatalf("releaseArgumentRows: %v", err)
			}
			if _, ok, _ := m.Registry.VRF.Get(testBlock, argument); ok != tt.wantVRF {
				t.Errorf("vrf_table row present = %v, want %v", ok, tt.wantVRF)
			}
			if _, ok, _ := m.Registry.VPCAttribution.Get(testBlock, argument); ok != tt.wantAttr {
				t.Errorf("vpc_attribution_table row present = %v, want %v", ok, tt.wantAttr)
			}
		})
	}

	t.Run("no rows", func(t *testing.T) {
		if err := releaseArgumentRows(newMemMaps(false).Registry, testBlock, argument, ownTable, ownVRF); err != nil {
			t.Fatalf("releaseArgumentRows: %v", err)
		}
	})
}
