// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

const (
	tNIC          = "nic0"
	tBond101      = "bond0.101"
	tBond202      = "bond0.202"
	tNIC303       = "nic0.303"
	tUntagged     = "untagged"
	tAccept101202 = "101,202"
	tBondAD       = "bond0.ad"
)

// transportFixture is a fake host: a NIC, a two-member bond, VLANs 101 and
// 202 on the bond, VLAN 303 on the NIC, an 802.1ad VLAN, a VLAN stacked on a
// VLAN and a VLAN with ID 0. Only synthetic names and IDs.
func transportFixture(t *testing.T) {
	t.Helper()
	// The transport contract accepts a VLAN only on a NIC ("device"), a bond
	// or a veth.
	nic := &fakeLink{attrs: netlink.LinkAttrs{Name: tNIC, Index: 2}, linkType: "device"}
	bondMaster := &fakeLink{attrs: netlink.LinkAttrs{Name: attachedBond, Index: 3}, linkType: "bond"}
	m1 := &fakeLink{attrs: netlink.LinkAttrs{Name: "m1", Index: 4, MasterIndex: 3}}
	m2 := &fakeLink{attrs: netlink.LinkAttrs{Name: "m2", Index: 5, MasterIndex: 3}}
	vlan := func(name string, index, parent, id int, proto netlink.VlanProtocol) *netlink.Vlan {
		return &netlink.Vlan{
			LinkAttrs:    netlink.LinkAttrs{Name: name, Index: index, ParentIndex: parent},
			VlanId:       id,
			VlanProtocol: proto,
		}
	}
	all := []netlink.Link{
		nic, bondMaster, m1, m2,
		vlan(tBond101, 6, 3, 101, netlink.VLAN_PROTOCOL_8021Q),
		vlan(tBond202, 7, 3, 202, netlink.VLAN_PROTOCOL_8021Q),
		vlan(tNIC303, 8, 2, 303, netlink.VLAN_PROTOCOL_8021Q),
		vlan(tBondAD, 9, 3, 404, netlink.VLAN_PROTOCOL_8021AD),
		vlan("stacked", 10, 6, 505, netlink.VLAN_PROTOCOL_8021Q),
		vlan("bond0.0", 11, 3, 0, netlink.VLAN_PROTOCOL_8021Q),
	}
	byName := make(map[string]netlink.Link)
	byIndex := make(map[int]netlink.Link)
	for _, l := range all {
		byName[l.Attrs().Name] = l
		byIndex[l.Attrs().Index] = l
	}

	origName, origIndex, origList := linkByNameFn, linkByIndexFn, linkListFn
	t.Cleanup(func() { linkByNameFn, linkByIndexFn, linkListFn = origName, origIndex, origList })
	linkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := byName[name]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	linkByIndexFn = func(index int) (netlink.Link, error) {
		if l, ok := byIndex[index]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	linkListFn = func() ([]netlink.Link, error) { return all, nil }
}

func policyStrings(policy map[string]*transportAccept) map[string]string {
	out := make(map[string]string, len(policy))
	for name, a := range policy {
		out[name] = a.String()
	}
	return out
}

func TestTransportPolicy(t *testing.T) {
	transportFixture(t)
	cases := []struct {
		name     string
		selected []string
		want     map[string]string
		wantErrs int
	}{
		{
			name:     "untagged NIC",
			selected: []string{tNIC},
			want:     map[string]string{tNIC: tUntagged},
		},
		{
			name:     "untagged bond accepts untagged on its members",
			selected: []string{attachedBond},
			want:     map[string]string{attachedBond: tUntagged, "m1": tUntagged, "m2": tUntagged},
		},
		{
			name:     "VLAN on a bond: members accept only that ID",
			selected: []string{tBond101},
			want:     map[string]string{tBond101: tUntagged, attachedBond: "101", "m1": "101", "m2": "101"},
		},
		{
			name:     "VLAN on a NIC",
			selected: []string{tNIC303},
			want:     map[string]string{tNIC303: tUntagged, tNIC: "303"},
		},
		{
			name:     "two VLANs on one parent take the union",
			selected: []string{tBond101, tBond202},
			want: map[string]string{
				tBond101: tUntagged, tBond202: tUntagged,
				attachedBond: tAccept101202, "m1": tAccept101202, "m2": tAccept101202,
			},
		},
		{
			name:     "explicitly listed members stay untagged",
			selected: []string{"m1", "m2"},
			want:     map[string]string{"m1": tUntagged, "m2": tUntagged},
		},
		{
			name:     "invalid VLANs contribute nothing",
			selected: []string{tBondAD, "stacked", "bond0.0", "missing"},
			want:     map[string]string{},
			wantErrs: 4,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy, errs := transportPolicy(tc.selected)
			if got := policyStrings(policy); !maps.Equal(got, tc.want) {
				t.Errorf("policy = %v, want %v", got, tc.want)
			}
			if len(errs) != tc.wantErrs {
				t.Errorf("errors = %v, want %d", errs, tc.wantErrs)
			}
		})
	}
}

func TestTransportAcceptValue(t *testing.T) {
	v := transportAccept{untagged: true, vlanIDs: []uint16{1, 64, 4094}}.value()
	want := map[int]uint64{0: 1<<0 | 1<<1, 1: 1 << 0, 63: 1 << 62}
	for i, word := range v.Allowed {
		if word != want[i] {
			t.Errorf("Allowed[%d] = %#x, want %#x", i, word, want[i])
		}
	}
	if v := (transportAccept{vlanIDs: []uint16{101}}).value(); v.Allowed[0]&1 != 0 {
		t.Error("a tagged-only row accepts untagged frames")
	}
}

// fakeTransportTable is an in-memory transport_vlan_table.
type fakeTransportTable map[uint32]prog.UsidTransportVlanValue

func (f fakeTransportTable) Lookup(key, valueOut any) error {
	v, ok := f[key.(uint32)]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*valueOut.(*prog.UsidTransportVlanValue) = v
	return nil
}

func (f fakeTransportTable) Put(key, value any) error {
	f[key.(uint32)] = value.(prog.UsidTransportVlanValue)
	return nil
}

func (f fakeTransportTable) Delete(key any) error {
	delete(f, key.(uint32))
	return nil
}

func (f fakeTransportTable) Keys() ([]uint32, error) {
	return slices.Collect(maps.Keys(f)), nil
}

func TestSyncTransport(t *testing.T) {
	transportFixture(t)
	orig := resolveSelectedFn
	t.Cleanup(func() { resolveSelectedFn = orig })
	resolveSelectedFn = func() ([]string, error) { return []string{tBond101}, nil }

	table := fakeTransportTable{
		4:  {UnclaimedPackets: 7}, // m1: counter kept across the rewrite
		99: {},                    // no longer attached: removed
		5:  {UnclaimedPackets: 3}, // m2: held, not selected, left alone below
	}
	held := prog.UsidTransportVlanValue{UnclaimedPackets: 3}
	held.Allowed[1] = 1 << (101 - 64)
	table[5] = held

	// m2 is attached but the selection is narrowed to cover only m1, as if
	// m2 were still in Watch's hold-down after leaving the bond.
	linkList := linkListFn
	linkListFn = func() ([]netlink.Link, error) {
		links, err := linkList()
		var out []netlink.Link
		for _, l := range links {
			if l.Attrs().Name != "m2" {
				out = append(out, l)
			}
		}
		return out, err
	}

	written, err := syncTransport(table, []string{tBond101, "m1", "m2"})
	if err != nil {
		t.Fatalf("syncTransport: %v", err)
	}
	if want := map[string]string{tBond101: tUntagged, "m1": "101"}; !maps.Equal(written, want) {
		t.Errorf("written = %v, want %v", written, want)
	}
	if _, ok := table[99]; ok {
		t.Error("row for an ifindex no longer attached was kept")
	}
	if got := table[4]; got.UnclaimedPackets != 7 || got.Allowed[1] != 1<<(101-64) || got.Allowed[0] != 0 {
		t.Errorf("m1 row = %+v, want VLAN 101 only with its counter kept", got)
	}
	if got := table[5]; got != held {
		t.Errorf("held m2 row changed to %+v", got)
	}
	if got := table[6]; got.Allowed[0] != 1 {
		t.Errorf("bond0.101 row = %+v, want untagged only", got)
	}
}

// A VLAN that stops validating, here replaced by an 802.1ad VLAN of the same
// name, loses its rows on the parent and members rather than keeping the
// old ID.
func TestSyncTransportRemovesRowsOfAnInvalidVLAN(t *testing.T) {
	transportFixture(t)
	orig := resolveSelectedFn
	t.Cleanup(func() { resolveSelectedFn = orig })
	resolveSelectedFn = func() ([]string, error) { return []string{tBondAD}, nil }

	stale := transportAccept{vlanIDs: []uint16{101}}.value()
	table := fakeTransportTable{4: stale, 5: stale}
	written, err := syncTransport(table, []string{tBondAD, "m1", "m2"})
	if err != nil {
		t.Fatalf("syncTransport: %v", err)
	}
	if len(written) != 0 {
		t.Errorf("written = %v, want nothing", written)
	}
	if len(table) != 0 {
		t.Errorf("rows left = %v, want none", table)
	}
}

func TestSyncTransportSelectionFailure(t *testing.T) {
	orig := resolveSelectedFn
	t.Cleanup(func() { resolveSelectedFn = orig })
	resolveSelectedFn = func() ([]string, error) { return nil, errors.New("no route") }
	table := fakeTransportTable{4: {}}
	if _, err := syncTransport(table, []string{"m1"}); err == nil {
		t.Fatal("syncTransport succeeded without a selection")
	}
	if _, ok := table[4]; !ok {
		t.Error("a failed selection removed existing rows")
	}
}
