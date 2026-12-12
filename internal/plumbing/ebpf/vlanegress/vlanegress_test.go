// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package vlanegress

import (
	"errors"
	"fmt"
	"testing"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/transport"
)

// pubVLAN is a synthetic tagged public side.
const pubVLAN = "bond0.101"

// fakeLinks is an in-memory transport.Links. Names and IDs are synthetic.
type fakeLinks []netlink.Link

func (f fakeLinks) LinkByName(name string) (netlink.Link, error) {
	for _, l := range f {
		if l.Attrs().Name == name {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f fakeLinks) LinkByIndex(index int) (netlink.Link, error) {
	for _, l := range f {
		if l.Attrs().Index == index {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f fakeLinks) LinkList() ([]netlink.Link, error) { return f, nil }

func useLinks(t *testing.T, l ...netlink.Link) {
	t.Helper()
	orig := links
	t.Cleanup(func() { links = orig })
	links = fakeLinks(l)
}

func vlan(name string, index, parent, id int, proto netlink.VlanProtocol) *netlink.Vlan {
	return &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Name: name, Index: index, ParentIndex: parent},
		VlanId:       id,
		VlanProtocol: proto,
	}
}

func TestResolve(t *testing.T) {
	bond := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "bond0", Index: 2}}
	nic := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth1", Index: 3}}
	pub := vlan(pubVLAN, 10, 2, 101, netlink.VLAN_PROTOCOL_8021Q)
	fab := vlan("bond0.202", 11, 2, 202, netlink.VLAN_PROTOCOL_8021Q)
	qinq := vlan("bond0.300", 12, 2, 300, netlink.VLAN_PROTOCOL_8021AD)
	stacked := vlan("bond0.101.7", 13, 10, 7, netlink.VLAN_PROTOCOL_8021Q)
	zero := vlan("eth1.0", 14, 3, 0, netlink.VLAN_PROTOCOL_8021Q)
	useLinks(t, bond, nic, pub, fab, qinq, stacked, zero)

	set, ifindexes, err := Resolve(
		Side{transport.SidePublic, []string{pubVLAN, ""}},
		Side{transport.SideFabric, []string{"bond0.202", "eth1"}},
	)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := []int{10, 11, 3}; fmt.Sprint(ifindexes) != fmt.Sprint(want) {
		t.Fatalf("ifindexes = %v, want %v", ifindexes, want)
	}
	for _, tt := range []struct {
		ifindex, lower int
		vid            uint16
		ok             bool
	}{
		{10, 2, 101, true},
		{11, 2, 202, true},
		{3, 0, 0, false},
		{99, 0, 0, false},
	} {
		lower, vid, ok := set.VLANLower(tt.ifindex)
		if lower != tt.lower || vid != tt.vid || ok != tt.ok {
			t.Errorf("VLANLower(%d) = %d, %d, %v; want %d, %d, %v", tt.ifindex, lower, vid, ok,
				tt.lower, tt.vid, tt.ok)
		}
	}

	for name, rule := range map[string]transport.Rule{
		"bond0.300":   transport.RuleVLANProtocol,
		"bond0.101.7": transport.RuleStackedVLAN,
		"eth1.0":      transport.RuleVLANID,
		"missing0":    transport.RuleNotFound,
	} {
		t.Run(name, func(t *testing.T) {
			set, ifindexes, err := Resolve(Side{transport.SideUnassigned, []string{name}})
			var ve *transport.ValidationError
			if !errors.As(err, &ve) || ve.Rule != rule {
				t.Fatalf("Resolve(%s) error = %v, want rule %s", name, err, rule)
			}
			if len(ifindexes) != 0 || len(set.VLANs()) != 0 {
				t.Fatalf("Resolve(%s) kept %v, %v", name, ifindexes, set.VLANs())
			}
		})
	}

	t.Run("one interface on both sides", func(t *testing.T) {
		set, _, err := Resolve(
			Side{transport.SidePublic, []string{pubVLAN}},
			Side{transport.SideFabric, []string{pubVLAN}},
		)
		var ve *transport.ValidationError
		if !errors.As(err, &ve) || ve.Rule != transport.RuleSidesOverlap {
			t.Fatalf("error = %v, want rule %s", err, transport.RuleSidesOverlap)
		}
		if _, _, ok := set.VLANLower(10); ok {
			t.Fatal("a refused Set must hold no rows")
		}
	})
}
