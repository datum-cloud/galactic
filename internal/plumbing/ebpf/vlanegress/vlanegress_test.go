// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package vlanegress

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func fakeLinks(t *testing.T, links ...netlink.Link) {
	t.Helper()
	byName := map[string]netlink.Link{}
	byIndex := map[int]netlink.Link{}
	for _, l := range links {
		byName[l.Attrs().Name] = l
		byIndex[l.Attrs().Index] = l
	}
	origName, origIndex := linkByNameFn, linkByIndexFn
	t.Cleanup(func() { linkByNameFn, linkByIndexFn = origName, origIndex })
	linkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := byName[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("link %s not found", name)
	}
	linkByIndexFn = func(index int) (netlink.Link, error) {
		if l, ok := byIndex[index]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("link %d not found", index)
	}
}

func vlan(name string, index, parent, id int, proto netlink.VlanProtocol) *netlink.Vlan {
	return &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Name: name, Index: index, ParentIndex: parent},
		VlanId:       id,
		VlanProtocol: proto,
	}
}

func TestFromNetlink(t *testing.T) {
	bond := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "bond0", Index: 2}}
	nic := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth1", Index: 3}}
	pub := vlan("bond0.101", 10, 2, 101, netlink.VLAN_PROTOCOL_8021Q)
	fab := vlan("bond0.202", 11, 2, 202, netlink.VLAN_PROTOCOL_8021Q)
	qinq := vlan("bond0.300", 12, 2, 300, netlink.VLAN_PROTOCOL_8021AD)
	stacked := vlan("bond0.101.7", 13, 10, 7, netlink.VLAN_PROTOCOL_8021Q)
	zero := vlan("eth1.0", 14, 3, 0, netlink.VLAN_PROTOCOL_8021Q)
	fakeLinks(t, bond, nic, pub, fab, qinq, stacked, zero)

	n, ifindexes, err := FromNetlink([]string{"bond0.101", "", "bond0.202", "eth1"})
	if err != nil {
		t.Fatalf("FromNetlink: %v", err)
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
		lower, vid, ok := n.VLANLower(tt.ifindex)
		if lower != tt.lower || vid != tt.vid || ok != tt.ok {
			t.Errorf("VLANLower(%d) = %d, %d, %v; want %d, %d, %v", tt.ifindex, lower, vid, ok,
				tt.lower, tt.vid, tt.ok)
		}
	}

	for _, tt := range []struct {
		name, want string
	}{
		{"bond0.300", "only 802.1Q"},
		{"bond0.101.7", "stacked tags"},
		{"eth1.0", "outside 1 to 4094"},
		{"missing0", "find link"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, _, err := FromNetlink([]string{tt.name})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("FromNetlink(%s) error = %v, want one containing %q", tt.name, err, tt.want)
			}
			if len(n.rows) != 0 {
				t.Fatalf("FromNetlink(%s) kept rows %v", tt.name, n.rows)
			}
		})
	}
}
