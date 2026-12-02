// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"testing"

	"github.com/vishvananda/netlink"
)

// The links TestIngressAttachedTo fakes: a bond with members testIfaceEth0
// and attachedMember, and a plain interface.
const (
	attachedBond   = "bond0"
	attachedMember = "eth1"
	attachedNIC    = "eth9"
)

// TestIngressAttachedTo covers galactic-gateway's check before it reports
// local delivery: a bond passes only when usid_ingress's filter is on every
// member, where tc ingress classifies its traffic, and a plain interface
// when the filter is on it.
func TestIngressAttachedTo(t *testing.T) {
	bondLink := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: attachedBond, Index: 10}}
	member := func(name string, index int) netlink.Link {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: index, MasterIndex: 10}}
	}
	links := map[string]netlink.Link{
		attachedBond:   bondLink,
		testIfaceEth0:  member(testIfaceEth0, 11),
		attachedMember: member(attachedMember, 12),
		attachedNIC:    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: attachedNIC, Index: 19}},
	}

	for _, tt := range []struct {
		name     string
		iface    string
		attached map[string]bool
		wantErr  bool
	}{
		{name: "bond with every member attached", iface: attachedBond,
			attached: map[string]bool{attachedBond: true, testIfaceEth0: true, attachedMember: true}},
		{name: "bond with a member missing", iface: attachedBond,
			attached: map[string]bool{attachedBond: true, testIfaceEth0: true}, wantErr: true},
		{name: "plain interface attached", iface: attachedNIC, attached: map[string]bool{attachedNIC: true}},
		{name: "plain interface not attached", iface: attachedNIC, attached: map[string]bool{}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The links are fakes, so their tcx chains must be too: empty,
			// which leaves the classic filter as the first program.
			newFakeChain(t)
			prevByName, prevList, prevFilters := linkByNameFn, linkListFn, filterListFn
			t.Cleanup(func() { linkByNameFn, linkListFn, filterListFn = prevByName, prevList, prevFilters })
			linkByNameFn = func(name string) (netlink.Link, error) {
				if l, ok := links[name]; ok {
					return l, nil
				}
				return nil, netlink.LinkNotFoundError{}
			}
			linkListFn = func() ([]netlink.Link, error) {
				return []netlink.Link{links[attachedBond], links[testIfaceEth0], links[attachedMember], links[attachedNIC]}, nil
			}
			filterListFn = func(link netlink.Link, _ uint32) ([]netlink.Filter, error) {
				if tt.attached[link.Attrs().Name] {
					return []netlink.Filter{&netlink.BpfFilter{Name: filterName}}, nil
				}
				return nil, nil
			}

			err := IngressAttachedTo(tt.iface)
			if (err != nil) != tt.wantErr {
				t.Errorf("IngressAttachedTo(%q) = %v, want error %t", tt.iface, err, tt.wantErr)
			}
		})
	}
}
