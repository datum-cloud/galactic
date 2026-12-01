// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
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
// when the filter is on it and no other tcx program runs ahead of
// usid_ingress there. A bond's own tcx chain does not matter: its members
// claim its traffic.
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
		// tcx is each interface's tcx ingress chain, by program name.
		tcx map[string][]string
		// pinnedHead says the head link galactic-cni pinned is in place,
		// and names is false when a program's name cannot be read, as in
		// galactic-gateway, which lacks CAP_SYS_ADMIN.
		pinnedHead, noNames bool
		wantErr             bool
	}{
		{name: "bond with every member attached", iface: attachedBond,
			attached: map[string]bool{attachedBond: true, testIfaceEth0: true, attachedMember: true}},
		{name: "bond with a member missing", iface: attachedBond,
			attached: map[string]bool{attachedBond: true, testIfaceEth0: true}, wantErr: true},
		{name: "plain interface attached", iface: attachedNIC, attached: map[string]bool{attachedNIC: true}},
		{name: "plain interface not attached", iface: attachedNIC, attached: map[string]bool{}, wantErr: true},
		{name: "plain interface with usid_ingress first in tcx", iface: attachedNIC,
			attached: map[string]bool{attachedNIC: true},
			tcx:      map[string][]string{attachedNIC: {usidIngressProgramName, testForeignProgram}}},
		{name: "plain interface with another program first in tcx", iface: attachedNIC,
			attached: map[string]bool{attachedNIC: true},
			tcx:      map[string][]string{attachedNIC: {testForeignProgram}}, wantErr: true},
		{name: "plain interface with the pinned head link first, names unreadable", iface: attachedNIC,
			attached:   map[string]bool{attachedNIC: true},
			tcx:        map[string][]string{attachedNIC: {usidIngressProgramName, testForeignProgram}},
			pinnedHead: true, noNames: true},
		{name: "plain interface with another program first, names unreadable", iface: attachedNIC,
			attached:   map[string]bool{attachedNIC: true},
			tcx:        map[string][]string{attachedNIC: {testForeignProgram, usidIngressProgramName}},
			pinnedHead: true, noNames: true, wantErr: true},
		{name: "bond with another program in its own tcx", iface: attachedBond,
			attached: map[string]bool{attachedBond: true, testIfaceEth0: true, attachedMember: true},
			tcx:      map[string][]string{attachedBond: {testForeignProgram}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prevByName, prevList, prevFilters := linkByNameFn, linkListFn, filterListFn
			prevByIndex, prevTCX, prevName, prevHead := linkByIndexFn, tcxQueryFn, programNameFn, headProgramIDFn
			t.Cleanup(func() {
				linkByNameFn, linkListFn, filterListFn = prevByName, prevList, prevFilters
				linkByIndexFn, tcxQueryFn, programNameFn, headProgramIDFn = prevByIndex, prevTCX, prevName, prevHead
			})
			byIndex := map[int]netlink.Link{}
			for _, l := range links {
				byIndex[l.Attrs().Index] = l
			}
			linkByIndexFn = func(index int) (netlink.Link, error) {
				if l, ok := byIndex[index]; ok {
					return l, nil
				}
				return nil, netlink.LinkNotFoundError{}
			}
			names := map[ebpf.ProgramID]string{}
			tcxQueryFn = func(ifindex int) ([]ebpf.ProgramID, error) {
				var ids []ebpf.ProgramID
				for _, name := range tt.tcx[byIndex[ifindex].Attrs().Name] {
					id := ebpf.ProgramID(len(names) + 1)
					names[id] = name
					ids = append(ids, id)
				}
				return ids, nil
			}
			programNameFn = func(id ebpf.ProgramID) (string, error) {
				if tt.noNames {
					return "", unix.EPERM
				}
				return names[id], nil
			}
			headProgramIDFn = func(netlink.Link) (ebpf.ProgramID, bool) {
				if !tt.pinnedHead {
					return 0, false
				}
				for id, name := range names {
					if name == usidIngressProgramName {
						return id, true
					}
				}
				return 0, false
			}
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
