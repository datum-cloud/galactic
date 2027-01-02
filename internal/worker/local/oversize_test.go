// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"slices"
	"testing"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
)

func TestOversizedVeths(t *testing.T) {
	veth := func(idx, master, mtu int, name, alias string) netlink.Link {
		return &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: idx, MasterIndex: master, MTU: mtu, Name: name,
			Alias: alias}}
	}
	links := []netlink.Link{
		&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "vrf0", MTU: 65575}},
		veth(2, 0, MaxNativeXDPVethMTU+1, "rx-big", ""),
		veth(3, 0, MaxNativeXDPVethMTU, "rx-limit", ""),
		veth(4, 0, 1500, "rx-small", ""),
		veth(5, 1, 9000, "in-vrf", ""),
		veth(6, 0, 9000, "local-pair", attach.InternalAliasPrefix+"vpc/att"),
		veth(7, 0, 9000, "another", ""),
		&netlink.Bond{LinkAttrs: netlink.LinkAttrs{Index: 8, Name: "bond0", MTU: 9000}},
	}
	h := &host{all: links, byName: map[string]netlink.Link{}, byIdx: map[int]netlink.Link{}}
	for _, l := range links {
		h.byName[l.Attrs().Name] = l
		h.byIdx[l.Attrs().Index] = l
	}
	if got, want := oversizedVeths(h), []string{"another", "rx-big"}; !slices.Equal(got, want) {
		t.Fatalf("oversizedVeths = %v, want %v", got, want)
	}
}
