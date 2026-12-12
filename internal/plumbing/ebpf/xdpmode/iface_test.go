// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpmode

import (
	"testing"

	"github.com/vishvananda/netlink"
)

func TestForLink(t *testing.T) {
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "bond0.101"}, VlanId: 101}
	for _, tt := range []struct {
		name string
		host Mode
		link netlink.Link
		want Mode
	}{
		{"VLAN on a native host", Native, vlan, Generic},
		{"VLAN on a generic host", Generic, vlan, Generic},
		{"device on a native host", Native, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}, Native},
		{"bond on a generic host", Generic, &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "bond0"}}, Generic},
		{"veth on a native host", Native, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "v0"}}, Native},
		{"no link", Native, nil, Native},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := ForLink(tt.host, tt.link); got != tt.want {
				t.Fatalf("ForLink(%s, %v) = %s, want %s", tt.host, tt.link, got, tt.want)
			}
		})
	}
}
