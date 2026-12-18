// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/sidecarreturn"
)

func TestRetiredSidecarReturnRoute(t *testing.T) {
	host := &net.IPNet{IP: net.ParseIP("fd00::1"), Mask: net.CIDRMask(128, 128)}
	wide := &net.IPNet{IP: net.ParseIP("fd00::"), Mask: net.CIDRMask(64, 128)}
	table := sidecarreturn.TableBase + 7
	legacy := netlink.Route{
		Dst: host, LinkIndex: 4, Table: table,
		Protocol: unix.RTPROT_BOOT, Type: unix.RTN_UNICAST,
	}
	with := func(mutate func(*netlink.Route)) netlink.Route {
		r := legacy
		mutate(&r)
		return r
	}

	tests := []struct {
		name      string
		route     netlink.Route
		vrfTables map[uint32]bool
		want      bool
	}{
		{name: "legacy return route", route: legacy, want: true},
		{name: "marked return route", route: with(func(r *netlink.Route) {
			r.Protocol = sidecarReturnRouteProtocol
		}), want: true},
		{name: "marked route in a VRF-bound table", route: with(func(r *netlink.Route) {
			r.Protocol = sidecarReturnRouteProtocol
		}), vrfTables: map[uint32]bool{uint32(table): true}, want: true},
		{name: "below the range", route: with(func(r *netlink.Route) {
			r.Table = sidecarreturn.TableBase - 1
		})},
		{name: "above the range", route: with(func(r *netlink.Route) {
			r.Table = sidecarReturnTableMax + 1
		})},
		{name: "no destination", route: with(func(r *netlink.Route) { r.Dst = nil })},
		{name: "kernel local route", route: with(func(r *netlink.Route) {
			r.Protocol = unix.RTPROT_KERNEL
			r.Type = unix.RTN_LOCAL
		})},
		{name: "kernel connected route", route: with(func(r *netlink.Route) {
			r.Protocol = unix.RTPROT_KERNEL
			r.Dst = wide
		})},
		{name: "another agent's protocol", route: with(func(r *netlink.Route) {
			r.Protocol = unix.RTPROT_STATIC
		})},
		{name: "legacy shape with a gateway", route: with(func(r *netlink.Route) {
			r.Gw = net.ParseIP("fe80::1")
		})},
		{name: "legacy shape with no device", route: with(func(r *netlink.Route) { r.LinkIndex = 0 })},
		{name: "legacy shape, not a host route", route: with(func(r *netlink.Route) { r.Dst = wide })},
		{name: "legacy shape, IPv4 host route", route: with(func(r *netlink.Route) {
			r.Dst = &net.IPNet{IP: net.IPv4(10, 0, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}
		})},
		{name: "legacy shape in a VRF-bound table", route: legacy,
			vrfTables: map[uint32]bool{uint32(table): true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := retiredSidecarReturnRoute(tc.route, tc.vrfTables); got != tc.want {
				t.Errorf("retiredSidecarReturnRoute() = %v, want %v", got, tc.want)
			}
		})
	}
}
