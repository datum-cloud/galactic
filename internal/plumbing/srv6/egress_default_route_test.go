// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

// defaultRouteNS is a test netns whose only IPv6 route off-link is a default
// route via gateway, with gateway's neighbor entry already resolved. The
// default leaves through uplink, the namespace's only SRv6 uplink, unless
// viaOther is set, in which case it leaves through a second link the datapath
// is not attached to.
func defaultRouteNS(t *testing.T, uplink, other string, viaOther bool) (nsObj ns.NetNS, gateway net.IP) {
	t.Helper()

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	t.Cleanup(func() { _ = nsObj.Close() })

	t.Setenv(config.EnvCNIEBPFInterfaces, uplink)
	attach.InvalidateUplinkIndexes()
	t.Cleanup(attach.InvalidateUplinkIndexes)

	out, idle := uplink, other
	if viaOther {
		out, idle = other, uplink
	}
	gateway = net.ParseIP("2001:db8:5::2")
	err = nsObj.Do(func(_ ns.NetNS) error {
		// The default route's link shares gateway's subnet.
		links := map[string]string{out: "2001:db8:5::1/64", idle: "2001:db8:4::1/64"}
		for name, cidr := range links {
			dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
			if err := netlink.LinkAdd(dummy); err != nil {
				return fmt.Errorf("add %s: %w", name, err)
			}
			if err := netlink.LinkSetUp(dummy); err != nil {
				return fmt.Errorf("set %s up: %w", name, err)
			}
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				return err
			}
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(dummy, addr); err != nil {
				return fmt.Errorf("add address to %s: %w", name, err)
			}
		}
		link, err := netlink.LinkByName(out)
		if err != nil {
			return err
		}
		if err := netlink.NeighAdd(&netlink.Neigh{
			LinkIndex: link.Attrs().Index, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
			IP: gateway, HardwareAddr: net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x02},
		}); err != nil {
			return fmt.Errorf("add gateway neighbor: %w", err)
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: gateway})
	})
	if err != nil {
		t.Fatalf("defaultRouteNS: %v", err)
	}
	return nsObj, gateway
}

// TestEgressDefaultRouteAdd_SkipsAShardMatchedOnlyByADefaultRoute: ordered
// egress keeps treating a shard whose SID matches only a default route as
// down, and installs the next configured shard (#1853).
func TestEgressDefaultRouteAdd_SkipsAShardMatchedOnlyByADefaultRoute(t *testing.T) {
	requireRoot(t)
	testPinDir := setUpTestPinDir(t)

	const (
		withdrawn = "2001:db8:ff01:1:e001::"
		live      = "2001:db8:ff03:1:e001::"
		table     = 43
	)
	nsObj, gateway := defaultRouteNS(t, "srv6dr0", "srv6dr0m", false)

	err := nsObj.Do(func(_ ns.NetNS) error {
		_, locator, _ := net.ParseCIDR("2001:db8:ff03:1::/64")
		link, err := netlink.LinkByName("srv6dr0")
		if err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: locator, Gw: gateway}); err != nil {
			return fmt.Errorf("add live shard's locator route: %w", err)
		}
		return EgressDefaultRouteAdd(table, []net.IP{net.ParseIP(withdrawn), net.ParseIP(live)})
	})
	if err != nil {
		t.Fatalf("EgressDefaultRouteAdd = %v, want success", err)
	}

	entries, closer, err := egressroutemap.OpenPinnedEgressRouteTable(testPinDir)
	if err != nil {
		t.Fatalf("open pinned egress_route_table: %v", err)
	}
	defer func() { _ = closer.Close() }()
	got, ok, err := entries.Lookup(table, egressroutemap.DefaultPrefix)
	if err != nil || !ok {
		t.Fatalf("lookup default entry = (%v, %t, %v), want an entry", got, ok, err)
	}
	if !got.Equal(net.ParseIP(live)) {
		t.Errorf("default entry sid = %s, want %s: the first shard matches only a default route", got, live)
	}
}

// TestRouteEgressAdd_InstallsARemoteSIDMatchedOnlyByADefaultRoute is the
// regression test for #1853: an EVPN route toward a node at a site reached
// over the Internet, whose SID matches only the default route over an uplink,
// is installed.
func TestRouteEgressAdd_InstallsARemoteSIDMatchedOnlyByADefaultRoute(t *testing.T) {
	requireRoot(t)
	testPinDir := setUpTestPinDir(t)

	const table = 44
	remote := net.ParseIP("2001:db8:200:1:e00d::")
	_, ecmpHost, _ := net.ParseCIDR("2001:db8:a::1/128")
	_, singleHost, _ := net.ParseCIDR("2001:db8:a::2/128")
	nsObj, _ := defaultRouteNS(t, "srv6dr1", "srv6dr1m", false)

	err := nsObj.Do(func(_ ns.NetNS) error {
		if err := RouteEgressAddECMP(ecmpHost, []net.IP{remote}, table); err != nil {
			return fmt.Errorf("RouteEgressAddECMP: %w", err)
		}
		if err := RouteEgressAdd(singleHost, remote, table); err != nil {
			return fmt.Errorf("RouteEgressAdd: %w", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	entries, closer, err := egressroutemap.OpenPinnedEgressRouteTable(testPinDir)
	if err != nil {
		t.Fatalf("open pinned egress_route_table: %v", err)
	}
	defer func() { _ = closer.Close() }()
	for _, prefix := range []*net.IPNet{ecmpHost, singleHost} {
		got, ok, err := entries.Lookup(table, prefix)
		if err != nil || !ok {
			t.Fatalf("lookup %s = (%v, %t, %v), want an entry", prefix, got, ok, err)
		}
		if !got.Equal(remote) {
			t.Errorf("%s sid = %s, want %s", prefix, got, remote)
		}
	}
}

// TestEgressRoutes_RejectADefaultRouteThroughANonUplink: neither shard nor
// remote-node installs accept a default route leaving through a link the
// datapath is not attached to.
func TestEgressRoutes_RejectADefaultRouteThroughANonUplink(t *testing.T) {
	requireRoot(t)
	setUpTestPinDir(t)

	const table = 45
	sid := net.ParseIP("2001:db8:200:1:e00d::")
	_, host, _ := net.ParseCIDR("2001:db8:a::1/128")
	nsObj, _ := defaultRouteNS(t, "srv6dr2", "srv6dr2m", true)

	var ecmpErr, singleErr, shardErr error
	err := nsObj.Do(func(_ ns.NetNS) error {
		ecmpErr = RouteEgressAddECMP(host, []net.IP{sid}, table)
		singleErr = RouteEgressAdd(host, sid, table)
		shardErr = EgressDefaultRouteAdd(table, []net.IP{sid})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(ecmpErr, egressroutemap.ErrNoUplinkRoute) {
		t.Errorf("RouteEgressAddECMP through a non-uplink default: err = %v, want ErrNoUplinkRoute", ecmpErr)
	}
	if !errors.Is(singleErr, egressroutemap.ErrNoUplinkRoute) {
		t.Errorf("RouteEgressAdd through a non-uplink default: err = %v, want ErrNoUplinkRoute", singleErr)
	}
	if !errors.Is(shardErr, ErrNoShardResolvable) || !errors.Is(shardErr, egressroutemap.ErrNoUplinkRoute) {
		t.Errorf("EgressDefaultRouteAdd through a non-uplink default: err = %v, want ErrNoShardResolvable "+
			"wrapping ErrNoUplinkRoute", shardErr)
	}
}
