// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package fabric

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

// TestKernelResolvesARemoteSIDThroughADefaultRoute is the Worker half of
// #1853: a node at a site reached over the Internet has a SID only the
// uplink's default route matches, and the Worker still resolves and installs
// it. A default route through a link the datapath is not attached to is still
// refused.
func TestKernelResolvesARemoteSIDThroughADefaultRoute(t *testing.T) {
	requireRoot(t)
	pinDir := fmt.Sprintf("/sys/fs/bpf/galactic-fabric-nexthop-test-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	objs, err := attach.Load(pinDir)
	if err != nil {
		t.Fatalf("load datapath: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	n := newRootNet(t)
	kernel := &Kernel{PinDir: pinDir}
	t.Cleanup(func() { _ = kernel.Close() })

	// No route covers this node's locator; only the default does.
	remote := netip.MustParseAddr("2001:db8:0:9:e000:1::")
	n.do(func() error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: n.uplink, Gw: gwB}); err != nil {
			return fmt.Errorf("add default route over the uplink: %w", err)
		}
		return nil
	})

	var (
		hop      egressroutemap.NextHop
		hopErr   error
		writeErr error
	)
	n.do(func() error {
		hop, hopErr = kernel.NextHop(remote)
		writeErr = kernel.Write(tableA, host2, remote)
		return nil
	})
	if hopErr != nil {
		t.Fatalf("NextHop(%s) through the uplink's default route: %v", remote, hopErr)
	}
	if hop.LinkIndex != n.uplink || !hop.Gateway.Equal(gwB) || hop.DMAC.String() != macB.String() {
		t.Errorf("NextHop(%s) = %+v, want link %d via %s (%s)", remote, hop, n.uplink, gwB, macB)
	}
	if writeErr != nil {
		t.Fatalf("Write(%s) through the uplink's default route: %v", remote, writeErr)
	}
	n.do(func() error {
		row, ok, err := kernel.Lookup(tableA, host2)
		if err != nil {
			return err
		}
		if !ok || !sameSID(row.SID, remote) || row.LinkIndex != n.uplink {
			return fmt.Errorf("table %d %s = %+v (present %t), want %s via link %d", tableA, host2, row, ok, remote, n.uplink)
		}
		return nil
	})

	// Move the default onto a management link the datapath is not attached
	// to.
	const mgmtName = "fabmgmt0"
	mgmtGW := net.ParseIP("2001:db8:fe::2")
	n.do(func() error {
		mgmt := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: mgmtName}}
		if err := netlink.LinkAdd(mgmt); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(mgmt); err != nil {
			return err
		}
		addr, _ := netlink.ParseAddr("2001:db8:fe::1/64")
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(mgmt, addr); err != nil {
			return err
		}
		link, err := netlink.LinkByName(mgmtName)
		if err != nil {
			return err
		}
		if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: link.Attrs().Index, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: mgmtGW, HardwareAddr: macD}); err != nil {
			return err
		}
		return netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: mgmtGW})
	})
	n.do(func() error {
		_, hopErr = kernel.NextHop(remote)
		writeErr = kernel.Write(tableA, host2, remote)
		return nil
	})
	if !errors.Is(hopErr, egressroutemap.ErrNoUplinkRoute) {
		t.Errorf("NextHop through a non-uplink default: err = %v, want ErrNoUplinkRoute", hopErr)
	}
	if !errors.Is(writeErr, egressroutemap.ErrNoUplinkRoute) {
		t.Errorf("Write through a non-uplink default: err = %v, want ErrNoUplinkRoute", writeErr)
	}
}
