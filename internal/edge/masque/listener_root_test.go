// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_NET_ADMIN) to create a VRF in a network namespace; re-run via sudo")
	}
}

// boundDevice returns the device a socket is bound to.
func boundDevice(t *testing.T, c syscall.Conn) string {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var dev string
	var serr error
	if err := raw.Control(func(fd uintptr) {
		dev, serr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Fatal(serr)
	}
	return dev
}

// TestListenVRF binds the listener's sockets in a VRF, as a provider pod
// does on its listener attachment, and checks both are bound to the VRF on
// the attachment address.
func TestListenVRF(t *testing.T) {
	requireRoot(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Set(orig); _ = orig.Close() }()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()

	const vrfName = "gvtest"
	addr := netip.MustParseAddr("2001:db8:e1::101")
	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: vrfName}, Table: 100}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "getest"}}
	for _, l := range []netlink.Link{vrf, link} {
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.LinkSetMasterByIndex(link, vrf.Index); err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: netlink.NewIPNet(net.IP(addr.AsSlice())),
		Flags: unix.IFA_F_NODAD}); err != nil {
		t.Fatal(err)
	}

	pc, ln, err := ListenVRF(context.Background(), vrfName, addr, 8443, 8443)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close(); _ = ln.Close() }()
	for what, c := range map[string]syscall.Conn{"UDP": pc.(*net.UDPConn), "TCP": ln.(*net.TCPListener)} {
		if dev := boundDevice(t, c); dev != vrfName {
			t.Errorf("%s socket bound to %q, want %q", what, dev, vrfName)
		}
	}
	if got := pc.LocalAddr().(*net.UDPAddr).AddrPort(); got != netip.AddrPortFrom(addr, 8443) {
		t.Errorf("UDP socket on %s", got)
	}
	if got := ln.Addr().(*net.TCPAddr).AddrPort(); got != netip.AddrPortFrom(addr, 8443) {
		t.Errorf("TCP listener on %s", got)
	}

	// A TCP connection from inside the VRF reaches the listener, as the
	// router's health probe does through the host link.
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, vrfName)
		}); err != nil {
			return err
		}
		return serr
	}}
	accepted := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	c, err := d.DialContext(t.Context(), "tcp6", netip.AddrPortFrom(addr, 8443).String())
	if err != nil {
		t.Fatalf("dial the listener in its VRF: %v", err)
	}
	_ = c.Close()
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}

	// Without the VRF the address is unreachable: nothing listens on it in
	// the default table.
	var plain net.Dialer
	if c, err := plain.DialContext(t.Context(), "tcp6", netip.AddrPortFrom(addr, 8443).String()); err == nil {
		_ = c.Close()
		t.Fatal("the listener answered outside its VRF")
	}
}
