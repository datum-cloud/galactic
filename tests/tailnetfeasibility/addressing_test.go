// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnetfeasibility

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/tsaddr"
)

// addressing is one gVPC address plan: a device /128, the provider's /128, a
// workload destination, and the gVPC prefix the provider routes. The
// addresses are documentation and synthetic ULA values.
type addressing struct {
	name     string
	device   netip.Addr
	provider netip.Addr
	workload netip.Addr
	gvpc     netip.Prefix
}

var plans = []addressing{
	{
		name:     "GlobalGVPC",
		device:   netip.MustParseAddr("2001:db8:120:fe:1::42"),
		provider: netip.MustParseAddr("2001:db8:120:fe::1"),
		workload: netip.MustParseAddr("2001:db8:120:1::5"),
		gvpc:     netip.MustParsePrefix("2001:db8:120::/48"),
	},
	{
		name:     "ULAOutsideTailscale",
		device:   netip.MustParseAddr("fdb8:6c2a:1d4e:fe:1::42"),
		provider: netip.MustParseAddr("fdb8:6c2a:1d4e:fe::1"),
		workload: netip.MustParseAddr("fdb8:6c2a:1d4e:1::5"),
		gvpc:     netip.MustParsePrefix("fdb8:6c2a:1d4e::/48"),
	},
}

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, 128) }

// specs returns the netmap specs for a device and a provider. The device's
// only peer is the provider, whose AllowedIPs are its /128 and the gVPC
// prefix. The provider's filter admits its own /128 and drops everything
// else after capture, so a packet to the workload is observed but never
// forwarded off the test host.
func (a addressing) specs() map[string]nodeSpec {
	return map[string]nodeSpec{
		"device": {
			Addrs:      []netip.Prefix{host(a.device)},
			AllowedIPs: []netip.Prefix{host(a.device)},
		},
		"provider": {
			Addrs:      []netip.Prefix{host(a.provider)},
			AllowedIPs: []netip.Prefix{host(a.provider), a.gvpc},
			Accept:     []netip.Prefix{host(a.provider)},
		},
	}
}

func TestPlansAreOutsideTailscaleRanges(t *testing.T) {
	for _, a := range plans {
		for _, ip := range []netip.Addr{a.device, a.provider, a.workload} {
			if tsaddr.IsTailscaleIP(ip) {
				t.Errorf("%s: %v is in a Tailscale range", a.name, ip)
			}
		}
	}
}

// TestDeviceAppliesAddressAndReachesGVPC gives a device a gVPC /128 and no
// IPv4 address. The client applies it, and a packet to a destination in the
// provider's AllowedIPs reaches the provider's engine with the device's /128
// as its source.
func TestDeviceAppliesAddressAndReachesGVPC(t *testing.T) {
	for _, a := range plans {
		t.Run(a.name, func(t *testing.T) {
			c := newControl(t, a.specs())
			prov := c.node("provider", false)
			dev := c.node("device", true)

			v4, v6 := dev.TailscaleIPs()
			if v4.IsValid() || v6 != a.device {
				t.Fatalf("device addresses: got IPv4 %v and IPv6 %v, want no IPv4 and %v", v4, v6, a.device)
			}
			waitPeers(t, dev, a.provider)
			waitPeers(t, prov, a.device)

			pc := startCapture(t, prov)
			send(dev, netip.AddrPortFrom(a.workload, 7000))
			pc.waitFor(t, "provider", a.device, a.workload)
		})
	}
}

// TestProviderReplyReachesDevice runs TCP between the device and the
// provider's /128, so the provider's reply to the device's /128 must arrive.
// The provider sees the device's /128 as the source.
func TestProviderReplyReachesDevice(t *testing.T) {
	for _, a := range plans {
		t.Run(a.name, func(t *testing.T) {
			c := newControl(t, a.specs())
			prov := c.node("provider", false)
			dev := c.node("device", true)
			waitPeers(t, dev, a.provider)
			waitPeers(t, prov, a.device)

			ln, err := prov.Listen("tcp", netip.AddrPortFrom(a.provider, 7000).String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			source := make(chan net.Addr, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				source <- conn.RemoteAddr()
				_, _ = io.Copy(conn, conn)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			conn, err := dev.Dial(ctx, "tcp", netip.AddrPortFrom(a.provider, 7000).String())
			if err != nil {
				t.Fatalf("dial provider: %v", err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 4)
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatalf("read reply: %v", err)
			}
			if string(reply) != "ping" {
				t.Fatalf("reply: got %q, want %q", reply, "ping")
			}
			got, err := netip.ParseAddrPort((<-source).String())
			if err != nil {
				t.Fatal(err)
			}
			if got.Addr() != a.device {
				t.Fatalf("provider saw source %v, want %v", got.Addr(), a.device)
			}
		})
	}
}

// TestProviderDropsForeignSource has two devices peer with the provider. The
// provider knows the other device by a /128 that device doesn't send from:
// the other device's own netmap gives it a different address. Its packets
// therefore carry a source outside its AllowedIPs. The provider's engine
// receives the honest device's packet. It completes a handshake with the
// other device but drops that device's packet before the capture point,
// though the other device sent it.
func TestProviderDropsForeignSource(t *testing.T) {
	a := plans[0]
	liar := netip.MustParseAddr("2001:db8:120:fe:1::43")
	claimed := netip.MustParseAddr("2001:db8:120:fe:1::99")
	specs := a.specs()
	specs["liar"] = nodeSpec{
		Addrs:      []netip.Prefix{host(claimed)},
		AllowedIPs: []netip.Prefix{host(claimed)},
		Own:        []netip.Prefix{host(liar)},
	}

	c := newControl(t, specs)
	prov := c.node("provider", false)
	dev := c.node("device", true)
	lr := c.node("liar", true)
	waitPeers(t, prov, a.device, claimed)
	waitPeers(t, dev, a.provider)
	waitPeers(t, lr, a.provider)

	pc := startCapture(t, prov)
	lc := startCapture(t, lr)
	dst := netip.AddrPortFrom(a.provider, 7000)

	send(dev, dst)
	pc.waitFor(t, "provider", a.device, a.provider)

	// The first send may only complete the WireGuard handshake. Once the
	// provider reports it, a second send is sure to arrive at the provider's
	// engine, so a missing packet means the engine dropped it.
	send(lr, dst)
	lc.waitFor(t, "liar", liar, a.provider)
	waitHandshake(t, prov, claimed)
	send(lr, dst)
	time.Sleep(settle)
	if pc.has(liar, a.provider) {
		t.Fatalf("provider received a packet from %v, outside the sender's AllowedIPs", liar)
	}
}

// TestGVPCRoutesNeedRouteAll pins the client special case the design depends
// on. Without RouteAll, which Linux and macOS tailscaled leave off unless
// `tailscale up --accept-routes` sets it, the client still reaches the
// provider's own /128 but installs no route to the rest of the provider's
// AllowedIPs. If this test fails after a tailscale.com upgrade, revisit the
// --accept-routes requirement in docs/edge/tailnet-client.md.
func TestGVPCRoutesNeedRouteAll(t *testing.T) {
	a := plans[0]
	c := newControl(t, a.specs())
	prov := c.node("provider", false)
	dev := c.node("device", false)
	waitPeers(t, dev, a.provider)
	waitPeers(t, prov, a.device)

	pc := startCapture(t, prov)
	send(dev, netip.AddrPortFrom(a.provider, 7000))
	pc.waitFor(t, "provider", a.device, a.provider)

	send(dev, netip.AddrPortFrom(a.workload, 7000))
	time.Sleep(settle)
	if pc.has(a.device, a.workload) {
		t.Fatalf("packet to %v reached the provider without RouteAll; "+
			"the --accept-routes requirement may no longer hold", a.workload)
	}
}
