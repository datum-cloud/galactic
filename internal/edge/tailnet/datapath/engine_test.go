// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// The engine tests run the attachment's engine against a stock Tailscale
// client, both in process on loopback, with a test control server serving
// the netmaps tailnet-control would: the device's only peer is its shard's
// holder, and the holder's peers are its shard's devices, each with
// AllowedIPs of exactly its /128.

var (
	holder0 = netip.MustParseAddr("2001:db8:7:0:1::")
	holder1 = netip.MustParseAddr("2001:db8:7:0:1:1:0:0")
	other   = netip.MustParsePrefix("2001:db8:7:2::/64")
	unknown = netip.MustParseAddr("2001:db8:7:0:1::9")
)

// deviceNode is the device node's hostname.
const deviceNode = "device"

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, 128) }

// tailnetSpecs pairs device with provider, and device2 with provider2. The
// tailnet's destinations are allowed and other; a device may reach only
// allowed, but the provider is reachable at both, as when another device
// of the tailnet may reach other.
func tailnetSpecs() map[string]nodeSpec {
	return map[string]nodeSpec{
		"provider": {Addrs: []netip.Prefix{host(holder0)},
			AllowedIPs: []netip.Prefix{host(holder0), allowed, other}, Peers: []string{deviceNode}},
		deviceNode: {Addrs: []netip.Prefix{host(deviceA)}, AllowedIPs: []netip.Prefix{host(deviceA)},
			Peers: []string{"provider"}},
		"provider2": {Addrs: []netip.Prefix{host(holder1)},
			AllowedIPs: []netip.Prefix{host(holder1), allowed, other}, Peers: []string{"device2"}},
		"device2": {Addrs: []netip.Prefix{host(deviceB)}, AllowedIPs: []netip.Prefix{host(deviceB)},
			Peers: []string{"provider2"}},
	}
}

// admit lists in e's table every peer of nm, each allowed to reach
// allowed, and starts forwarding, as the provider does for active devices
// of held shards.
func admit(e *Engine, nm Netmap) {
	var ds []Device
	for _, p := range nm.Peers {
		for _, a := range p.Addresses {
			ds = append(ds, Device{Key: p.Key, Address: a.Addr(), Destinations: []netip.Prefix{allowed}})
		}
	}
	e.TUN().Table().Update(ds, true)
	e.TUN().Table().SetForwarding(true)
}

type pair struct {
	c       *control
	engine  *Engine
	packets *fakeDevice
	device  *fakeDevice
}

func startPair(t *testing.T) pair {
	t.Helper()
	c := newControl(t, tailnetSpecs())
	e, pd := c.provider("provider", &fakeClock{}, allowed, other)
	d := c.device(deviceNode)
	admit(e, waitNetmap(t, e, deviceA))
	return pair{c: c, engine: e, packets: pd, device: d.dev}
}

// TestDeviceToVPC: a packet from a device to an allowed destination
// reaches the packet device with its source /128 unchanged; one to a
// destination outside the device's grant is dropped and counted.
func TestDeviceToVPC(t *testing.T) {
	p := startPair(t)
	expect(t, "device to allowed destination", p.device, p.packets, packet(deviceA, workload))

	before := p.engine.TUN().Dropped(directionToVPC, dropNotAllowed)
	never(t, "device to a destination outside its grant", p.device, p.packets,
		packet(deviceA, netip.MustParseAddr("2001:db8:7:2::5")))
	if got := p.engine.TUN().Dropped(directionToVPC, dropNotAllowed); got <= before {
		t.Errorf("destination_not_allowed drops = %d, want more than %d", got, before)
	}
}

// TestVPCToDevice: a packet from the packet device to a device's /128 is
// encrypted to that peer and arrives; one to an unknown /128 is dropped
// and counted.
func TestVPCToDevice(t *testing.T) {
	p := startPair(t)
	expect(t, "packet device to device", p.packets, p.device, packet(workload, deviceA))

	before := p.engine.TUN().Dropped(directionToDevices, dropUnknownDevice)
	never(t, "packet device to an unknown /128", p.packets, p.device, packet(workload, unknown))
	if got := p.engine.TUN().Dropped(directionToDevices, dropUnknownDevice); got != before+1 {
		t.Errorf("unknown_device drops = %d, want %d", got, before+1)
	}
}

// TestSpoofedSource: a packet from a device peer with another source is
// dropped by the engine's AllowedIPs check, before the TUN sees it.
func TestSpoofedSource(t *testing.T) {
	p := startPair(t)
	expect(t, "honest packet", p.device, p.packets, packet(deviceA, workload))
	for _, src := range []netip.Addr{unknown, deviceB, holder0} {
		before := p.engine.TUN().DroppedTotal(directionToVPC)
		never(t, "spoofed source "+src.String(), p.device, p.packets, packet(src, workload))
		if got := p.engine.TUN().DroppedTotal(directionToVPC); got != before {
			t.Errorf("source %v reached the TUN: drops %d, want %d", src, got, before)
		}
	}
}

// TestDeviceLeavesNetmap: once the netmap no longer lists the device, both
// directions drop.
func TestDeviceLeavesNetmap(t *testing.T) {
	p := startPair(t)
	expect(t, "before removal", p.device, p.packets, packet(deviceA, workload))

	p.c.update(deviceNode, func(s *nodeSpec) { s.Hidden = true })
	deadline := time.Now().Add(timeout)
	for {
		nm, err := p.engine.Netmap(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(nm.Peers) == 0 {
			admit(p.engine, nm)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the device stayed in the netmap")
		}
		time.Sleep(50 * time.Millisecond)
	}
	never(t, "device to VPC after removal", p.device, p.packets, packet(deviceA, workload))
	never(t, "VPC to device after removal", p.packets, p.device, packet(workload, deviceA))
}

// TestNotForwardingStopsBothDirections: once the instance lease is lost,
// the engine forwards nothing.
func TestNotForwardingStopsBothDirections(t *testing.T) {
	p := startPair(t)
	expect(t, "while forwarding", p.packets, p.device, packet(workload, deviceA))
	p.engine.TUN().Table().SetForwarding(false)
	never(t, "device to VPC without the lease", p.device, p.packets, packet(deviceA, workload))
	never(t, "VPC to device without the lease", p.packets, p.device, packet(workload, deviceA))
}

// TestAttachmentsShareNothing: two attachments on one instance are two
// nodes, with their own keys and only their own peers.
func TestAttachmentsShareNothing(t *testing.T) {
	c := newControl(t, tailnetSpecs())
	clk := &fakeClock{}
	e1, pd1 := c.provider("provider", clk, allowed, other)
	e2, pd2 := c.provider("provider2", clk, allowed, other)
	d1 := c.device(deviceNode)
	d2 := c.device("device2")
	nm1, nm2 := waitNetmap(t, e1, deviceA), waitNetmap(t, e2, deviceB)
	admit(e1, nm1)
	admit(e2, nm2)

	ctx := context.Background()
	k1, err := e1.NodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := e2.NodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if k1 == k2 {
		t.Fatal("the attachments share a node key")
	}
	for _, p1 := range nm1.Peers {
		for _, p2 := range nm2.Peers {
			if p1.Key == p2.Key {
				t.Fatalf("the attachments share peer %v", p1.Key)
			}
		}
		if p1.Key == k2 {
			t.Fatal("attachment 1 peers with attachment 2")
		}
	}
	if e1.TUN().Table() == e2.TUN().Table() {
		t.Fatal("the attachments share a table")
	}

	expect(t, "device2 through its own attachment", d2.dev, pd2, packet(deviceB, workload))
	never(t, "device2 through the other attachment", d2.dev, pd1, packet(deviceB, workload))
	expect(t, "VPC to device through its own attachment", pd1, d1.dev, packet(workload, deviceA))
	before := e1.TUN().Dropped(directionToDevices, dropUnknownDevice)
	never(t, "VPC to device2 through the other attachment", pd1, d2.dev, packet(workload, deviceB))
	if got := e1.TUN().Dropped(directionToDevices, dropUnknownDevice); got != before+1 {
		t.Errorf("attachment 1 forwarded to device2: unknown_device drops %d, want %d", got, before+1)
	}
}
