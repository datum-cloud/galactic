// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"
)

// Synthetic documentation addresses: a device in shard 0, another in shard
// 1, a workload the first may reach and one it may not.
var (
	deviceA  = netip.MustParseAddr("2001:db8:7:0:1::1")
	deviceB  = netip.MustParseAddr("2001:db8:7:0:1:1:0:1")
	allowed  = netip.MustParsePrefix("2001:db8:7:1::/64")
	workload = netip.MustParseAddr("2001:db8:7:1::5")
	outside  = netip.MustParseAddr("2001:db8:7:2::5")
)

// fakeClock is a monotonic clock tests advance by hand.
type fakeClock struct {
	mu  sync.Mutex
	now time.Duration
}

func (c *fakeClock) read() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += d
}

// fakeDevice is a packet device: the test queues packets for Read on in
// and finds the packets written on out.
type fakeDevice struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{in: make(chan []byte, 64), out: make(chan []byte, 64), closed: make(chan struct{})}
}

func (d *fakeDevice) Read(b []byte) (int, error) {
	select {
	case p := <-d.in:
		return copy(b, p), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *fakeDevice) Write(b []byte) (int, error) {
	d.out <- append([]byte(nil), b...)
	return len(b), nil
}

func (d *fakeDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// packet returns a minimal IPv6 packet from src to dst with an empty UDP
// payload.
func packet(src, dst netip.Addr) []byte {
	p := make([]byte, 48)
	p[0] = 6 << 4
	p[5] = 8
	p[6] = 17
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	return p
}

func newTestTUN(t *testing.T) (*TUN, *fakeDevice, *fakeClock) {
	t.Helper()
	clk := &fakeClock{}
	table := NewTable(clk.read, time.Minute)
	dev := newFakeDevice()
	tn := NewTUN(dev, "test", 0, table)
	t.Cleanup(func() { _ = tn.Close() })
	tn.readOut = reader(tn)
	table.SetForwarding(true)
	table.Update([]Device{
		{Key: key.NewNode().Public(), Address: deviceA, Destinations: []netip.Prefix{allowed}},
		{Key: key.NewNode().Public(), Address: deviceB, Destinations: []netip.Prefix{allowed}},
	}, true)
	return tn, dev, clk
}

// write passes pkt from the engine to the packet device and reports
// whether it was written.
func write(t *testing.T, tn *TUN, dev *fakeDevice, pkt []byte) bool {
	t.Helper()
	buf := append(make([]byte, 16), pkt...)
	if n, err := tn.Write([][]byte{buf}, 16); err != nil || n != 1 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	select {
	case got := <-dev.out:
		if string(got) != string(pkt) {
			t.Fatalf("packet device got %x, want %x", got, pkt)
		}
		return true
	default:
		return false
	}
}

// reader reads tn in the background, as the engine does, and hands each
// packet on.
func reader(tn *TUN) <-chan []byte {
	out := make(chan []byte, 64)
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		for {
			n, err := tn.Read(bufs, sizes, 16)
			if err != nil || n != 1 {
				return
			}
			out <- append([]byte(nil), bufs[0][16:16+sizes[0]]...)
		}
	}()
	return out
}

// read queues each of pkts on the packet device in turn and reports which
// the engine read.
func read(t *testing.T, tn *TUN, dev *fakeDevice, pkts ...[]byte) []bool {
	t.Helper()
	got := make([]bool, len(pkts))
	for i, p := range pkts {
		dev.in <- p
		select {
		case r := <-tn.readOut:
			if string(r) != string(p) {
				t.Fatalf("engine read %x, want %x", r, p)
			}
			got[i] = true
		case <-time.After(200 * time.Millisecond):
		}
	}
	return got
}

func TestToVPC(t *testing.T) {
	tn, dev, _ := newTestTUN(t)
	if !write(t, tn, dev, packet(deviceA, workload)) {
		t.Error("a packet to an allowed destination was dropped")
	}
	if write(t, tn, dev, packet(deviceA, outside)) {
		t.Error("a packet to a destination outside the grant was forwarded")
	}
	if got := tn.Dropped(directionToVPC, dropNotAllowed); got != 1 {
		t.Errorf("destination_not_allowed drops = %d, want 1", got)
	}
	// A source the table does not list is dropped. The engine's AllowedIPs
	// check drops a spoofed source first; this is the second line.
	if write(t, tn, dev, packet(netip.MustParseAddr("2001:db8:7:0:1::9"), workload)) {
		t.Error("a packet from an unknown source was forwarded")
	}
	if got := tn.Dropped(directionToVPC, dropUnknownDevice); got != 1 {
		t.Errorf("unknown_device drops = %d, want 1", got)
	}
	if write(t, tn, dev, []byte{0x45, 0, 0, 20}) {
		t.Error("an IPv4 packet was forwarded")
	}
}

func TestToDevices(t *testing.T) {
	tn, dev, _ := newTestTUN(t)
	unknown := packet(workload, netip.MustParseAddr("2001:db8:7:0:1::9"))
	toA := packet(workload, deviceA)
	got := read(t, tn, dev, toA, unknown)
	if !got[0] {
		t.Error("a packet to a device's /128 was dropped")
	}
	if got[1] {
		t.Error("a packet to an unknown /128 reached the engine")
	}
	if n := tn.Dropped(directionToDevices, dropUnknownDevice); n != 1 {
		t.Errorf("unknown_device drops = %d, want 1", n)
	}
}

// TestDeviceLeftNetmap drops both directions once the netmap no longer
// lists a device.
func TestDeviceLeftNetmap(t *testing.T) {
	tn, dev, _ := newTestTUN(t)
	tn.Table().Update([]Device{{Address: deviceB, Destinations: []netip.Prefix{allowed}}}, true)
	if write(t, tn, dev, packet(deviceA, workload)) {
		t.Error("a removed device's packet was forwarded")
	}
	if read(t, tn, dev, packet(workload, deviceA))[0] {
		t.Error("a packet to a removed device reached the engine")
	}
	if !write(t, tn, dev, packet(deviceB, workload)) {
		t.Error("the remaining device's packet was dropped")
	}
}

// TestDeviceLease drops a device whose lease is not renewed before its
// deadline, and keeps one whose lease is.
func TestDeviceLease(t *testing.T) {
	tn, dev, clk := newTestTUN(t)
	clk.advance(59 * time.Second)
	if !write(t, tn, dev, packet(deviceA, workload)) {
		t.Fatal("dropped before the deadline")
	}
	tn.Table().Renew()
	clk.advance(59 * time.Second)
	if !write(t, tn, dev, packet(deviceA, workload)) {
		t.Fatal("a renewal did not keep the device")
	}
	clk.advance(time.Second)
	if write(t, tn, dev, packet(deviceA, workload)) {
		t.Error("forwarded after the lease lapsed")
	}
	if read(t, tn, dev, packet(workload, deviceA))[0] {
		t.Error("a packet to a lapsed device reached the engine")
	}
	if n := tn.Dropped(directionToVPC, dropLeaseExpired); n != 1 {
		t.Errorf("device_lease_expired drops = %d, want 1", n)
	}
	// A device whose node key changed is a new device, with a full lease.
	tn.Table().Update([]Device{{Key: key.NodePublic{}, Address: deviceA, Destinations: []netip.Prefix{allowed}}}, false)
	if !write(t, tn, dev, packet(deviceA, workload)) {
		t.Error("a device whose key changed did not get a fresh lease")
	}
}

// TestUpdateWithoutRenewKeepsDeadline checks an API-driven update does not
// renew a known device.
func TestUpdateWithoutRenewKeepsDeadline(t *testing.T) {
	clk := &fakeClock{}
	table := NewTable(clk.read, time.Minute)
	table.SetForwarding(true)
	k := key.NewNode().Public()
	d := Device{Key: k, Address: deviceA, Destinations: []netip.Prefix{allowed}}
	table.Update([]Device{d}, true)
	clk.advance(50 * time.Second)
	table.Update([]Device{d}, false)
	clk.advance(10 * time.Second)
	if reason := table.checkToVPC(packet(deviceA, workload)); reason != dropLeaseExpired {
		t.Errorf("reason = %q, want %q", reason, dropLeaseExpired)
	}
}

// TestForwardUntil stops forwarding at the instance lease's deadline, with
// no further call.
func TestForwardUntil(t *testing.T) {
	tn, dev, clk := newTestTUN(t)
	tn.Table().ForwardUntil(clk.read() + 10*time.Second)
	if !write(t, tn, dev, packet(deviceA, workload)) {
		t.Fatal("dropped before the lease deadline")
	}
	clk.advance(10 * time.Second)
	if write(t, tn, dev, packet(deviceA, workload)) {
		t.Error("forwarded at the lease deadline")
	}
}

// TestNotForwarding drops everything while the instance holds no lease.
func TestNotForwarding(t *testing.T) {
	tn, dev, _ := newTestTUN(t)
	tn.Table().SetForwarding(false)
	if write(t, tn, dev, packet(deviceA, workload)) {
		t.Error("forwarded to the VPC without the instance lease")
	}
	if read(t, tn, dev, packet(workload, deviceA))[0] {
		t.Error("forwarded to a device without the instance lease")
	}
	if n := tn.Dropped(directionToVPC, dropNotForwarding); n != 1 {
		t.Errorf("not_forwarding drops = %d, want 1", n)
	}
}
