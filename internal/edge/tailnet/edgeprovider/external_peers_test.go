// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

// Synthetic addresses: tailnet peers in Tailscale's IPv6 range, a /128
// subnet route outside it that a peer advertises, and the gVPC prefix the
// engine advertises with a workload in it.
var (
	extPeerA    = netip.MustParseAddr("fd7a:115c:a1e0::a")
	extPeerB    = netip.MustParseAddr("fd7a:115c:a1e0::b")
	extPeerC    = netip.MustParseAddr("fd7a:115c:a1e0::c")
	extSubnet   = netip.MustParseAddr("2001:db8:99::1")
	extGVPC     = netip.MustParsePrefix("2001:db8:120:10::/64")
	extGVPC2    = netip.MustParsePrefix("2001:db8:120:20::/64")
	extWorkload = netip.MustParseAddr("2001:db8:120:10::20")
)

// queueDevice is a packet device: Read returns the queued packets in turn,
// then io.EOF; Write records what reaches the gVPC.
type queueDevice struct {
	mu      sync.Mutex
	in, out [][]byte
}

func (d *queueDevice) Read(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.in) == 0 {
		return 0, io.EOF
	}
	n := copy(b, d.in[0])
	d.in = d.in[1:]
	return n, nil
}

func (d *queueDevice) Write(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.out = append(d.out, append([]byte(nil), b...))
	return len(b), nil
}

func (d *queueDevice) Close() error { return nil }

// ipv6 returns a minimal IPv6 UDP packet from src to dst.
func ipv6(src, dst netip.Addr) []byte {
	p := make([]byte, 48)
	p[0], p[5], p[6], p[7] = 6<<4, 8, 17, 64
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	return p
}

// extTUN is a TUN over a queueDevice, forwarding until a minute on clk.
type extTUN struct {
	tun *datapath.TUN
	dev *queueDevice
	now time.Duration
}

func newExtTUN(t *testing.T) *extTUN {
	t.Helper()
	x := &extTUN{dev: &queueDevice{}}
	x.tun = datapath.NewTUN(x.dev, "test", 0, datapath.NewTable(func() time.Duration { return x.now }, 0))
	x.tun.Table().ForwardUntil(time.Minute)
	t.Cleanup(func() { _ = x.tun.Close() })
	return x
}

// toGVPC reports whether the engine's packet from src to dst reaches the
// packet device unchanged.
func (x *extTUN) toGVPC(t *testing.T, src, dst netip.Addr) bool {
	t.Helper()
	pkt := ipv6(src, dst)
	x.dev.out = nil
	if _, err := x.tun.Write([][]byte{pkt}, 0); err != nil {
		t.Fatal(err)
	}
	return len(x.dev.out) == 1 && string(x.dev.out[0]) == string(pkt)
}

// toTailnet reports whether the packet device's packet from src to dst
// reaches the engine unchanged.
func (x *extTUN) toTailnet(src, dst netip.Addr) bool {
	pkt := ipv6(src, dst)
	x.dev.in = [][]byte{pkt}
	buf, sizes := [][]byte{make([]byte, 2048)}, []int{0}
	n, err := x.tun.Read(buf, sizes, 0)
	return err == nil && n == 1 && string(buf[0][:sizes[0]]) == string(pkt)
}

func netmapPeer(addrs ...string) datapath.Peer {
	p := datapath.Peer{Key: key.NewNode().Public()}
	for _, a := range addrs {
		p.Addresses = append(p.Addresses, netip.MustParsePrefix(a))
	}
	return p
}

// TestExternalPeersFromNetmap feeds packets through the TUN as the
// provider sets it from a fake netmap and clock.
func TestExternalPeersFromNetmap(t *testing.T) {
	routes := []netip.Prefix{extGVPC, extGVPC2}
	nm := datapath.Netmap{
		PrimaryRoutes: routes,
		Peers: []datapath.Peer{
			netmapPeer("100.64.0.10/32", extPeerA.String()+"/128"),
			netmapPeer(extPeerB.String()+"/128", extSubnet.String()+"/128"),
		},
	}
	x := newExtTUN(t)
	table := x.tun.Table()
	table.SetExternal(externalPeers(nm, routes, true, table))

	if !x.toGVPC(t, extPeerA, extWorkload) || !x.toTailnet(extWorkload, extPeerA) {
		t.Fatal("a peer and an advertised address do not reach each other unchanged")
	}
	if x.toGVPC(t, extSubnet, extWorkload) {
		t.Error("a /128 subnet route a peer advertises forwarded as a peer")
	}

	// The engine is primary for one of the two prefixes only.
	partial := nm
	partial.PrimaryRoutes = routes[:1]
	table.SetExternal(externalPeers(partial, routes, true, table))
	if x.toGVPC(t, extPeerA, extWorkload) {
		t.Error("forwarded into the gVPC while primary for only some advertised prefixes")
	}
	if !x.toTailnet(extWorkload, extPeerA) {
		t.Error("a reply to the tailnet was dropped while not primary")
	}

	// Peer A leaves the netmap; its next packet is dropped.
	left := nm
	left.Peers = nm.Peers[1:]
	table.SetExternal(externalPeers(left, routes, true, table))
	if x.toGVPC(t, extPeerA, extWorkload) || x.toTailnet(extWorkload, extPeerA) {
		t.Error("a peer that left the netmap still forwards")
	}
	if !x.toGVPC(t, extPeerB, extWorkload) {
		t.Error("the peer still in the netmap stopped forwarding")
	}

	// While the map stream is down, a peer new to the netmap is not
	// admitted, and the peers already admitted keep forwarding.
	stale := left
	stale.Peers = append(stale.Peers, netmapPeer(extPeerC.String()+"/128"))
	table.SetExternal(externalPeers(stale, routes, false, table))
	if x.toGVPC(t, extPeerC, extWorkload) {
		t.Error("a peer from a netmap read while the stream is down was admitted")
	}
	if !x.toGVPC(t, extPeerB, extWorkload) {
		t.Error("an admitted peer stopped forwarding while the stream is down")
	}

	// Once the lease deadline passes, nothing forwards.
	x.now = time.Minute
	if x.toGVPC(t, extPeerB, extWorkload) || x.toTailnet(extWorkload, extPeerB) {
		t.Error("forwarded after the lease deadline")
	}
	if n := x.tun.Dropped("to_vpc", "not_forwarding") + x.tun.Dropped("to_devices", "not_forwarding"); n != 2 {
		t.Errorf("not_forwarding drops = %d, want 2", n)
	}
}

// aclEngine is a fake engine that counts ACL denials.
type aclEngine struct {
	fakeEngine
	denied uint64
}

func (e *aclEngine) ACLDenied() uint64 { return e.denied }

// TestReconcilePeersCountsACLDenials: each pass adds the engine's new ACL
// denials to the TUN's acl_denied, once each, and sets the table from the
// netmap.
func TestReconcilePeersCountsACLDenials(t *testing.T) {
	x := newExtTUN(t)
	e := &aclEngine{}
	e.set(datapath.Netmap{PrimaryRoutes: []netip.Prefix{extGVPC},
		Peers: []datapath.Peer{netmapPeer(extPeerA.String() + "/128")}}, true)
	p := &Provider{}
	a := &attachment{engine: e, tun: x.tun, routes: []netip.Prefix{extGVPC}}
	ctx := context.Background()
	for _, n := range []uint64{2, 2, 5} {
		e.denied = n
		if err := p.reconcilePeers(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if got := x.tun.Dropped("to_vpc", "acl_denied"); got != 5 {
		t.Errorf("acl_denied drops = %d, want 5", got)
	}
	if !x.toGVPC(t, extPeerA, extWorkload) {
		t.Error("the netmap's peer does not forward after reconcilePeers")
	}
}
