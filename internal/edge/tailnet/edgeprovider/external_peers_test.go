// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
)

// Synthetic addresses: tailnet peers in Tailscale's IPv6 range, /128
// subnet routes a peer serves outside and inside that range, and the gVPC
// prefix the engine advertises with a workload in it.
var (
	extPeerA    = netip.MustParseAddr("fd7a:115c:a1e0::a")
	extPeerB    = netip.MustParseAddr("fd7a:115c:a1e0::b")
	extPeerC    = netip.MustParseAddr("fd7a:115c:a1e0::c")
	extSubnet   = netip.MustParseAddr("2001:db8:99::1")
	extInRange  = netip.MustParseAddr("fd7a:115c:a1e0::77")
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

// netmapPeer is a netmap peer the tailnet assigned the addresses, which
// its AllowedIPs list as single-address prefixes, with routes added to
// AllowedIPs too.
func netmapPeer(assigned []netip.Addr, routes ...netip.Prefix) datapath.Peer {
	p := datapath.Peer{Key: key.NewNode().Public(), TailnetAddresses: assigned}
	for _, a := range assigned {
		p.Addresses = append(p.Addresses, netip.PrefixFrom(a, a.BitLen()))
	}
	p.Addresses = append(p.Addresses, routes...)
	return p
}

// TestExternalPeersFromNetmap feeds packets through the TUN as the
// provider sets it from a fake netmap and clock.
func TestExternalPeersFromNetmap(t *testing.T) {
	routes := []netip.Prefix{extGVPC, extGVPC2}
	nm := datapath.Netmap{
		PrimaryRoutes: routes,
		Peers: []datapath.Peer{
			netmapPeer([]netip.Addr{netip.MustParseAddr("100.64.0.10"), extPeerA}),
			netmapPeer([]netip.Addr{extPeerB}, netip.PrefixFrom(extSubnet, 128),
				netip.PrefixFrom(extInRange, 128)),
		},
	}
	x := newExtTUN(t)
	table := x.tun.Table()
	table.SetExternal(externalPeers(nm, routes, true, table))

	if !x.toGVPC(t, extPeerA, extWorkload) || !x.toTailnet(extWorkload, extPeerA) {
		t.Fatal("a peer and an advertised address do not reach each other unchanged")
	}
	for _, a := range []netip.Addr{extSubnet, extInRange} {
		if x.toGVPC(t, a, extWorkload) {
			t.Errorf("%v, a /128 route a peer serves, forwarded as a peer", a)
		}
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
	stale.Peers = append(stale.Peers, netmapPeer([]netip.Addr{extPeerC}))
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
		Peers: []datapath.Peer{netmapPeer([]netip.Addr{extPeerA})}}, true)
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

// TestExternalPeersFromStatus: from the engine's status to the table, a
// peer is the address the tailnet assigned it, not a /128 in its
// AllowedIPs, even one inside Tailscale's range.
func TestExternalPeersFromStatus(t *testing.T) {
	allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(extPeerA, 128),
		netip.MustParsePrefix("100.64.0.10/32"), netip.PrefixFrom(extInRange, 128)})
	routes := []netip.Prefix{extGVPC}
	primary := views.SliceOf(routes)
	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{ID: "self", PrimaryRoutes: &primary},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): {
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10"), extPeerA},
			AllowedIPs:   &allowed,
		}},
	}
	nm := datapath.NetmapFromStatus(st)
	x := newExtTUN(t)
	table := x.tun.Table()
	table.SetExternal(externalPeers(nm, routes, true, table))
	if !x.toGVPC(t, extPeerA, extWorkload) {
		t.Error("the peer's assigned address does not forward")
	}
	if x.toGVPC(t, extInRange, extWorkload) || table.HasPeer(extInRange) {
		t.Error("an in-range /128 route in the peer's AllowedIPs forwarded as a peer")
	}
}

// flakyEngine is a fake engine whose netmap reads fail while err is set.
type flakyEngine struct {
	fakeEngine
	err error
}

func (e *flakyEngine) Netmap(ctx context.Context) (datapath.Netmap, error) {
	if e.err != nil {
		return datapath.Netmap{}, e.err
	}
	return e.fakeEngine.Netmap(ctx)
}

// TestPrefixWithdrawalSurvivesNetmapError: a prefix removed from the
// advertised routes stops forwarding on the next pass even when that
// pass cannot read the netmap, and a prefix added waits for the netmap.
func TestPrefixWithdrawalSurvivesNetmapError(t *testing.T) {
	x := newExtTUN(t)
	both := []netip.Prefix{extGVPC, extGVPC2}
	e := &flakyEngine{}
	e.set(datapath.Netmap{PrimaryRoutes: both, Peers: []datapath.Peer{netmapPeer([]netip.Addr{extPeerA})}}, true)
	p := &Provider{}
	a := &attachment{engine: e, tun: x.tun, routes: both}
	ctx := context.Background()
	if err := p.reconcilePeers(ctx, a); err != nil {
		t.Fatal(err)
	}
	withdrawn := netip.MustParseAddr("2001:db8:120:20::20")
	if !x.toTailnet(withdrawn, extPeerA) || !x.toGVPC(t, extPeerA, withdrawn) {
		t.Fatal("the second prefix does not forward while advertised")
	}

	// The spec drops the second prefix, and the netmap read fails.
	e.err = errors.New("local API unavailable")
	a.routes = []netip.Prefix{extGVPC}
	if err := p.reconcilePeers(ctx, a); err == nil {
		t.Fatal("reconcilePeers hid the netmap error")
	}
	if x.toTailnet(withdrawn, extPeerA) {
		t.Error("a gVPC source in the withdrawn prefix reached the tailnet")
	}
	if x.toGVPC(t, extPeerA, withdrawn) {
		t.Error("a packet to the withdrawn prefix reached the gVPC")
	}
	if !x.toGVPC(t, extPeerA, extWorkload) || !x.toTailnet(extWorkload, extPeerA) {
		t.Error("the prefix still advertised stopped forwarding")
	}

	// Adding the prefix back waits for a netmap read.
	a.routes = both
	if err := p.reconcilePeers(ctx, a); err == nil {
		t.Fatal("reconcilePeers hid the netmap error")
	}
	if x.toTailnet(withdrawn, extPeerA) {
		t.Error("a prefix added back forwarded before a netmap was read")
	}
	e.err = nil
	if err := p.reconcilePeers(ctx, a); err != nil {
		t.Fatal(err)
	}
	if !x.toTailnet(withdrawn, extPeerA) {
		t.Error("the prefix added back does not forward after the netmap recovered")
	}

	// With the map stream down, a peer new to the netmap is not admitted,
	// and the peer already admitted keeps forwarding.
	e.set(datapath.Netmap{PrimaryRoutes: both, Peers: []datapath.Peer{netmapPeer([]netip.Addr{extPeerA}),
		netmapPeer([]netip.Addr{extPeerC})}}, false)
	if err := p.reconcilePeers(ctx, a); err != nil {
		t.Fatal(err)
	}
	if x.toGVPC(t, extPeerC, extWorkload) {
		t.Error("a peer from a netmap read while the stream is down was admitted")
	}
	if !x.toGVPC(t, extPeerA, extWorkload) {
		t.Error("the admitted peer stopped forwarding while the stream is down")
	}
}

// TestPeersFollowNetmapWhileDiscoveryFails: while the EdgeServices cannot
// be listed, a pass still applies a still-primary attachment's netmap to
// its peers. A peer that leaves stops at once, one that returns is
// admitted again, and an attachment that stops being primary stops
// forwarding.
func TestPeersFollowNetmapWhileDiscoveryFails(t *testing.T) {
	x := newExtTUN(t)
	routes := []netip.Prefix{extGVPC}
	e := &fakeEngine{}
	both := datapath.Netmap{NodeID: "self", PrimaryRoutes: routes,
		Peers: []datapath.Peer{netmapPeer([]netip.Addr{extPeerA}), netmapPeer([]netip.Addr{extPeerB})}}
	e.set(both, true)
	c := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("API server unavailable")
		},
	}).Build()
	a := &attachment{name: "ea-test", engine: e, tun: x.tun, routes: routes, claimed: map[netip.Prefix]bool{},
		held: map[netip.Prefix]bool{external.TailnetPrefix: true}}
	p := &Provider{cfg: Config{Client: c, Mode: ModeExternal}, log: slog.New(slog.DiscardHandler),
		lease:       &claim.Lease{Epoch: 1, Deadline: time.Minute},
		attachments: map[types.UID]*attachment{"svc": a}}
	ctx := context.Background()
	p.reconcile(ctx)
	if !x.toGVPC(t, extPeerA, extWorkload) || !x.toGVPC(t, extPeerB, extWorkload) {
		t.Fatal("the netmap's peers do not forward while discovery fails")
	}

	// Peer B leaves the netmap; the engine stays primary.
	left := both
	left.Peers = both.Peers[:1]
	e.set(left, true)
	p.reconcile(ctx)
	if x.toGVPC(t, extPeerB, extWorkload) || x.toTailnet(extWorkload, extPeerB) {
		t.Error("a peer that left the netmap still forwards while discovery fails")
	}
	if !x.toGVPC(t, extPeerA, extWorkload) {
		t.Error("the peer still in the netmap stopped forwarding")
	}

	// Peer B returns.
	e.set(both, true)
	p.reconcile(ctx)
	if !x.toGVPC(t, extPeerB, extWorkload) {
		t.Error("a peer back in the netmap is not admitted again")
	}

	// The engine stops being primary: the gate closes.
	lost := both
	lost.PrimaryRoutes = nil
	e.set(lost, true)
	p.reconcile(ctx)
	if x.toGVPC(t, extPeerA, extWorkload) {
		t.Error("an attachment that lost primary still forwards while discovery fails")
	}
}
