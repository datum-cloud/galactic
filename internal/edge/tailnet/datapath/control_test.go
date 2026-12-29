// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"go.datum.net/galactic/internal/edge/tailnet/tailnettest"
)

// timeout bounds each wait for something that should happen.
const timeout = 30 * time.Second

// nodeSpec describes one node in the netmaps the test control server sends,
// as tests/tailnetfeasibility does. It stands in for tailnet-control.
type nodeSpec struct {
	// Addrs are the node's addresses.
	Addrs []netip.Prefix
	// AllowedIPs are the node's AllowedIPs in its peers' netmaps.
	AllowedIPs []netip.Prefix
	// Peers, when set, are the only nodes, by hostname, in the node's
	// netmap. tailnet-control pairs each device with its shard's holder
	// only.
	Peers []string
	// Hidden nodes appear in no netmap.
	Hidden bool
}

type liveState struct {
	endpoints []netip.AddrPort
	homeDERP  int
	disco     key.DiscoPublic
}

// control is a testcontrol server whose map stream serves netmaps built
// from nodeSpecs, keyed by hostname. testcontrol's own map stream rewrites
// every address into Tailscale's ranges.
type control struct {
	t       *testing.T
	srv     *testcontrol.Server
	derpMap *tailcfg.DERPMap

	mu      sync.Mutex
	specs   map[string]nodeSpec
	live    map[key.NodePublic]liveState
	changed chan struct{}
}

func newControl(t *testing.T, specs map[string]nodeSpec) *control {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	tailnettest.DisablePortmapper()
	c := &control{
		t:       t,
		derpMap: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		specs:   specs,
		live:    map[key.NodePublic]liveState{},
		changed: make(chan struct{}),
	}
	c.srv = &testcontrol.Server{DERPMap: c.derpMap, Logf: logger.Discard, AltMapStream: c.serveMap}
	c.srv.HTTPTestServer = httptest.NewServer(c.srv)
	t.Cleanup(c.srv.HTTPTestServer.Close)
	return c
}

func (c *control) url() string { return c.srv.HTTPTestServer.URL }

func (c *control) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// update changes one node's spec and resends every netmap.
func (c *control) update(name string, fn func(*nodeSpec)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.specs[name]
	fn(&s)
	c.specs[name] = s
	c.notifyLocked()
}

func (c *control) record(req *tailcfg.MapRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.live[req.NodeKey]
	cur := old
	if !req.DiscoKey.IsZero() {
		cur.disco = req.DiscoKey
	}
	if len(req.Endpoints) > 0 {
		cur.endpoints = slices.Clone(req.Endpoints)
	}
	if req.Hostinfo != nil && req.Hostinfo.NetInfo != nil && req.Hostinfo.NetInfo.PreferredDERP != 0 {
		cur.homeDERP = req.Hostinfo.NetInfo.PreferredDERP
	}
	if cur.disco != old.disco || cur.homeDERP != old.homeDERP || !slices.Equal(cur.endpoints, old.endpoints) {
		c.live[req.NodeKey] = cur
		c.notifyLocked()
	}
}

func (c *control) netmap(nk key.NodePublic) *tailcfg.MapResponse {
	self := c.srv.Node(nk)
	if self == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	name := self.Hostinfo.Hostname()
	spec := c.specs[name]
	self.Addresses = slices.Clone(spec.Addrs)
	self.AllowedIPs = slices.Clone(spec.Addrs)
	res := &tailcfg.MapResponse{
		Node:    self,
		DERPMap: c.derpMap,
		PacketFilter: []tailcfg.FilterRule{{
			SrcIPs:   []string{"*"},
			DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRangeAny}},
		}},
	}
	for _, n := range c.srv.AllNodes() {
		peer := n.Hostinfo.Hostname()
		ps := c.specs[peer]
		if n.Key == nk || ps.Hidden || spec.Peers != nil && !slices.Contains(spec.Peers, peer) {
			continue
		}
		live := c.live[n.Key]
		n.Addresses = slices.Clone(ps.Addrs)
		n.AllowedIPs = slices.Clone(ps.AllowedIPs)
		n.Endpoints = live.endpoints
		n.HomeDERP = live.homeDERP
		n.DiscoKey = live.disco
		n.Online = new(true)
		res.Peers = append(res.Peers, n)
	}
	return res
}

func (c *control) serveMap(ctx context.Context, w testcontrol.MapStreamWriter, req *tailcfg.MapRequest) {
	c.record(req)
	if !req.Stream {
		_ = w.SendMapMessage(&tailcfg.MapResponse{})
		return
	}
	// A MapResponse with no peers means no change, so the last peer leaves
	// through PeersRemoved.
	var sent []tailcfg.NodeID
	for {
		c.mu.Lock()
		changed := c.changed
		c.mu.Unlock()
		if res := c.netmap(req.NodeKey); res != nil {
			if len(res.Peers) == 0 {
				res.PeersRemoved = sent
			}
			sent = nil
			for _, p := range res.Peers {
				sent = append(sent, p.ID)
			}
			if err := w.SendMapMessage(res); err != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

// registered resends every netmap, so the others gain a new node as peer.
func (c *control) registered() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notifyLocked()
}

// rawTUN is a device node's TUN: every packet passes, so a test can send
// from any source address and see what the device receives.
type rawTUN struct {
	dev    *fakeDevice
	events chan tun.Event
}

func newRawTUN() *rawTUN {
	r := &rawTUN{dev: newFakeDevice(), events: make(chan tun.Event, 1)}
	r.events <- tun.EventUp
	return r
}

func (r *rawTUN) File() *os.File { return nil }

func (r *rawTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := r.dev.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (r *rawTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		_, _ = r.dev.Write(b[offset:])
	}
	return len(bufs), nil
}

func (r *rawTUN) MTU() (int, error)        { return DefaultMTU, nil }
func (r *rawTUN) Name() (string, error)    { return deviceNode, nil }
func (r *rawTUN) Events() <-chan tun.Event { return r.events }
func (r *rawTUN) BatchSize() int           { return 1 }
func (r *rawTUN) Close() error             { return r.dev.Close() }

// device starts a device node, the stock client with route acceptance on,
// over a raw TUN.
func (c *control) device(name string) *rawTUN {
	c.t.Helper()
	r := newRawTUN()
	s := &tsnet.Server{
		Dir: c.t.TempDir(), ControlURL: c.url(), Hostname: name, Ephemeral: true, Tun: r,
		Logf: logger.Discard, UserLogf: logger.Discard,
	}
	c.t.Cleanup(func() { _ = s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if _, err := s.Up(ctx); err != nil {
		c.t.Fatalf("%s: up: %v", name, err)
	}
	c.registered()
	lc, err := s.LocalClient()
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		c.t.Fatal(err)
	}
	return r
}

// provider starts an attachment's engine as the node name, over a TUN on a
// fake packet device, advertising routes.
func (c *control) provider(name string, clk *fakeClock, routes ...netip.Prefix) (*Engine, *fakeDevice) {
	c.t.Helper()
	dev := newFakeDevice()
	table := NewTable(clk.read, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	e, err := StartEngine(ctx, EngineConfig{
		ControlURL: c.url(), AuthKey: "provider:tenant/" + name + ":token", Hostname: name, Dir: c.t.TempDir(),
		TUN: NewTUN(dev, name, 0, table), Routes: routes,
	})
	if err != nil {
		c.t.Fatalf("%s: %v", name, err)
	}
	c.t.Cleanup(func() { _ = e.Close() })
	c.registered()
	return e, dev
}

// waitNetmap waits until e's netmap lists a peer at each of want, and
// returns it.
func waitNetmap(t *testing.T, e *Engine, want ...netip.Addr) Netmap {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		nm, err := e.Netmap(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		var have []netip.Addr
		for _, p := range nm.Peers {
			for _, a := range p.Addresses {
				have = append(have, a.Addr())
			}
		}
		if !slices.ContainsFunc(want, func(a netip.Addr) bool { return !slices.Contains(have, a) }) {
			return nm
		}
		if time.Now().After(deadline) {
			t.Fatalf("netmap has %v, want %v", have, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// expect sends pkt on from every 200ms until to receives it.
func expect(t *testing.T, what string, from, to *fakeDevice, pkt []byte) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	from.in <- pkt
	for {
		select {
		case got := <-to.out:
			if string(got) == string(pkt) {
				return
			}
		case <-tick.C:
			if time.Now().After(deadline) {
				t.Fatalf("%s: not delivered after %v", what, timeout)
			}
			from.in <- pkt
		}
	}
}

// neverSeq numbers never's packets.
var neverSeq atomic.Uint32

// never sends pkt on from and fails if to receives it within two seconds.
// It stamps the payload, so a late copy of a packet expect sent does not
// match.
func never(t *testing.T, what string, from, to *fakeDevice, pkt []byte) {
	t.Helper()
	pkt = slices.Clone(pkt)
	pkt[len(pkt)-1] = byte(neverSeq.Add(1)) | 0x80
	from.in <- pkt
	end := time.After(2 * time.Second)
	for {
		select {
		case got := <-to.out:
			if string(got) == string(pkt) {
				t.Fatalf("%s: delivered", what)
			}
		case <-end:
			return
		}
	}
}
