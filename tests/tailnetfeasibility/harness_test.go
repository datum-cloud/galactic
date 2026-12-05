// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tailnetfeasibility tests whether the stock Tailscale client, from
// the pinned tailscale.com module, accepts gVPC addressing: a self /128 outside
// Tailscale's ranges, no IPv4 address, and peers whose AllowedIPs are gVPC
// prefixes. Each test runs tsnet nodes, the full client backend in userspace,
// against testcontrol with a map stream that serves the netmaps the test
// describes. A tsnet node stands in for the tailnet provider. Nothing needs
// privileges, and all traffic stays on loopback.
//
// The result is recorded in docs/edge/tailnet-client.md.
package tailnetfeasibility

import (
	"bytes"
	"context"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// timeout bounds each wait for something that should happen.
const timeout = 30 * time.Second

// settle is how long a test waits before it concludes that a packet was not
// delivered.
const settle = 2 * time.Second

// nodeSpec describes one node in the netmaps the control server sends.
type nodeSpec struct {
	// Addrs are the node's addresses: its own in its netmap, and its Addresses
	// in its peers' netmaps.
	Addrs []netip.Prefix
	// Own, if set, replaces Addrs in the node's own netmap only, so the node
	// sends from an address its peers don't know it by.
	Own []netip.Prefix
	// AllowedIPs are the node's AllowedIPs in its peers' netmaps.
	AllowedIPs []netip.Prefix
	// Accept are the destinations the node's packet filter admits. Empty
	// admits every destination.
	Accept []netip.Prefix
}

// liveState is what a node reports in its map requests. testcontrol stores
// it for its own map stream; a replacement stream must carry it itself, or
// peers can't find each other.
type liveState struct {
	endpoints []netip.AddrPort
	homeDERP  int
	disco     key.DiscoPublic
}

// control is a testcontrol server whose map stream serves netmaps built from
// nodeSpecs, keyed by hostname. testcontrol's own map stream can't be used:
// it rewrites every node's addresses to Tailscale's ranges.
type control struct {
	t       *testing.T
	srv     *testcontrol.Server
	derpMap *tailcfg.DERPMap

	mu      sync.Mutex
	specs   map[string]nodeSpec
	live    map[key.NodePublic]liveState
	changed chan struct{} // closed and replaced on every change
}

func newControl(t *testing.T, specs map[string]nodeSpec) *control {
	t.Helper()
	// tsnet in tests must not bind to the host's interfaces by name.
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	// Keep the client from probing the host's gateway with NAT-PMP, PCP and
	// UPnP. tsnet doesn't upload logs in tests.
	envknob.SetenvForTest(t, "TS_DISABLE_PORTMAPPER", "true")

	c := &control{
		t:       t,
		derpMap: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		specs:   specs,
		live:    map[key.NodePublic]liveState{},
		changed: make(chan struct{}),
	}
	c.srv = &testcontrol.Server{
		DERPMap:      c.derpMap,
		Logf:         logger.Discard,
		AltMapStream: c.serveMap,
	}
	c.srv.HTTPTestServer = httptest.NewServer(c.srv)
	t.Cleanup(c.srv.HTTPTestServer.Close)
	return c
}

func (c *control) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// record stores what a map request reports about its node.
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

// netmap builds the map response for the node with key nk, or returns nil if
// the node isn't registered.
func (c *control) netmap(nk key.NodePublic) *tailcfg.MapResponse {
	self := c.srv.Node(nk)
	if self == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	spec := c.specs[self.Hostinfo.Hostname()]
	own := spec.Addrs
	if len(spec.Own) > 0 {
		own = spec.Own
	}
	self.Addresses = slices.Clone(own)
	self.AllowedIPs = slices.Clone(own)

	rule := tailcfg.FilterRule{SrcIPs: []string{"*"}}
	if len(spec.Accept) == 0 {
		rule.DstPorts = []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRangeAny}}
	}
	for _, p := range spec.Accept {
		rule.DstPorts = append(rule.DstPorts, tailcfg.NetPortRange{IP: p.String(), Ports: tailcfg.PortRangeAny})
	}
	res := &tailcfg.MapResponse{
		Node:         self,
		DERPMap:      c.derpMap,
		PacketFilter: []tailcfg.FilterRule{rule},
	}
	for _, n := range c.srv.AllNodes() {
		if n.Key == nk {
			continue
		}
		ps := c.specs[n.Hostinfo.Hostname()]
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

// serveMap is the testcontrol.AltMapStreamFunc. It sends a full netmap when
// the stream opens and again after every change.
func (c *control) serveMap(ctx context.Context, w testcontrol.MapStreamWriter, req *tailcfg.MapRequest) {
	c.record(req)
	if !req.Stream {
		_ = w.SendMapMessage(&tailcfg.MapResponse{})
		return
	}
	for {
		c.mu.Lock()
		changed := c.changed
		c.mu.Unlock()
		if res := c.netmap(req.NodeKey); res != nil {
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

// register tells the other streams that a node registered, so their netmaps
// gain it as a peer.
func (c *control) register() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notifyLocked()
}

// node starts a tsnet node with the given hostname, which selects its spec.
// routeAll sets the RouteAll pref, which `tailscale up --accept-routes` sets.
func (c *control) node(name string, routeAll bool) *tsnet.Server {
	c.t.Helper()
	s := &tsnet.Server{
		Dir:        c.t.TempDir(),
		ControlURL: c.srv.HTTPTestServer.URL,
		Hostname:   name,
		Ephemeral:  true,
		Logf:       logger.Discard,
		UserLogf:   c.t.Logf,
	}
	c.t.Cleanup(func() { _ = s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if _, err := s.Up(ctx); err != nil {
		c.t.Fatalf("%s: up: %v", name, err)
	}
	c.register()
	lc, err := s.LocalClient()
	if err != nil {
		c.t.Fatalf("%s: local client: %v", name, err)
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: routeAll}, RouteAllSet: true}); err != nil {
		c.t.Fatalf("%s: set RouteAll: %v", name, err)
	}
	return s
}

// waitPeers waits until node s has a peer at each address in want.
func waitPeers(t *testing.T, s *tsnet.Server, want ...netip.Addr) {
	t.Helper()
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		st, err := lc.Status(ctx)
		cancel()
		if err != nil {
			t.Fatalf("%s: status: %v", s.Hostname, err)
		}
		var have []netip.Addr
		for _, p := range st.Peer {
			if p.AllowedIPs == nil {
				continue
			}
			for _, a := range p.AllowedIPs.All() {
				have = append(have, a.Addr())
			}
		}
		missing := slices.DeleteFunc(slices.Clone(want), func(a netip.Addr) bool { return slices.Contains(have, a) })
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no peer for %v after %v", s.Hostname, missing, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitHandshake waits until node s has completed a WireGuard handshake with
// the peer whose AllowedIPs include peer.
func waitHandshake(t *testing.T, s *tsnet.Server, peer netip.Addr) {
	t.Helper()
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		st, err := lc.Status(ctx)
		cancel()
		if err != nil {
			t.Fatalf("%s: status: %v", s.Hostname, err)
		}
		for _, p := range st.Peer {
			if p.AllowedIPs == nil || p.LastHandshake.IsZero() {
				continue
			}
			for _, a := range p.AllowedIPs.All() {
				if a.Contains(peer) {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no handshake with the peer for %v after %v", s.Hostname, peer, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// capture records the packets a node's engine handles, in both directions,
// as the client's debug capture reports them. On the receiving side the
// capture point follows WireGuard decryption and precedes the packet filter,
// so a captured packet reached the node's engine even if the filter then
// drops it.
type capture struct {
	mu  sync.Mutex
	buf []byte
}

func startCapture(t *testing.T, s *tsnet.Server) *capture {
	t.Helper()
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rc, err := lc.StreamDebugCapture(ctx)
	if err != nil {
		t.Fatalf("%s: capture: %v", s.Hostname, err)
	}
	c := &capture{}
	go func() {
		defer func() { _ = rc.Close() }()
		b := make([]byte, 64<<10)
		for {
			n, err := rc.Read(b)
			c.mu.Lock()
			c.buf = append(c.buf, b[:n]...)
			c.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return c
}

// has reports whether the capture holds an IPv6 packet from src to dst. The
// IPv6 header carries the source and destination addresses back to back, so
// a match on the 32 bytes finds the packet without decoding the capture
// format.
func (c *capture) has(src, dst netip.Addr) bool {
	s, d := src.As16(), dst.As16()
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Contains(c.buf, append(s[:], d[:]...))
}

// waitFor waits until the capture holds a packet from src to dst.
func (c *capture) waitFor(t *testing.T, what string, src, dst netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !c.has(src, dst) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: no packet from %v to %v after %v", what, src, dst, timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// send starts a TCP connection from s to dst and gives up after settle. It
// only puts a SYN on the wire; nothing needs to answer.
func send(s *tsnet.Server, dst netip.AddrPort) {
	ctx, cancel := context.WithTimeout(context.Background(), settle)
	defer cancel()
	if c, err := s.Dial(ctx, "tcp", dst.String()); err == nil {
		_ = c.Close()
	}
}
