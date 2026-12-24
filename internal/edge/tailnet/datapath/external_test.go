// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

	"go.datum.net/galactic/internal/edge/tailnet/tailnettest"
)

// The external tests run the engine as a subnet router on a tailnet whose
// control server Datum does not run, as on Tailscale's service. Unlike the
// other engine tests, they use testcontrol's own map stream: it assigns
// every node Tailscale-range addresses, requires an auth key, and grants the
// tags a node requests. testcontrol does not approve routes or choose a
// primary router, which Tailscale's control server does, so
// tailnettest.CustomerControl adds both. The result is recorded in docs/edge/external-tailnet-routing.md.

// Synthetic values: the gVPC prefix an engine advertises, a workload in it,
// the tag the engines' auth key carries and the keys themselves.
var (
	gvpcPrefix   = netip.MustParsePrefix("2001:db8:120:10::/64")
	gvpcWorkload = netip.MustParseAddr("2001:db8:120:10::20")
)

const (
	edgeTag    = "tag:datum-edge"
	validKey   = "test-auth-key-valid"
	expiredKey = "test-auth-key-expired"
	unknownKey = "test-auth-key-unknown"
)

// customerControl is the customer's control server
// (tailnettest.CustomerControl), with the engine helpers these tests use.
type customerControl struct {
	*tailnettest.CustomerControl
	t *testing.T
}

// newCustomerControl starts a control server that accepts only authKey.
func newCustomerControl(t *testing.T, authKey string) *customerControl {
	t.Helper()
	return &customerControl{CustomerControl: tailnettest.New(t, authKey, edgeTag), t: t}
}

func (c *customerControl) url() string { return c.URL() }

func (c *customerControl) approve(prefix netip.Prefix) { c.Approve(prefix) }

// startExternal starts an engine as the node name, registering with
// authKey and the edge tag, and advertising routes. It returns the engine,
// its packet device, and StartEngine's error.
func (c *customerControl) startExternal(
	ctx context.Context, name, authKey string, routes ...netip.Prefix,
) (*Engine, *fakeDevice, error) {
	c.t.Helper()
	dev := newFakeDevice()
	clk := &fakeClock{}
	e, err := StartEngine(ctx, EngineConfig{
		ControlURL: c.url(), AuthKey: authKey, Hostname: name, Dir: c.t.TempDir(), Tags: []string{edgeTag},
		TUN: NewTUN(dev, name, 0, NewTable(clk.read, time.Minute)), Routes: routes,
	})
	if err != nil {
		return nil, nil, err
	}
	c.t.Cleanup(func() { _ = e.Close() })
	return e, dev, nil
}

func (c *customerControl) router(name string, routes ...netip.Prefix) (*Engine, *fakeDevice) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	e, dev, err := c.startExternal(ctx, name, validKey, routes...)
	if err != nil {
		c.t.Fatalf("%s: %v", name, err)
	}
	return e, dev
}

// tailnetPeer starts a customer's device: the stock client with route
// acceptance on, over a raw TUN. It returns the TUN and the device's
// tailnet IPv6 address.
func (c *customerControl) tailnetPeer(name string) (*rawTUN, netip.Addr) {
	c.t.Helper()
	r := newRawTUN()
	s := &tsnet.Server{
		Dir: c.t.TempDir(), ControlURL: c.url(), AuthKey: validKey, Hostname: name, Ephemeral: true, Tun: r,
		Logf: logger.Discard, UserLogf: logger.Discard,
	}
	c.t.Cleanup(func() { _ = s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	st, err := s.Up(ctx)
	if err != nil {
		c.t.Fatalf("%s: up: %v", name, err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		c.t.Fatal(err)
	}
	for _, a := range st.TailscaleIPs {
		if a.Is6() {
			return r, a
		}
	}
	c.t.Fatalf("%s: no tailnet IPv6 address in %v", name, st.TailscaleIPs)
	return nil, netip.Addr{}
}

// waitPrimary waits until e's own netmap reports it primary for exactly
// want.
func waitPrimary(t *testing.T, what string, e *Engine, want ...netip.Prefix) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		nm, err := e.Netmap(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if slices.Equal(nm.PrimaryRoutes, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: primary for %v, want %v", what, nm.PrimaryRoutes, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func primaryFor(t *testing.T, e *Engine, p netip.Prefix) bool {
	t.Helper()
	nm, err := e.Netmap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return slices.Contains(nm.PrimaryRoutes, p)
}

// TestExternalSubnetRouting: an engine registered with a tagged auth key
// routes an approved gVPC prefix for a tailnet peer, in both directions,
// with neither address rewritten. The bytes the engine's TUN writes are
// the bytes the peer sent.
func TestExternalSubnetRouting(t *testing.T) {
	c := newCustomerControl(t, validKey)
	routerA, devA := c.router("router-a", gvpcPrefix)
	routerB, devB := c.router("router-b")
	c.approve(gvpcPrefix)
	peer, peerAddr := c.tailnetPeer("laptop")

	if !tsaddr.TailscaleULARange().Contains(peerAddr) {
		t.Fatalf("peer address %v is outside Tailscale's IPv6 range", peerAddr)
	}
	st, err := routerA.Server().LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	self, err := st.StatusWithoutPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if self.Self.Tags == nil || !slices.Contains(self.Self.Tags.AsSlice(), edgeTag) {
		t.Fatalf("router-a tags = %v, want %s", self.Self.Tags, edgeTag)
	}
	waitPrimary(t, "router-a", routerA, gvpcPrefix)

	// Both engines would forward for the peer, so only the tailnet's
	// routing decides which one the packet reaches.
	for _, e := range []*Engine{routerA, routerB} {
		waitNetmap(t, e, peerAddr)
		forwardFor(e, peerAddr)
	}

	expect(t, "peer to the advertised prefix", peer.dev, devA, packet(peerAddr, gvpcWorkload))
	expect(t, "reply from the advertised prefix", devA, peer.dev, packet(gvpcWorkload, peerAddr))
	never(t, "peer to the router that does not advertise the prefix", peer.dev, devB,
		packet(peerAddr, gvpcWorkload))
}

// forwardFor sets e's table to forward between the tailnet peer and the
// gVPC prefix, as the provider does for a primary engine.
func forwardFor(e *Engine, peer netip.Addr) {
	e.TUN().Table().SetExternal(External{Peers: []netip.Addr{peer}, Advertised: []netip.Prefix{gvpcPrefix},
		Primary: true})
	e.TUN().Table().SetForwarding(true)
}

// TestExternalACLDenied: a packet the tailnet's ACL denies never reaches
// the TUN, and the engine counts it. The control server here admits every
// packet until the test sends the engine a packet filter that admits
// only another source, as a tailnet policy without a grant for the peer
// does.
func TestExternalACLDenied(t *testing.T) {
	c := newCustomerControl(t, validKey)
	router, dev := c.router("router-a", gvpcPrefix)
	c.approve(gvpcPrefix)
	peer, peerAddr := c.tailnetPeer("laptop")
	waitPrimary(t, "router-a", router, gvpcPrefix)
	waitNetmap(t, router, peerAddr)
	forwardFor(router, peerAddr)
	expect(t, "peer to the advertised prefix before the policy", peer.dev, dev, packet(peerAddr, gvpcWorkload))
	if n := router.ACLDenied(); n != 0 {
		t.Fatalf("ACLDenied = %d before the policy, want 0", n)
	}

	nk, err := router.NodeKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// A synthetic source that is no node of the tailnet.
	deny := []tailcfg.FilterRule{{
		SrcIPs:   []string{"fd7a:115c:a1e0::ffff/128"},
		DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRangeAny}},
	}}
	if !c.Server.AddRawMapResponse(nk, &tailcfg.MapResponse{PacketFilter: deny}) {
		t.Fatal("the control server has no map stream to the engine")
	}
	deadline := time.Now().Add(timeout)
	for router.ACLDenied() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the engine counted no ACL denial")
		}
		peer.dev.in <- packet(peerAddr, gvpcWorkload)
		time.Sleep(50 * time.Millisecond)
	}
	never(t, "peer to the advertised prefix under the policy", peer.dev, dev, packet(peerAddr, gvpcWorkload))
	if n := router.TUN().DroppedTotal(directionToVPC); n != 0 {
		t.Errorf("the TUN dropped %d packets; the engine's filter should have dropped them first", n)
	}
}

// TestExternalPrimaryFailover: with the same prefix approved on two
// engines, exactly one engine's netmap reports it primary, and the other
// sees that engine as the primary peer. Once the primary stops, the other
// reports itself primary.
func TestExternalPrimaryFailover(t *testing.T) {
	c := newCustomerControl(t, validKey)
	routerA, _ := c.router("router-a", gvpcPrefix)
	routerB, _ := c.router("router-b", gvpcPrefix)
	c.approve(gvpcPrefix)

	var primary, standby *Engine
	deadline := time.Now().Add(timeout)
	for {
		a, b := primaryFor(t, routerA, gvpcPrefix), primaryFor(t, routerB, gvpcPrefix)
		if a && b {
			t.Fatal("both engines report themselves primary")
		}
		if a || b {
			primary, standby = routerA, routerB
			if b {
				primary, standby = routerB, routerA
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no engine reports itself primary")
		}
		time.Sleep(50 * time.Millisecond)
	}

	ctx := context.Background()
	pk, err := primary.NodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(timeout)
	for {
		nm, err := standby.Netmap(ctx)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(nm.Peers, func(p Peer) bool { return p.Key == pk })
		if i >= 0 && slices.Equal(nm.Peers[i].PrimaryRoutes, []netip.Prefix{gvpcPrefix}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("standby's netmap does not show the primary peer: %+v", nm.Peers)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if primaryFor(t, standby, gvpcPrefix) {
		t.Fatal("standby reports itself primary while the primary is up")
	}

	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	waitPrimary(t, "standby after the primary stopped", standby, gvpcPrefix)
}

// TestExternalSelfAndLogout: an engine's netmap reports its own node ID,
// tailnet addresses and approved routes, and Logout takes its node off the
// tailnet.
func TestExternalSelfAndLogout(t *testing.T) {
	c := newCustomerControl(t, validKey)
	e, _ := c.router("router-a", gvpcPrefix)
	c.approve(gvpcPrefix)
	waitPrimary(t, "router-a", e, gvpcPrefix)

	ctx := context.Background()
	nm, err := e.Netmap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if nm.NodeID == "" {
		t.Error("netmap has no node ID")
	}
	if !slices.ContainsFunc(nm.Addresses, tsaddr.TailscaleULARange().Contains) {
		t.Errorf("addresses %v hold no Tailscale IPv6 address", nm.Addresses)
	}
	if !slices.Equal(nm.ApprovedRoutes, []netip.Prefix{gvpcPrefix}) {
		t.Errorf("approved routes %v, want %v", nm.ApprovedRoutes, gvpcPrefix)
	}
	if got := c.Members(); !slices.Equal(got, []string{"router-a"}) {
		t.Fatalf("members before logout %v", got)
	}

	if err := e.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(timeout)
	for len(c.Members()) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("members after logout %v", c.Members())
		}
		time.Sleep(50 * time.Millisecond)
	}
	lc, err := e.Server().LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.BackendState != ipn.NeedsLogin.String() {
		t.Errorf("backend state after logout %q, want %q", st.BackendState, ipn.NeedsLogin)
	}
}

// TestExternalRejectedCredentials: a control server that refuses the auth
// key, because it is unknown or has expired, fails StartEngine with an
// error that wraps ErrCredentialsRejected. The client receives either
// refusal the same way, as the register response's error, so the expired
// case is a key the server no longer accepts. A control server that cannot
// be reached, or that rate-limits registration, is not a rejection.
func TestExternalRejectedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, accepts, presents string
	}{
		{name: "unknown key", accepts: validKey, presents: unknownKey},
		{name: "expired key", accepts: validKey, presents: expiredKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCustomerControl(t, tc.accepts)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_, _, err := c.startExternal(ctx, "router-a", tc.presents, gvpcPrefix)
			if !errors.Is(err, ErrCredentialsRejected) {
				t.Fatalf("StartEngine error = %v, want one wrapping ErrCredentialsRejected", err)
			}
		})
	}

	t.Run("rate-limited registration", func(t *testing.T) {
		c := newCustomerControl(t, validKey)
		c.Server.MaybeRateLimitRegister = func() (bool, string, string) { return true, "60", "slow down" }
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_, _, err := c.startExternal(ctx, "router-a", validKey, gvpcPrefix)
		if err == nil {
			t.Fatal("StartEngine succeeded while registration was rate limited")
		}
		if errors.Is(err, ErrCredentialsRejected) {
			t.Fatalf("StartEngine error = %v, classified as rejected credentials", err)
		}
	})

	t.Run("unreachable control server", func(t *testing.T) {
		c := newCustomerControl(t, validKey)
		c.Server.HTTPTestServer.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _, err := c.startExternal(ctx, "router-a", validKey, gvpcPrefix)
		if err == nil {
			t.Fatal("StartEngine succeeded without a control server")
		}
		if errors.Is(err, ErrCredentialsRejected) {
			t.Fatalf("StartEngine error = %v, classified as rejected credentials", err)
		}
	})
}

// TestClassifyUpError: of the messages tsnet.Server.Up reports from the
// backend, only a refusal of the key is rejected credentials.
func TestClassifyUpError(t *testing.T) {
	for _, tc := range []struct {
		err      string
		rejected bool
	}{
		{err: "tsnet.Up: backend: invalid key: unable to validate API key", rejected: true},
		{err: "tsnet.Up: backend: node registration rate limited; will retry after 1m0s"},
		{err: "tsnet.Up: backend: tailnet requires logging to be enabled. " +
			"Remove --no-logs-no-support from tailscaled command line."},
		{err: "tsnet.Up: context deadline exceeded"},
	} {
		if got := errors.Is(classifyUpError(errors.New(tc.err)), ErrCredentialsRejected); got != tc.rejected {
			t.Errorf("classifyUpError(%q) rejected = %v, want %v", tc.err, got, tc.rejected)
		}
	}
}

// TestStartCancelledMidRegistration: an engine whose start is cancelled at
// any point while it registers stops without crashing the process. The
// control client may deliver the first netmap while the engine closes;
// Close detaches the control client first so that update is discarded.
func TestStartCancelledMidRegistration(t *testing.T) {
	c := newCustomerControl(t, validKey)
	for i := range 12 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i+1)*25*time.Millisecond)
		e, _, err := c.startExternal(ctx, "router-a", validKey, gvpcPrefix)
		cancel()
		if err != nil {
			continue
		}
		if err := e.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}
}
