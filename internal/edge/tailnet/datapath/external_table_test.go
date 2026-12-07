// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"net/netip"
	"testing"
	"time"
)

// Synthetic addresses: two tailnet peers in Tailscale's IPv6 range, a
// tailnet address that is no peer, the gVPC prefix the engine advertises,
// a workload in it, and gVPC addresses outside it.
var (
	peerA       = netip.MustParseAddr("fd7a:115c:a1e0::a")
	peerB       = netip.MustParseAddr("fd7a:115c:a1e0::b")
	notPeer     = netip.MustParseAddr("fd7a:115c:a1e0::99")
	advertised  = netip.MustParsePrefix("2001:db8:120:10::/64")
	gvpcAddr    = netip.MustParseAddr("2001:db8:120:10::20")
	unannounced = netip.MustParseAddr("2001:db8:120:11::20")
)

// newExternalTUN returns a TUN whose table is an external tailnet's: peers
// A and B, the advertised prefix, primary, forwarding until the lease
// deadline one minute on the fake clock.
func newExternalTUN(t *testing.T) (*TUN, *fakeDevice, *fakeClock) {
	t.Helper()
	clk := &fakeClock{}
	table := NewTable(clk.read, time.Minute)
	dev := newFakeDevice()
	tn := NewTUN(dev, "test", 0, table)
	t.Cleanup(func() { _ = tn.Close() })
	tn.readOut = reader(tn)
	table.SetExternal(External{Peers: []netip.Addr{peerA, peerB}, Advertised: []netip.Prefix{advertised},
		Primary: true})
	table.ForwardUntil(time.Minute)
	return tn, dev, clk
}

// TestExternalForwardsUnchanged: a peer's packet to an advertised address
// reaches the packet device unchanged, and the reply reaches the engine
// unchanged. write and read compare the bytes.
func TestExternalForwardsUnchanged(t *testing.T) {
	tn, dev, _ := newExternalTUN(t)
	if !write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Error("a peer's packet to an advertised address was dropped")
	}
	if got := read(t, tn, dev, packet(gvpcAddr, peerA)); !got[0] {
		t.Error("the reply to the peer was dropped")
	}
	if n := tn.DroppedTotal(directionToVPC) + tn.DroppedTotal(directionToDevices); n != 0 {
		t.Errorf("%d packets dropped, want 0", n)
	}
}

// TestExternalDropReasons: every packet the checks refuse is dropped with
// its own reason.
func TestExternalDropReasons(t *testing.T) {
	tn, dev, _ := newExternalTUN(t)
	for _, tc := range []struct {
		name   string
		pkt    []byte
		reason string
	}{
		{"from a non-peer", packet(notPeer, gvpcAddr), dropUnknownPeer},
		{"to a prefix that is not advertised", packet(peerA, unannounced), dropNotAllowed},
		{"from the other peer", packet(peerB, gvpcAddr), ""},
		{"not IPv6", []byte{0x45, 0, 0, 20}, dropMalformed},
	} {
		before := tn.Dropped(directionToVPC, tc.reason)
		forwarded := write(t, tn, dev, tc.pkt)
		if tc.reason == "" {
			if !forwarded {
				t.Errorf("to the gVPC, %s: dropped", tc.name)
			}
			continue
		}
		if forwarded {
			t.Errorf("to the gVPC, %s: forwarded", tc.name)
		}
		if got := tn.Dropped(directionToVPC, tc.reason); got != before+1 {
			t.Errorf("to the gVPC, %s: %s drops = %d, want %d", tc.name, tc.reason, got, before+1)
		}
	}

	for _, tc := range []struct {
		name   string
		pkt    []byte
		reason string
	}{
		{"from a gVPC source outside the advertised prefixes", packet(unannounced, peerA), dropNotAdvertised},
		{"to a non-peer", packet(gvpcAddr, notPeer), dropUnknownPeer},
	} {
		if got := read(t, tn, dev, tc.pkt); got[0] {
			t.Errorf("to the tailnet, %s: forwarded", tc.name)
		}
		if got := tn.Dropped(directionToDevices, tc.reason); got != 1 {
			t.Errorf("to the tailnet, %s: %s drops = %d, want 1", tc.name, tc.reason, got)
		}
	}
}

// TestExternalNotPrimary: while the instance does not hold the route,
// nothing forwards into the gVPC.
func TestExternalNotPrimary(t *testing.T) {
	tn, dev, _ := newExternalTUN(t)
	tn.Table().SetExternal(External{Peers: []netip.Addr{peerA}, Advertised: []netip.Prefix{advertised}})
	if write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Error("a packet forwarded into the gVPC while the instance is not primary")
	}
	if got := tn.Dropped(directionToVPC, dropNotPrimary); got != 1 {
		t.Errorf("not_primary drops = %d, want 1", got)
	}
}

// TestExternalPeerLeaves: once the peer leaves the netmap, its next packet
// is dropped, in both directions.
func TestExternalPeerLeaves(t *testing.T) {
	tn, dev, _ := newExternalTUN(t)
	if !write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Fatal("the peer's packet was dropped before it left")
	}
	tn.Table().SetExternal(External{Peers: []netip.Addr{peerB}, Advertised: []netip.Prefix{advertised},
		Primary: true})
	if tn.Table().HasPeer(peerA) {
		t.Error("the table still holds the peer that left")
	}
	if write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Error("the packet of a peer that left the netmap forwarded")
	}
	if got := read(t, tn, dev, packet(gvpcAddr, peerA)); got[0] {
		t.Error("a packet to a peer that left the netmap reached the engine")
	}
	if a, b := tn.Dropped(directionToVPC, dropUnknownPeer), tn.Dropped(directionToDevices, dropUnknownPeer); a != 1 ||
		b != 1 {
		t.Errorf("unknown_peer drops = %d to the gVPC, %d to the tailnet, want 1 and 1", a, b)
	}
}

// TestExternalLeaseDeadline: once the lease deadline passes on the clock,
// every packet is dropped as not_forwarding, whatever else is wrong with
// it.
func TestExternalLeaseDeadline(t *testing.T) {
	tn, dev, clk := newExternalTUN(t)
	clk.advance(time.Minute)
	for _, p := range [][]byte{packet(peerA, gvpcAddr), packet(notPeer, gvpcAddr), packet(peerA, unannounced)} {
		if write(t, tn, dev, p) {
			t.Errorf("packet %x forwarded into the gVPC after the lease deadline", p)
		}
	}
	got := read(t, tn, dev, packet(gvpcAddr, peerA), packet(unannounced, peerB))
	if got[0] || got[1] {
		t.Errorf("packets reached the engine after the lease deadline: %v", got)
	}
	if a, b := tn.Dropped(directionToVPC, dropNotForwarding), tn.Dropped(directionToDevices,
		dropNotForwarding); a != 3 || b != 2 {
		t.Errorf("not_forwarding drops = %d to the gVPC, %d to the tailnet, want 3 and 2", a, b)
	}
	if n := tn.DroppedTotal(directionToVPC) + tn.DroppedTotal(directionToDevices); n != 5 {
		t.Errorf("%d drops in all, want only the 5 not_forwarding", n)
	}
}

// TestCountACLDenied: the engine's ACL denials count as acl_denied toward
// the gVPC.
func TestCountACLDenied(t *testing.T) {
	tn, _, _ := newExternalTUN(t)
	tn.CountACLDenied(0)
	tn.CountACLDenied(3)
	if got := tn.Dropped(directionToVPC, dropACLDenied); got != 3 {
		t.Errorf("acl_denied drops = %d, want 3", got)
	}
}

// TestNarrowAdvertised: narrowing withdraws prefixes and keeps peers and
// primary state, never adds a prefix, and leaves a hosted table alone.
func TestNarrowAdvertised(t *testing.T) {
	tn, dev, _ := newExternalTUN(t)
	tn.Table().NarrowAdvertised(nil)
	if write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Error("a packet to a withdrawn prefix forwarded")
	}
	if got := read(t, tn, dev, packet(gvpcAddr, peerA)); got[0] {
		t.Error("a packet from a withdrawn prefix reached the engine")
	}
	tn.Table().NarrowAdvertised([]netip.Prefix{advertised})
	if write(t, tn, dev, packet(peerA, gvpcAddr)) {
		t.Error("narrowing added a prefix back")
	}
	if !tn.Table().HasPeer(peerA) {
		t.Error("narrowing dropped a peer")
	}

	hosted, hdev, _ := newTestTUN(t)
	hosted.Table().NarrowAdvertised(nil)
	if !write(t, hosted, hdev, packet(deviceA, workload)) || hosted.Table().HasPeer(deviceA) {
		t.Error("narrowing changed a hosted table")
	}
}
