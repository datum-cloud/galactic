// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"net/netip"
	"testing"
)

// Tests for #1510: an Edge public listener's host link sends only replies
// that match a VIP translation row. usid_egress drops anything else it sends
// as listener_unmatched_egress.

// listenerLinkIfindex is the ifindex usid_egress's test runs see, the one
// setUpEgressRouteAttachment registers.
const listenerLinkIfindex uint32 = 1

// setUpListenerLink registers ifindex 1 as an edge host link whose own address
// is addr, with a VIP egress row for addr:listenerPort and a configured public
// uplink, and marks it a listener link when listener is set.
func setUpListenerLink(t *testing.T, objs *UsidObjects, addr, vip netip.Addr, listener bool) {
	t.Helper()
	block, argument := uint64(0xFEED15), uint16(0x510)
	setUpEgressRouteAttachment(t, objs, block, argument, 17)
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{LinkIfindex: 1}); err != nil {
		t.Fatalf("populate public_uplink_table: %v", err)
	}
	if err := objs.EdgeLinkTable.Put(listenerLinkIfindex, addr.As16()); err != nil {
		t.Fatalf("populate edge_link_table: %v", err)
	}
	if listener {
		if err := objs.EdgeListenerLinkTable.Put(listenerLinkIfindex, uint8(1)); err != nil {
			t.Fatalf("populate edge_listener_link_table: %v", err)
		}
	}
	putVIPEgressRow(t, objs, block, argument, addr, vip, listenerPort)
}

// runEgressTo sends a TCP segment from src:sport to dst through usid_egress
// and returns the verdict and the source it leaves with.
func runEgressTo(t *testing.T, objs *UsidObjects, src, dst netip.Addr, sport uint16) (uint32, netip.Addr) {
	t.Helper()
	ret, out, err := objs.UsidEgress.Test(buildPlainV6PacketWithL4Ports(t, src, dst, sport, 43210))
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	const saddrOffset = ethHeaderLen + 8
	got, _ := netip.AddrFromSlice(out[saddrOffset : saddrOffset+16])
	return ret, got
}

var (
	listenerAddr   = netip.MustParseAddr("fd20:1510::a")
	listenerVIP    = netip.MustParseAddr("2001:db8:1510::1")
	listenerClient = netip.MustParseAddr("2001:db8:0:13::1")
)

const listenerPort = 8443

// TestUsidEgress_ListenerReplyLeavesFromVIP: a listener's reply that matches
// its VIP row leaves for the public uplink from the VIP, and nothing is
// dropped.
func TestUsidEgress_ListenerReplyLeavesFromVIP(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	setUpListenerLink(t, objs, listenerAddr, listenerVIP, true)

	ret, src := runEgressTo(t, objs, listenerAddr, listenerClient, listenerPort)
	if ret != tcActRedirect || src != listenerVIP {
		t.Errorf("reply: verdict=%d src=%s, want TC_ACT_REDIRECT (%d) from %s", ret, src, tcActRedirect, listenerVIP)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonListenerUnmatchedEgress); got != 0 {
		t.Errorf("drop_reasons[listener_unmatched_egress] = %d, want 0", got)
	}
}

// TestUsidEgress_ListenerUnmatchedEgressDropped: anything else a listener
// sends from its own address, to an internet address from another port or to
// a NAT64 address no translation row covers, is dropped and counted.
func TestUsidEgress_ListenerUnmatchedEgressDropped(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dst   netip.Addr
		sport uint16
	}{
		{"InternetFromOtherPort", netip.MustParseAddr("2001:db8:ffff::53"), listenerPort + 1},
		{"NAT64WithoutRow", netip.MustParseAddr("64:ff9b::c000:20a"), listenerPort + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			setUpListenerLink(t, objs, listenerAddr, listenerVIP, true)

			ret, _ := runEgressTo(t, objs, listenerAddr, tc.dst, tc.sport)
			if ret != tcActShot {
				t.Errorf("packet to %s: verdict=%d, want TC_ACT_SHOT (%d)", tc.dst, ret, tcActShot)
			}
			assertOnlyMetricDropReason(t, objs, DropReasonListenerUnmatchedEgress)
		})
	}
}

// TestUsidEgress_ListenerNeighborDiscoveryBeyondLinkDropped: Neighbor
// Discovery messages a listener addresses to a global address are not handed
// to the kernel, which would route them. Its own Neighbor Discovery is
// link-local and passes (TestUsidEgress_ListenerLinkLocalPasses).
func TestUsidEgress_ListenerNeighborDiscoveryBeyondLinkDropped(t *testing.T) {
	const neighborAdvertisement = 136
	requireRoot(t)
	objs := loadObjects(t)
	setUpListenerLink(t, objs, listenerAddr, listenerVIP, true)

	dst := netip.MustParseAddr("2001:db8:ffff::53")
	ret, _, err := objs.UsidEgress.Test(buildPlainV6PacketWithICMPv6Type(t, listenerAddr, dst, neighborAdvertisement))
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActShot {
		t.Errorf("neighbor advertisement to %s: verdict=%d, want TC_ACT_SHOT (%d)", dst, ret, tcActShot)
	}
	assertOnlyMetricDropReason(t, objs, DropReasonListenerUnmatchedEgress)
}

// TestUsidEgress_ListenerMulticastScope: a listener's multicast to link scope
// reaches the kernel, and to any wider scope is dropped and counted.
func TestUsidEgress_ListenerMulticastScope(t *testing.T) {
	for _, tc := range []struct {
		dst  string
		want uint32
	}{
		{"ff02::1", tcActUnspec},
		{"ff05::2", tcActShot},
		{"ff0e::1:3", tcActShot},
	} {
		t.Run(tc.dst, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			setUpListenerLink(t, objs, listenerAddr, listenerVIP, true)

			ret, _ := runEgressTo(t, objs, listenerAddr, netip.MustParseAddr(tc.dst), listenerPort)
			if ret != tc.want {
				t.Errorf("packet to %s: verdict=%d, want %d", tc.dst, ret, tc.want)
			}
			want := uint64(0)
			if tc.want == tcActShot {
				want = 1
			}
			if got := sumPerCPU(t, objs.DropReasons, DropReasonListenerUnmatchedEgress); got != want {
				t.Errorf("drop_reasons[listener_unmatched_egress] = %d, want %d", got, want)
			}
		})
	}
}

// TestUsidEgress_ListenerVIPReplyWithoutUplinkDropped: on a node whose public
// uplink is not configured yet, a listener's VIP reply cannot leave through
// it, and is dropped rather than routed.
func TestUsidEgress_ListenerVIPReplyWithoutUplinkDropped(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	setUpListenerLink(t, objs, listenerAddr, listenerVIP, true)
	// A zero link ifindex is the map's not-configured value.
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{}); err != nil {
		t.Fatalf("clear public_uplink_table: %v", err)
	}

	ret, _ := runEgressTo(t, objs, listenerAddr, listenerClient, listenerPort)
	if ret != tcActShot {
		t.Errorf("reply without an uplink: verdict=%d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyMetricDropReason(t, objs, DropReasonListenerUnmatchedEgress)
}

// TestUsidEgress_ListenerWithoutRowsDropped: a listener link with no
// ifindex_vrf_table row, as after a map reload, fails closed.
func TestUsidEgress_ListenerWithoutRowsDropped(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	if err := objs.EdgeListenerLinkTable.Put(listenerLinkIfindex, uint8(1)); err != nil {
		t.Fatalf("populate edge_listener_link_table: %v", err)
	}

	ret, _ := runEgressTo(t, objs, listenerAddr, netip.MustParseAddr("2001:db8:ffff::53"), listenerPort)
	if ret != tcActShot {
		t.Errorf("verdict=%d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonListenerUnmatchedEgress); got != 1 {
		t.Errorf("drop_reasons[listener_unmatched_egress] = %d, want 1", got)
	}
}

// TestUsidEgress_NonListenerEdgeLinkUnaffected: the same packet from an edge
// link that is not a listener's goes on as before, uncounted.
func TestUsidEgress_NonListenerEdgeLinkUnaffected(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	setUpListenerLink(t, objs, listenerAddr, listenerVIP, false)

	dst := netip.MustParseAddr("2001:db8:ffff::53")
	ret, src := runEgressTo(t, objs, listenerAddr, dst, listenerPort+1)
	if ret != tcActUnspec || src != listenerAddr {
		t.Errorf("packet to %s: verdict=%d src=%s, want TC_ACT_UNSPEC (%d) from %s",
			dst, ret, src, tcActUnspec, listenerAddr)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonListenerUnmatchedEgress); got != 0 {
		t.Errorf("drop_reasons[listener_unmatched_egress] = %d, want 0", got)
	}
}

// TestUsidEgress_ListenerLinkLocalPasses: a listener's link-local traffic,
// such as its reply to a host-side health probe, reaches the kernel.
func TestUsidEgress_ListenerLinkLocalPasses(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	setUpListenerLink(t, objs, listenerAddr, listenerVIP, true)

	prober := netip.MustParseAddr("fe80::a060:bbff:fe37:4f09")
	ret, src := runEgressTo(t, objs, listenerAddr, prober, listenerPort)
	if ret != tcActUnspec || src != listenerAddr {
		t.Errorf("reply to %s: verdict=%d src=%s, want TC_ACT_UNSPEC (%d) from %s",
			prober, ret, src, tcActUnspec, listenerAddr)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonListenerUnmatchedEgress); got != 0 {
		t.Errorf("drop_reasons[listener_unmatched_egress] = %d, want 0", got)
	}
}
