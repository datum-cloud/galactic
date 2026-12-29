// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package localprog

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// blockKey is the lt_guest_block key of blk in table.
func blockKey(table uint32, blk netip.Prefix) LocalLtGuestPrefixKey {
	return LocalLtGuestPrefixKey{Prefixlen: 32 + uint32(blk.Bits()), TableId: table, //nolint:gosec // 0-128
		Addr: blk.Masked().Addr().As16()}
}

// putBlock delivers replies to any address of blk in table through the rig's
// edge link, which stands in for the tenant's link, toward nh.
func (g *guestPrefixRig) putBlock(table uint32, blk netip.Prefix, nh netip.Addr) {
	g.t.Helper()
	link := uint32(g.edge.Attrs().Index) //nolint:gosec // a kernel ifindex
	if err := g.local.Maps.GuestBlock.Put(blockKey(table, blk),
		LocalLtGuestBlockValue{LinkIfindex: link, Nh: nh.As16()}); err != nil {
		g.t.Fatal(err)
	}
}

// neighbor gives the link a permanent neighbor entry for addr, as the
// tenant's own address has once it answers Neighbor Discovery.
func (g *guestPrefixRig) neighbor(addr netip.Addr) {
	g.t.Helper()
	g.in(func() error {
		return netlink.NeighAdd(&netlink.Neigh{LinkIndex: g.edge.Attrs().Index, Family: netlink.FAMILY_V6,
			IP: net.IP(addr.AsSlice()), HardwareAddr: g.prov.Attrs().HardwareAddr, State: netlink.NUD_PERMANENT})
	})
}

// TestPairRxRoot_ExitBlockDeliversToTheTenant delivers the reply to an
// address the workload chose in its own block, which is not its declared
// address and has no neighbor entry on the link, to the tenant's link through
// the declared address, with the chosen address kept as the destination. A
// reply to the declared address is unchanged. A reply outside every block and
// the same range in another VPC's table are refused and counted unclaimed, as
// is a reply once the block's row is gone, which is what happens when the exit
// rule stops being applied.
func TestPairRxRoot_ExitBlockDeliversToTheTenant(t *testing.T) {
	g := newGuestPrefixRig(t)
	block := netip.MustParsePrefix("2001:db8:0:1::/96")
	declared := netip.MustParseAddr("2001:db8:0:1::5")
	chosen := netip.MustParseAddr("2001:db8:0:1:0:0:10:1")
	otherChosen := netip.MustParseAddr("2001:db8:0:1:0:0:10:2")
	link := uint32(g.edge.Attrs().Index) //nolint:gosec // a kernel ifindex
	g.putBlock(gpTable, block, declared)
	if err := g.local.Maps.Guest.Put(LocalLtGuestKey{TableId: gpTable, Addr: declared.As16()},
		LocalLtGuestValue{LinkIfindex: link}); err != nil {
		t.Fatal(err)
	}
	// Another VPC's block, for a range this VPC's pair never delivers to.
	g.putBlock(gpTable+1, netip.MustParsePrefix("2001:db8:0:9::/96"), declared)
	// Only the declared address has a neighbor entry, as a tenant whose guest
	// holds just that address has.
	g.neighbor(declared)

	for _, dst := range []netip.Addr{chosen, otherChosen, declared} {
		payload := "reply-to-" + dst.String()
		g.sendReturn(dst, payload)
		frame, ok := g.arrived(payload, time.Second)
		if !ok {
			t.Fatalf("the reply to %s never reached the tenant's link; Local stats %v", dst,
				mustStats(t, g.local.Maps.Stats))
		}
		if !bytes.Equal(frame[0:6], g.prov.Attrs().HardwareAddr) {
			t.Errorf("reply to %s addressed %x, want the tenant's end", dst, frame[0:6])
		}
		if !bytes.Equal(frame[14+24:14+40], dst.AsSlice()) {
			t.Errorf("reply to %s carries destination %x", dst, frame[14+24:14+40])
		}
	}
	if got := mustStats(t, g.local.Maps.Stats)["pair_deliver"]; got != 3 {
		t.Errorf("lt_stats[pair_deliver] = %d, want 3", got)
	}

	refused := func(name string, dst netip.Addr) {
		t.Helper()
		before := mustStats(t, g.local.Maps.Stats)["pair_unclaimed"]
		payload := "refused-" + name
		g.sendReturn(dst, payload)
		if _, ok := g.arrived(payload, 300*time.Millisecond); ok {
			t.Fatalf("a reply to %s (%s) was delivered", dst, name)
		}
		if mustStats(t, g.local.Maps.Stats)["pair_unclaimed"] == before {
			t.Errorf("the reply to %s (%s) was not counted unclaimed", dst, name)
		}
	}
	refused("outside every block", netip.MustParseAddr("2001:db8:0:2:0:0:10:1"))
	refused("another VPC's block", netip.MustParseAddr("2001:db8:0:9:0:0:10:1"))

	if err := g.local.Maps.GuestBlock.Delete(blockKey(gpTable, block)); err != nil {
		t.Fatal(err)
	}
	refused("block row removed", chosen)
}
