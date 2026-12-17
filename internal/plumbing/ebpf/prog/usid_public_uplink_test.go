// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"net/netip"
	"testing"
)

// publicUplinkFlows is how many client ports the public uplink tests send
// replies to: enough that a pick spreading flows over two rows leaves neither
// row empty, short of a broken hash.
const publicUplinkFlows = 64

// uplinkRowMAC is the destination MAC the public uplink tests write into row,
// so the reply's h_dest names the row it left through.
func uplinkRowMAC(row int) [6]byte {
	return [6]byte{0x02, 0xCC, 0, 0, 0, byte(row + 1)}
}

// setUpVIPReply configures a DSR backend whose reply usid_egress rewrites to
// a VIP and sends out a public uplink, and returns a function building that
// reply to the given client port.
func setUpVIPReply(t *testing.T, objs *UsidObjects) func(clientPort uint16) []byte {
	t.Helper()
	const tableID = 21
	block, argument := uint64(0xFEEDFB), uint16(0x510)
	setUpEgressRouteAttachment(t, objs, block, argument, tableID)

	backendReal := netip.MustParseAddr("fd20:61:ff03::100:0")
	vip := netip.MustParseAddr("2001:db8:6061::1")
	client := netip.MustParseAddr("2001:db8:0:21::1")
	const backendPort = 80
	if err := objs.VipXlatTable.Put(UsidVipXlatKey{
		Block: block, Argument: argument, Proto: 6,
		Direction: usidVIPXlatDirEgress, Port: bswap16(backendPort), Addr: backendReal.As16(),
	}, UsidVipXlatValue{Addr: vip.As16(), Port: bswap16(backendPort)}); err != nil {
		t.Fatalf("populate vip_xlat_table (egress row): %v", err)
	}
	return func(clientPort uint16) []byte {
		return buildPlainV6PacketWithL4Ports(t, backendReal, client, backendPort, clientPort)
	}
}

// setUplinkRows writes public_uplink_table: each row in live gets a next hop
// out the loopback with uplinkRowMAC as its destination, every other row is
// down. It fills public_uplink_slot_table as egressroutemap does, through
// AssignPublicUplinkSlots.
func setUplinkRows(t *testing.T, objs *UsidObjects, live ...int) {
	t.Helper()
	isLive := make([]bool, publicUplinkRows)
	for _, l := range live {
		isLive[l] = true
	}
	for slot, row := range AssignPublicUplinkSlots(isLive) {
		if err := objs.PublicUplinkSlotTable.Put(uint32(slot), row); err != nil {
			t.Fatalf("write public_uplink_slot_table slot %d: %v", slot, err)
		}
	}
	for row := range publicUplinkRows {
		value := UsidPublicUplinkValue{}
		for _, l := range live {
			if l == row {
				value = UsidPublicUplinkValue{
					LinkIfindex: 1, // loopback; real delivery is a live-cluster concern
					Dmac:        uplinkRowMAC(row),
					Smac:        [6]byte{0x02, 0xDD, 0, 0, 0, byte(row + 1)},
				}
			}
		}
		if err := objs.PublicUplinkTable.Put(uint32(row), value); err != nil {
			t.Fatalf("write public_uplink_table row %d: %v", row, err)
		}
	}
}

// publicUplinkRows is USID_PUBLIC_UPLINK_ROWS.
const publicUplinkRows = 8

// replyRow runs reply through usid_egress and returns the public_uplink_table
// row it left through, failing the test if it was not redirected out one.
func replyRow(t *testing.T, objs *UsidObjects, reply []byte) int {
	t.Helper()
	ret, out, err := objs.UsidEgress.Test(reply)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
	}
	for row := range publicUplinkRows {
		mac := uplinkRowMAC(row)
		if string(out[0:6]) == string(mac[:]) {
			return row
		}
	}
	t.Fatalf("h_dest = % x names no public_uplink_table row", out[0:6])
	return -1
}

// TestUsidEgress_PublicUplinkSpreadsFlowsAndKeepsEach: with two live rows,
// VIP replies of different flows leave through both, every packet of one flow
// through the same row, and never through a down row between them.
func TestUsidEgress_PublicUplinkSpreadsFlowsAndKeepsEach(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	setUplinkRows(t, objs, 0, 2)

	perRow := map[int]int{}
	for i := range publicUplinkFlows {
		port := uint16(40000 + i)
		row := replyRow(t, objs, reply(port))
		if row != 0 && row != 2 {
			t.Fatalf("flow %d left through row %d, want a live row (0 or 2)", port, row)
		}
		for range 3 {
			if again := replyRow(t, objs, reply(port)); again != row {
				t.Fatalf("flow %d left through row %d, then row %d; want one row per flow", port, row, again)
			}
		}
		perRow[row]++
	}
	if perRow[0] == 0 || perRow[2] == 0 {
		t.Errorf("%d flows over rows 0 and 2 = %v, want both rows used", publicUplinkFlows, perRow)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonPublicUplinkRedirectFailed); got != 0 {
		t.Errorf("drop_reasons[public_uplink_redirect_failed] = %d, want 0", got)
	}
}

// TestUsidEgress_PublicUplinkSkipsADownRow: once a row goes down, every flow
// leaves through the rows still live, and a flow that was on a live row stays
// on it.
func TestUsidEgress_PublicUplinkSkipsADownRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	setUplinkRows(t, objs, 0, 1, 2)

	before := make(map[uint16]int, publicUplinkFlows)
	for i := range publicUplinkFlows {
		port := uint16(41000 + i)
		before[port] = replyRow(t, objs, reply(port))
	}

	setUplinkRows(t, objs, 0, 2)
	for port, was := range before {
		row := replyRow(t, objs, reply(port))
		if row == 1 {
			t.Fatalf("flow %d left through row 1 after it went down", port)
		}
		if was != 1 && row != was {
			t.Errorf("flow %d moved from live row %d to row %d when row 1 went down; want it kept", port, was, row)
		}
	}
}

// TestUsidEgress_PublicUplinkOneRowAsBefore: with only row 0 live, as on a
// node with one uplink, every reply leaves through it. The slot table is left
// unwritten, as right after an upgrade recreates it, and reads as row 0.
func TestUsidEgress_PublicUplinkOneRowAsBefore(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{
		LinkIfindex: 1, Dmac: uplinkRowMAC(0), Smac: [6]byte{0x02, 0xDD, 0, 0, 0, 1},
	}); err != nil {
		t.Fatalf("write public_uplink_table row 0: %v", err)
	}

	for i := range publicUplinkFlows {
		if row := replyRow(t, objs, reply(uint16(42000+i))); row != 0 {
			t.Fatalf("flow %d left through row %d, want row 0", 42000+i, row)
		}
	}
}

// TestUsidEgress_PublicUplinkNoLiveRowFallsThrough: with every row down, a
// VIP reply is not redirected out any uplink and falls through to the egress
// route lookup, as on a node whose uplink is not configured yet.
func TestUsidEgress_PublicUplinkNoLiveRowFallsThrough(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	setUplinkRows(t, objs)

	ret, out, err := objs.UsidEgress.Test(reply(43000))
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d): the egress route lookup misses", ret, tcActUnspec)
	}
	for row := range publicUplinkRows {
		if mac := uplinkRowMAC(row); string(out[0:6]) == string(mac[:]) {
			t.Errorf("h_dest = % x, row %d's MAC, with every row down", out[0:6], row)
		}
	}
}
