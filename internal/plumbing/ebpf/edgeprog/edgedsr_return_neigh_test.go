// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprog

import (
	"bytes"
	"net/netip"
	"testing"
)

// tcNext is TC_ACT_UNSPEC, TCX_NEXT under TCX, as a test run reports it.
const tcNext = 0xffffffff

// TestEdgeReturnNeigh_LeavesToTheKernel covers what edge_return_neigh does not
// forward: traffic not sourced from a VIP, a reply whose hop limit would
// expire, and a reply the FIB has no route for. Each goes on to the hook's
// next program untouched, for the kernel to forward, answer or drop as it did
// before. Delivery itself, through bpf_redirect_neigh, is covered on a real
// kernel by edgeattach's TestVLANTransport_ColdNeighborReplyEscapesConntrack.
func TestEdgeReturnNeigh_LeavesToTheKernel(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	vip := netip.MustParseAddr("2001:db8:6060::1")
	client := netip.MustParseAddr("2001:db8:1:40::2")
	if err := objs.VipAddrTable.Put(vipAddrKey(vip), EdgedsrVipAddrValue{Generation: 7}); err != nil {
		t.Fatalf("populate vip_addr_table: %v", err)
	}
	for name, pkt := range map[string][]byte{
		"unclaimed source": buildReturnPacket(t, netip.MustParseAddr("fd00:20::1"), client, 64),
		"hop limit 1":      buildReturnPacket(t, vip, client, 1),
		"no route":         buildReturnPacket(t, vip, client, 64),
	} {
		t.Run(name, func(t *testing.T) {
			ret, out, err := objs.EdgeReturnNeigh.Test(pkt)
			if err != nil {
				t.Fatalf("program test-run: %v", err)
			}
			if ret != tcNext {
				t.Errorf("verdict = %#x, want TC_ACT_UNSPEC (%#x)", ret, uint32(tcNext))
			}
			if !bytes.Equal(out, pkt) {
				t.Errorf("packet mutated:\n in: % x\nout: % x", pkt, out)
			}
		})
	}
}
