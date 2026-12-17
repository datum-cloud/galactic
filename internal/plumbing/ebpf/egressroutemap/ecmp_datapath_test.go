// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net"
	"net/netip"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// These tests run usid_egress under BPF_PROG_RUN against an ECMP group written
// by RegisterECMP, so the datapath's path choice is checked against what the
// control plane wrote.

var (
	ecmpDPPrefix = netip.MustParsePrefix("2001:db8:100::/64")
	ecmpDPPeers  = []netip.Addr{
		netip.MustParseAddr("fc00:0:a:42::"),
		netip.MustParseAddr("fc00:0:b:42::"),
		netip.MustParseAddr("fc00:0:c:42::"),
	}
)

func (dp *datapath) withECMP() *EgressRouteTable {
	return dp.routes.WithECMPGroups(KernelECMPGroupStore{Map: dp.objs.EgressEcmpGroups})
}

// sendECMP runs pkt through usid_egress and returns the verdict and, for a
// redirect, the outer destination.
func (dp *datapath) sendECMP(t *testing.T, pkt []byte) (uint32, netip.Addr) {
	t.Helper()
	ret, out, err := dp.objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		return ret, netip.Addr{}
	}
	if len(out) != len(pkt)+ip6Len {
		t.Fatalf("output length %d, want %d", len(out), len(pkt)+ip6Len)
	}
	dst, _ := netip.AddrFromSlice(out[ethLen+24 : ethLen+40])
	return ret, dst
}

func registerECMPPeers(t *testing.T, routes *EgressRouteTable, peers []netip.Addr) {
	t.Helper()
	sids := make([]net.IP, 0, len(peers))
	for _, p := range peers {
		sids = append(sids, net.IP(p.AsSlice()))
	}
	prefix := &net.IPNet{IP: net.IP(ecmpDPPrefix.Addr().AsSlice()), Mask: net.CIDRMask(ecmpDPPrefix.Bits(), 128)}
	if err := routes.RegisterECMP(dpTableID, prefix, sids); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
}

// TestDatapathECMP_SpreadsFlowsAndKeepsEachOnOnePath checks that flows to a
// prefix with three originators use every originator's SID, and that every
// packet of one flow takes the same one.
func TestDatapathECMP_SpreadsFlowsAndKeepsEachOnOnePath(t *testing.T) {
	dp := loadDatapath(t)
	reachable(t, ecmpDPPeers...)
	registerECMPPeers(t, dp.withECMP(), ecmpDPPeers)

	src := netip.MustParseAddr("2001:db8:1::10")
	dst := netip.MustParseAddr("2001:db8:100::20")
	used := map[netip.Addr]int{}
	for port := uint16(1000); port < 1256; port++ {
		verdict, first := dp.sendECMP(t, udp6(src, dst, port, 443))
		if verdict != tcActRedirect {
			t.Fatalf("flow from port %d: verdict %d, want redirect", port, verdict)
		}
		for range 3 {
			if _, again := dp.sendECMP(t, udp6(src, dst, port, 443)); again != first {
				t.Fatalf("flow from port %d moved from %s to %s", port, first, again)
			}
		}
		used[first]++
	}
	for _, peer := range ecmpDPPeers {
		if used[peer] == 0 {
			t.Errorf("no flow of 256 used %s; per-path counts %v", peer, used)
		}
	}
	if len(used) != len(ecmpDPPeers) {
		t.Errorf("flows used %v, want only the group's %d SIDs", used, len(ecmpDPPeers))
	}
}

// TestDatapathECMP_WithdrawnPathTakesNoFlows checks that once the path set
// shrinks, as when one originator withdraws, no flow uses the removed SID.
func TestDatapathECMP_WithdrawnPathTakesNoFlows(t *testing.T) {
	dp := loadDatapath(t)
	reachable(t, ecmpDPPeers...)
	routes := dp.withECMP()
	registerECMPPeers(t, routes, ecmpDPPeers)
	registerECMPPeers(t, routes, ecmpDPPeers[:2])

	src := netip.MustParseAddr("2001:db8:1::10")
	dst := netip.MustParseAddr("2001:db8:100::20")
	for port := uint16(1000); port < 1128; port++ {
		verdict, got := dp.sendECMP(t, udp6(src, dst, port, 443))
		if verdict != tcActRedirect {
			t.Fatalf("flow from port %d: verdict %d, want redirect", port, verdict)
		}
		if got == ecmpDPPeers[2] {
			t.Fatalf("flow from port %d sent to %s after it left the group", port, got)
		}
	}
}

// TestDatapathECMP_MissingGroupDrops checks a sentinel naming no group drops
// and counts it, rather than encapsulating toward a garbage SID.
func TestDatapathECMP_MissingGroupDrops(t *testing.T) {
	dp := loadDatapath(t)
	prefix := &net.IPNet{IP: net.IP(ecmpDPPrefix.Addr().AsSlice()), Mask: net.CIDRMask(ecmpDPPrefix.Bits(), 128)}
	key, err := buildKey(dpTableID, prefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	if err := dp.objs.EgressRouteTable.Put(key, ecmpSentinel(12345)); err != nil {
		t.Fatalf("put sentinel: %v", err)
	}

	verdict, _ := dp.sendECMP(t, udp6(netip.MustParseAddr("2001:db8:1::10"),
		netip.MustParseAddr("2001:db8:100::20"), 1000, 443))
	if verdict != tcActShot {
		t.Fatalf("verdict %d, want drop", verdict)
	}
	var perCPU []uint64
	if err := dp.objs.DropReasons.Lookup(prog.DropReasonEgressECMPGroupMissing, &perCPU); err != nil {
		t.Fatalf("read drop_reasons: %v", err)
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	if total != 1 {
		t.Errorf("egress_ecmp_group_missing = %d, want 1", total)
	}
}
