// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"testing"
)

// outerFlowLabel runs prog on pkt, requires TC_ACT_REDIRECT, and returns the
// 20-bit flow label of the outer IPv6 header it pushed. It fails the test when
// that header's version or traffic class is not 6 and 0.
func outerFlowLabel(t *testing.T, run func([]byte) (uint32, []byte, error), pkt []byte) uint32 {
	t.Helper()
	ret, out, err := run(pkt)
	if err != nil || ret != tcActRedirect {
		t.Fatalf("verdict = %d, err = %v; want TC_ACT_REDIRECT (%d)", ret, err, tcActRedirect)
	}
	if len(out) < ethHeaderLen+ip6HeaderLen {
		t.Fatalf("output packet too short (%d bytes)", len(out))
	}
	word := binary.BigEndian.Uint32(out[ethHeaderLen : ethHeaderLen+4])
	if word>>28 != 6 || (word>>20)&0xFF != 0 {
		t.Fatalf("outer version/traffic class = %d/%d, want 6/0", word>>28, (word>>20)&0xFF)
	}
	return word & 0xFFFFF
}

// checkFlowLabels checks the labels of one flow's first packet, a second
// packet of the same flow, and other flows: the first is nonzero, the second
// equals it, and the others do not all equal it.
func checkFlowLabels(t *testing.T, first, again uint32, others []uint32) {
	t.Helper()
	if first == 0 {
		t.Error("outer flow label = 0, want a nonzero label from the inner flow")
	}
	if again != first {
		t.Errorf("second packet of one flow got label %#x, first got %#x; one flow must keep one label", again, first)
	}
	seen := map[uint32]bool{first: true}
	for _, l := range others {
		if l == 0 {
			t.Error("another flow got outer flow label 0")
		}
		seen[l] = true
	}
	if len(seen) < 2 {
		t.Errorf("%d flows all got label %#x; flows must spread over labels", len(others)+1, first)
	}
}

// TestUsidEgress_OuterFlowLabelFollowsInnerFlow checks that tenant traffic
// encapsulated toward another node carries an outer flow label from the inner
// flow (RFC 6438), so a fabric hash can spread one node pair's traffic over
// several links: by 5-tuple for IPv6 and IPv4 TCP, and by addresses and
// protocol for ICMPv6, which has no ports.
func TestUsidEgress_OuterFlowLabelFollowsInnerFlow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const tableID = 8
	setUpEgressRouteAttachment(t, objs, 0x123456, 0x200, tableID)
	setUpNodeSIDBase(t, objs, netip.MustParseAddr("2001:db8:ff01:1:e000::"), 0x200)
	route := UsidEgressRouteValue{
		Sid:         netip.MustParseAddr("2001:db8:ff09:9:e001::").As16(),
		LinkIfindex: 1,
		Dmac:        [6]byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA},
		Smac:        [6]byte{0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB},
	}
	v6Dst := netip.MustParseAddr("2001:db8:ffff::")
	v4Dst := netip.MustParseAddr("172.40.10.0")
	if err := objs.EgressRouteTable.Put(egressRouteKey(tableID, egressRouteFamilyINET6, v6Dst, 64), route); err != nil {
		t.Fatalf("populate IPv6 egress route: %v", err)
	}
	if err := objs.EgressRouteTable.Put(egressRouteKey(tableID, egressRouteFamilyINET4, v4Dst, 24), route); err != nil {
		t.Fatalf("populate IPv4 egress route: %v", err)
	}
	run := objs.UsidEgress.Test

	t.Run("ipv6 tcp", func(t *testing.T) {
		src, dst := netip.MustParseAddr("fd20:70::1"), netip.MustParseAddr("2001:db8:ffff::1")
		label := func(sport uint16) uint32 {
			return outerFlowLabel(t, run, buildPlainV6PacketWithL4Ports(t, src, dst, sport, 443))
		}
		var others []uint32
		for sport := uint16(40001); sport < 40008; sport++ {
			others = append(others, label(sport))
		}
		checkFlowLabels(t, label(40000), label(40000), others)
	})

	t.Run("ipv4 tcp", func(t *testing.T) {
		src, dst := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("172.40.10.2")
		label := func(sport uint16) uint32 {
			return outerFlowLabel(t, run, buildPlainV4PacketWithL4Ports(t, src, dst, sport, 443))
		}
		var others []uint32
		for sport := uint16(40001); sport < 40008; sport++ {
			others = append(others, label(sport))
		}
		checkFlowLabels(t, label(40000), label(40000), others)
	})

	t.Run("icmpv6 without ports", func(t *testing.T) {
		const echoRequest = 128
		src := netip.MustParseAddr("fd20:70::1")
		label := func(host byte) uint32 {
			dst := v6Dst.As16()
			dst[15] = host
			return outerFlowLabel(t, run,
				buildPlainV6PacketWithICMPv6Type(t, src, netip.AddrFrom16(dst), echoRequest))
		}
		var others []uint32
		for host := byte(2); host < 9; host++ {
			others = append(others, label(host))
		}
		checkFlowLabels(t, label(1), label(1), others)
	})
}

// TestUsidServiceEgress_OuterFlowLabelFollowsInnerFlow checks the same for a
// private-service request carried in the service tunnel to a remote producer.
func TestUsidServiceEgress_OuterFlowLabelFollowsInnerFlow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	const servicePort = uint16(8443)
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, 7)
	setServiceIdentity(t, objs, 1)
	setUpNodeSIDBase(t, objs, netip.MustParseAddr("fd00:1:2:3::"), 0x100)
	service := netip.MustParseAddr("fd20:70::100")
	consumer := netip.MustParseAddr("fd20:70::2")
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{LinkIfindex: 1}); err != nil {
		t.Fatalf("populate public uplink: %v", err)
	}
	if err := objs.ServiceRouteTable.Put(serviceRouteKey(service),
		UsidServiceRouteValue{Mode: 2, ConsumerToken: 1, GrantId: [16]byte{1, 2, 3, 4},
			TargetSid: netip.MustParseAddr("fd00:9:8:7:e000::").As16(), BackendAddr: service.As16()}); err != nil {
		t.Fatalf("populate remote service route: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(UsidServiceAccessKey{IngressIfindex: 1, Family: egressRouteFamilyINET6,
		Protocol: 6, Port: bits.ReverseBytes16(servicePort), Addr: service.As16()},
		UsidServiceAccessValue{AttachmentToken: 1}); err != nil {
		t.Fatalf("populate service access: %v", err)
	}

	label := func(sport uint16) uint32 {
		return outerFlowLabel(t, objs.UsidServiceEgress.Test,
			buildPlainV6PacketWithL4Ports(t, consumer, service, sport, servicePort))
	}
	var others []uint32
	for sport := uint16(49153); sport < 49160; sport++ {
		others = append(others, label(sport))
	}
	checkFlowLabels(t, label(49152), label(49152), others)
}
