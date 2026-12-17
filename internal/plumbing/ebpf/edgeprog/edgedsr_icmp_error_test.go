// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprog

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

const (
	icmpv6DestUnreach  = 1
	icmpv6TimeExceeded = 3
	icmpv6EchoRequest  = 128
	icmpTimeExceeded   = 11
	ipprotoIPv6        = 41 // the outer header's Next Header for an IPv6 inner packet

	errListenPort = 8080
	errClientPort = 41000
)

var (
	errVIP6    = netip.MustParseAddr("2001:db8::100")
	errClient6 = netip.MustParseAddr("2001:db8:ffff::1")
	errRouter6 = netip.MustParseAddr("2001:db8:eeee::1")
	errRouter4 = netip.MustParseAddr("203.0.113.1")
	errUSIDs   = []netip.Addr{
		netip.MustParseAddr("fc00:1:2::a1b2"),
		netip.MustParseAddr("fc00:1:3::a1b2"),
	}
)

// buildICMP6Error builds an ICMPv6 error from src to dst quoting quote. word is
// the four type-specific bytes, the MTU for a Packet Too Big. The checksum is
// left zero: the gateway neither checks nor changes it.
func buildICMP6Error(dst, src netip.Addr, typ, code uint8, word uint32, quote []byte) []byte {
	pkt := []byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x86, 0xDD}
	plen := icmpLen + len(quote)
	pkt = append(pkt, 0x60, 0, 0, 0, byte(plen>>8), byte(plen), ipprotoICMPv6, 64)
	s, d := src.As16(), dst.As16()
	pkt = append(pkt, s[:]...)
	pkt = append(pkt, d[:]...)
	pkt = append(pkt, typ, code, 0, 0)
	pkt = binary.BigEndian.AppendUint32(pkt, word)
	return append(pkt, quote...)
}

// buildICMP4Error is buildICMP6Error for IPv4, with padding bytes past the
// total length as a short frame carries.
func buildICMP4Error(dst, src netip.Addr, typ, code uint8, word uint32, quote []byte, padding int) []byte {
	pkt := []byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x08, 0x00}
	hdr := make([]byte, ip4Len)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:4], uint16(ip4Len+icmpLen+len(quote)))
	hdr[8] = 64
	hdr[9] = ipprotoICMP
	s, d := src.As4(), dst.As4()
	copy(hdr[12:16], s[:])
	copy(hdr[16:20], d[:])
	binary.BigEndian.PutUint16(hdr[10:12], ipv4Checksum(hdr))
	pkt = append(pkt, hdr...)
	msg := []byte{typ, code, 0, 0}
	msg = binary.BigEndian.AppendUint32(msg, word)
	msg = append(msg, quote...)
	binary.BigEndian.PutUint16(msg[2:4], ipv4Checksum(msg))
	pkt = append(pkt, msg...)
	return append(pkt, make([]byte, padding)...)
}

// putErrVIP6 loads a TCP listener on errVIP6 with the two errUSIDs backends,
// slots alternating, and registers the address in vip_addr_table.
func putErrVIP6(t *testing.T, objs *EdgedsrObjects) EdgedsrVipKey {
	t.Helper()
	var value EdgedsrVipValue
	value.BackendCount = uint32(len(errUSIDs))
	for i, u := range errUSIDs {
		value.Backends[i] = EdgedsrBackend{
			Addr: netip.AddrFrom16([16]byte{0xfd, 0x20, 15: byte(5 + i)}).As16(),
			Port: bswap16(30080),
			Usid: u.As16(),
		}
	}
	for i := range value.MaglevTable {
		value.MaglevTable[i] = uint8(i % len(errUSIDs))
	}
	key := vipKey(ipprotoTCP, errListenPort, errVIP6)
	if err := objs.VipTable.Put(key, value); err != nil {
		t.Fatalf("populate vip_table: %v", err)
	}
	if err := objs.VipAddrTable.Put(vipAddrKey(errVIP6), EdgedsrVipAddrValue{Generation: 1}); err != nil {
		t.Fatalf("populate vip_addr_table: %v", err)
	}
	if err := objs.EncapConfigTable.Put(uint32(0), EdgedsrEncapConfig{EncapSrc: testEncap.As16()}); err != nil {
		t.Fatalf("populate encap_config_table: %v", err)
	}
	return key
}

// outerDst is the outer IPv6 destination of an encapsulated frame.
func outerDst(t *testing.T, out []byte) netip.Addr {
	t.Helper()
	if len(out) < ethLen+ip6Len {
		t.Fatalf("output is %d bytes, too short for an outer IPv6 header", len(out))
	}
	return addrAt(out[ethLen:], 24)
}

// reply6 is the backend's reply from the VIP's listener to the client, as a
// router quotes it: its IPv6 header and the start of its TCP header.
func reply6(t *testing.T) []byte {
	t.Helper()
	return buildL4Packet(t, ipprotoTCP, errClient6, errVIP6, errListenPort, errClientPort,
		make([]byte, 1200))[ethLen : ethLen+ip6Len+8]
}

func reply4(t *testing.T) []byte {
	t.Helper()
	return buildIPv4Packet(t, ipprotoTCP, testClient4, testVIP4, errListenPort, errClientPort,
		make([]byte, 1200), ip4Opts{fragOff: ipDF})[ethLen : ethLen+ip4Len+8]
}

// emptyBucket drains every CPU's credit in a token-bucket map.
func emptyBucket(t *testing.T, m *ebpf.Map) {
	t.Helper()
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatalf("possible CPUs: %v", err)
	}
	empty := make([]icmpBucket, cpus)
	for i := range empty {
		empty[i] = icmpBucket{LastNs: math.MaxUint64}
	}
	if err := m.Put(uint32(0), empty); err != nil {
		t.Fatalf("empty token bucket: %v", err)
	}
}

func assertNoDrops(t *testing.T, objs *EdgedsrObjects) {
	t.Helper()
	for i := range DropReasonCount {
		if got := sumPerCPU(t, objs.DropReasons, i); got != 0 {
			t.Errorf("drop_reasons[%s] = %d, want 0", DropReasonNames[i], got)
		}
	}
}

// TestEdgeLB_ForwardsICMP6ErrorToTheFlowsBackend covers an ICMPv6 error a
// router sends about a backend's reply. It is addressed to the VIP, the
// reply's source, so it reaches this gateway. It used to go to this node's
// kernel, which has no socket for the flow, and the backend never lowered its
// path MTU. It now reaches the backend the client's requests reach, inside the
// outer header, byte for byte.
func TestEdgeLB_ForwardsICMP6ErrorToTheFlowsBackend(t *testing.T) {
	cases := []struct {
		name      string
		typ, code uint8
		word      uint32
	}{
		{name: "packet too big", typ: icmpv6PacketTooBig, word: 1280},
		{name: "destination unreachable", typ: icmpv6DestUnreach, code: 1},
		{name: "time exceeded", typ: icmpv6TimeExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireRoot(t)
			narrowFabric(t, fabricMTU, errUSIDs...)
			objs := loadObjects(t)
			key := putErrVIP6(t, objs)

			req := buildL4Packet(t, ipprotoTCP, errVIP6, errClient6, errClientPort, errListenPort, []byte("req"))
			ret, out := runLB(t, objs, req)
			if ret != xdpRedirect {
				t.Fatalf("request verdict = %d, want XDP_REDIRECT (%d)", ret, xdpRedirect)
			}
			backend := outerDst(t, out)

			pkt := buildICMP6Error(errVIP6, errRouter6, tc.typ, tc.code, tc.word, reply6(t))
			ret, out = runLB(t, objs, pkt)
			if ret != xdpRedirect {
				t.Fatalf("error verdict = %d, want XDP_REDIRECT (%d) to the backend", ret, xdpRedirect)
			}
			if got := outerDst(t, out); got != backend {
				t.Errorf("error went to %v, want %v, the backend the flow's requests reach", got, backend)
			}
			outer := out[ethLen:]
			if outer[0]>>4 != 6 || outer[6] != ipprotoIPv6 {
				t.Errorf("outer version/next header = %d/%d, want 6/%d", outer[0]>>4, outer[6], ipprotoIPv6)
			}
			if got := addrAt(outer, 8); got != testEncap {
				t.Errorf("outer source = %v, want the encap source %v", got, testEncap)
			}
			if got := int(binary.BigEndian.Uint16(outer[4:6])); got != len(pkt)-ethLen {
				t.Errorf("outer payload length = %d, want the error's %d", got, len(pkt)-ethLen)
			}
			if string(out[ethLen+ip6Len:]) != string(pkt[ethLen:]) {
				t.Errorf("error was modified:\n got % x\nwant % x", out[ethLen+ip6Len:], pkt[ethLen:])
			}
			assertNoDrops(t, objs)

			var stats EdgedsrVipStatsValue
			if err := objs.VipStatsTable.Lookup(key, &stats); err != nil {
				t.Fatalf("lookup vip_stats_table: %v", err)
			}
			if stats.Packets != 2 || stats.DroppedPackets != 0 {
				t.Errorf("vip_stats packets/dropped = %d/%d, want 2/0", stats.Packets, stats.DroppedPackets)
			}
		})
	}
}

// TestEdgeLB_ForwardsICMP4ErrorToTheFlowsBackend is the IPv4 case, with
// Ethernet padding past the error's total length, which is trimmed before the
// outer header goes on.
func TestEdgeLB_ForwardsICMP4ErrorToTheFlowsBackend(t *testing.T) {
	cases := []struct {
		name      string
		typ, code uint8
		word      uint32
	}{
		{name: "fragmentation needed", typ: icmpDestUnreach, code: icmpFragNeeded, word: 1400},
		{name: "port unreachable", typ: icmpDestUnreach, code: 3},
		{name: "time exceeded", typ: icmpTimeExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireRoot(t)
			narrowFabric4(t, errUSIDs)
			objs := loadObjects(t)
			putIPv4VIP(t, objs, ipprotoTCP, errListenPort, testVIP4, errUSIDs...)

			req := buildIPv4Packet(t, ipprotoTCP, testVIP4, testClient4, errClientPort, errListenPort,
				[]byte("req"), ip4Opts{})
			ret, out := runLB(t, objs, req)
			if ret != xdpRedirect {
				t.Fatalf("request verdict = %d, want XDP_REDIRECT (%d)", ret, xdpRedirect)
			}
			backend := outerDst(t, out)

			pkt := buildICMP4Error(testVIP4, errRouter4, tc.typ, tc.code, tc.word, reply4(t), 6)
			ret, out = runLB(t, objs, pkt)
			if ret != xdpRedirect {
				t.Fatalf("error verdict = %d, want XDP_REDIRECT (%d) to the backend", ret, xdpRedirect)
			}
			assertIPv4Encapsulated(t, pkt, out, backend)
			assertNoDrops(t, objs)
		})
	}
}

// TestEdgeLB_ICMPErrorDrops covers errors addressed to a VIP that cannot be
// forwarded: each is dropped and counted under its reason.
func TestEdgeLB_ICMPErrorDrops(t *testing.T) {
	otherPort := func(q []byte, off int) []byte {
		q = append([]byte{}, q...)
		binary.BigEndian.PutUint16(q[off:off+2], 9999)
		return q
	}
	otherSource6 := func(q []byte) []byte {
		q = append([]byte{}, q...)
		q[8+15] ^= 0xff
		return q
	}
	echoReply6 := func() []byte {
		q := buildL4Packet(t, ipprotoUDP, errClient6, errVIP6, 0, 0, nil)[ethLen : ethLen+ip6Len+8]
		q[6] = ipprotoICMPv6
		q[ip6Len] = 129 // echo reply, from the gateway node's own kernel
		return q
	}
	udp6 := func(q []byte) []byte {
		q = append([]byte{}, q...)
		q[6] = ipprotoUDP
		return q
	}
	cases := []struct {
		name   string
		v4     bool
		build  func(t *testing.T) []byte
		reason uint32
	}{
		{
			name: "IPv6 no listener on the quoted port",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, otherPort(reply6(t), ip6Len))
			},
			reason: DropReasonICMPErrorNoListener,
		},
		{
			name: "IPv6 quoted protocol has no listener",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, udp6(reply6(t)))
			},
			reason: DropReasonICMPErrorNoListener,
		},
		{
			name: "IPv6 quote is ICMPv6",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, echoReply6())
			},
			reason: DropReasonICMPErrorNoListener,
		},
		{
			name: "IPv6 quote not sourced from the VIP",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, otherSource6(reply6(t)))
			},
			reason: DropReasonICMPErrorNoListener,
		},
		{
			name: "IPv6 quote too short for ports",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, reply6(t)[:ip6Len+2])
			},
			reason: DropReasonICMPErrorTruncated,
		},
		{
			name: "IPv4 no listener on the quoted port",
			v4:   true,
			build: func(t *testing.T) []byte {
				return buildICMP4Error(testVIP4, errRouter4, icmpDestUnreach, icmpFragNeeded, 1400,
					otherPort(reply4(t), ip4Len), 0)
			},
			reason: DropReasonICMPErrorNoListener,
		},
		{
			name: "IPv4 quote too short for ports",
			v4:   true,
			build: func(t *testing.T) []byte {
				return buildICMP4Error(testVIP4, errRouter4, icmpDestUnreach, icmpFragNeeded, 1400,
					reply4(t)[:ip4Len+2], 0)
			},
			reason: DropReasonICMPErrorTruncated,
		},
		{
			name: "IPv4 quote too short for its header",
			v4:   true,
			build: func(t *testing.T) []byte {
				return buildICMP4Error(testVIP4, errRouter4, icmpTimeExceeded, 0, 0, reply4(t)[:12], 0)
			},
			reason: DropReasonICMPErrorTruncated,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			if tc.v4 {
				putIPv4VIP(t, objs, ipprotoTCP, errListenPort, testVIP4, errUSIDs...)
			} else {
				putErrVIP6(t, objs)
			}
			if ret, _ := runLB(t, objs, tc.build(t)); ret != xdpDrop {
				t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
			}
			for i := range DropReasonCount {
				want := uint64(0)
				if i == tc.reason {
					want = 1
				}
				if got := sumPerCPU(t, objs.DropReasons, i); got != want {
					t.Errorf("drop_reasons[%s] = %d, want %d", DropReasonNames[i], got, want)
				}
			}
		})
	}
}

// TestEdgeLB_ICMPErrorRateLimited covers the forwarding bucket refusing a
// forward: the error is dropped, counted as icmp_rate_limited and against the
// listener.
func TestEdgeLB_ICMPErrorRateLimited(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	key := putErrVIP6(t, objs)
	emptyBucket(t, objs.IcmpFwdRateBucket)

	pkt := buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, reply6(t))
	if ret, _ := runLB(t, objs, pkt); ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonICMPRateLimited); got != 1 {
		t.Errorf("drop_reasons[icmp_rate_limited] = %d, want 1", got)
	}
	var stats EdgedsrVipStatsValue
	if err := objs.VipStatsTable.Lookup(key, &stats); err != nil {
		t.Fatalf("lookup vip_stats_table: %v", err)
	}
	if stats.Packets != 1 || stats.DroppedPackets != 1 {
		t.Errorf("vip_stats packets/dropped = %d/%d, want 1/1", stats.Packets, stats.DroppedPackets)
	}
}

// TestEdgeLB_UnclaimedICMPPassesThrough covers ICMP the gateway leaves to the
// kernel: a message that is not an error, and an error to an address with no
// listeners. Both pass unmodified with nothing counted.
func TestEdgeLB_UnclaimedICMPPassesThrough(t *testing.T) {
	other6 := netip.MustParseAddr("2001:db8::200")
	other4 := netip.MustParseAddr("192.0.2.20")
	cases := []struct {
		name  string
		build func(t *testing.T) []byte
	}{
		{
			name: "IPv6 echo request to a VIP",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(errVIP6, errClient6, icmpv6EchoRequest, 0, 1, []byte("ping"))
			},
		},
		{
			name: "IPv6 error to another address",
			build: func(t *testing.T) []byte {
				return buildICMP6Error(other6, errRouter6, icmpv6PacketTooBig, 0, 1280, reply6(t))
			},
		},
		{
			name: "IPv4 echo request to a VIP",
			build: func(t *testing.T) []byte {
				return buildICMP4Error(testVIP4, testClient4, 8, 0, 1, []byte("ping"), 0)
			},
		},
		{
			name: "IPv4 error to another address",
			build: func(t *testing.T) []byte {
				return buildICMP4Error(other4, errRouter4, icmpDestUnreach, icmpFragNeeded, 1400, reply4(t), 0)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			putErrVIP6(t, objs)
			putIPv4VIP(t, objs, ipprotoTCP, errListenPort, testVIP4, errUSIDs...)

			pkt := tc.build(t)
			ret, out := runLB(t, objs, pkt)
			if ret != xdpPass {
				t.Fatalf("verdict = %d, want XDP_PASS (%d)", ret, xdpPass)
			}
			if string(out) != string(pkt) {
				t.Errorf("packet mutated:\n in: % x\nout: % x", pkt, out)
			}
			assertNoDrops(t, objs)
		})
	}
}

// TestEdgeLB_ForwardedErrorsKeepTheirOwnBucket covers a flood of forged errors
// to a VIP. Forwarding spends its own bucket, so a drained forwarding bucket
// still leaves the gateway its Packet Too Big to a client, and a drained
// gateway bucket still lets an error through.
func TestEdgeLB_ForwardedErrorsKeepTheirOwnBucket(t *testing.T) {
	t.Run("forwarding bucket empty", func(t *testing.T) {
		f := newPTBFixture(t)
		emptyBucket(t, f.objs.IcmpFwdRateBucket)
		if ret, _ := f.run(t, make([]byte, bigPayload)); ret != xdpRedirect {
			t.Fatalf("verdict = %d, want XDP_REDIRECT (%d): the Packet Too Big to the client", ret, xdpRedirect)
		}
		if got := sumPerCPU(t, f.objs.DropReasons, DropReasonICMPRateLimited); got != 0 {
			t.Errorf("drop_reasons[icmp_rate_limited] = %d, want 0", got)
		}
	})
	t.Run("gateway bucket empty", func(t *testing.T) {
		requireRoot(t)
		narrowFabric(t, fabricMTU, errUSIDs...)
		objs := loadObjects(t)
		putErrVIP6(t, objs)
		emptyBucket(t, objs.IcmpRateBucket)
		pkt := buildICMP6Error(errVIP6, errRouter6, icmpv6PacketTooBig, 0, 1280, reply6(t))
		if ret, _ := runLB(t, objs, pkt); ret != xdpRedirect {
			t.Fatalf("verdict = %d, want XDP_REDIRECT (%d): the error forwarded", ret, xdpRedirect)
		}
		assertNoDrops(t, objs)
	})
}
