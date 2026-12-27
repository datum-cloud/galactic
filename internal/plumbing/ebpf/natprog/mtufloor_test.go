// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"testing"
)

var tooBigMTUs = []struct {
	reported uint32
	want6    uint32
	want4    uint32
}{
	{reported: 0, want6: 1280, want4: 1260},
	{reported: 1, want6: 1280, want4: 1260},
	{reported: 68, want6: 1280, want4: 1260},
	{reported: 88, want6: 1280, want4: 1260},
	{reported: 576, want6: 1280, want4: 1260},
	{reported: 1260, want6: 1280, want4: 1260},
	{reported: 1279, want6: 1280, want4: 1260},
	{reported: 1280, want6: 1280, want4: 1260},
	{reported: 1281, want6: 1281, want4: 1261},
	{reported: 1500, want6: 1500, want4: 1480},
	{reported: 65555, want6: 65555, want4: 65535},
	{reported: 65556, want6: 65556, want4: 65535},
	{reported: 0xFFFFFFFF, want6: 0xFFFFFFFF, want4: 65535},
}

var quoteLens = []struct {
	name  string
	bytes int
}{
	{name: "whole quote", bytes: ip6Len + udpLen + 100},
	{name: "odd length quote", bytes: ip6Len + udpLen + 33},
	{name: "shortest quote", bytes: ip6Len + udpLen},
}

func TestNat66TenantICMPError_MTUFloor(t *testing.T) {
	for _, q := range quoteLens {
		for _, m := range tooBigMTUs {
			t.Run(fmt.Sprintf("%s/%d", q.name, m.reported), func(t *testing.T) {
				f := newNAT66Fixture(t)
				f.sendUDP(t)
				quoted := f.peerQuote(t, f.peer, encappedSrcPort)[:q.bytes]
				ret, out := f.run(t, f.tenantError(f.peer, icmpv6PacketTooBig, 0, m.reported, quoted))
				assertLeftFromDatapath(t, ret)

				msg := out[ethLen+ip6Len:]
				if msg[0] != icmpv6PacketTooBig || msg[1] != 0 {
					t.Errorf("type/code = %d/%d, want %d/0", msg[0], msg[1], icmpv6PacketTooBig)
				}
				if got := binary.BigEndian.Uint32(msg[4:8]); got != m.want6 {
					t.Errorf("MTU = %d, want %d", got, m.want6)
				}
				assertICMP6Checksum(t, f.shardPub, f.peer, msg)
			})
		}
	}
}

func TestNat66ICMPReturn_MTUFloor(t *testing.T) {
	router := netip.MustParseAddr("2001:db8:7777::1")
	for _, m := range tooBigMTUs {
		t.Run(strconv.FormatUint(uint64(m.reported), 10), func(t *testing.T) {
			f := newNAT66Fixture(t)
			quoted := f.sendUDP(t)[ethLen:][:ip6Len+udpLen]
			before := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
			ret, out := f.run(t, buildICMPv6Packet(router, f.shardPub,
				icmpMessage(icmpv6PacketTooBig, 0, m.reported, quoted)))

			msg := f.assertReencapsulated(t, ret, before, out)[ip6Len:]
			if got := binary.BigEndian.Uint32(msg[4:8]); got != m.want6 {
				t.Errorf("MTU = %d, want %d", got, m.want6)
			}
			assertICMP6Checksum(t, router, f.backend, msg)
		})
	}
}

func TestNat64TenantICMPError_MTUFloor(t *testing.T) {
	for _, q := range quoteLens {
		for _, m := range tooBigMTUs {
			t.Run(fmt.Sprintf("%s/%d", q.name, m.reported), func(t *testing.T) {
				f := newNAT64Fixture(t, 0)
				f.sendUDP64(t, []byte("out"))
				quoted := f.peerQuote(t, f.synth, encappedSrcPort)[:q.bytes]
				ret, out := f.run(t, f.tenantError(f.synth, icmpv6PacketTooBig, 0, m.reported, quoted))
				assertLeftFromDatapath(t, ret)

				msg := out[ethLen+ip4Len:][:icmpLen+ip4Len+udpLen]
				if msg[0] != icmpDestUnreach || msg[1] != 4 {
					t.Errorf("type/code = %d/%d, want %d/4", msg[0], msg[1], icmpDestUnreach)
				}
				if got := binary.BigEndian.Uint32(msg[4:8]); got != m.want4 {
					t.Errorf("MTU word = %d, want %d", got, m.want4)
				}
				assertICMP4Checksum(t, msg)
			})
		}
	}
}

func TestNat66TenantICMPError_FloorSparesOtherErrors(t *testing.T) {
	f := newNAT66Fixture(t)
	f.sendUDP(t)
	quoted := f.peerQuote(t, f.peer, encappedSrcPort)
	ret, out := f.run(t, f.tenantError(f.peer, icmpv6ParamProblem, 0, 6, quoted))
	assertLeftFromDatapath(t, ret)
	msg := out[ethLen+ip6Len:]
	if got := binary.BigEndian.Uint32(msg[4:8]); got != 6 {
		t.Errorf("parameter problem pointer = %d, want 6", got)
	}
	assertICMP6Checksum(t, f.shardPub, f.peer, msg)
}
