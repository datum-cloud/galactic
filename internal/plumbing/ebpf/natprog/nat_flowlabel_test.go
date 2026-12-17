// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// mirrorFlowLabel mirrors nat.c's flow_label over the inner IPv6 packet inner:
// FNV-1a over its addresses and next header, then its four port bytes when it
// carries TCP or UDP, then fmix32, keeping the low 20 bits and turning 0 into 1.
func mirrorFlowLabel(inner []byte) uint32 {
	h := uint32(2166136261)
	mix := func(b byte) {
		h ^= uint32(b)
		h *= 16777619
	}
	for _, b := range inner[8:40] {
		mix(b)
	}
	mix(inner[6])
	if inner[6] == 6 || inner[6] == 17 {
		for _, b := range inner[40:44] {
			mix(b)
		}
	}
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	h &= 0xFFFFF
	if h == 0 {
		return 1
	}
	return h
}

// returnLegFlowLabel checks the outer header of a return-leg packet out and
// returns its flow label: version 6, traffic class 0, and the label
// flow_label gives the inner packet that follows.
func returnLegFlowLabel(t *testing.T, out []byte) uint32 {
	t.Helper()
	if len(out) < ethLen+ip6Len+ip6Len+4 {
		t.Fatalf("output packet too short (%d bytes)", len(out))
	}
	word := binary.BigEndian.Uint32(out[ethLen : ethLen+4])
	if word>>28 != 6 || (word>>20)&0xFF != 0 {
		t.Fatalf("outer version/traffic class = %d/%d, want 6/0", word>>28, (word>>20)&0xFF)
	}
	label := word & 0xFFFFF
	if want := mirrorFlowLabel(out[ethLen+ip6Len:]); label != want {
		t.Errorf("outer flow label = %#x, want %#x (flow_label of the translated inner packet)", label, want)
	}
	return label
}

// TestNatIngress_ReturnLegFlowLabelFollowsInnerFlow checks that the return
// leg a shard sends back to a tenant node carries a nonzero outer flow label
// from the translated inner flow (RFC 6438), the same for every packet of a
// flow and different across flows, for NAT66 and NAT64 replies.
func TestNatIngress_ReturnLegFlowLabelFollowsInnerFlow(t *testing.T) {
	shardSID := netip.MustParseAddr("fc00:1:2::1")
	shardPub := netip.MustParseAddr("2001:db8:9999::1")
	shardPub4 := netip.MustParseAddr("192.0.2.10")
	backendUSID := netip.MustParseAddr("fc00:3:4::a1b2")
	// NAT64 refuses a non-global IPv4 destination (v4_non_global), so the
	// peer is a global address, as in the NAT64 return-leg test.
	peer4 := netip.MustParseAddr("1.1.1.1")

	tests := []struct {
		name  string
		dest  netip.Addr
		reply func(t *testing.T, masqPort uint16) []byte
		// masqOffset is where the forward leg's output carries the masquerade
		// source port: after an IPv6 header for NAT66, an IPv4 one for NAT64.
		masqOffset int
	}{
		{
			name: "nat66",
			dest: netip.MustParseAddr("2001:db8:9998::1"),
			reply: func(t *testing.T, masqPort uint16) []byte {
				return buildUDPPacket(t, shardPub, netip.MustParseAddr("2001:db8:9998::1"), encappedDstPort,
					masqPort, []byte("reply"))
			},
			masqOffset: ethLen + ip6Len,
		},
		{
			name: "nat64",
			dest: synthesize(nat64Prefix, peer4),
			reply: func(t *testing.T, masqPort uint16) []byte {
				return buildIPv4UDPPacket(t, shardPub4, peer4, encappedDstPort, masqPort, []byte("reply"))
			},
			masqOffset: ethLen + ip4Len,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireRoot(t)
			objs := loadObjects(t)
			if err := objs.ShardConfigTable.Put(uint32(0), nat64ShardConfig(shardSID, shardPub, shardPub4)); err != nil {
				t.Fatalf("populate shard_config_table: %v", err)
			}

			// Each tenant address opens its own connection; the reply to it
			// is that connection's return leg.
			replyFor := func(host byte) []byte {
				t.Helper()
				backend := netip.AddrFrom16([16]byte{0xfd, 0x20, 0, 0x60, 15: host})
				fwd := buildEncappedUDPPacket(t, sidWithArgument(shardSID, 0x123), backendUSID,
					backend, tc.dest, []byte("out"))
				_, fwdOut, err := objs.NatIngress.Test(fwd)
				if err != nil {
					t.Fatalf("forward program test-run: %v", err)
				}
				if len(fwdOut) < tc.masqOffset+2 {
					t.Fatalf("forward output too short (%d bytes)", len(fwdOut))
				}
				return tc.reply(t, binary.BigEndian.Uint16(fwdOut[tc.masqOffset:tc.masqOffset+2]))
			}
			label := func(pkt []byte) uint32 {
				t.Helper()
				_, out, err := objs.NatIngress.Test(pkt)
				if err != nil {
					t.Fatalf("return program test-run: %v", err)
				}
				return returnLegFlowLabel(t, out)
			}

			firstReply := replyFor(5)
			first := label(firstReply)
			if first == 0 {
				t.Error("outer flow label = 0, want a nonzero label from the inner flow")
			}
			if again := label(firstReply); again != first {
				t.Errorf("second reply of one flow got label %#x, first got %#x; one flow must keep one label",
					again, first)
			}
			seen := map[uint32]bool{first: true}
			for host := byte(6); host < 13; host++ {
				seen[label(replyFor(host))] = true
			}
			if len(seen) < 2 {
				t.Errorf("8 flows all got label %#x; flows must spread over labels", first)
			}
		})
	}
}
