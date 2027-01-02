// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// The errors a workload sends about a dedicated IPv4 flow. The workload holds a
// rule, so its flows to the IPv4 internet leave from an exit address, and the
// ICMPv6 error it sends about a reply (Packet Too Big, for one) has to leave the
// shard as the ICMPv4 error that exit address would have sent.

// tooBig is the Packet Too Big, reporting an MTU of 1280, that the workload at
// src sends to the peer to about a packet it received from the peer quoted,
// bound for the workload's port dport, as it arrives encapsulated at the shard.
func (f exitV4) tooBig(t *testing.T, src, to, quoted netip.Addr, dport uint16) []byte {
	t.Helper()
	quote := buildUDPPacket(t, src, quoted, encappedDstPort, dport, make([]byte, 100))[ethLen:]
	return encapsulate(sidWithArgument(f.shardSID, exitTenantArg), f.backendUSID,
		buildICMPv6Packet(src, to, icmpMessage(icmpv6PacketTooBig, 0, 1280, quote)))
}

// assertErrorFrom checks that out is the ICMPv4 Fragmentation Needed the shard
// sends the peer for a Packet Too Big: from the address the flow left from, to
// the peer, quoting the packet as the peer sent it to that address and port.
func assertErrorFrom(t *testing.T, out []byte, from, peer netip.Addr, port uint16) {
	t.Helper()
	if len(out) < ethLen+ip4Len+icmpLen+ip4Len+8 {
		t.Fatalf("output is %d bytes, too short for a translated error: % x", len(out), out)
	}
	ip4 := out[ethLen:]
	if ip4[0] != 0x45 || ip4[9] != ipprotoICMP {
		t.Fatalf("version/IHL = %#x, protocol = %d, want 0x45 and ICMP", ip4[0], ip4[9])
	}
	if got := netip.AddrFrom4([4]byte(ip4[12:16])); got != from {
		t.Errorf("error source = %v, want the flow's address %v", got, from)
	}
	if got := netip.AddrFrom4([4]byte(ip4[16:20])); got != peer {
		t.Errorf("error destination = %v, want the peer %v", got, peer)
	}
	assertIPv4HeaderChecksum(t, ip4)

	msg := ip4[ip4Len : ip4Len+icmpLen+ip4Len+8]
	if msg[0] != icmpDestUnreach || msg[1] != 4 {
		t.Errorf("type/code = %d/%d, want %d/4 (Fragmentation Needed)", msg[0], msg[1], icmpDestUnreach)
	}
	if got := binary.BigEndian.Uint16(msg[6:8]); got != 1260 {
		t.Errorf("next-hop MTU = %d, want 1260: the 1280 reported less the 20 bytes IPv4 saves", got)
	}
	assertICMP4Checksum(t, msg)

	q := msg[icmpLen:]
	if got := netip.AddrFrom4([4]byte(q[12:16])); got != peer {
		t.Errorf("quoted source = %v, want the peer %v", got, peer)
	}
	if got := netip.AddrFrom4([4]byte(q[16:20])); got != from {
		t.Errorf("quoted destination = %v, want %v", got, from)
	}
	assertIPv4HeaderChecksum(t, q)
	if got := binary.BigEndian.Uint16(q[ip4Len+2 : ip4Len+4]); got != port {
		t.Errorf("quoted destination port = %d, want the session's port %d", got, port)
	}
}

// TestExitV4_WorkloadErrorLeavesFromTheExitAddress covers a Packet Too Big the
// workload sends about a dedicated flow: it is translated and sent from the
// flow's exit address, with the session's port in the quote, not from the
// shard's shared address.
func TestExitV4_WorkloadErrorLeavesFromTheExitAddress(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	_, port := f.leftFrom(t, src)

	ret, out := f.run(t, f.tooBig(t, src, f.synth, f.synth, encappedSrcPort))
	assertLeftFromDatapath(t, ret)
	assertErrorFrom(t, out, a, f.peer4, port)
}

// TestExitV4_WorkloadErrorSharedFlowIsUnchanged covers the same error about a
// shared flow while a dedicated session is open: it still leaves from the
// shared address with the shared session's port.
func TestExitV4_WorkloadErrorSharedFlowIsUnchanged(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	// A dedicated session is live, so the shared lookup is not the only one.
	f.leftFrom(t, srcFor(exitBlock, "198.51.100.1"))

	// An address outside the allow-list leaves from the shared address.
	shared := srcFor(exitBlock, "203.0.113.5")
	from, port := f.leftFrom(t, shared)
	if from != f.shardPub4 {
		t.Fatalf("flow left from %v, want the shared address %v", from, f.shardPub4)
	}

	ret, out := f.run(t, f.tooBig(t, shared, f.synth, f.synth, encappedSrcPort))
	assertLeftFromDatapath(t, ret)
	assertErrorFrom(t, out, f.shardPub4, f.peer4, port)
}

// TestExitV4_WorkloadErrorQuotedSourceMustMatchItsDestination covers an error
// whose quoted packet came from a different peer than the one it is sent to.
// Both peers have live dedicated sessions, so the quote alone would find a
// session; the error is dropped because it would tell one peer about another's
// packet.
func TestExitV4_WorkloadErrorQuotedSourceMustMatchItsDestination(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	other4 := netip.MustParseAddr("8.8.8.8")
	other := synthesize(nat64Prefix, other4)

	f.leftFrom(t, src)
	f.leftFromTo(t, src, other)

	// Sanity: each peer's own error is translated.
	ret, out := f.run(t, f.tooBig(t, src, other, other, encappedSrcPort))
	assertLeftFromDatapath(t, ret)
	if got := netip.AddrFrom4([4]byte(out[ethLen+16 : ethLen+20])); got != other4 {
		t.Fatalf("error for the second peer went to %v, want %v", got, other4)
	}

	before := dropCount(t, f, DropReasonNatICMPUntranslatable)
	ret, _ = f.run(t, f.tooBig(t, src, other, f.synth, encappedSrcPort))
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := dropCount(t, f, DropReasonNatICMPUntranslatable) - before; got != 1 {
		t.Errorf("drop_reasons[icmp_untranslatable] rose by %d, want 1", got)
	}
}

// TestExitV4_WorkloadErrorRefusals covers the errors about a dedicated flow that
// are not translated: one quoting a port no session holds, and one about a flow
// whose address was suspended after it opened.
func TestExitV4_WorkloadErrorRefusals(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	f.leftFrom(t, src)

	t.Run("NoSessionForTheFlow", func(t *testing.T) {
		before := dropCount(t, f, DropReasonNatICMPUntranslatable)
		ret, _ := f.run(t, f.tooBig(t, src, f.synth, f.synth, encappedSrcPort+1))
		if ret != xdpDrop {
			t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
		}
		if got := dropCount(t, f, DropReasonNatICMPUntranslatable) - before; got != 1 {
			t.Errorf("drop_reasons[icmp_untranslatable] rose by %d, want 1", got)
		}
	})

	t.Run("SuspendedAddress", func(t *testing.T) {
		putExitAddr(t, f.objs, "198.51.100.1/32", 1, ExitAddrFlagSuspended, 0)
		before := dropCount(t, f, DropReasonNatExitSuspended)
		ret, _ := f.run(t, f.tooBig(t, src, f.synth, f.synth, encappedSrcPort))
		if ret != xdpDrop {
			t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
		}
		if got := dropCount(t, f, DropReasonNatExitSuspended) - before; got != 1 {
			t.Errorf("drop_reasons[exit_suspended] rose by %d, want 1", got)
		}
	})
}
