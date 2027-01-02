// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// These tests drive the IPv6 dedicated egress path with synthetic packets: a
// workload that holds a rule leaves from the exit address its source selects,
// and replies, errors and pings about the flow find their way back.

const (
	exitRuleA uint32 = 1
	exitRuleB uint32 = 2

	// exitBlockA is the private block of the ruled workload: the fixture's
	// backend, fd20:60::5, sits inside it.
	exitBlockA = "fd20:60::/96"
)

// exitUDPBase and exitAltBase are two /96 bases of the first rule.
const (
	exitBase1 = "2001:db8:e1::/96"
	exitBase2 = "2001:db8:e2::/96"
)

func putExitBases(t *testing.T, f nat66Fixture, rule uint32, bases ...string) {
	t.Helper()
	v := NatExitBases{Count: uint32(len(bases))}
	for i, b := range bases {
		a := netip.MustParsePrefix(b).Addr().As16()
		copy(v.Base[i][:], a[:12])
	}
	if err := f.objs.NatExitBases.Put(rule, v); err != nil {
		t.Fatalf("populate nat_exit_bases %d: %v", rule, err)
	}
}

func exitStatValue(t *testing.T, f nat66Fixture, stat uint32) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := f.objs.NatExitStats.Lookup(stat, &perCPU); err != nil {
		t.Fatalf("read nat_exit_stats[%d]: %v", stat, err)
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

// newExit66 is the NAT66 fixture with rule A in place: the fixture's tenant
// holds fd20:60::/96, and the rule has the two bases above.
func newExit66(t *testing.T, allowed ...string) nat66Fixture {
	t.Helper()
	f := newNAT66Fixture(t)
	putExitRule(t, f.objs, exitRuleA, 100)
	putExitBases(t, f, exitRuleA, exitBase1, exitBase2)
	putExitBlock(t, f.objs, exitTenant{f.backendUSID.String(), 0x123}, exitBlockA, exitRuleA)
	for _, a := range allowed {
		putExitAddr(t, f.objs, a, exitRuleA, 0, 0)
	}
	return f
}

// sendAs sends a tenant UDP datagram from src to dst as the tenant usid with
// Argument arg, and returns the verdict and the packet as it left.
func (f nat66Fixture) sendAs(t *testing.T, usid netip.Addr, arg uint16, src, dst netip.Addr) (uint32, []byte) {
	t.Helper()
	return f.run(t, buildEncappedUDPPacket(t, sidWithArgument(f.shardSID, arg), usid, src, dst, []byte("out")))
}

// leaves sends a flow of the fixture's tenant and requires that it left, from
// the address and port it returns.
func (f nat66Fixture) leaves(t *testing.T, src, dst netip.Addr) (netip.Addr, uint16) {
	t.Helper()
	refusals := []uint32{DropReasonNat66PatExhausted, DropReasonNatExitBudget, DropReasonNatExitTableFull,
		DropReasonNatExitSuspended}
	var before [4]uint64
	for i, r := range refusals {
		before[i] = dropReason(t, f.objs, r)
	}
	ret, out := f.sendAs(t, f.backendUSID, 0x123, src, dst)
	assertLeftFromDatapath(t, ret)
	// A FIB failure drops a packet that was fully translated, and its bytes
	// still show the translation; a refusal is what the counters below tell.
	for i, r := range refusals {
		if dropReason(t, f.objs, r) != before[i] {
			t.Fatalf("flow from %v to %v was refused (drop reason %d), not translated", src, dst, r)
		}
	}
	return addrAt(out, ethLen+8), binary.BigEndian.Uint16(out[ethLen+ip6Len:])
}

// checkUDPChecksum recomputes the translated datagram's checksum.
func checkUDPChecksum(t *testing.T, out []byte) {
	t.Helper()
	udp := append([]byte{}, out[ethLen+ip6Len:]...)
	got := binary.BigEndian.Uint16(udp[6:8])
	udp[6], udp[7] = 0, 0
	var src, dst [16]byte
	copy(src[:], out[ethLen+8:ethLen+24])
	copy(dst[:], out[ethLen+24:ethLen+40])
	if want := udp6Checksum(src, dst, udp); got != want {
		t.Errorf("UDP checksum = %#04x, want %#04x", got, want)
	}
}

// replyTo sends the peer's reply to the exit address and port and returns the
// inner packet as it was re-encapsulated toward the tenant.
func (f nat66Fixture) replyTo(t *testing.T, exit, peer netip.Addr, port uint16) []byte {
	t.Helper()
	fibFailedBefore := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
	ret, out := f.run(t, buildUDPPacket(t, exit, peer, encappedDstPort, port, []byte("reply")))
	return f.assertReencapsulated(t, ret, fibFailedBefore, out)
}

func TestExit66_SelectsAddressUnderEachBase(t *testing.T) {
	// Base 1 serves only the low 16 bits; base 2 serves all 32.
	f := newExit66(t, "2001:db8:e1::/112", "2001:db8:e2::/96")
	peer1 := f.peer
	peer2 := netip.MustParseAddr("2001:db8:9997::1")

	// fd20:60::5 selects 2001:db8:e1::5, inside the first allowed prefix.
	ret, out := f.sendAs(t, f.backendUSID, 0x123, f.backend, peer1)
	assertLeftFromDatapath(t, ret)
	want1 := netip.MustParseAddr("2001:db8:e1::5")
	if got := addrAt(out, ethLen+8); got != want1 {
		t.Fatalf("source under the first base = %v, want %v", got, want1)
	}
	if got := addrAt(out, ethLen+24); got != peer1 {
		t.Errorf("destination = %v, want %v untouched", got, peer1)
	}
	checkUDPChecksum(t, out)
	port1 := binary.BigEndian.Uint16(out[ethLen+ip6Len:])

	// fd20:60::1:5 builds 2001:db8:e1::1:5, outside the first prefix, so the
	// second base serves it: its own address, on the same rule.
	other := netip.MustParseAddr("fd20:60::1:5")
	ret, out = f.sendAs(t, f.backendUSID, 0x123, other, peer2)
	assertLeftFromDatapath(t, ret)
	want2 := netip.MustParseAddr("2001:db8:e2::1:5")
	if got := addrAt(out, ethLen+8); got != want2 {
		t.Fatalf("source under the second base = %v, want %v", got, want2)
	}
	checkUDPChecksum(t, out)
	port2 := binary.BigEndian.Uint16(out[ethLen+ip6Len:])

	// Replies reach the workload, each to its own session.
	inner := f.replyTo(t, want1, peer1, port1)
	if got := addrAt(inner, 24); got != f.backend {
		t.Errorf("first reply destination = %v, want the workload %v", got, f.backend)
	}
	if got := binary.BigEndian.Uint16(inner[ip6Len+2:]); got != encappedSrcPort {
		t.Errorf("first reply port = %d, want the workload's %d", got, encappedSrcPort)
	}
	inner = f.replyTo(t, want2, peer2, port2)
	if got := addrAt(inner, 24); got != other {
		t.Errorf("second reply destination = %v, want the workload %v", got, other)
	}

	// The same flow keeps its address and port, and takes one place.
	_, out = f.sendAs(t, f.backendUSID, 0x123, f.backend, peer1)
	if got := binary.BigEndian.Uint16(out[ethLen+ip6Len:]); got != port1 {
		t.Errorf("second packet of the flow left from port %d, want %d", got, port1)
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 2 {
		t.Errorf("rule sessions = %d, want 2", got)
	}
	if got := sumPerCPU(t, f.objs.DropReasons, DropReasonNat66PatExhausted); got != 0 {
		t.Errorf("pat_exhausted = %d, want 0", got)
	}
}

func TestExit66_AllowListEntriesOfEveryShape(t *testing.T) {
	f := newNAT66Fixture(t)
	putExitRule(t, f.objs, exitRuleA, 100)
	putExitBases(t, f, exitRuleA, "2001:db8:a::/96")
	putExitBlock(t, f.objs, exitTenant{f.backendUSID.String(), 0x123}, exitBlockA, exitRuleA)
	// A single host and, around it, nothing else of that base's /64.
	putExitAddr(t, f.objs, "2001:db8:a::5/128", exitRuleA, 0, 0)

	addr, _ := f.leaves(t, f.backend, f.peer)
	if want := netip.MustParseAddr("2001:db8:a::5"); addr != want {
		t.Fatalf("host entry: source = %v, want %v", addr, want)
	}
	// A neighbour of the host is not allowed: shared address, counted.
	before := exitStatValue(t, f, ExitStatFallback)
	addr, _ = f.leaves(t, netip.MustParseAddr("fd20:60::6"), f.peer)
	if addr != f.shardPub {
		t.Errorf("address outside the host entry: source = %v, want the shared %v", addr, f.shardPub)
	}
	if got := exitStatValue(t, f, ExitStatFallback) - before; got != 1 {
		t.Errorf("fallback_shared rose by %d, want 1", got)
	}

	// A whole /64 holds every address its base can build.
	putExitAddr(t, f.objs, "2001:db8:a::/64", exitRuleA, 0, 0)
	addr, _ = f.leaves(t, netip.MustParseAddr("fd20:60::ffff:ffff"), f.peer)
	if want := netip.MustParseAddr("2001:db8:a::ffff:ffff"); addr != want {
		t.Errorf("/64 entry: source = %v, want %v", addr, want)
	}
}

func TestExit66_OutsideAllowListUsesSharedAddressAndCounts(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/120")
	before := exitStatValue(t, f, ExitStatFallback)

	// fd20:60::1:5 builds addresses outside /120 under both bases.
	addr, port := f.leaves(t, netip.MustParseAddr("fd20:60::1:5"), f.peer)
	if addr != f.shardPub {
		t.Fatalf("source = %v, want the shared address %v", addr, f.shardPub)
	}
	if got := exitStatValue(t, f, ExitStatFallback) - before; got != 1 {
		t.Errorf("fallback_shared rose by %d, want 1", got)
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 0 {
		t.Errorf("a shared flow took %d dedicated sessions", got)
	}
	// The reply comes back through the shared table.
	inner := f.replyTo(t, f.shardPub, f.peer, port)
	if got := addrAt(inner, 24); got != netip.MustParseAddr("fd20:60::1:5") {
		t.Errorf("reply destination = %v", got)
	}
}

func TestExit66_SuspendedAddressDropsFlowsAndReplies(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")

	_, port := f.leaves(t, f.backend, f.peer)

	// Suspend the one address; the longest match is its host entry.
	putExitAddr(t, f.objs, "2001:db8:e1::5/128", exitRuleA, ExitAddrFlagSuspended, 0)

	ret, _ := f.sendAs(t, f.backendUSID, 0x123, f.backend, netip.MustParseAddr("2001:db8:9997::1"))
	if ret != xdpDrop {
		t.Fatalf("flow to a suspended address: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatExitSuspended); got != 1 {
		t.Errorf("exit_suspended after the flow = %d, want 1", got)
	}
	if got := exitStatValue(t, f, ExitStatSuspended); got != 1 {
		t.Errorf("suspended = %d, want 1", got)
	}

	// A reply to an open session is cut off too.
	ret, _ = f.run(t, buildUDPPacket(t, exit, f.peer, encappedDstPort, port, []byte("reply")))
	if ret != xdpDrop {
		t.Errorf("reply to a suspended address: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatExitSuspended); got != 2 {
		t.Errorf("exit_suspended after the reply = %d, want 2", got)
	}

	// Another address of the same prefix is untouched.
	addr, _ := f.leaves(t, netip.MustParseAddr("fd20:60::6"), f.peer)
	if want := netip.MustParseAddr("2001:db8:e1::6"); addr != want {
		t.Errorf("neighbouring address: source = %v, want %v", addr, want)
	}
}

func TestExit66_WorkloadWithoutARuleKeepsTheSharedAddress(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96", "2001:db8:e2::/96")
	otherUSID := netip.MustParseAddr("fc00:3:4::c0de")

	tests := []struct {
		name string
		usid netip.Addr
		arg  uint16
		src  netip.Addr
	}{
		{"AnotherVPCWithTheSameBlock", f.backendUSID, 0x124, f.backend},
		{"AnotherNodeWithTheSameBlock", otherUSID, 0x123, f.backend},
		// Another workload of the same VPC, whose block holds no rule, and
		// whose low bits select an address of the rule.
		{"AnotherWorkloadOfTheVPC", f.backendUSID, 0x123, netip.MustParseAddr("fd20:61::5")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ret, out := f.sendAs(t, tt.usid, tt.arg, tt.src, f.peer)
			assertLeftFromDatapath(t, ret)
			if got := addrAt(out, ethLen+8); got != f.shardPub {
				t.Errorf("source = %v, want the shared %v", got, f.shardPub)
			}
		})
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 0 {
		t.Errorf("rule sessions = %d, want 0", got)
	}
	if got := exitStatValue(t, f, ExitStatFallback); got != 0 {
		t.Errorf("fallback_shared = %d, want 0: these workloads hold no rule", got)
	}
}

func TestExit66_DrainingPrefixKeepsClaimingRepliesUntilItsDeadline(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")
	_, port := f.leaves(t, f.backend, f.peer)

	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, ExitAddrFlagDraining, monoNs(t)+uint64(3600)*1_000_000_000)

	// An open session still gets its replies.
	f.replyTo(t, exit, f.peer, port)

	// A new flow no longer selects the draining prefix.
	addr, _ := f.leaves(t, netip.MustParseAddr("fd20:60::7"), f.peer)
	if addr != f.shardPub {
		t.Errorf("new flow under a draining prefix: source = %v, want the shared %v", addr, f.shardPub)
	}

	// Past the deadline nothing claims the reply, which goes to the host.
	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, ExitAddrFlagDraining, 1)
	reply := buildUDPPacket(t, exit, f.peer, encappedDstPort, port, []byte("late"))
	ret, out := f.run(t, reply)
	if ret != xdpPass || string(out) != string(reply) {
		t.Errorf("reply after the deadline: verdict %d, want an untouched XDP_PASS", ret)
	}
}

func TestExit66_ErrorsAboutADedicatedFlowUseItsExitAddress(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")

	t.Run("TenantPacketTooBig", func(t *testing.T) {
		_, port := f.leaves(t, f.backend, f.peer)
		quoted := f.peerQuote(t, f.peer, encappedSrcPort)
		ret, out := f.run(t, f.tenantError(f.peer, icmpv6PacketTooBig, 0, 1280, quoted))
		assertLeftFromDatapath(t, ret)
		ip6 := out[ethLen:]
		if got := addrAt(ip6, 8); got != exit {
			t.Errorf("error source = %v, want the exit address %v", got, exit)
		}
		msg := ip6[ip6Len:]
		if got := addrAt(msg[icmpLen:], 24); got != exit {
			t.Errorf("quoted destination = %v, want the exit address %v", got, exit)
		}
		if got := binary.BigEndian.Uint16(msg[icmpLen+ip6Len+2:]); got != port {
			t.Errorf("quoted destination port = %d, want %d", got, port)
		}
		assertICMP6Checksum(t, exit, f.peer, msg)
	})

	t.Run("RouterErrorReachesTheWorkload", func(t *testing.T) {
		_, port := f.leaves(t, f.backend, f.peer)
		router := netip.MustParseAddr("2001:db8:7777::1")
		sent := buildUDPPacket(t, f.peer, exit, port, encappedDstPort, make([]byte, 100))[ethLen : ethLen+ip6Len+8]
		fibFailedBefore := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
		ret, out := f.run(t, buildICMPv6Packet(router, exit, icmpMessage(icmpv6PacketTooBig, 0, 1400, sent)))
		inner := f.assertReencapsulated(t, ret, fibFailedBefore, out)
		if got := addrAt(inner, 24); got != f.backend {
			t.Errorf("error destination = %v, want the workload %v", got, f.backend)
		}
		if got := addrAt(inner[ip6Len+icmpLen:], 8); got != f.backend {
			t.Errorf("quoted source = %v, want the workload %v", got, f.backend)
		}
	})

	t.Run("ErrorQuotingAnotherAddressIsRefused", func(t *testing.T) {
		f.leaves(t, f.backend, f.peer)
		other := netip.MustParseAddr("2001:db8:e1::99")
		router := netip.MustParseAddr("2001:db8:7777::1")
		// Addressed to the exit address but quoting another's packet.
		ret, _ := f.run(t, buildICMPv6Packet(router, exit,
			icmpMessage(icmpv6PacketTooBig, 0, 1400,
				buildUDPPacket(t, f.peer, other, 40000, encappedDstPort, nil)[ethLen:ethLen+ip6Len+8])))
		if ret != xdpDrop {
			t.Errorf("error quoting another address's packet: verdict %d, want XDP_DROP", ret)
		}
	})
}

func TestExit66_ShardPacketTooBigComesFromTheExitAddress(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	narrowFabric(t, f.backendUSID, f.peer)
	exit := netip.MustParseAddr("2001:db8:e1::5")

	_, port := f.leaves(t, f.backend, f.peer)
	big := buildUDPPacket(t, exit, f.peer, encappedDstPort, port, make([]byte, bigPayload))
	ret, out := f.run(t, big)
	if ret != xdpRedirect {
		t.Fatalf("verdict = %d, want XDP_REDIRECT (%d): the Packet Too Big routed to its sender", ret, xdpRedirect)
	}
	ip6 := out[ethLen:]
	if got := addrAt(ip6, 8); got != exit {
		t.Errorf("Packet Too Big source = %v, want the exit address %v", got, exit)
	}
	if got := addrAt(ip6, 24); got != f.peer {
		t.Errorf("Packet Too Big destination = %v, want the sender %v", got, f.peer)
	}
	msg := ip6[ip6Len:]
	if msg[0] != icmpv6PacketTooBig {
		t.Errorf("type = %d, want Packet Too Big", msg[0])
	}
	assertICMP6Checksum(t, exit, f.peer, msg)
}

func TestExit66_EchoUsesTheExitAddressAndIsNotAnswered(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")

	out := f.ping(t, f.backendUSID)
	ip6 := out[ethLen:]
	if got := addrAt(ip6, 8); got != exit {
		t.Fatalf("echo source = %v, want the exit address %v", got, exit)
	}
	msg := ip6[ip6Len:]
	assertICMP6Checksum(t, exit, f.peer, msg)
	id := binary.BigEndian.Uint16(msg[4:6])

	fibFailedBefore := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
	reply := buildICMPv6Packet(f.peer, exit, icmpMessage(icmpv6EchoReply, 0, uint32(id)<<16|1, []byte("ping")))
	ret, rout := f.run(t, reply)
	inner := f.assertReencapsulated(t, ret, fibFailedBefore, rout)
	if got := binary.BigEndian.Uint16(inner[ip6Len+4:]); got != fixtureEchoID {
		t.Errorf("reply Identifier = %#04x, want the workload's %#04x", got, fixtureEchoID)
	}

	// Nothing answers a ping of the exit address, whatever the shard does for
	// its own. Turn the responder on, so that the shard's own address answers
	// and only the exit-address check keeps the dedicated one silent.
	if err := f.objs.ShardConfigTable.Put(uint32(0), NatShardConfig{
		ShardSid: f.shardSID.As16(), ShardPubAddr6: f.shardPub.As16(), ServesV6: 1,
		Flags: ShardFlagEchoResponder,
	}); err != nil {
		t.Fatalf("turn the echo responder on: %v", err)
	}
	ret, _ = f.run(t, buildICMPv6Packet(f.peer, f.shardPub, icmpMessage(icmpv6EchoRequest, 0, echoWord(7), nil)))
	assertLeftFromDatapath(t, ret)
	if got := dropReason(t, f.objs, DropReasonNatICMPUnsolicited); got != 0 {
		t.Fatalf("icmp_unsolicited = %d after a ping of the shard's address, want 0 with the responder on", got)
	}

	req := buildICMPv6Packet(f.peer, exit, icmpMessage(icmpv6EchoRequest, 0, echoWord(7), nil))
	ret, _ = f.run(t, req)
	if ret != xdpDrop {
		t.Errorf("Echo Request to an exit address: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatICMPUnsolicited); got != 1 {
		t.Errorf("icmp_unsolicited = %d, want 1", got)
	}
}

func TestExit66_ReplyWithNoSessionIsDropped(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")
	ret, _ := f.run(t, buildUDPPacket(t, exit, f.peer, encappedDstPort, 40001, []byte("x")))
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP: an exit address carries replies only", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNat66NoReturnConn); got != 1 {
		t.Errorf("no_return_conn = %d, want 1", got)
	}
}

// A shard that holds no entry for the address, as a drained shard past its hold
// holds none, claims nothing: the reply goes to the host untouched and does not
// count as a reply with no session.
func TestExit66_ShardHoldingNoEntryForTheAddressPassesItsReplyOn(t *testing.T) {
	f := newExit66(t)
	exit := netip.MustParseAddr("2001:db8:e1::5")
	reply := buildUDPPacket(t, exit, f.peer, encappedDstPort, 40001, []byte("x"))
	ret, out := f.run(t, reply)
	if ret != xdpPass || string(out) != string(reply) {
		t.Fatalf("verdict = %d, want an untouched XDP_PASS: this shard claims no address", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNat66NoReturnConn); got != 0 {
		t.Errorf("no_return_conn = %d, want 0", got)
	}
}

func TestExit66_RuleAtItsBudgetRefusesOnlyItsOwnNewFlows(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	putExitRule(t, f.objs, exitRuleA, 2)

	// Rule B belongs to another workload of the VPC.
	putExitRule(t, f.objs, exitRuleB, 100)
	putExitBases(t, f, exitRuleB, "2001:db8:b1::/96")
	putExitBlock(t, f.objs, exitTenant{f.backendUSID.String(), 0x123}, "fd20:70::/96", exitRuleB)
	putExitAddr(t, f.objs, "2001:db8:b1::/96", exitRuleB, 0, 0)
	rb := netip.MustParseAddr("fd20:70::5")

	peers := []netip.Addr{
		netip.MustParseAddr("2001:db8:9001::1"),
		netip.MustParseAddr("2001:db8:9002::1"),
		netip.MustParseAddr("2001:db8:9003::1"),
	}
	_, port1 := f.leaves(t, f.backend, peers[0])
	f.leaves(t, f.backend, peers[1])

	ret, _ := f.sendAs(t, f.backendUSID, 0x123, f.backend, peers[2])
	if ret != xdpDrop {
		t.Fatalf("third flow of a rule with a budget of 2: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatExitBudget); got != 1 {
		t.Errorf("exit_budget = %d, want 1", got)
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 2 {
		t.Errorf("rule sessions = %d, want 2", got)
	}

	// An open session keeps translating, and so does everyone else.
	f.replyTo(t, netip.MustParseAddr("2001:db8:e1::5"), peers[0], port1)
	_, out := f.sendAs(t, f.backendUSID, 0x123, f.backend, peers[0])
	if got := binary.BigEndian.Uint16(out[ethLen+ip6Len:]); got != port1 {
		t.Errorf("an open session left from port %d, want %d", got, port1)
	}
	addr, _ := f.leaves(t, rb, peers[2])
	if want := netip.MustParseAddr("2001:db8:b1::5"); addr != want {
		t.Errorf("another rule's flow: source = %v, want %v", addr, want)
	}
	addr, _ = f.leaves(t, netip.MustParseAddr("fd20:99::5"), peers[2])
	if addr != f.shardPub {
		t.Errorf("a workload with no rule: source = %v, want the shared %v", addr, f.shardPub)
	}
}

func TestExit66_PortsExhaustedForOneDestinationRefuseOnlyFlowsToIt(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")
	full := netip.MustParseAddr("2001:db8:9001::1")
	free := netip.MustParseAddr("2001:db8:9002::1")

	// Every port of the exit address is held for one destination.
	for port := uint16(32768); port < 32768+28000; port++ {
		key := NatConnKey{Family: 6, Proto: ipprotoUDP, Sport: wire16(encappedDstPort), Dport: wire16(port)}
		key.Saddr = full.As16()
		key.Daddr = exit.As16()
		if err := f.objs.NatExitConnTable.Put(key, NatExitConnValue{ExpiresNs: ^uint64(0)}); err != nil {
			t.Fatalf("hold port %d: %v", port, err)
		}
	}

	ret, _ := f.sendAs(t, f.backendUSID, 0x123, f.backend, full)
	if ret != xdpDrop {
		t.Fatalf("flow to the full destination: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNat66PatExhausted); got != 1 {
		t.Errorf("pat_exhausted = %d, want 1", got)
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 0 {
		t.Errorf("a refused flow left %d sessions counted", got)
	}

	addr, _ := f.leaves(t, f.backend, free)
	if addr != exit {
		t.Errorf("flow to another destination: source = %v, want %v", addr, exit)
	}
	// The shared table is a separate pool and still has room.
	addr, _ = f.leaves(t, netip.MustParseAddr("fd20:99::5"), full)
	if addr != f.shardPub {
		t.Errorf("shared flow to the full destination: source = %v, want %v", addr, f.shardPub)
	}
}
