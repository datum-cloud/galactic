// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// The dedicated IPv4 exit path, tested with synthetic packets through the
// dispatcher. A workload selects its exit address with the low 32 bits of its
// private source, so every case below is a packet whose source is chosen, and
// whose output is read for the source address it left from.

const (
	// exitBlock is the private block of the workload the rules below name.
	exitBlock = "fd20:60::/96"

	// exitTenantArg is the Argument sidWithArgument writes into the shard SID.
	exitTenantArg = 0x123
)

// exitV4 is a NAT64 shard with one tenant, whose rules a test writes.
type exitV4 struct {
	nat64Fixture
	tenant exitTenant
}

func newExitV4(t *testing.T) exitV4 {
	t.Helper()
	f := newNAT64Fixture(t, 0)
	return exitV4{
		nat64Fixture: f,
		tenant:       exitTenant{encapSrc: f.backendUSID.String(), tenantArg: exitTenantArg},
	}
}

// rule gives the workload that owns block the rule id, with budget and the
// allow-list prefixes.
func (f exitV4) rule(t *testing.T, id, budget uint32, block string, prefixes ...string) {
	t.Helper()
	putExitRule(t, f.objs, id, budget)
	putExitBlock(t, f.objs, f.tenant, block, id)
	for _, p := range prefixes {
		putExitAddr(t, f.objs, p, id, 0, 0)
	}
}

// srcFor is the workload source address that selects the IPv4 address v4 in
// block: the block's first 96 bits, then the address.
func srcFor(block string, v4 string) netip.Addr {
	b := netip.MustParsePrefix(block).Addr().As16()
	a := netip.MustParseAddr(v4).As4()
	copy(b[12:], a[:])
	return netip.AddrFrom16(b)
}

// sendFrom sends one UDP datagram from src to dst through the dispatcher, as
// the tenant, and returns the verdict and the packet as it left.
func (f exitV4) sendFrom(t *testing.T, src, dst netip.Addr) (uint32, []byte) {
	t.Helper()
	return f.run(t, buildEncappedUDPPacket(t, sidWithArgument(f.shardSID, exitTenantArg), f.backendUSID,
		src, dst, []byte("out")))
}

// leftFrom sends a datagram from src to the peer and returns the IPv4 source
// and the masquerade port it left with, failing unless it left the datapath.
func (f exitV4) leftFrom(t *testing.T, src netip.Addr) (netip.Addr, uint16) {
	t.Helper()
	return f.leftFromTo(t, src, f.synth)
}

func (f exitV4) leftFromTo(t *testing.T, src, dst netip.Addr) (netip.Addr, uint16) {
	t.Helper()
	ret, out := f.sendFrom(t, src, dst)
	assertLeftFromDatapath(t, ret)
	if len(out) < ethLen+ip4Len+udpLen || binary.BigEndian.Uint16(out[12:14]) != 0x0800 {
		t.Fatalf("output is not a translated IPv4 frame: % x", out)
	}
	return netip.AddrFrom4([4]byte(out[ethLen+12 : ethLen+16])), binary.BigEndian.Uint16(out[ethLen+ip4Len:])
}

// replyTo sends the peer's UDP reply to addr, port and returns the verdict,
// the packet and the fib_lookup_failed count before it ran.
func (f exitV4) replyTo(t *testing.T, addr netip.Addr, port uint16) (uint32, []byte, uint64) {
	t.Helper()
	before := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
	ret, out := f.run(t, buildIPv4UDPPacket(t, addr, f.peer4, encappedDstPort, port, []byte("reply")))
	return ret, out, before
}

// assertReplyReaches checks that a reply to addr, port is translated back to
// the workload at want, from the synthesized address it sent to.
func (f exitV4) assertReplyReaches(t *testing.T, addr netip.Addr, port uint16, want netip.Addr) {
	t.Helper()
	ret, out, before := f.replyTo(t, addr, port)
	inner := f.assertReencapsulated(t, ret, before, out)
	if got := addrAt(inner, 24); got != want {
		t.Errorf("reply to %v reached %v, want the workload %v", addr, got, want)
	}
	if got := addrAt(inner, 8); got != f.synth {
		t.Errorf("reply source = %v, want the synthesized address %v", got, f.synth)
	}
	if got := binary.BigEndian.Uint16(inner[ip6Len+2:]); got != encappedSrcPort {
		t.Errorf("restored destination port = %d, want the workload's own %d", got, encappedSrcPort)
	}
}

func exitStat(t *testing.T, f exitV4, stat uint32) uint64 {
	t.Helper()
	return sumPerCPU(t, f.objs.NatExitStats, stat)
}

func dropCount(t *testing.T, f exitV4, reason uint32) uint64 {
	t.Helper()
	return sumPerCPU(t, f.objs.DropReasons, reason)
}

func monoNs(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatalf("clock_gettime: %v", err)
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

// TestExitV4_SelectsAddressAndRepliesReturn covers the headline case: the
// workload's only input is its source address. Two connections that select A
// and B leave from A and B, each with a valid checksum, and the reply to each
// reaches the workload.
func TestExitV4_SelectsAddressAndRepliesReturn(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")

	a, b := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.77")
	srcA, srcB := srcFor(exitBlock, a.String()), srcFor(exitBlock, b.String())

	ret, out := f.sendFrom(t, srcA, f.synth)
	assertLeftFromDatapath(t, ret)
	ip := out[ethLen : ethLen+ip4Len]
	if got := netip.AddrFrom4([4]byte(ip[12:16])); got != a {
		t.Fatalf("source = %v, want the selected address %v", got, a)
	}
	assertIPv4HeaderChecksum(t, ip)
	udp := out[ethLen+ip4Len:]
	portA := binary.BigEndian.Uint16(udp[0:2])
	zero := append([]byte{}, udp...)
	zero[6], zero[7] = 0, 0
	if got, want := binary.BigEndian.Uint16(udp[6:8]), udp4Checksum(a.As4(), f.peer4.As4(), zero); got != want {
		t.Errorf("UDP checksum = %#04x, want %#04x over the exit address's pseudo-header", got, want)
	}

	gotB, portB := f.leftFrom(t, srcB)
	if gotB != b {
		t.Fatalf("second connection source = %v, want %v", gotB, b)
	}

	f.assertReplyReaches(t, a, portA, srcA)
	f.assertReplyReaches(t, b, portB, srcB)

	if got := exitSessions(t, f.objs, 1); got != 2 {
		t.Errorf("rule sessions = %d, want 2", got)
	}
	if n := countConnRows(t, f.objs); n != 0 {
		t.Errorf("shared nat_conn_table rows = %d, want 0: dedicated flows live in their own table", n)
	}
}

// TestExitV4_LaterPacketsReuseThePort covers a continuing flow: the same flow
// keeps its port and counts as one session.
func TestExitV4_LaterPacketsReuseThePort(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	src := srcFor(exitBlock, "198.51.100.1")

	_, first := f.leftFrom(t, src)
	for range 3 {
		if _, port := f.leftFrom(t, src); port != first {
			t.Fatalf("port changed from %d to %d on the same flow", first, port)
		}
	}
	if got := exitSessions(t, f.objs, 1); got != 1 {
		t.Errorf("rule sessions = %d, want 1", got)
	}
}

// TestExitV4_OutsideAllowListLeavesFromSharedAddress covers the fallback: a
// flow of a ruled workload that selects no allowed address leaves from the
// shared address and is counted, and so is a flow whose address is draining
// out of the list or whose rule is not in effect.
func TestExitV4_OutsideAllowListLeavesFromSharedAddress(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	if err := f.objs.NatExitAddr.Put(exitAddrKey(netip.MustParsePrefix("203.0.113.0/24")),
		NatExitAddrValue{RuleId: 1, Flags: ExitAddrFlagDraining, DeadlineNs: monoNs(t) + 3_600_000_000_000}); err != nil {
		t.Fatalf("populate nat_exit_addr: %v", err)
	}

	tests := []struct {
		name string
		src  netip.Addr
	}{
		// DNS and the like: the low bits name nothing the rule holds.
		{"AddressOutsideTheList", srcFor(exitBlock, "192.0.2.99")},
		{"SmallNumberInTheLowBits", netip.MustParseAddr("fd20:60::5")},
		{"DrainingAddress", srcFor(exitBlock, "203.0.113.9")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := exitStat(t, f, ExitStatFallback)
			got, _ := f.leftFrom(t, tt.src)
			if got != f.shardPub4 {
				t.Errorf("source = %v, want the shared address %v", got, f.shardPub4)
			}
			if d := exitStat(t, f, ExitStatFallback) - before; d != 1 {
				t.Errorf("fallback_shared rose by %d, want 1", d)
			}
		})
	}
	if got := exitSessions(t, f.objs, 1); got != 0 {
		t.Errorf("rule sessions = %d, want 0: a shared flow is not a dedicated session", got)
	}

	// A rule that is not in effect sends the same address from the shared one.
	if err := f.objs.NatExitRule.Put(uint32(1), NatExitRule{Budget: 100}); err != nil {
		t.Fatalf("deactivate rule: %v", err)
	}
	if got, _ := f.leftFrom(t, srcFor(exitBlock, "198.51.100.1")); got != f.shardPub4 {
		t.Errorf("inactive rule: source = %v, want the shared address %v", got, f.shardPub4)
	}
}

// TestExitV4_SuspendedAddress covers the operator's cut-off: a flow selecting a
// suspended address is dropped and counted, and the rest of the list works.
func TestExitV4_SuspendedAddress(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	putExitAddr(t, f.objs, "198.51.100.66/32", 1, ExitAddrFlagSuspended, 0)

	before := dropCount(t, f, DropReasonNatExitSuspended)
	statBefore := exitStat(t, f, ExitStatSuspended)
	ret, _ := f.sendFrom(t, srcFor(exitBlock, "198.51.100.66"), f.synth)
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := dropCount(t, f, DropReasonNatExitSuspended) - before; got != 1 {
		t.Errorf("drop_reasons[exit_suspended] rose by %d, want 1", got)
	}
	if got := exitStat(t, f, ExitStatSuspended) - statBefore; got != 1 {
		t.Errorf("exit stat suspended rose by %d, want 1", got)
	}
	if got := countConnRows(t, f.objs); got != 0 {
		t.Errorf("shared rows = %d, want 0: a dropped flow must not leave from the shared address", got)
	}
	if got := exitSessions(t, f.objs, 1); got != 0 {
		t.Errorf("rule sessions = %d, want 0", got)
	}

	if got, _ := f.leftFrom(t, srcFor(exitBlock, "198.51.100.67")); got != netip.MustParseAddr("198.51.100.67") {
		t.Errorf("neighbouring address left from %v, want itself", got)
	}
}

// TestExitV4_SuspendingCutsOffOpenSessions covers "cut one address off at
// once": a reply to a suspended address is dropped too.
func TestExitV4_SuspendingCutsOffOpenSessions(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.66")
	got, port := f.leftFrom(t, srcFor(exitBlock, a.String()))
	if got != a {
		t.Fatalf("source = %v, want %v", got, a)
	}
	putExitAddr(t, f.objs, "198.51.100.66/32", 1, ExitAddrFlagSuspended, 0)

	before := dropCount(t, f, DropReasonNatExitSuspended)
	ret, _, _ := f.replyTo(t, a, port)
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if n := dropCount(t, f, DropReasonNatExitSuspended) - before; n != 1 {
		t.Errorf("drop_reasons[exit_suspended] rose by %d, want 1", n)
	}
}

// TestExitV4_UnruledWorkloadsKeepTheSharedAddress covers isolation. A workload
// with no rule, one in another VPC or on another node with the same private
// block, and another workload of this VPC whose low bits name a dedicated
// address, all leave from the shared address.
func TestExitV4_UnruledWorkloadsKeepTheSharedAddress(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	selecting := srcFor(exitBlock, "198.51.100.1")

	tests := []struct {
		name string
		// the packet as the tenant and workload send it
		outerDst netip.Addr
		outerSrc netip.Addr
		src      netip.Addr
	}{
		{
			// Another VPC: same block, a different tenant argument.
			name:     "OtherVPCSameBlock",
			outerDst: sidWithArgument(f.shardSID, 0x124), outerSrc: f.backendUSID, src: selecting,
		},
		{
			// Another node: the VPC's source SID differs.
			name:     "OtherNodeSameBlock",
			outerDst: sidWithArgument(f.shardSID, exitTenantArg),
			outerSrc: netip.MustParseAddr("fc00:3:4::c0de"), src: selecting,
		},
		{
			// Same VPC, another workload, whose low bits name the address.
			name:     "OtherWorkloadSameVPC",
			outerDst: sidWithArgument(f.shardSID, exitTenantArg), outerSrc: f.backendUSID,
			src: srcFor("fd20:61::/96", "198.51.100.1"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ret, out := f.run(t, buildEncappedUDPPacket(t, tt.outerDst, tt.outerSrc, tt.src, f.synth, []byte("x")))
			assertLeftFromDatapath(t, ret)
			if got := netip.AddrFrom4([4]byte(out[ethLen+12 : ethLen+16])); got != f.shardPub4 {
				t.Errorf("source = %v, want the shared address %v", got, f.shardPub4)
			}
		})
	}
	if got := exitSessions(t, f.objs, 1); got != 0 {
		t.Errorf("rule sessions = %d, want 0", got)
	}
	if got := exitStat(t, f, ExitStatFallback); got != 0 {
		t.Errorf("fallback_shared = %d, want 0: none of these workloads holds a rule", got)
	}
}

// TestExitV4_RuleNeverUsesAnotherRulesAddress covers two workloads of one VPC:
// each may use only the addresses of its own rule.
func TestExitV4_RuleNeverUsesAnotherRulesAddress(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/25")
	f.rule(t, 2, 100, "fd20:61::/96", "198.51.100.128/25")

	if got, _ := f.leftFrom(t, srcFor("fd20:61::/96", "198.51.100.130")); got != netip.MustParseAddr("198.51.100.130") {
		t.Fatalf("rule 2's own address left from %v", got)
	}
	got, _ := f.leftFrom(t, srcFor(exitBlock, "198.51.100.130"))
	if got != f.shardPub4 {
		t.Errorf("rule 1 selecting rule 2's address left from %v, want the shared address %v", got, f.shardPub4)
	}
}

// TestExitV4_NoRuleIsUnchanged covers the shard with the feature unused: the
// existing translation, and replies to the shared address, are as before.
func TestExitV4_NoRuleIsUnchanged(t *testing.T) {
	f := newExitV4(t)
	got, port := f.leftFrom(t, srcFor(exitBlock, "198.51.100.1"))
	if got != f.shardPub4 {
		t.Fatalf("source = %v, want the shared address %v", got, f.shardPub4)
	}
	f.assertReplyReaches(t, f.shardPub4, port, srcFor(exitBlock, "198.51.100.1"))
	if n := countConnRows(t, f.objs); n != 2 {
		t.Errorf("shared rows = %d, want 2", n)
	}
}

// TestExitV4_ReplyToAddressNobodyHolds covers a packet to an address that is
// neither the shared one nor an exit address: it is not claimed.
func TestExitV4_ReplyToAddressNobodyHolds(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	ret, _, _ := f.replyTo(t, netip.MustParseAddr("192.0.2.200"), 40000)
	if ret != xdpPass {
		t.Errorf("verdict = %d, want XDP_PASS (%d)", ret, xdpPass)
	}
	// An exit address with no session answers nothing.
	ret, _, _ = f.replyTo(t, netip.MustParseAddr("198.51.100.5"), 40000)
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := dropCount(t, f, DropReasonNat64NoReturnConn); got != 1 {
		t.Errorf("drop_reasons[nat64_no_return_conn] = %d, want 1", got)
	}
}

// TestExitV4_DrainingKeepsOpenSessionsUntilTheDeadline covers a removed prefix:
// a reply for an open session still translates while it drains, a new flow does
// not select it, and after the deadline the reply is no longer claimed.
func TestExitV4_DrainingKeepsOpenSessionsUntilTheDeadline(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	got, port := f.leftFrom(t, src)
	if got != a {
		t.Fatalf("source = %v, want %v", got, a)
	}

	drain := func(deadline uint64) {
		putExitAddr(t, f.objs, "198.51.100.0/24", 1, ExitAddrFlagDraining, deadline)
	}
	drain(monoNs(t) + 3_600_000_000_000)
	f.assertReplyReaches(t, a, port, src)
	if got, _ := f.leftFromTo(t, srcFor(exitBlock, "198.51.100.2"), f.synth); got != f.shardPub4 {
		t.Errorf("new flow through a draining prefix left from %v, want the shared address", got)
	}

	drain(1) // the deadline has passed
	ret, _, _ := f.replyTo(t, a, port)
	if ret != xdpPass {
		t.Errorf("reply after the deadline: verdict = %d, want XDP_PASS (%d), not claimed", ret, xdpPass)
	}
}

// TestExitV4_FragmentationNeededComesFromTheExitAddress covers a reply too big
// for the fabric: the sender hears from the address it sent to.
func TestExitV4_FragmentationNeededComesFromTheExitAddress(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	narrowFabric(t, f.backendUSID, f.peer4)

	a := netip.MustParseAddr("198.51.100.1")
	_, port := f.leftFrom(t, srcFor(exitBlock, a.String()))

	big := buildIPv4UDPPacket(t, a, f.peer4, encappedDstPort, port, make([]byte, bigPayload))
	ret, got := f.run(t, big)
	if ret != xdpRedirect {
		t.Fatalf("verdict = %d, want XDP_REDIRECT (%d): the Fragmentation Needed routed to its sender", ret, xdpRedirect)
	}
	ip := got[ethLen:]
	if src := netip.AddrFrom4([4]byte(ip[12:16])); src != a {
		t.Errorf("source = %v, want the flow's exit address %v, not the shared %v", src, a, f.shardPub4)
	}
	if dst := netip.AddrFrom4([4]byte(ip[16:20])); dst != f.peer4 {
		t.Errorf("destination = %v, want %v", dst, f.peer4)
	}
	assertIPv4HeaderChecksum(t, ip)
	msg := ip[ip4Len:]
	if msg[0] != icmpDestUnreach || msg[1] != 4 {
		t.Errorf("type/code = %d/%d, want %d/4", msg[0], msg[1], icmpDestUnreach)
	}
	assertICMP4Checksum(t, msg)
}

// TestExitV4_EchoAndErrors covers ICMP about a dedicated flow: an Echo leaves
// from the exit address and its reply returns, an error quoting the flow is
// translated back to the workload, and a ping to the exit address is not
// answered.
func TestExitV4_EchoAndErrors(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())

	t.Run("Echo", func(t *testing.T) {
		req := buildICMPv6Packet(src, f.synth, icmpMessage(icmpv6EchoRequest, 0, echoWord(fixtureEchoID), []byte("ping")))
		ret, out := f.run(t, encapsulate(sidWithArgument(f.shardSID, exitTenantArg), f.backendUSID, req))
		assertLeftFromDatapath(t, ret)
		ip := out[ethLen:]
		if got := netip.AddrFrom4([4]byte(ip[12:16])); got != a {
			t.Fatalf("source = %v, want %v", got, a)
		}
		assertIPv4HeaderChecksum(t, ip)
		assertICMP4Checksum(t, ip[ip4Len:])
		masqID := binary.BigEndian.Uint16(ip[ip4Len+4:])

		before := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
		reply := buildICMPv4Packet(f.peer4, a, icmpMessage(icmpEchoReply, 0, echoWord(masqID), []byte("ping")))
		ret, out = f.run(t, reply)
		inner := f.assertReencapsulated(t, ret, before, out)
		if got := addrAt(inner, 24); got != src {
			t.Errorf("echo reply reached %v, want %v", got, src)
		}
		if got := binary.BigEndian.Uint16(inner[ip6Len+4:]); got != fixtureEchoID {
			t.Errorf("Identifier = %#04x, want the workload's own %#04x", got, fixtureEchoID)
		}
		assertICMP6Checksum(t, f.synth, src, inner[ip6Len:])
	})

	t.Run("ErrorAboutTheFlow", func(t *testing.T) {
		_, out := f.sendFrom(t, src, f.synth)
		quoted := append([]byte{}, out[ethLen:]...)
		before := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
		ret, got := f.run(t, buildICMPv4Packet(router4, a, icmpMessage(icmpDestUnreach, 3, 0, quoted)))
		inner := f.assertReencapsulated(t, ret, before, got)
		if got := addrAt(inner, 24); got != src {
			t.Errorf("error reached %v, want %v", got, src)
		}
		q := inner[ip6Len+icmpLen:]
		if got := addrAt(q, 8); got != src {
			t.Errorf("quoted source = %v, want the workload %v", got, src)
		}
		if got := binary.BigEndian.Uint16(q[ip6Len:]); got != encappedSrcPort {
			t.Errorf("quoted source port = %d, want the workload's own %d", got, encappedSrcPort)
		}
	})

	t.Run("ErrorQuotingAnotherAddress", func(t *testing.T) {
		_, out := f.sendFrom(t, src, f.synth)
		quoted := append([]byte{}, out[ethLen:]...)
		// Addressed to another exit address than the one the flow left from.
		other := netip.MustParseAddr("198.51.100.2")
		ret, _ := f.run(t, buildICMPv4Packet(router4, other, icmpMessage(icmpDestUnreach, 3, 0, quoted)))
		if ret != xdpDrop {
			t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
		}
	})

	t.Run("PingToTheExitAddress", func(t *testing.T) {
		before := dropCount(t, f, DropReasonNatICMPUnsolicited)
		ret, _ := f.run(t, buildICMPv4Packet(f.peer4, a, icmpMessage(icmpEchoRequest, 0, echoWord(1), nil)))
		if ret != xdpDrop {
			t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
		}
		if got := dropCount(t, f, DropReasonNatICMPUnsolicited) - before; got != 1 {
			t.Errorf("drop_reasons[icmp_unsolicited] rose by %d, want 1", got)
		}
	})
}

// exitCandidatePorts is the probe sequence of the flow every test here sends
// from src to port 443, in the order the datapath tries them, as wire-order
// ports.
func exitCandidatePorts(src netip.Addr) [8]uint16 {
	h := uint32(2166136261)
	for _, b := range src.As16() {
		h ^= uint32(b)
		h *= 16777619
	}
	sport := wire16(encappedSrcPort)
	h ^= uint32(sport & 0xff)
	h *= 16777619
	h ^= uint32(sport >> 8)
	h *= 16777619
	base := h ^ uint32(wire16(encappedDstPort)) ^ exitTenantArg
	var out [8]uint16
	for i := range out {
		out[i] = wire16(uint16(32768 + (base+uint32(i))%28000))
	}
	return out
}

func v4Mapped(a netip.Addr) [16]byte {
	b := a.As4()
	var out [16]byte
	out[10], out[11] = 0xff, 0xff
	copy(out[12:], b[:])
	return out
}

// holdPort writes a live dedicated reverse row, held by another flow, for the
// destination peer on the exit address a at the wire-order port.
func holdPort(t *testing.T, f exitV4, rule uint32, a, peer netip.Addr, port uint16) {
	t.Helper()
	key := NatConnKey{
		Family: 4, Proto: ipprotoUDP, Sport: wire16(encappedDstPort), Dport: port,
		Saddr: v4Mapped(peer), Daddr: v4Mapped(a),
	}
	val := NatExitConnValue{RuleId: rule, ExpiresNs: monoNs(t) + 3_600_000_000_000}
	if err := f.objs.NatExitConnTable.Put(key, val); err != nil {
		t.Fatalf("hold port: %v", err)
	}
}

// TestExitV4_PortsExhaustedForOneDestination covers a destination whose ports
// are all held: a new flow to it is refused and counted, a flow to another
// destination from the same exit address still translates, and so does one on
// another rule.
func TestExitV4_PortsExhaustedForOneDestination(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())

	for _, p := range exitCandidatePorts(src) {
		holdPort(t, f, 1, a, f.peer4, p)
	}

	before := dropCount(t, f, DropReasonNat64PatExhausted)
	ret, _ := f.sendFrom(t, src, f.synth)
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := dropCount(t, f, DropReasonNat64PatExhausted) - before; got != 1 {
		t.Errorf("drop_reasons[nat64_pat_exhausted] rose by %d, want 1", got)
	}
	if got := exitSessions(t, f.objs, 1); got != 0 {
		t.Errorf("rule sessions = %d after a refused flow, want 0: the place is given back", got)
	}

	other := synthesize(nat64Prefix, netip.MustParseAddr("8.8.8.8"))
	if got, _ := f.leftFromTo(t, src, other); got != a {
		t.Errorf("flow to another destination left from %v, want %v", got, a)
	}
	// The shared address is unaffected.
	if got, _ := f.leftFrom(t, srcFor("fd20:99::/96", "198.51.100.1")); got != f.shardPub4 {
		t.Errorf("unruled workload left from %v, want the shared address", got)
	}
}

// TestExitV4_BudgetRefusesOnlyItsOwnRule covers a rule at its session budget:
// its new flows are refused and counted, while another rule's flows and shared
// flows still translate, and a flow already open keeps working.
func TestExitV4_BudgetRefusesOnlyItsOwnRule(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 2, exitBlock, "198.51.100.0/24")
	f.rule(t, 2, 2, "fd20:61::/96", "192.0.2.128/25")
	src := srcFor(exitBlock, "198.51.100.1")

	peers := []string{"8.8.8.8", "8.8.4.4", "9.9.9.9"}
	var ports [3]uint16
	for i := range 2 {
		_, ports[i] = f.leftFromTo(t, src, synthesize(nat64Prefix, netip.MustParseAddr(peers[i])))
	}

	before := dropCount(t, f, DropReasonNatExitBudget)
	ret, _ := f.sendFrom(t, src, synthesize(nat64Prefix, netip.MustParseAddr(peers[2])))
	if ret != xdpDrop {
		t.Fatalf("flow over the budget: verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := dropCount(t, f, DropReasonNatExitBudget) - before; got != 1 {
		t.Errorf("drop_reasons[exit_budget] rose by %d, want 1", got)
	}
	if got := exitRefused(t, f.objs, 1); got != 1 {
		t.Errorf("rule 1 refused = %d, want 1", got)
	}
	if got := exitSessions(t, f.objs, 1); got != 2 {
		t.Errorf("rule 1 sessions = %d, want 2", got)
	}

	// An open flow of the rule at its budget keeps its port.
	if _, port := f.leftFromTo(t, src, synthesize(nat64Prefix, netip.MustParseAddr(peers[0]))); port != ports[0] {
		t.Errorf("open flow port = %d, want %d", port, ports[0])
	}
	// Another rule, and the shared address, are untouched.
	if got, _ := f.leftFrom(t, srcFor("fd20:61::/96", "192.0.2.130")); got != netip.MustParseAddr("192.0.2.130") {
		t.Errorf("other rule's flow left from %v", got)
	}
	if got, _ := f.leftFrom(t, srcFor("fd20:99::/96", "198.51.100.1")); got != f.shardPub4 {
		t.Errorf("shared flow left from %v, want %v", got, f.shardPub4)
	}
	if got := exitRefused(t, f.objs, 2); got != 0 {
		t.Errorf("rule 2 refused = %d, want 0", got)
	}
}

// TestExitV4_RuleOf4096Prefixes covers the largest allow-list a rule holds:
// the first and the last of 4,096 single-host prefixes both translate.
func TestExitV4_RuleOf4096Prefixes(t *testing.T) {
	f := newExitV4(t)
	putExitRule(t, f.objs, 1, 100)
	putExitBlock(t, f.objs, f.tenant, exitBlock, 1)
	base := netip.MustParseAddr("100.64.0.0").As4()
	start := binary.BigEndian.Uint32(base[:])
	var first, last netip.Addr
	for i := range uint32(4096) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], start+i)
		a := netip.AddrFrom4(b)
		if i == 0 {
			first = a
		}
		last = a
		putExitAddr(t, f.objs, fmt.Sprintf("%s/32", a), 1, 0, 0)
	}
	for _, want := range []netip.Addr{first, last} {
		if got, _ := f.leftFrom(t, srcFor(exitBlock, want.String())); got != want {
			t.Errorf("flow selecting %v left from %v", want, got)
		}
	}
	// One past the end is not in the list.
	if got, _ := f.leftFrom(t, srcFor(exitBlock, "100.64.16.0")); got != f.shardPub4 {
		t.Errorf("address past the list left from %v, want the shared address", got)
	}
}

// TestExitV4_ExpiredSessionIsReplaced covers a session that has expired: the
// next packet of its flow opens a fresh one in its place, and the rule's count
// does not grow.
func TestExitV4_ExpiredSessionIsReplaced(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	_, port := f.leftFrom(t, src)

	// Both rows of the session are past their expiry.
	var (
		k NatConnKey
		v NatExitConnValue
	)
	var keys []NatConnKey
	it := f.objs.NatExitConnTable.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate: %v", err)
	}
	for _, key := range keys {
		if err := f.objs.NatExitConnTable.Lookup(key, &v); err != nil {
			t.Fatalf("lookup: %v", err)
		}
		v.ExpiresNs = 1
		if err := f.objs.NatExitConnTable.Put(key, v); err != nil {
			t.Fatalf("expire: %v", err)
		}
	}

	ret, _, _ := f.replyTo(t, a, port)
	if ret != xdpDrop {
		t.Errorf("reply on an expired session: verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if _, got := f.leftFrom(t, src); got == 0 {
		t.Fatal("flow after expiry was refused")
	}
	if got := exitSessions(t, f.objs, 1); got != 1 {
		t.Errorf("rule sessions = %d, want 1: the expired session gave its place back", got)
	}
}

// TestExitV4_OpenFlowKeepsItsAddressWhenTheAddressStopsTakingNewFlows covers a
// flow that is open when its prefix starts to drain, or its rule stops being in
// effect: its outbound packets keep the dedicated address, which its replies are
// still claimed at, while a new flow falls back to the shared address. Once the
// drain deadline passes the address is absent and the flow falls back too.
func TestExitV4_OpenFlowKeepsItsAddressWhenTheAddressStopsTakingNewFlows(t *testing.T) {
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	newPeer := synthesize(nat64Prefix, netip.MustParseAddr("8.8.8.8"))

	tests := []struct {
		name  string
		start func(t *testing.T, f exitV4)
	}{
		{"PrefixDraining", func(t *testing.T, f exitV4) {
			putExitAddr(t, f.objs, "198.51.100.0/24", 1, ExitAddrFlagDraining, monoNs(t)+3_600_000_000_000)
		}},
		{"RuleNotInEffect", func(t *testing.T, f exitV4) {
			if err := f.objs.NatExitRule.Put(uint32(1), NatExitRule{Budget: 100}); err != nil {
				t.Fatal(err)
			}
		}},
		{"RuleWithNoBudget", func(t *testing.T, f exitV4) {
			if err := f.objs.NatExitRule.Put(uint32(1), NatExitRule{Flags: ExitRuleFlagActive}); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExitV4(t)
			f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
			got, port := f.leftFrom(t, src)
			if got != a {
				t.Fatalf("source = %v, want %v", got, a)
			}

			tt.start(t, f)

			got, again := f.leftFrom(t, src)
			if got != a || again != port {
				t.Errorf("open flow after the change left from %v port %d, want %v port %d", got, again, a, port)
			}
			f.assertReplyReaches(t, a, port, src)
			if got, _ := f.leftFromTo(t, src, newPeer); got != f.shardPub4 {
				t.Errorf("new flow left from %v, want the shared address %v", got, f.shardPub4)
			}
			if got := exitSessions(t, f.objs, 1); got != 1 {
				t.Errorf("rule sessions = %d, want 1: the new flow is not a dedicated session", got)
			}
		})
	}

	t.Run("DeadlinePassed", func(t *testing.T) {
		f := newExitV4(t)
		f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
		f.leftFrom(t, src)
		putExitAddr(t, f.objs, "198.51.100.0/24", 1, ExitAddrFlagDraining, 1)
		if got, _ := f.leftFrom(t, src); got != f.shardPub4 {
			t.Errorf("open flow after the deadline left from %v, want the shared address %v", got, f.shardPub4)
		}
	})

	t.Run("StaleSessionDoesNotCount", func(t *testing.T) {
		f := newExitV4(t)
		f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
		f.leftFrom(t, src)
		// The session's reverse row is gone: the flow is not open.
		var k NatConnKey
		var v NatExitConnValue
		it := f.objs.NatExitConnTable.Iterate()
		var rev []NatConnKey
		for it.Next(&k, &v) {
			if v.Flags&ExitRowFlagForward == 0 {
				rev = append(rev, k)
			}
		}
		for _, key := range rev {
			if err := f.objs.NatExitConnTable.Delete(key); err != nil {
				t.Fatal(err)
			}
		}
		putExitAddr(t, f.objs, "198.51.100.0/24", 1, ExitAddrFlagDraining, monoNs(t)+3_600_000_000_000)
		if got, _ := f.leftFrom(t, src); got != f.shardPub4 {
			t.Errorf("flow with no live session left from %v, want the shared address %v", got, f.shardPub4)
		}
	})
}

// TestExitV4_SharedReplyTouchesNoExitState covers the dispatcher's shared path:
// a reply to the shared address is claimed and translated as before and reads
// no exit-address counter.
func TestExitV4_SharedReplyTouchesNoExitState(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	_, port := f.leftFrom(t, srcFor("fd20:99::/96", "198.51.100.1"))

	var before [ExitStatSlots]uint64
	for i := range before {
		before[i] = exitStat(t, f, uint32(i))
	}
	f.assertReplyReaches(t, f.shardPub4, port, srcFor("fd20:99::/96", "198.51.100.1"))
	for i := range before {
		if got := exitStat(t, f, uint32(i)); got != before[i] {
			t.Errorf("exit stat %d moved from %d to %d on a reply to the shared address", i, before[i], got)
		}
	}
}

// TestExitV4_SharedFlowIsNotMovedByANewRule covers a flow that was open on the
// shared address when the rule arrived: it keeps the shared address and its
// replies return, while a flow opened after the rule leaves from the dedicated
// address.
func TestExitV4_SharedFlowIsNotMovedByANewRule(t *testing.T) {
	f := newExitV4(t)
	a := netip.MustParseAddr("198.51.100.1")
	src := srcFor(exitBlock, a.String())
	got, port := f.leftFrom(t, src)
	if got != f.shardPub4 {
		t.Fatalf("source before the rule = %v, want the shared address %v", got, f.shardPub4)
	}

	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	got, again := f.leftFrom(t, src)
	if got != f.shardPub4 || again != port {
		t.Errorf("open flow after the rule left from %v:%d, want the shared %v:%d", got, again, f.shardPub4, port)
	}
	f.assertReplyReaches(t, f.shardPub4, port, src)
	if n := exitSessions(t, f.objs, 1); n != 0 {
		t.Errorf("rule sessions = %d, want 0: the open flow holds no dedicated session", n)
	}

	other := netip.MustParseAddr("198.51.100.2")
	if got, _ := f.leftFrom(t, srcFor(exitBlock, other.String())); got != other {
		t.Errorf("a new flow left from %v, want the dedicated %v", got, other)
	}
	if n := exitSessions(t, f.objs, 1); n != 1 {
		t.Errorf("rule sessions = %d, want 1", n)
	}
}

// TestExitV4_SuspendedAddressWithADeadline covers a suspended address inside a
// prefix that is draining: it is cut off until the deadline and absent after it.
func TestExitV4_SuspendedAddressWithADeadline(t *testing.T) {
	f := newExitV4(t)
	f.rule(t, 1, 100, exitBlock, "198.51.100.0/24")
	a := netip.MustParseAddr("198.51.100.66")
	src := srcFor(exitBlock, a.String())
	_, port := f.leftFrom(t, src)

	putExitAddr(t, f.objs, "198.51.100.64/26", 1, ExitAddrFlagSuspended, monoNs(t)+3_600_000_000_000)
	if ret, _, _ := f.replyTo(t, a, port); ret != xdpDrop {
		t.Errorf("reply before the deadline: verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if ret, _ := f.sendFrom(t, src, f.synth); ret != xdpDrop {
		t.Errorf("a flow from the suspended address: verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}

	putExitAddr(t, f.objs, "198.51.100.64/26", 1, ExitAddrFlagSuspended, 1) // the deadline has passed
	if ret, _, _ := f.replyTo(t, a, port); ret != xdpPass {
		t.Errorf("reply after the deadline: verdict = %d, want XDP_PASS (%d), not claimed", ret, xdpPass)
	}
}
