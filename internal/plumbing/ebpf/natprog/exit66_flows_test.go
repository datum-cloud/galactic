// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"net/netip"
	"testing"
)

// These tests cover what an IPv6 flow does when the rule changes under it: an
// open flow keeps its address, and a reply is delivered only for the rule that
// holds the address now.

// inAnHour is a deadline far enough ahead that a test never reaches it.
func inAnHour(t *testing.T) uint64 { return monoNs(t) + uint64(3600)*1_000_000_000 }

func TestExit66_OpenSharedFlowStaysSharedWhenARuleArrives(t *testing.T) {
	t.Run("PrefixArrives", func(t *testing.T) {
		f := newExit66(t)
		addr, port := f.leaves(t, f.backend, f.peer)
		if addr != f.shardPub {
			t.Fatalf("flow with no allowed prefix: source = %v, want the shared %v", addr, f.shardPub)
		}

		putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, 0, 0)

		// The next packet of the flow stays on the shared address and port.
		addr, again := f.leaves(t, f.backend, f.peer)
		if addr != f.shardPub || again != port {
			t.Errorf("open flow after the prefix arrived: %v port %d, want the shared %v port %d",
				addr, again, f.shardPub, port)
		}
		// Its replies still translate.
		inner := f.replyTo(t, f.shardPub, f.peer, port)
		if got := addrAt(inner, 24); got != f.backend {
			t.Errorf("reply destination = %v, want the workload %v", got, f.backend)
		}
		if got := exitSessions(t, f.objs, exitRuleA); got != 0 {
			t.Errorf("the open shared flow took %d dedicated sessions", got)
		}

		// A new flow of the same workload takes the dedicated address.
		addr, _ = f.leaves(t, f.backend, netip.MustParseAddr("2001:db8:9997::1"))
		if want := netip.MustParseAddr("2001:db8:e1::5"); addr != want {
			t.Errorf("new flow: source = %v, want %v", addr, want)
		}
	})

	t.Run("RuleArrives", func(t *testing.T) {
		f := newNAT66Fixture(t)
		addr, port := f.leaves(t, f.backend, f.peer)
		if addr != f.shardPub {
			t.Fatalf("flow with no rule: source = %v, want the shared %v", addr, f.shardPub)
		}

		putExitRule(t, f.objs, exitRuleA, 100)
		putExitBases(t, f, exitRuleA, exitBase1)
		putExitBlock(t, f.objs, exitTenant{f.backendUSID.String(), 0x123}, exitBlockA, exitRuleA)
		putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, 0, 0)

		addr, again := f.leaves(t, f.backend, f.peer)
		if addr != f.shardPub || again != port {
			t.Errorf("open flow after the rule arrived: %v port %d, want the shared %v port %d",
				addr, again, f.shardPub, port)
		}
		inner := f.replyTo(t, f.shardPub, f.peer, port)
		if got := addrAt(inner, 24); got != f.backend {
			t.Errorf("reply destination = %v, want the workload %v", got, f.backend)
		}
		addr, _ = f.leaves(t, f.backend, netip.MustParseAddr("2001:db8:9997::1"))
		if want := netip.MustParseAddr("2001:db8:e1::5"); addr != want {
			t.Errorf("new flow: source = %v, want %v", addr, want)
		}
	})
}

func TestExit66_OpenFlowKeepsItsAddressWhenAnEarlierBaseGainsAPrefix(t *testing.T) {
	// Only the second base is allowed, so the flow opens on it.
	f := newExit66(t, "2001:db8:e2::/96")
	second := netip.MustParseAddr("2001:db8:e2::5")
	addr, port := f.leaves(t, f.backend, f.peer)
	if addr != second {
		t.Fatalf("source = %v, want %v", addr, second)
	}

	// The first base now serves the workload too: first allowed wins for a new
	// flow, but the open one stays.
	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, 0, 0)
	addr, again := f.leaves(t, f.backend, f.peer)
	if addr != second || again != port {
		t.Errorf("open flow after the earlier base gained a prefix: %v port %d, want %v port %d",
			addr, again, second, port)
	}
	f.replyTo(t, second, f.peer, port)
	if got := exitSessions(t, f.objs, exitRuleA); got != 1 {
		t.Errorf("rule sessions = %d, want 1: the flow was not reopened", got)
	}

	addr, _ = f.leaves(t, f.backend, netip.MustParseAddr("2001:db8:9997::1"))
	if want := netip.MustParseAddr("2001:db8:e1::5"); addr != want {
		t.Errorf("new flow: source = %v, want %v", addr, want)
	}
}

func TestExit66_OpenFlowKeepsItsAddressWhenItsBaseIsReplacedWhileDraining(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	old := netip.MustParseAddr("2001:db8:e1::5")
	addr, port := f.leaves(t, f.backend, f.peer)
	if addr != old {
		t.Fatalf("source = %v, want %v", addr, old)
	}

	// The rule replaces its base and the old prefix drains.
	putExitBases(t, f, exitRuleA, "2001:db8:e3::/96")
	putExitAddr(t, f.objs, "2001:db8:e3::/96", exitRuleA, 0, 0)
	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, ExitAddrFlagDraining, inAnHour(t))

	addr, again := f.leaves(t, f.backend, f.peer)
	if addr != old || again != port {
		t.Errorf("open flow with its base replaced: %v port %d, want %v port %d", addr, again, old, port)
	}
	f.replyTo(t, old, f.peer, port)

	// A new flow takes the new base.
	addr, _ = f.leaves(t, f.backend, netip.MustParseAddr("2001:db8:9997::1"))
	if want := netip.MustParseAddr("2001:db8:e3::5"); addr != want {
		t.Errorf("new flow: source = %v, want %v", addr, want)
	}

	// Once the drain ends the flow has no address to keep: it moves to the
	// replacement.
	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleA, ExitAddrFlagDraining, 1)
	addr, _ = f.leaves(t, f.backend, f.peer)
	if want := netip.MustParseAddr("2001:db8:e3::5"); addr != want {
		t.Errorf("flow after the drain ended: source = %v, want %v", addr, want)
	}
}

func TestExit66_AddressOfAnotherRuleIsNotServed(t *testing.T) {
	f := newExit66(t)
	// The allow-list names the addresses under both bases, but for rule B.
	putExitRule(t, f.objs, exitRuleB, 100)
	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleB, 0, 0)
	putExitAddr(t, f.objs, "2001:db8:e2::/96", exitRuleB, 0, 0)

	addr, _ := f.leaves(t, f.backend, f.peer)
	if addr != f.shardPub {
		t.Errorf("source = %v, want the shared %v: the addresses belong to another rule", addr, f.shardPub)
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 0 {
		t.Errorf("rule sessions = %d, want 0", got)
	}
	if got := exitSessions(t, f.objs, exitRuleB); got != 0 {
		t.Errorf("another rule's sessions = %d, want 0", got)
	}
}

func TestExit66_SuspendedFirstAllowedAddressDropsEvenIfALaterBaseCouldServe(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96", "2001:db8:e2::/96")
	putExitAddr(t, f.objs, "2001:db8:e1::5/128", exitRuleA, ExitAddrFlagSuspended, 0)

	ret, _ := f.sendAs(t, f.backendUSID, 0x123, f.backend, f.peer)
	if ret != xdpDrop {
		t.Fatalf("verdict = %d, want XDP_DROP: the first allowed address is suspended", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatExitSuspended); got != 1 {
		t.Errorf("exit_suspended = %d, want 1", got)
	}
	if got := exitSessions(t, f.objs, exitRuleA); got != 0 {
		t.Errorf("rule sessions = %d, want 0: the second base did not serve it", got)
	}
}

func TestExit66_SuspendedEntryPastItsDeadlineStopsDropping(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")
	_, port := f.leaves(t, f.backend, f.peer)

	// Suspended inside a prefix that is going: the entry carries the parent's
	// deadline, and until it passes the address drops flows and replies.
	putExitAddr(t, f.objs, "2001:db8:e1::5/128", exitRuleA, ExitAddrFlagSuspended, inAnHour(t))
	ret, _ := f.sendAs(t, f.backendUSID, 0x123, f.backend, f.peer)
	if ret != xdpDrop {
		t.Fatalf("flow before the deadline: verdict %d, want XDP_DROP", ret)
	}
	ret, _ = f.run(t, buildUDPPacket(t, exit, f.peer, encappedDstPort, port, []byte("reply")))
	if ret != xdpDrop {
		t.Fatalf("reply before the deadline: verdict %d, want XDP_DROP", ret)
	}
	dropped := dropReason(t, f.objs, DropReasonNatExitSuspended)

	// Past the deadline the entry is absent: the flow no longer drops, and the
	// reply is not claimed.
	putExitAddr(t, f.objs, "2001:db8:e1::5/128", exitRuleA, ExitAddrFlagSuspended, 1)
	ret, _ = f.sendAs(t, f.backendUSID, 0x123, f.backend, f.peer)
	assertLeftFromDatapath(t, ret)
	reply := buildUDPPacket(t, exit, f.peer, encappedDstPort, port, []byte("late"))
	ret, out := f.run(t, reply)
	if ret != xdpPass || string(out) != string(reply) {
		t.Errorf("reply past the deadline: verdict %d, want an untouched XDP_PASS", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatExitSuspended); got != dropped {
		t.Errorf("exit_suspended rose from %d to %d past the deadline", dropped, got)
	}
}

func TestExit66_ReplyAfterThePrefixMovesToAnotherRuleIsNotDelivered(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	exit := netip.MustParseAddr("2001:db8:e1::5")
	_, port := f.leaves(t, f.backend, f.peer)
	f.replyTo(t, exit, f.peer, port)

	// The prefix now belongs to rule B, and the first rule's session still
	// names the address.
	putExitRule(t, f.objs, exitRuleB, 100)
	putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleB, 0, 0)

	before := dropReason(t, f.objs, DropReasonNat66NoReturnConn)
	ret, _ := f.run(t, buildUDPPacket(t, exit, f.peer, encappedDstPort, port, []byte("stale")))
	if ret != xdpDrop {
		t.Fatalf("reply to a session of the previous rule: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNat66NoReturnConn); got != before+1 {
		t.Errorf("no_return_conn = %d, want %d", got, before+1)
	}

	// An outbound packet on the old flow must not keep leaving from the address
	// that rule B holds now: the flow's own session no longer names an address
	// of its rule, and the workload's rule serves it no other, so it falls back
	// to the shared address.
	addr, _ := f.leaves(t, f.backend, f.peer)
	if addr == exit {
		t.Fatalf("an old flow of rule A still sends from %v, an address of rule B", exit)
	}
	if addr != f.shardPub {
		t.Errorf("old flow after the prefix moved: source = %v, want the shared %v", addr, f.shardPub)
	}
}

func TestExit66_OpenFlowOnASuspendedAddressIsDropped(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96", "2001:db8:e2::/96")
	f.leaves(t, f.backend, f.peer)

	// The address this flow leaves from is suspended; the second base would
	// serve the workload, but a flow that is open on the address is cut off, not
	// moved. This is the same flow, to the same peer, not a new one.
	putExitAddr(t, f.objs, "2001:db8:e1::5/128", exitRuleA, ExitAddrFlagSuspended, 0)
	ret, _ := f.sendAs(t, f.backendUSID, 0x123, f.backend, f.peer)
	if ret != xdpDrop {
		t.Fatalf("open flow on a suspended address: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNatExitSuspended); got != 1 {
		t.Errorf("exit_suspended = %d, want 1", got)
	}
	if got := exitStatValue(t, f, ExitStatSuspended); got != 1 {
		t.Errorf("suspended = %d, want 1", got)
	}
}

func TestExit66_RuleNotInEffectTakesNoNewFlowButKeepsOpenOnes(t *testing.T) {
	tests := []struct {
		name string
		rule NatExitRule
	}{
		{"Inactive", NatExitRule{Budget: 100}},
		{"ZeroBudget", NatExitRule{Flags: ExitRuleFlagActive}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExit66(t, "2001:db8:e1::/96")
			exit := netip.MustParseAddr("2001:db8:e1::5")
			_, port := f.leaves(t, f.backend, f.peer)

			if err := f.objs.NatExitRule.Put(exitRuleA, tt.rule); err != nil {
				t.Fatalf("take the rule out of effect: %v", err)
			}
			// The open flow keeps its address and port, and its replies translate.
			addr, again := f.leaves(t, f.backend, f.peer)
			if addr != exit || again != port {
				t.Errorf("open flow: %v port %d, want it to keep %v port %d", addr, again, exit, port)
			}
			f.replyTo(t, exit, f.peer, port)

			// A new flow of the same workload, and of another one, falls back to
			// the shared address and is counted.
			before := exitStatValue(t, f, ExitStatFallback)
			addr, _ = f.leaves(t, netip.MustParseAddr("fd20:60::7"), f.peer)
			if addr != f.shardPub {
				t.Errorf("new flow of a rule not in effect: source = %v, want the shared %v", addr, f.shardPub)
			}
			addr, _ = f.leaves(t, f.backend, netip.MustParseAddr("2001:db8:9997::1"))
			if addr != f.shardPub {
				t.Errorf("new flow of the open flow's workload: source = %v, want the shared %v", addr, f.shardPub)
			}
			if got := exitStatValue(t, f, ExitStatFallback) - before; got != 2 {
				t.Errorf("fallback_shared rose by %d, want 2", got)
			}
			if got := exitSessions(t, f.objs, exitRuleA); got != 1 {
				t.Errorf("rule sessions = %d, want 1: only the open flow", got)
			}
		})
	}
}

func TestExit66_HostTrafficToAnUnclaimedAddressDoesNotMoveTheMissCounter(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	before := exitStatValue(t, f, ExitStatAddrMiss)
	stray := buildUDPPacket(t, netip.MustParseAddr("2001:db8:aaaa::1"), f.peer, encappedDstPort, 40000, []byte("host"))
	ret, out := f.run(t, stray)
	if ret != xdpPass || string(out) != string(stray) {
		t.Fatalf("host packet: verdict %d, want an untouched XDP_PASS", ret)
	}
	if got := exitStatValue(t, f, ExitStatAddrMiss) - before; got != 0 {
		t.Errorf("addr_miss rose by %d for traffic no exit address claims, want 0", got)
	}
}

func TestExit66_ErrorQuotingAnotherWorkloadsAddressIsRefused(t *testing.T) {
	f := newExit66(t, "2001:db8:e1::/96")
	first := netip.MustParseAddr("2001:db8:e1::5")
	second := netip.MustParseAddr("2001:db8:e1::99")
	router := netip.MustParseAddr("2001:db8:7777::1")

	// Two workloads of the tenant hold live sessions to the same peer.
	f.leaves(t, f.backend, f.peer)
	_, port2 := f.leaves(t, netip.MustParseAddr("fd20:60::99"), f.peer)

	// An error addressed to the first address that quotes the second workload's
	// packet is not about the first's flow, and would otherwise find the
	// second's live session and reach its workload.
	quoted := buildUDPPacket(t, f.peer, second, port2, encappedDstPort, make([]byte, 100))[ethLen : ethLen+ip6Len+8]
	before := dropReason(t, f.objs, DropReasonNat66ICMPNoConn)
	ret, _ := f.run(t, buildICMPv6Packet(router, first, icmpMessage(icmpv6PacketTooBig, 0, 1400, quoted)))
	if ret != xdpDrop {
		t.Fatalf("error quoting another address's packet: verdict %d, want XDP_DROP", ret)
	}
	if got := dropReason(t, f.objs, DropReasonNat66ICMPNoConn); got != before+1 {
		t.Errorf("nat66_icmp_no_conn = %d, want %d", got, before+1)
	}

	// The same error addressed to the second address is delivered to its own
	// workload.
	fibFailedBefore := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
	ret, out := f.run(t, buildICMPv6Packet(router, second, icmpMessage(icmpv6PacketTooBig, 0, 1400, quoted)))
	inner := f.assertReencapsulated(t, ret, fibFailedBefore, out)
	if got := addrAt(inner, 24); got != netip.MustParseAddr("fd20:60::99") {
		t.Errorf("error destination = %v, want the second workload", got)
	}
}

// workloadError sends the Packet Too Big the workload sends the peer about a
// packet it received from the peer, quoting the peer's packet to the workload's
// port.
func (f nat66Fixture) workloadError(t *testing.T) (uint32, []byte) {
	t.Helper()
	quoted := f.peerQuote(t, f.peer, encappedSrcPort)
	return f.run(t, f.tenantError(f.peer, icmpv6PacketTooBig, 0, 1280, quoted))
}

// TestExit66_WorkloadErrorGoesThroughTheReturnCheck covers the errors a workload
// sends about a dedicated flow whose address can no longer carry it: they are
// refused as a reply to it would be, rather than sent from an address that is
// suspended or that another rule holds.
func TestExit66_WorkloadErrorGoesThroughTheReturnCheck(t *testing.T) {
	t.Run("SuspendedAddress", func(t *testing.T) {
		f := newExit66(t, "2001:db8:e1::/96")
		f.leaves(t, f.backend, f.peer)
		// Sanity: the error is translated while the address is live.
		ret, _ := f.workloadError(t)
		assertLeftFromDatapath(t, ret)

		putExitAddr(t, f.objs, "2001:db8:e1::5/128", exitRuleA, ExitAddrFlagSuspended, 0)
		untranslatable := dropReason(t, f.objs, DropReasonNatICMPUntranslatable)
		ret, _ = f.workloadError(t)
		if ret != xdpDrop {
			t.Fatalf("error about a flow on a suspended address: verdict %d, want XDP_DROP", ret)
		}
		if got := dropReason(t, f.objs, DropReasonNatExitSuspended); got != 1 {
			t.Errorf("exit_suspended = %d, want 1", got)
		}
		if got := dropReason(t, f.objs, DropReasonNatICMPUntranslatable); got != untranslatable {
			t.Errorf("icmp_untranslatable rose from %d to %d: the drop was counted twice", untranslatable, got)
		}
	})

	t.Run("PrefixMovedToAnotherRule", func(t *testing.T) {
		f := newExit66(t, "2001:db8:e1::/96")
		f.leaves(t, f.backend, f.peer)
		ret, _ := f.workloadError(t)
		assertLeftFromDatapath(t, ret)

		// Rule B holds the prefix now, and the first rule's session still names
		// the address.
		putExitRule(t, f.objs, exitRuleB, 100)
		putExitAddr(t, f.objs, "2001:db8:e1::/96", exitRuleB, 0, 0)
		untranslatable := dropReason(t, f.objs, DropReasonNatICMPUntranslatable)
		ret, _ = f.workloadError(t)
		if ret != xdpDrop {
			t.Fatalf("error about a flow on an address of another rule: verdict %d, want XDP_DROP", ret)
		}
		if got := dropReason(t, f.objs, DropReasonNatICMPUntranslatable); got != untranslatable+1 {
			t.Errorf("icmp_untranslatable = %d, want %d", got, untranslatable+1)
		}
	})
}
