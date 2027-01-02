// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"net/netip"
	"testing"
)

const (
	icmpv6TypeRS          = 133
	icmpv6TypeNS          = 135
	icmpv6TypeNA          = 136
	icmpv6TypeEchoRequest = 128
	rsBurst               = 3
)

var (
	rsGuest   = netip.MustParseAddr("fe80::1")
	rsRouters = netip.MustParseAddr("ff02::2")
	rsGateway = netip.MustParseAddr("fd20:0:7::1")
)

func rsFixture(t *testing.T) *UsidObjects {
	t.Helper()
	requireRoot(t)
	objs := loadObjects(t)
	setUpEgressRouteAttachment(t, objs, 0xaabbcc, 0x600, 12)
	return objs
}

func runRSEgress(t *testing.T, objs *UsidObjects, pkt []byte) (uint32, []byte) {
	t.Helper()
	ret, out, err := objs.UsidEgress.Test(pkt)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	return ret, out
}

func wantPassedUnchanged(t *testing.T, ret uint32, in, out []byte, what string) {
	t.Helper()
	if ret != tcActUnspec {
		t.Errorf("%s: verdict = %d, want TC_ACT_UNSPEC (%d)", what, ret, tcActUnspec)
	}
	if string(out) != string(in) {
		t.Errorf("%s: packet mutated:\n in: % x\nout: % x", what, in, out)
	}
}

// drainRS spends the test link's whole allowance and checks that every
// solicitation inside it reached the kernel untouched.
func drainRS(t *testing.T, objs *UsidObjects) []byte {
	t.Helper()
	rs := buildPlainV6PacketWithICMPv6Type(t, rsGuest, rsRouters, icmpv6TypeRS)
	for i := range rsBurst {
		ret, out := runRSEgress(t, objs, rs)
		wantPassedUnchanged(t, ret, rs, out, "solicitation within the burst")
		if t.Failed() {
			t.Fatalf("solicitation %d of %d was not passed", i+1, rsBurst)
		}
	}
	return rs
}

// TestUsidEgress_RSRateLimitCapsALink: a link gets USID_RS_BURST solicitations
// back to back, then the next is dropped, counted once in drop_reasons and
// once against the link in rs_limit_table.
func TestUsidEgress_RSRateLimitCapsALink(t *testing.T) {
	objs := rsFixture(t)
	rs := drainRS(t, objs)

	ret, _ := runRSEgress(t, objs, rs)
	if ret != tcActShot {
		t.Fatalf("solicitation over the burst: verdict = %d, want TC_ACT_SHOT (%d)", ret, tcActShot)
	}
	assertOnlyMetricDropReason(t, objs, DropReasonRSRateLimited)

	var b UsidRsLimitValue
	if err := objs.RsLimitTable.Lookup(uint32(1), &b); err != nil {
		t.Fatalf("rs_limit_table[1]: %v", err)
	}
	if b.Dropped != 1 {
		t.Errorf("rs_limit_table[1].dropped = %d, want 1", b.Dropped)
	}
}

// TestUsidEgress_RSRateLimitRefills: once time has restored credit, the link
// may solicit again. Rewinding last_ns stands in for the wait.
func TestUsidEgress_RSRateLimitRefills(t *testing.T) {
	objs := rsFixture(t)
	rs := drainRS(t, objs)

	if err := objs.RsLimitTable.Put(uint32(1), UsidRsLimitValue{}); err != nil {
		t.Fatalf("rewind rs_limit_table[1]: %v", err)
	}
	ret, out := runRSEgress(t, objs, rs)
	wantPassedUnchanged(t, ret, rs, out, "solicitation after refill")
}

// TestUsidEgress_RSRateLimitIsPerLink: another link's spent allowance does not
// limit this one.
func TestUsidEgress_RSRateLimitIsPerLink(t *testing.T) {
	objs := rsFixture(t)
	if err := objs.RsLimitTable.Put(uint32(2), UsidRsLimitValue{LastNs: ^uint64(0)}); err != nil {
		t.Fatalf("populate rs_limit_table[2]: %v", err)
	}
	rs := buildPlainV6PacketWithICMPv6Type(t, rsGuest, rsRouters, icmpv6TypeRS)
	ret, out := runRSEgress(t, objs, rs)
	wantPassedUnchanged(t, ret, rs, out, "solicitation on a fresh link")
}

// TestUsidEgress_RSRateLimitSparesOtherICMPv6: with the link's allowance spent,
// Neighbor Solicitations and Advertisements for its gateway, which address
// resolution depends on, and other ICMPv6 still pass, and a solicitation that
// was forwarded (hop limit below 255) is not charged to the link.
func TestUsidEgress_RSRateLimitSparesOtherICMPv6(t *testing.T) {
	objs := rsFixture(t)
	drainRS(t, objs)

	for _, tc := range []struct {
		name string
		typ  uint8
		dst  netip.Addr
	}{
		{"neighbor solicitation", icmpv6TypeNS, rsGateway},
		{"neighbor advertisement", icmpv6TypeNA, rsGuest},
		{"echo request", icmpv6TypeEchoRequest, rsGuest},
	} {
		pkt := buildPlainV6PacketWithICMPv6Type(t, rsGuest, tc.dst, tc.typ)
		for range 10 {
			ret, out := runRSEgress(t, objs, pkt)
			wantPassedUnchanged(t, ret, pkt, out, tc.name)
		}
	}

	forwarded := buildPlainV6PacketWithICMPv6Type(t, rsGuest, rsRouters, icmpv6TypeRS)
	forwarded[ethHeaderLen+7] = 64
	ret, out := runRSEgress(t, objs, forwarded)
	wantPassedUnchanged(t, ret, forwarded, out, "forwarded solicitation")

	if got := sumPerCPU(t, objs.DropReasons, DropReasonRSRateLimited); got != 0 {
		t.Errorf("drop_reasons[router_solicitation_rate_limited] = %d, want 0", got)
	}
}
