// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"math"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

// These tests cover the limit on the ICMP errors the shard translates and
// passes on, in both directions and over both families: nat66_icmp_error and
// nat64_icmp_error for an error the internet sent toward a VM, and
// nat66_tenant_icmp_error and nat64_tenant_icmp_error for one a VM sent toward
// the internet. The limit is one icmp_xlate_bucket per VM and direction.

// The direction half of an icmp_xlate_key, mirroring NAT_XLATE_DIR_*.
const (
	xlateDirInbound  uint8 = 0
	xlateDirOutbound uint8 = 1
)

// normalRateErrors is how many errors a VM gets through in one run of the
// normal-rate tests. It is well under the burst, so no refill is needed.
const normalRateErrors = 10

// drainXlateBucket empties the bucket of the VM named by usid and addr in
// direction dir on every CPU, stamped in the future, which the datapath reads
// as no time having passed, so no refill can happen between this write and the
// test run whichever CPU it lands on.
func drainXlateBucket(t *testing.T, objs *NatObjects, usid, addr netip.Addr, dir uint8) {
	t.Helper()
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatalf("possible CPUs: %v", err)
	}
	empty := make([]icmpBucket, cpus)
	for i := range empty {
		empty[i] = icmpBucket{LastNs: math.MaxUint64}
	}
	key := NatIcmpXlateKey{Usid: usid.As16(), Addr: addr.As16(), Dir: dir}
	if err := objs.IcmpXlateBucket.Put(key, empty); err != nil {
		t.Fatalf("empty icmp_xlate_bucket: %v", err)
	}
}

// refused returns how many translated errors the limiter has refused so far.
func refused(t *testing.T, objs *NatObjects) uint64 {
	t.Helper()
	return sumPerCPU(t, objs.DropReasons, DropReasonNatICMPXlateRateLimited)
}

// inboundError sends the shard a Packet Too Big quoting quoted, as the
// internet would for a packet the shard sent, and returns the verdict.
func (f nat66Fixture) inboundError(t *testing.T, quoted []byte) uint32 {
	t.Helper()
	ret, _ := f.run(t, buildICMPv6Packet(netip.MustParseAddr("2001:db8:7777::1"), f.shardPub,
		icmpMessage(icmpv6PacketTooBig, 0, 1400, quoted)))
	return ret
}

// TestNat66ICMPReturn_RateLimitedPerVM covers a VM that has used up its
// limit: its error is dropped and counted, while another VM's error through the
// same shard is still translated.
func TestNat66ICMPReturn_RateLimitedPerVM(t *testing.T) {
	f := newNAT66Fixture(t)
	quotedA := f.sendUDP(t)[ethLen:]

	// A second VM, with its own address and node, behind the same shard.
	backendB := netip.MustParseAddr("fd20:60::6")
	usidB := netip.MustParseAddr("fc00:3:4::c3d4")
	ret, outB := f.run(t, buildEncappedUDPPacket(t, sidWithArgument(f.shardSID, 0x124), usidB,
		backendB, f.peer, []byte("out")))
	assertLeftFromDatapath(t, ret)
	quotedB := outB[ethLen:]

	drainXlateBucket(t, f.objs, f.backendUSID, f.backend, xlateDirInbound)

	fibFailedBefore := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
	if got := f.inboundError(t, quotedA); got != xdpDrop {
		t.Errorf("verdict for the limited VM = %d, want XDP_DROP (%d)", got, xdpDrop)
	}
	if got := refused(t, f.objs); got != 1 {
		t.Fatalf("drop_reasons[icmp_xlate_rate_limited] = %d, want 1", got)
	}
	if got := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed) - fibFailedBefore; got != 0 {
		t.Errorf("drop_reasons[fib_lookup_failed] rose by %d, want 0: the limited error must not be translated", got)
	}

	// The other VM's error is translated: it reaches the FIB lookup for the
	// synthetic uSID, which a test host cannot resolve, and is not refused.
	if got := f.inboundError(t, quotedB); got != xdpDrop {
		t.Errorf("verdict for the other VM = %d, want XDP_DROP (%d) at the FIB lookup", got, xdpDrop)
	}
	if got := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed) - fibFailedBefore; got != 1 {
		t.Errorf("drop_reasons[fib_lookup_failed] rose by %d, want 1: the other VM's error must be translated", got)
	}
	if got := refused(t, f.objs); got != 1 {
		t.Errorf("drop_reasons[icmp_xlate_rate_limited] = %d after the other VM's error, want still 1", got)
	}
}

// TestNat66ICMPReturn_PathMTUDiscoveryAtNormalRates covers a VM that gets a
// few Packet Too Big messages, as it would while discovering a path MTU: every
// one is translated and none is refused.
func TestNat66ICMPReturn_PathMTUDiscoveryAtNormalRates(t *testing.T) {
	f := newNAT66Fixture(t)
	quoted := f.sendUDP(t)[ethLen:]

	fibFailedBefore := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed)
	for i := range normalRateErrors {
		if got := f.inboundError(t, quoted); got != xdpDrop {
			t.Fatalf("error %d: verdict = %d, want XDP_DROP (%d) at the FIB lookup", i, got, xdpDrop)
		}
	}
	if got := sumPerCPU(t, f.objs.DropReasons, DropReasonNatFibLookupFailed) - fibFailedBefore; got != normalRateErrors {
		t.Errorf("drop_reasons[fib_lookup_failed] rose by %d, want %d: every error must be translated",
			got, normalRateErrors)
	}
	if got := refused(t, f.objs); got != 0 {
		t.Errorf("drop_reasons[icmp_xlate_rate_limited] = %d, want 0 at a normal rate", got)
	}
}

// TestNat64ICMPError_RateLimited covers the IPv4 internet's error toward a VM
// over NAT64: refused once the VM's inbound bucket is empty, and translated
// again for a VM whose bucket is not.
func TestNat64ICMPError_RateLimited(t *testing.T) {
	f := newNAT64Fixture(t, 0)
	quoted := f.sendUDP64(t, make([]byte, 100))

	// Below the limit the error is translated.
	_ = f.translateError(t, icmpDestUnreach, 3, 0, quoted)
	if got := refused(t, f.objs); got != 0 {
		t.Fatalf("drop_reasons[icmp_xlate_rate_limited] = %d before the limit, want 0", got)
	}

	// A bucket for some other VM being empty changes nothing.
	drainXlateBucket(t, f.objs, f.backendUSID, netip.MustParseAddr("fd20:60::7"), xlateDirInbound)
	_ = f.translateError(t, icmpDestUnreach, 3, 0, quoted)
	if got := refused(t, f.objs); got != 0 {
		t.Fatalf("drop_reasons[icmp_xlate_rate_limited] = %d with another VM drained, want 0", got)
	}

	drainXlateBucket(t, f.objs, f.backendUSID, f.backend, xlateDirInbound)
	ret, _ := f.run(t, buildICMPv4Packet(router4, f.shardPub4, icmpMessage(icmpDestUnreach, 3, 0, quoted)))
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := refused(t, f.objs); got != 1 {
		t.Errorf("drop_reasons[icmp_xlate_rate_limited] = %d, want 1", got)
	}
}

// TestNat66TenantICMPError_RateLimited covers a VM's error toward the IPv6
// internet: translated at a normal rate, refused once the VM's outbound bucket
// is empty, and independent of the same VM's inbound bucket.
func TestNat66TenantICMPError_RateLimited(t *testing.T) {
	f := newNAT66Fixture(t)
	_ = f.sendUDP(t)
	quoted := f.peerQuote(t, f.peer, encappedSrcPort)

	for i := range normalRateErrors {
		ret, _ := f.run(t, f.tenantError(f.peer, icmpv6PacketTooBig, 0, 1280, quoted))
		assertLeftFromDatapath(t, ret)
		if got := refused(t, f.objs); got != 0 {
			t.Fatalf("error %d: drop_reasons[icmp_xlate_rate_limited] = %d, want 0 at a normal rate", i, got)
		}
	}

	// The inbound bucket being empty does not touch the outbound direction.
	drainXlateBucket(t, f.objs, f.backendUSID, f.backend, xlateDirInbound)
	ret, _ := f.run(t, f.tenantError(f.peer, icmpv6PacketTooBig, 0, 1280, quoted))
	assertLeftFromDatapath(t, ret)
	if got := refused(t, f.objs); got != 0 {
		t.Fatalf("drop_reasons[icmp_xlate_rate_limited] = %d with only the inbound bucket empty, want 0", got)
	}

	drainXlateBucket(t, f.objs, f.backendUSID, f.backend, xlateDirOutbound)
	ret, _ = f.run(t, f.tenantError(f.peer, icmpv6PacketTooBig, 0, 1280, quoted))
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := refused(t, f.objs); got != 1 {
		t.Errorf("drop_reasons[icmp_xlate_rate_limited] = %d, want 1", got)
	}
}

// TestNat64TenantICMPError_RateLimited covers a VM's error toward the IPv4
// internet over NAT64: translated at a normal rate and refused once the VM's
// outbound bucket is empty.
func TestNat64TenantICMPError_RateLimited(t *testing.T) {
	f := newNAT64Fixture(t, 0)
	_ = f.sendUDP64(t, []byte("out"))
	quoted := f.peerQuote(t, f.synth, encappedSrcPort)

	for i := range normalRateErrors {
		ret, _ := f.run(t, f.tenantError(f.synth, icmpv6PacketTooBig, 0, 1280, quoted))
		assertLeftFromDatapath(t, ret)
		if got := refused(t, f.objs); got != 0 {
			t.Fatalf("error %d: drop_reasons[icmp_xlate_rate_limited] = %d, want 0 at a normal rate", i, got)
		}
	}

	drainXlateBucket(t, f.objs, f.backendUSID, f.backend, xlateDirOutbound)
	ret, _ := f.run(t, f.tenantError(f.synth, icmpv6PacketTooBig, 0, 1280, quoted))
	if ret != xdpDrop {
		t.Errorf("verdict = %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
	if got := refused(t, f.objs); got != 1 {
		t.Errorf("drop_reasons[icmp_xlate_rate_limited] = %d, want 1", got)
	}
}

// TestDropReasonNamesCoverEveryReason keeps dropreason.go's hand-maintained
// table in step with the datapath's enum: every index below DropReasonNatCount
// has a name, including icmp_xlate_rate_limited, so the counter an operator
// reads is labeled.
func TestDropReasonNamesCoverEveryReason(t *testing.T) {
	for i := range DropReasonNatCount {
		if DropReasonNames[i] == "" {
			t.Errorf("DropReasonNames is missing an entry for reason index %d", i)
		}
	}
	if len(DropReasonNames) != int(DropReasonNatCount) {
		t.Errorf("len(DropReasonNames) = %d, want %d (DropReasonNatCount)", len(DropReasonNames), DropReasonNatCount)
	}
	if got := DropReasonNames[DropReasonNatICMPXlateRateLimited]; got != "icmp_xlate_rate_limited" {
		t.Errorf("DropReasonNames[DropReasonNatICMPXlateRateLimited] = %q, want %q", got, "icmp_xlate_rate_limited")
	}
}

// spoofedTenantError is tenantError with the error's own source address set to
// src rather than the VM's, as a VM could send it.
func (f nat66Fixture) spoofedTenantError(src, dst netip.Addr, quoted []byte) []byte {
	return encapsulate(sidWithArgument(f.shardSID, 0x123), f.backendUSID,
		buildICMPv6Packet(src, dst, icmpMessage(icmpv6PacketTooBig, 0, 1280, quoted)))
}

// TestTenantICMPError_RateLimitIgnoresErrorSource covers a VM that varies the
// source address of its own errors to get past its limit: the bucket is keyed
// on the tenant address the session match vouches for, so every spoofed source
// still lands on the drained bucket, and none takes a bucket of its own.
func TestTenantICMPError_RateLimitIgnoresErrorSource(t *testing.T) {
	spoofed := []netip.Addr{
		netip.MustParseAddr("fd20:60::99"),
		netip.MustParseAddr("fd20:60::9a"),
		netip.MustParseAddr("2001:db8:1::1"),
	}
	tests := []struct {
		name string
		// setup sends the flow's first packet and returns the quote and the
		// error's destination.
		setup func(t *testing.T) (nat66Fixture, []byte, netip.Addr)
	}{
		{"nat66", func(t *testing.T) (nat66Fixture, []byte, netip.Addr) {
			f := newNAT66Fixture(t)
			_ = f.sendUDP(t)
			return f, f.peerQuote(t, f.peer, encappedSrcPort), f.peer
		}},
		{"nat64", func(t *testing.T) (nat66Fixture, []byte, netip.Addr) {
			f := newNAT64Fixture(t, 0)
			_ = f.sendUDP64(t, []byte("out"))
			return f.nat66Fixture, f.peerQuote(t, f.synth, encappedSrcPort), f.synth
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, quoted, dst := tt.setup(t)
			drainXlateBucket(t, f.objs, f.backendUSID, f.backend, xlateDirOutbound)

			for i, src := range spoofed {
				ret, _ := f.run(t, f.spoofedTenantError(src, dst, quoted))
				if ret != xdpDrop {
					t.Errorf("source %v: verdict = %d, want XDP_DROP (%d)", src, ret, xdpDrop)
				}
				if got := refused(t, f.objs); got != uint64(i+1) {
					t.Fatalf("source %v: drop_reasons[icmp_xlate_rate_limited] = %d, want %d: "+
						"the limit must hold whatever source the error carries", src, got, i+1)
				}
			}
		})
	}
}
