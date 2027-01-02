// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package localprog

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// pairTooBig returns the first ICMPv6 Packet Too Big frame read from fd within
// wait.
func pairTooBig(fd int, wait time.Duration) []byte {
	buf := make([]byte, 4096)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		f := buf[:n]
		if len(f) >= 14+40+8 && binary.BigEndian.Uint16(f[12:14]) == 0x86DD &&
			f[14+6] == unix.IPPROTO_ICMPV6 && f[14+40] == 2 {
			return append([]byte(nil), f...)
		}
	}
	return nil
}

// TestPairRxRoot_TooBigAnsweredThroughThePair sends a NAT reply a byte too big
// for the link that would deliver it. The shard that sent it gets back, through
// the pair, a Packet Too Big from the tenant's address to the internet host,
// carrying the link's MTU and quoting the reply as it arrived, which the shard
// then translates. The reply itself is not delivered.
func TestPairRxRoot_TooBigAnsweredThroughThePair(t *testing.T) {
	g := newGuestPrefixRig(t)
	g.putPrefix(gpTable, gpPrefix)
	const mtu = 1280
	g.in(func() error { return netlink.LinkSetMTU(g.edge, mtu) })

	dst := netip.MustParseAddr("2001:db8:c0::1:1:1")
	g.sendReturn(dst, strings.Repeat("x", mtu))

	frame := pairTooBig(g.tx, 2*time.Second)
	if frame == nil {
		t.Fatalf("no Packet Too Big came back through the pair; Local stats %v", mustStats(t, g.local.Maps.Stats))
	}
	natMAC, tenantMAC := g.pairNAT.Attrs().HardwareAddr, g.pairT.Attrs().HardwareAddr
	if !bytes.Equal(frame[0:6], natMAC) || !bytes.Equal(frame[6:12], tenantMAC) {
		t.Errorf("error framed %x -> %x, want the pair's tenant end to its NAT end", frame[6:12], frame[0:6])
	}
	if !bytes.Equal(frame[14+8:14+24], dst.AsSlice()) {
		t.Errorf("error source = %x, want the tenant address %s", frame[14+8:14+24], dst)
	}
	if !bytes.Equal(frame[14+24:14+40], gpRemote.AsSlice()) {
		t.Errorf("error destination = %x, want the internet host %s", frame[14+24:14+40], gpRemote)
	}
	if got := binary.BigEndian.Uint32(frame[14+40+4:]); got != mtu {
		t.Errorf("error MTU = %d, want %d", got, mtu)
	}
	quote := frame[14+40+8:]
	if !bytes.Equal(quote[8:24], gpRemote.AsSlice()) || !bytes.Equal(quote[24:40], dst.AsSlice()) {
		t.Errorf("quoted packet is from %x to %x, want the reply from %s to %s", quote[8:24], quote[24:40], gpRemote, dst)
	}
	if _, ok := g.arrived(strings.Repeat("x", 100), 300*time.Millisecond); ok {
		t.Error("the oversize reply was delivered")
	}
	if got := mustStats(t, g.local.Maps.Stats)["pair_too_big"]; got != 1 {
		t.Errorf("lt_stats[pair_too_big] = %d, want 1", got)
	}
}
