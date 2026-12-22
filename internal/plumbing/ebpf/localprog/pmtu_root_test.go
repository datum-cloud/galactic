// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package localprog

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/vipxlatmap"
)

// clientRoutes routes both clients out pub0 toward cli0, as a node's public
// receiving device routes the internet, and returns a packet socket on cli0
// that reads what reaches the client.
func (r *rxRig) clientRoutes() int {
	r.t.Helper()
	var fd int
	r.in(func() error {
		cliMAC := r.cli.Attrs().HardwareAddr
		for _, c := range []struct {
			addr   netip.Addr
			bits   int
			family int
		}{{rxClient6, 128, netlink.FAMILY_V6}, {rxClient4, 32, netlink.FAMILY_V4}} {
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: r.pub.Attrs().Index, Scope: netlink.SCOPE_LINK,
				Dst: &net.IPNet{IP: net.IP(c.addr.AsSlice()), Mask: net.CIDRMask(c.bits, c.bits)}}); err != nil {
				return err
			}
			if err := netlink.NeighAdd(&netlink.Neigh{LinkIndex: r.pub.Attrs().Index, Family: c.family,
				State: netlink.NUD_PERMANENT, IP: net.IP(c.addr.AsSlice()), HardwareAddr: cliMAC}); err != nil {
				return err
			}
		}
		var err error
		fd, err = packetSocket(r.cli.Attrs().Index)
		return err
	})
	r.t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// atClient returns the first ICMP or ICMPv6 frame read from fd within wait
// whose quote carries marker.
func atClient(fd int, marker string, wait time.Duration) []byte {
	buf := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		f := buf[:n]
		if len(f) < 14+28 || !bytes.Contains(f, []byte(marker)) {
			continue
		}
		et := binary.BigEndian.Uint16(f[12:14])
		if (et == 0x86DD && f[14+6] == unix.IPPROTO_ICMPV6) || (et == 0x0800 && f[14+9] == unix.IPPROTO_ICMP) {
			return append([]byte(nil), f...)
		}
	}
	return nil
}

// TestLocalRxRoot_OversizeAnsweredFromTheVIP sends a VIP packet a byte too big
// for the guest's TAP through the gateway on the guest's own node. The client
// gets the error a router would send it: a Packet Too Big carrying the TAP's
// MTU for IPv6, or for IPv4, whose translation adds 20 bytes, a Fragmentation
// Needed carrying 20 less. It comes from the VIP and quotes the packet the
// client sent, so the client's stack can match it to its socket.
func TestLocalRxRoot_OversizeAnsweredFromTheVIP(t *testing.T) {
	r := newRxRig(t)
	r.smallTap()
	cli := r.clientRoutes()
	sid := rxSID(rxNode, rxArgument, rxSlot)
	r.gateway(unix.IPPROTO_UDP, rxVIP6, rxPort, sid)
	r.gateway(unix.IPPROTO_UDP, rxVIP4, rxPort, sid)

	for _, tc := range []struct {
		name   string
		client netip.Addr
		vip    netip.Addr
		// l3 is the client's packet length: one byte more than the TAP
		// takes once translated.
		l3      int
		wantMTU uint32
		stat    uint32
	}{
		{"ipv6", rxClient6, rxVIP6, rxTapMTU + 1, rxTapMTU, prog.PMTUStatTooBigSentInboundIPv6},
		{"ipv4", rxClient4, rxVIP4, rxTapMTU + 1 - 20, rxTapMTU - 20, prog.PMTUStatFragNeededSentInboundIPv4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.t = t
			marker := "ptb-" + tc.name
			hdr := 40
			if tc.client.Is4() {
				hdr = 20
			}
			before := shardStat(t, r.usid.PmtuStats, tc.stat)
			tooBig := r.stat("rx_too_big")
			r.send(unix.IPPROTO_UDP, tc.client, tc.vip, 41000, rxPort, marker+strings.Repeat(".", tc.l3-hdr-8-len(marker)))

			f := atClient(cli, marker, time.Second)
			if f == nil {
				t.Fatalf("no error reached the client; Local stats %v", mustStats(t, r.local.Maps.Stats))
			}
			if _, ok := r.arrived(marker, 200*time.Millisecond); ok {
				t.Error("the oversized packet reached the guest")
			}
			if tc.client.Is6() {
				ip := f[14:]
				src, dst := netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
				if src != tc.vip || dst != tc.client {
					t.Errorf("error %v -> %v, want %v -> %v", src, dst, tc.vip, tc.client)
				}
				icmp := ip[40:]
				if icmp[0] != 2 {
					t.Errorf("ICMPv6 type = %d, want 2 (Packet Too Big)", icmp[0])
				}
				if mtu := binary.BigEndian.Uint32(icmp[4:8]); mtu != tc.wantMTU {
					t.Errorf("MTU = %d, want %d", mtu, tc.wantMTU)
				}
				if q := netip.AddrFrom16([16]byte(icmp[8+24 : 8+40])); q != tc.vip {
					t.Errorf("quoted destination = %v, want the VIP %v", q, tc.vip)
				}
				if c := csumAdd(uint32(csumAdd(0, pseudo6(src, dst, unix.IPPROTO_ICMPV6, len(icmp)))), icmp); c != 0xffff {
					t.Errorf("ICMPv6 checksum does not verify (sum %#04x)", c)
				}
			} else {
				ip := f[14:]
				src, dst := netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
				if src != tc.vip || dst != tc.client {
					t.Errorf("error %v -> %v, want %v -> %v", src, dst, tc.vip, tc.client)
				}
				icmp := ip[20:]
				if icmp[0] != 3 || icmp[1] != 4 {
					t.Errorf("ICMP type/code = %d/%d, want 3/4 (Fragmentation Needed)", icmp[0], icmp[1])
				}
				if mtu := binary.BigEndian.Uint16(icmp[6:8]); uint32(mtu) != tc.wantMTU {
					t.Errorf("MTU = %d, want %d", mtu, tc.wantMTU)
				}
				if q := netip.AddrFrom4([4]byte(icmp[8+16 : 8+20])); q != tc.vip {
					t.Errorf("quoted destination = %v, want the VIP %v", q, tc.vip)
				}
				if c := csumAdd(0, icmp); c != 0xffff {
					t.Errorf("ICMP checksum does not verify (sum %#04x)", c)
				}
			}
			if got := shardStat(t, r.usid.PmtuStats, tc.stat); got != before+1 {
				t.Errorf("pmtu_stats[%s] = %d, want %d", prog.PMTUStatNames[tc.stat], got, before+1)
			}
			if got := r.stat("rx_too_big"); got != tooBig+1 {
				t.Errorf("lt_stats[rx_too_big] = %d, want %d", got, tooBig+1)
			}
		})
	}
}

// vipEgress attaches usid_egress to the TAP's host side, as galactic-cni
// does, and gives it what a backend's VIP error needs to leave from the VIP:
// the TAP's VRF, the IPv6 VIP's egress row for the guest's UDP port, and the
// public uplink, pub0 toward cli0.
func (r *rxRig) vipEgress() {
	t := r.t
	t.Helper()
	if err := r.usid.IfindexVrfTable.Put(r.tapIndex(),
		prog.UsidIfindexVrfValue{Block: rxBlock, Argument: rxArgument}); err != nil {
		t.Fatal(err)
	}
	r.in(func() error {
		if err := netlink.QdiscAdd(&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: r.tap.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT,
		}, QdiscType: "clsact"}); err != nil {
			return err
		}
		return netlink.FilterAdd(&netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{LinkIndex: r.tap.Attrs().Index, Parent: netlink.HANDLE_MIN_INGRESS,
				Priority: 1, Protocol: unix.ETH_P_ALL},
			Fd: r.usid.UsidEgress.FD(), Name: "usid-egress", DirectAction: true,
		})
	})
	xlat := vipxlatmap.NewVipXlatTable(usidmap.KernelTable{Map: r.usid.VipXlatTable})
	if err := xlat.RegisterEgress(rxBlock, rxArgument, unix.IPPROTO_UDP, net.IP(rxGuest.AsSlice()), rxBackend,
		net.IP(rxVIP6.AsSlice()), rxPort); err != nil {
		t.Fatal(err)
	}
	var smac, dmac [6]byte
	copy(smac[:], r.pub.Attrs().HardwareAddr)
	copy(dmac[:], r.cli.Attrs().HardwareAddr)
	pub := uint32(r.pub.Attrs().Index) //nolint:gosec // a kernel ifindex
	if err := r.usid.PublicUplinkTable.Put(uint32(0),
		prog.UsidPublicUplinkValue{LinkIfindex: pub, Dmac: dmac, Smac: smac}); err != nil {
		t.Fatal(err)
	}
}

// TestLocalRxRoot_FabricOversizeAnsweredFromTheVIP sends a VIP packet a byte
// too big for the guest's TAP encapsulated from another node's gateway.
// usid_ingress answers it with a Packet Too Big that it injects on the TAP's
// host side, and usid_egress translates that back to the VIP and sends it out
// the public uplink, as it would a reply, so the client hears it from the
// address it sent to.
func TestLocalRxRoot_FabricOversizeAnsweredFromTheVIP(t *testing.T) {
	r := newRxRig(t)
	r.smallTap()
	r.fabric()
	r.vipEgress()
	cli := r.clientRoutes()
	sid := rxSID(rxNode, rxArgument, rxSlot)

	before := shardStat(t, r.usid.PmtuStats, prog.PMTUStatTooBigSentInboundIPv6)
	marker := "ptb-fabric"
	r.sendEncapsulated(sid, rxClient6, rxVIP6, 41000, rxPort, marker+strings.Repeat(".", rxTapMTU+1-40-8-len(marker)))

	f := atClient(cli, marker, time.Second)
	if f == nil {
		t.Fatalf("no error reached the client; pmtu_stats[too_big_sent_inbound_ipv6] = %d",
			shardStat(t, r.usid.PmtuStats, prog.PMTUStatTooBigSentInboundIPv6))
	}
	if _, ok := r.arrived(marker, 200*time.Millisecond); ok {
		t.Error("the oversized packet reached the guest")
	}
	ip := f[14:]
	if ip[6] != unix.IPPROTO_ICMPV6 {
		t.Fatalf("error's next header = %d, want ICMPv6", ip[6])
	}
	src, dst := netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
	if src != rxVIP6 || dst != rxClient6 {
		t.Errorf("error %v -> %v, want %v -> %v", src, dst, rxVIP6, rxClient6)
	}
	icmp := ip[40:]
	if icmp[0] != 2 {
		t.Errorf("ICMPv6 type = %d, want 2 (Packet Too Big)", icmp[0])
	}
	if mtu := binary.BigEndian.Uint32(icmp[4:8]); mtu != rxTapMTU {
		t.Errorf("MTU = %d, want %d", mtu, rxTapMTU)
	}
	if q := netip.AddrFrom16([16]byte(icmp[8+24 : 8+40])); q != rxVIP6 {
		t.Errorf("quoted destination = %v, want the VIP %v", q, rxVIP6)
	}
	if qp := binary.BigEndian.Uint16(icmp[8+40+2 : 8+40+4]); qp != rxPort {
		t.Errorf("quoted destination port = %d, want the VIP's %d", qp, rxPort)
	}
	if c := csumAdd(uint32(csumAdd(0, pseudo6(src, dst, unix.IPPROTO_ICMPV6, len(icmp)))), icmp); c != 0xffff {
		t.Errorf("ICMPv6 checksum does not verify (sum %#04x)", c)
	}
	if got := shardStat(t, r.usid.PmtuStats, prog.PMTUStatTooBigSentInboundIPv6); got != before+1 {
		t.Errorf("pmtu_stats[too_big_sent_inbound_ipv6] = %d, want %d", got, before+1)
	}
}

// sendGuestError sends, from the guest, an ICMPv6 Port Unreachable from src
// quoting a UDP packet from the client to quotedDst's backend port, carrying
// marker.
func (r *rxRig) sendGuestError(src, quotedDst netip.Addr, marker string) {
	r.t.Helper()
	quote := l4Segment(unix.IPPROTO_UDP, 41000, rxBackend, marker)
	binary.BigEndian.PutUint16(quote[6:8], 0) // no UDP checksum: it stays zero
	q := []byte{0x60, 0, 0, 0}
	q = binary.BigEndian.AppendUint16(q, uint16(len(quote))) //nolint:gosec // small
	c, d := rxClient6.As16(), quotedDst.As16()
	q = append(append(append(q, unix.IPPROTO_UDP, 64), c[:]...), d[:]...)
	icmp := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, append(q, quote...)...)
	binary.BigEndian.PutUint16(icmp[2:4],
		^csumAdd(uint32(csumAdd(0, pseudo6(src, rxClient6, unix.IPPROTO_ICMPV6, len(icmp)))), icmp))
	frame := append(append([]byte{}, r.tap.Attrs().HardwareAddr...), r.guest.Attrs().HardwareAddr...)
	frame = append(frame, 0x86, 0xDD, 0x60, 0, 0, 0)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(icmp))) //nolint:gosec // small
	sa := src.As16()
	frame = append(append(append(frame, unix.IPPROTO_ICMPV6, 64), sa[:]...), c[:]...)
	frame = append(frame, icmp...)
	if err := unix.Sendto(r.rx, frame, 0, &unix.SockaddrLinklayer{Ifindex: r.guest.Attrs().Index,
		Halen: 6, Addr: [8]byte(append(append([]byte{}, r.tap.Attrs().HardwareAddr...), 0, 0))}); err != nil {
		r.t.Fatal(err)
	}
}

// TestLocalRxRoot_BackendErrorLeavesFromTheVIP sends a backend's own ICMPv6
// Port Unreachable about a VIP flow from the guest. usid_egress translates it
// to come from the VIP, quoting the VIP and its port. The same error from an
// address other than the one its quoted packet was sent to is not translated.
func TestLocalRxRoot_BackendErrorLeavesFromTheVIP(t *testing.T) {
	r := newRxRig(t)
	r.vipEgress()
	cli := r.clientRoutes()

	r.sendGuestError(rxGuest, rxGuest, "unreach-own")
	f := atClient(cli, "unreach-own", time.Second)
	if f == nil {
		t.Fatal("the backend's error did not reach the client")
	}
	ip := f[14:]
	if ip[6] != unix.IPPROTO_ICMPV6 {
		t.Fatalf("error's next header = %d, want ICMPv6", ip[6])
	}
	src, dst := netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
	if src != rxVIP6 || dst != rxClient6 {
		t.Errorf("error %v -> %v, want %v -> %v", src, dst, rxVIP6, rxClient6)
	}
	icmp := ip[40:]
	if icmp[0] != 1 || icmp[1] != 4 {
		t.Errorf("ICMPv6 type/code = %d/%d, want 1/4 (Port Unreachable)", icmp[0], icmp[1])
	}
	if q := netip.AddrFrom16([16]byte(icmp[8+24 : 8+40])); q != rxVIP6 {
		t.Errorf("quoted destination = %v, want the VIP %v", q, rxVIP6)
	}
	if qp := binary.BigEndian.Uint16(icmp[8+40+2 : 8+40+4]); qp != rxPort {
		t.Errorf("quoted destination port = %d, want the VIP's %d", qp, rxPort)
	}
	if c := csumAdd(uint32(csumAdd(0, pseudo6(src, dst, unix.IPPROTO_ICMPV6, len(icmp)))), icmp); c != 0xffff {
		t.Errorf("ICMPv6 checksum does not verify (sum %#04x)", c)
	}

	r.sendGuestError(netip.MustParseAddr("2001:db8:77::9"), rxGuest, "unreach-other")
	if f := atClient(cli, "unreach-other", 300*time.Millisecond); f != nil &&
		netip.AddrFrom16([16]byte(f[14+8:14+24])) == rxVIP6 {
		t.Error("an error from another address was translated to come from the VIP")
	}
}
