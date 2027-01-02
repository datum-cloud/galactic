// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// These tests send a packet across the redirect lab's fabric uplink that is
// too big for the attachment it is for. usid_ingress must answer its sender
// with a Packet Too Big or Fragmentation Needed carrying the attachment's MTU,
// handed to the attachment's host side as though the tenant had sent it, so
// usid_egress takes it back across the fabric. The packet itself must never
// reach the tenant.

var (
	// pmtuSender is the inner source of every frame sendSized builds.
	pmtuSender4 = net.IPv4(192, 0, 2, 1).To4()
	pmtuSender6 = net.ParseIP("2001:db8:2::1")
	// pmtuVethDst6 is routed to the veth attachment by addHostRoute6.
	pmtuVethDst6 = net.ParseIP("2001:db8:2::10")
)

func setMTU(t *testing.T, ifindex uint32, mtu int) {
	t.Helper()
	link, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatalf("look up ifindex %d: %v", ifindex, err)
	}
	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		t.Fatalf("set %s MTU %d: %v", link.Attrs().Name, mtu, err)
	}
}

// addHostRoute6 is addHostRoute for an IPv6 destination.
func addHostRoute6(t *testing.T, ifindex uint32, dst net.IP, mac net.HardwareAddr) {
	t.Helper()
	route := &netlink.Route{
		LinkIndex: int(ifindex),
		Dst:       &net.IPNet{IP: dst, Mask: net.CIDRMask(128, 128)},
		Table:     redirectLabTableID,
		Scope:     netlink.SCOPE_LINK,
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("add route to %s: %v", dst, err)
	}
	neigh := &netlink.Neigh{
		LinkIndex:    int(ifindex),
		Family:       netlink.FAMILY_V6,
		State:        netlink.NUD_PERMANENT,
		IP:           dst,
		HardwareAddr: mac,
	}
	if err := netlink.NeighAdd(neigh); err != nil {
		t.Fatalf("add neighbor %s: %v", dst, err)
	}
}

// sendSized writes one encapsulated frame whose inner packet, to innerDst, is
// l3Len bytes long, from pmtuSender4 or pmtuSender6, with DF set on IPv4 when
// df is. Its payload starts with the returned marker, short enough that a
// 68-byte quote of either family holds it whole.
func (lab *redirectLab) sendSized(t *testing.T, innerDst net.IP, l3Len int, df bool) []byte {
	t.Helper()
	marker := fmt.Appendf(nil, "ptb:%d", time.Now().UnixNano())

	var inner []byte
	var outerNextHdr byte
	if dst4 := innerDst.To4(); dst4 != nil {
		outerNextHdr = 4
		flags := byte(0)
		if df {
			flags = 0x40
		}
		inner = append(inner, 0x45, 0x00, byte(l3Len>>8), byte(l3Len), 0x00, 0x00, flags, 0x00)
		inner = append(inner, 64, 253, 0x00, 0x00)
		inner = append(inner, pmtuSender4...)
		inner = append(inner, dst4...)
	} else {
		outerNextHdr = 41
		payloadLen := l3Len - ip6HeaderLen
		inner = append(inner, 0x60, 0x00, 0x00, 0x00, byte(payloadLen>>8), byte(payloadLen), 253, 64)
		inner = append(inner, pmtuSender6.To16()...)
		inner = append(inner, innerDst.To16()...)
	}
	payload := make([]byte, l3Len-len(inner))
	copy(payload, marker)
	inner = append(inner, payload...)

	frame := make([]byte, 0, ethHeaderLen+ip6HeaderLen+len(inner))
	frame = append(frame, lab.uplinkMAC...)
	frame = append(frame, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01)
	frame = append(frame, 0x86, 0xDD)
	frame = append(frame, 0x60, 0x00, 0x00, 0x00, byte(len(inner)>>8), byte(len(inner)), outerNextHdr, 64)
	src := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 0x01}
	frame = append(frame, src[:]...)
	dst := baseUSID.addr(t).As16()
	frame = append(frame, dst[:]...)
	frame = append(frame, inner...)

	if _, err := unix.Write(lab.uplinkFd, frame); err != nil {
		t.Fatalf("write frame into uplink tap: %v", err)
	}
	return marker
}

// awaitFrame returns the first frame read from the capture fd within wait that
// contains marker, or nil.
func awaitFrame(t *testing.T, fd int, marker []byte, wait time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(wait)
	buf := make([]byte, 65536)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(fds, int(remaining.Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("poll fd %d: %v", fd, err)
		}
		if ready == 0 {
			return nil
		}
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("read fd %d: %v", fd, err)
		}
		if bytes.Contains(buf[:n], marker) {
			return append([]byte(nil), buf[:n]...)
		}
	}
}

func hostMAC(t *testing.T, ifindex uint32) net.HardwareAddr {
	t.Helper()
	link, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatalf("look up ifindex %d: %v", ifindex, err)
	}
	return link.Attrs().HardwareAddr
}

// An IPv4 packet with DF, too big for a tap attachment, draws a Fragmentation
// Needed carrying the tap's MTU, from the packet's destination to its sender,
// handed to the tap's host side. The guest never sees the packet.
func TestUsidIngress_TooBigForTapSendsFragNeeded(t *testing.T) {
	lab := newRedirectLab(t)
	lab.registerTap(t)
	setMTU(t, lab.tapIfindex, 1400)
	capture := openCapture(t, int(lab.tapIfindex))

	marker := lab.sendSized(t, tapInnerDst, 1450, true)
	frame := awaitFrame(t, capture, marker, deliveryWait)
	if frame == nil {
		t.Fatal("no error about the oversized packet reached the tap's host side")
	}
	if !bytes.Equal(frame[0:6], hostMAC(t, lab.tapIfindex)) {
		t.Errorf("error's destination MAC = %x, want the tap's own %x", frame[0:6], hostMAC(t, lab.tapIfindex))
	}
	if et := binary.BigEndian.Uint16(frame[12:14]); et != 0x0800 {
		t.Fatalf("error's EtherType = %#04x, want IPv4", et)
	}
	ip := frame[ethHeaderLen:]
	if ip[9] != 1 {
		t.Fatalf("error's protocol = %d, want ICMP", ip[9])
	}
	if !net.IP(ip[12:16]).Equal(tapInnerDst) || !net.IP(ip[16:20]).Equal(pmtuSender4) {
		t.Errorf("error is %s -> %s, want %s -> %s", net.IP(ip[12:16]), net.IP(ip[16:20]), tapInnerDst, pmtuSender4)
	}
	icmp := ip[20:]
	if icmp[0] != 3 || icmp[1] != 4 {
		t.Errorf("ICMP type/code = %d/%d, want 3/4 (Fragmentation Needed)", icmp[0], icmp[1])
	}
	if mtu := binary.BigEndian.Uint16(icmp[6:8]); mtu != 1400 {
		t.Errorf("Fragmentation Needed MTU = %d, want the tap's 1400", mtu)
	}
	if !net.IP(icmp[8+16 : 8+20]).Equal(tapInnerDst) {
		t.Errorf("quoted destination = %s, want %s", net.IP(icmp[8+16:8+20]), tapInnerDst)
	}
	if awaitMarker(t, lab.tapFd, marker, quietWait, readTap) {
		t.Error("the oversized packet reached the guest")
	}
	assertPMTUStats(t, lab.objs, map[uint32]uint64{PMTUStatFragNeededSentInboundIPv4: 1})
}

// An IPv6 packet too big for a veth attachment draws a Packet Too Big
// carrying the veth's MTU, handed to its host side.
func TestUsidIngress_TooBigForVethSendsPacketTooBig(t *testing.T) {
	lab := newRedirectLab(t)
	lab.registerVeth(t)
	addHostRoute6(t, lab.vethIfindex, pmtuVethDst6, lab.vethPeerMAC)
	setMTU(t, lab.vethIfindex, 1300)

	marker := lab.sendSized(t, pmtuVethDst6, 1400, false)
	frame := awaitFrame(t, lab.vethHostCapture, marker, deliveryWait)
	if frame == nil {
		t.Fatal("no error about the oversized packet reached the veth's host side")
	}
	if et := binary.BigEndian.Uint16(frame[12:14]); et != 0x86DD {
		t.Fatalf("error's EtherType = %#04x, want IPv6", et)
	}
	ip := frame[ethHeaderLen:]
	if ip[6] != 58 {
		t.Fatalf("error's next header = %d, want ICMPv6", ip[6])
	}
	if !net.IP(ip[8:24]).Equal(pmtuVethDst6) || !net.IP(ip[24:40]).Equal(pmtuSender6) {
		t.Errorf("error is %s -> %s, want %s -> %s", net.IP(ip[8:24]), net.IP(ip[24:40]), pmtuVethDst6, pmtuSender6)
	}
	icmp := ip[ip6HeaderLen:]
	if icmp[0] != 2 {
		t.Errorf("ICMPv6 type = %d, want 2 (Packet Too Big)", icmp[0])
	}
	if mtu := binary.BigEndian.Uint32(icmp[4:8]); mtu != 1300 {
		t.Errorf("Packet Too Big MTU = %d, want the veth's 1300", mtu)
	}
	if awaitMarker(t, lab.vethPeerCapture, marker, quietWait, readCapture(false)) {
		t.Error("the oversized packet reached the veth's peer")
	}
	assertPMTUStats(t, lab.objs, map[uint32]uint64{PMTUStatTooBigSentInboundIPv6: 1})
}

// An IPv4 packet without DF gets no error, since nothing on the path
// fragments it, and is dropped as before.
func TestUsidIngress_TooBigWithoutDFIsDropped(t *testing.T) {
	lab := newRedirectLab(t)
	lab.registerTap(t)
	setMTU(t, lab.tapIfindex, 1400)
	capture := openCapture(t, int(lab.tapIfindex))

	marker := lab.sendSized(t, tapInnerDst, 1450, false)
	if frame := awaitFrame(t, capture, marker, quietWait); frame != nil {
		t.Errorf("an error or the packet reached the tap: %x", frame)
	}
	assertPMTUStats(t, lab.objs, map[uint32]uint64{PMTUStatDroppedNoDF: 1})
}

// A service tunnel's packet too big for the producer's interface gets no
// error. It is dropped and counted as fib_frag_needed, as before the
// inbound Packet Too Big, rather than looked up again and delivered.
func TestUsidIngress_TooBigServiceTunnelPacketIsDropped(t *testing.T) {
	lab := newRedirectLab(t)
	lab.setUpRemoteProducer(t, false)
	routeUnresolved(t, lab.vethIfindex, net.IP(remoteServiceAddr.AsSlice()))
	setNetns(t, lab.peerNS)
	addLinkAddr(t, "dv1", remoteServiceAddr.String()+"/128")
	setNetns(t, lab.labNS)
	setMTU(t, lab.vethIfindex, 1280)

	before := sumPerCPU(t, lab.objs.DropReasons, DropReasonFibFragNeeded)
	marker := lab.sendSizedServiceDatagram(t, "too-big", 1, remoteServiceConsumer, remoteServiceAddr,
		remoteServiceClient, remoteServicePort, 1300)
	if awaitMarker(t, lab.vethPeerCapture, marker, quietWait, readCapture(false)) {
		t.Fatal("a service tunnel's packet too big for the producer's interface was delivered")
	}
	if got := sumPerCPU(t, lab.objs.DropReasons, DropReasonFibFragNeeded); got != before+1 {
		t.Errorf("drop_reasons[fib_frag_needed] = %d, want %d", got, before+1)
	}
	assertPMTUStats(t, lab.objs, map[uint32]uint64{})
}
