// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	fragmentPayloadLen = 120
	// fragmentSplit is where the first fragment's fragmentable part ends: the
	// UDP header and 64 payload bytes, a multiple of 8 as RFC 8200 requires.
	fragmentSplit    = 72
	fragmentID       = uint32(0x5eed)
	fragmentDNSPort  = uint16(53)
	fragmentClient   = uint16(40001)
	ipProtoFragment  = 44
	ip6FragHeaderLen = 8
)

// serviceFamily is one address family a fragment test runs in.
type serviceFamily struct {
	name     string
	family   uint8
	consumer netip.Addr
	frontend netip.Addr
	backend  netip.Addr
}

var serviceFamilies = []serviceFamily{
	{
		name: "IPv6", family: egressRouteFamilyINET6,
		consumer: netip.MustParseAddr("fd20:70::2"),
		frontend: netip.MustParseAddr("fd53::53"),
		backend:  netip.MustParseAddr("fd20:70::100"),
	},
	{
		name: "IPv4", family: egressRouteFamilyINET4,
		consumer: netip.MustParseAddr("10.0.0.2"),
		frontend: netip.MustParseAddr("10.53.0.53"),
		backend:  netip.MustParseAddr("10.0.0.100"),
	},
}

// serviceAddr is addr as the service maps key it: an IPv4 address in the first
// four bytes, not IPv4-mapped.
func serviceAddr(addr netip.Addr) [16]byte {
	var a [16]byte
	if addr.Is4() {
		v4 := addr.As4()
		copy(a[:4], v4[:])
		return a
	}
	return addr.As16()
}

// putLocalUDPService installs a local UDP service route on ifindex 1, the
// interface Program.Test runs on, for both the consumer and the producer, as
// galactic-router writes it, with the frontend's request marker.
func putLocalUDPService(t *testing.T, objs *UsidObjects, f serviceFamily) {
	t.Helper()
	setServiceIdentity(t, objs, 1)
	port := bits.ReverseBytes16(fragmentDNSPort)
	if err := objs.ServiceRouteTable.Put(
		UsidServiceRouteKey{IngressIfindex: 1, Family: f.family, Protocol: ipProtoUDP, Port: port,
			Addr: serviceAddr(f.frontend)},
		UsidServiceRouteValue{TargetIfindex: 1, Mode: 1, ConsumerToken: 1, ProducerToken: 1,
			BackendAddr: serviceAddr(f.backend)},
	); err != nil {
		t.Fatalf("populate service_route_table: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(
		UsidServiceAccessKey{IngressIfindex: 1, Family: f.family, Protocol: ipProtoUDP, Port: port,
			Addr: serviceAddr(f.frontend)},
		UsidServiceAccessValue{AttachmentToken: 1},
	); err != nil {
		t.Fatalf("populate service_access_table: %v", err)
	}
	if err := objs.ServiceDenyTable.Put(
		UsidServiceDenyKey{IngressIfindex: 1, Family: f.family, Addr: serviceAddr(f.frontend)},
		UsidServiceDenyValue{AttachmentToken: 1, Directions: 1},
	); err != nil {
		t.Fatalf("populate service request marker: %v", err)
	}
}

// udpChecksum is the UDP checksum of seg, header and payload, from src to dst.
func udpChecksum(src, dst netip.Addr, seg []byte) uint16 {
	sum := onesComplementSum(0, src.AsSlice())
	sum = onesComplementSum(sum, dst.AsSlice())
	sum += ipProtoUDP + uint32(len(seg))
	return ^fold(onesComplementSum(sum, seg))
}

// udpDatagram returns a UDP header and patterned payload of payloadLen bytes,
// with a correct checksum.
func udpDatagram(src, dst netip.Addr, srcPort, dstPort uint16, payloadLen int) []byte {
	seg := make([]byte, 8+payloadLen)
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint16(seg[4:6], uint16(len(seg)))
	for i := 8; i < len(seg); i++ {
		seg[i] = byte(i * 7)
	}
	binary.BigEndian.PutUint16(seg[6:8], udpChecksum(src, dst, seg))
	return seg
}

// ipFragment returns an Ethernet frame carrying part of a datagram from src to
// dst at byte offset off, with more set when further fragments follow. An IPv6
// fragment carries a Fragment header, and nexthdr is its Next Header.
func ipFragment(src, dst netip.Addr, nexthdr byte, id uint32, off int, more bool, part []byte) []byte {
	frame := []byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB}
	flags := uint16(off)
	if src.Is4() {
		flags = uint16(off / 8)
		if more {
			flags |= 0x2000
		}
		hdr := make([]byte, ipv4HeaderLen)
		hdr[0] = 0x45
		binary.BigEndian.PutUint16(hdr[2:4], uint16(ipv4HeaderLen+len(part)))
		binary.BigEndian.PutUint16(hdr[4:6], uint16(id))
		binary.BigEndian.PutUint16(hdr[6:8], flags)
		hdr[8] = 64
		hdr[9] = nexthdr
		copy(hdr[12:16], src.AsSlice())
		copy(hdr[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(hdr[10:12], ipv4HeaderChecksum(hdr))
		frame = append(frame, 0x08, 0x00)
		frame = append(frame, hdr...)
		return append(frame, part...)
	}
	if more {
		flags |= 1
	}
	frame = append(frame, 0x86, 0xDD)
	frame = append(frame, 0x60, 0, 0, 0)
	frame = binary.BigEndian.AppendUint16(frame, uint16(ip6FragHeaderLen+len(part)))
	frame = append(frame, ipProtoFragment, 64)
	frame = append(frame, src.AsSlice()...)
	frame = append(frame, dst.AsSlice()...)
	frame = append(frame, nexthdr, 0)
	frame = binary.BigEndian.AppendUint16(frame, flags)
	frame = binary.BigEndian.AppendUint32(frame, id)
	return append(frame, part...)
}

// plainIP returns an unfragmented Ethernet frame carrying payload from src to
// dst.
func plainIP(src, dst netip.Addr, proto byte, payload []byte) []byte {
	if src.Is4() {
		return ipFragment(src, dst, proto, 0, 0, false, payload)
	}
	frame := []byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x86, 0xDD}
	frame = append(frame, 0x60, 0, 0, 0)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
	frame = append(frame, proto, 64)
	frame = append(frame, src.AsSlice()...)
	frame = append(frame, dst.AsSlice()...)
	return append(frame, payload...)
}

// fragmentUDP splits a UDP datagram into a first fragment, which carries the
// UDP header, and a later fragment, which carries no ports.
func fragmentUDP(src, dst netip.Addr, srcPort, dstPort uint16) (first, later []byte) {
	return fragmentUDPWithID(src, dst, srcPort, dstPort, fragmentID)
}

func fragmentUDPWithID(src, dst netip.Addr, srcPort, dstPort uint16, id uint32) (first, later []byte) {
	seg := udpDatagram(src, dst, srcPort, dstPort, fragmentPayloadLen)
	first = ipFragment(src, dst, ipProtoUDP, id, 0, true, seg[:fragmentSplit])
	later = ipFragment(src, dst, ipProtoUDP, id, fragmentSplit, false, seg[fragmentSplit:])
	return first, later
}

// ipHeader returns the source, destination and fragmentable part of an
// unencapsulated frame from Program.Test, and checks an IPv4 header checksum.
func ipHeader(t *testing.T, frame []byte) (src, dst netip.Addr, part []byte) {
	t.Helper()
	l3 := frame[ethHeaderLen:]
	if l3[0]>>4 == 4 {
		if got := ipv4HeaderChecksum(l3[:ipv4HeaderLen]); got != 0 {
			t.Errorf("IPv4 header checksum does not verify: residue %#04x", got)
		}
		src = netip.AddrFrom4([4]byte(l3[12:16]))
		dst = netip.AddrFrom4([4]byte(l3[16:20]))
		return src, dst, l3[ipv4HeaderLen:]
	}
	src = netip.AddrFrom16([16]byte(l3[8:24]))
	dst = netip.AddrFrom16([16]byte(l3[24:40]))
	if l3[6] == ipProtoFragment {
		return src, dst, l3[ip6HeaderLen+ip6FragHeaderLen:]
	}
	return src, dst, l3[ip6HeaderLen:]
}

// reassembleUDP checks that two forwarded fragments carry one datagram from
// wantSrc to wantDst and that its UDP checksum verifies against them.
func reassembleUDP(t *testing.T, first, later []byte, wantSrc, wantDst netip.Addr) {
	t.Helper()
	src, dst, head := ipHeader(t, first)
	laterSrc, laterDst, tail := ipHeader(t, later)
	if src != wantSrc || laterSrc != wantSrc {
		t.Errorf("sources = %s, %s; want %s for both fragments", src, laterSrc, wantSrc)
	}
	if dst != wantDst || laterDst != wantDst {
		t.Errorf("destinations = %s, %s; want %s for both fragments", dst, laterDst, wantDst)
	}
	seg := append(append([]byte{}, head...), tail...)
	if got := fold(onesComplementSum(onesComplementSum(onesComplementSum(0, src.AsSlice()), dst.AsSlice()),
		seg) + ipProtoUDP + uint32(len(seg))); got != 0xFFFF {
		t.Errorf("reassembled UDP checksum does not verify for %s -> %s: sum %#04x", src, dst, got)
	}
}

func testService(t *testing.T, objs *UsidObjects, label string, pkt []byte, want uint32) []byte {
	t.Helper()
	ret, out, err := objs.UsidServiceEgress.Test(pkt)
	if err != nil {
		t.Fatalf("%s: program test-run: %v", label, err)
	}
	if ret != want {
		t.Fatalf("%s: verdict = %d, want %d; drops: service_route_denied=%d service_route_fragment=%d",
			label, ret, want, sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteDenied),
			sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteFragment))
	}
	return out
}

// A UDP request too large for one packet reaches the service: its later
// fragment follows the route its first fragment took, to the same backend,
// and the datagram's checksum still verifies. A later fragment that arrives
// before its first is refused and counted, rather than dropped silently.
func TestUsidServiceEgress_LocalRouteForwardsFragmentedRequest(t *testing.T) {
	requireRoot(t)
	for _, f := range serviceFamilies {
		t.Run(f.name, func(t *testing.T) {
			objs := loadObjects(t)
			putLocalUDPService(t, objs, f)
			first, later := fragmentUDP(f.consumer, f.frontend, fragmentClient, fragmentDNSPort)

			out := testService(t, objs, "later fragment before its first", later, tcActShot)
			if !bytes.Equal(out, later) {
				t.Error("refused fragment was mutated")
			}
			if got := sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteFragment); got != 1 {
				t.Errorf("drop_reasons[service_route_fragment] = %d, want 1", got)
			}

			outFirst := testService(t, objs, "first fragment", first, tcActRedirect)
			outLater := testService(t, objs, "later fragment", later, tcActRedirect)
			reassembleUDP(t, outFirst, outLater, f.consumer, f.backend)
			if got := sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteDenied); got != 0 {
				t.Errorf("drop_reasons[service_route_denied] = %d, want 0", got)
			}
		})
	}
}

// A large answer from the service, such as an EDNS DNS response, returns to
// the consumer: every fragment of the reply leaves from the frontend address
// the consumer asked.
func TestUsidServiceEgress_LocalRouteForwardsFragmentedReply(t *testing.T) {
	requireRoot(t)
	for _, f := range serviceFamilies {
		t.Run(f.name, func(t *testing.T) {
			objs := loadObjects(t)
			putLocalUDPService(t, objs, f)
			seg := udpDatagram(f.consumer, f.frontend, fragmentClient, fragmentDNSPort, 16)
			testService(t, objs, "request", plainIP(f.consumer, f.frontend, ipProtoUDP, seg), tcActRedirect)

			first, later := fragmentUDP(f.backend, f.consumer, fragmentDNSPort, fragmentClient)
			outFirst := testService(t, objs, "first reply fragment", first, tcActRedirect)
			outLater := testService(t, objs, "later reply fragment", later, tcActRedirect)
			reassembleUDP(t, outFirst, outLater, f.frontend, f.consumer)
		})
	}
}

// The later fragment is authorized like any packet of its flow: once the
// consumer's access is revoked, it is refused even though its first fragment
// was recorded.
func TestUsidServiceEgress_LaterFragmentNeedsCurrentAuthorization(t *testing.T) {
	requireRoot(t)
	f := serviceFamilies[0]
	objs := loadObjects(t)
	putLocalUDPService(t, objs, f)
	first, later := fragmentUDP(f.consumer, f.frontend, fragmentClient, fragmentDNSPort)
	testService(t, objs, "first fragment", first, tcActRedirect)
	if err := objs.ServiceAccessTable.Delete(UsidServiceAccessKey{IngressIfindex: 1, Family: f.family,
		Protocol: ipProtoUDP, Port: bits.ReverseBytes16(fragmentDNSPort), Addr: serviceAddr(f.frontend)}); err != nil {
		t.Fatalf("revoke access: %v", err)
	}
	testService(t, objs, "later fragment after revocation", later, tcActShot)
	if got := sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteDenied); got != 1 {
		t.Errorf("drop_reasons[service_route_denied] = %d, want 1", got)
	}
}

// An atomic fragment, a whole datagram behind a Fragment header, is served
// like the packet it is.
func TestUsidServiceEgress_AtomicFragmentReachesService(t *testing.T) {
	requireRoot(t)
	f := serviceFamilies[0]
	objs := loadObjects(t)
	putLocalUDPService(t, objs, f)
	seg := udpDatagram(f.consumer, f.frontend, fragmentClient, fragmentDNSPort, 32)
	pkt := ipFragment(f.consumer, f.frontend, ipProtoUDP, fragmentID, 0, false, seg)
	out := testService(t, objs, "atomic fragment", pkt, tcActRedirect)
	src, dst, got := ipHeader(t, out)
	if src != f.consumer || dst != f.backend {
		t.Errorf("forwarded %s -> %s, want %s -> %s", src, dst, f.consumer, f.backend)
	}
	if sum := fold(onesComplementSum(onesComplementSum(onesComplementSum(0, src.AsSlice()), dst.AsSlice()),
		got) + ipProtoUDP + uint32(len(got))); sum != 0xFFFF {
		t.Errorf("UDP checksum does not verify: sum %#04x", sum)
	}
}

// A first fragment that ends before its transport header has no ports to be
// authorized on, so it is refused rather than passed on.
func TestUsidServiceEgress_FirstFragmentWithoutPortsFailsClosed(t *testing.T) {
	requireRoot(t)
	f := serviceFamilies[0]
	objs := loadObjects(t)
	putLocalUDPService(t, objs, f)
	const ipProtoDstOpts = 60
	dstOpts := []byte{ipProtoUDP, 0, 1, 4, 0, 0, 0, 0}
	pkt := ipFragment(f.consumer, f.frontend, ipProtoDstOpts, fragmentID, 0, true, dstOpts)
	out := testService(t, objs, "first fragment without ports", pkt, tcActShot)
	if !bytes.Equal(out, pkt) {
		t.Error("refused fragment was mutated")
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonServiceRouteFragment); got != 1 {
		t.Errorf("drop_reasons[service_route_fragment] = %d, want 1", got)
	}
}

// A UDP datagram to a Spread endpoint picks its producer once: every fragment
// reaches the producer its first fragment did, while separate datagrams still
// spread over both.
func TestUsidServiceEgress_LocalSetKeepsFragmentsTogether(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	const udp = uint8(17)
	setUpLocalSet(t, objs, udp, spreadLocalProducer, spreadRemoteProducer)
	producers := map[uint32]bool{}
	for id := range uint32(32) {
		first, later := fragmentUDPWithID(spreadConsumer, spreadService, spreadClientPort, spreadServicePort, id)
		clearReverse(t, objs)
		testService(t, objs, "first fragment", first, tcActRedirect)
		firstLocal := reachedProducer(t, objs, spreadLocalProducer)
		clearReverse(t, objs)
		testService(t, objs, "later fragment", later, tcActRedirect)
		if reachedProducer(t, objs, spreadLocalProducer) != firstLocal ||
			reachedProducer(t, objs, spreadRemoteProducer) == firstLocal {
			t.Fatalf("datagram %d: later fragment reached another producer than its first", id)
		}
		if firstLocal {
			producers[spreadLocalProducer] = true
		} else {
			producers[spreadRemoteProducer] = true
		}
	}
	if !producers[spreadLocalProducer] || !producers[spreadRemoteProducer] {
		t.Errorf("32 datagrams reached only %v, want both producers", producers)
	}
}

// A fragmented ICMPv6 echo to a service address is left to the attachment's
// ordinary path, as the same echo unfragmented is: service routes carry only
// TCP and UDP.
func TestUsidServiceEgress_NonTransportFragmentsPass(t *testing.T) {
	requireRoot(t)
	f := serviceFamilies[0]
	objs := loadObjects(t)
	putLocalUDPService(t, objs, f)
	echo := make([]byte, fragmentPayloadLen)
	echo[0] = 128
	first := ipFragment(f.consumer, f.frontend, ipProtoICMPv6, fragmentID, 0, true, echo[:fragmentSplit])
	later := ipFragment(f.consumer, f.frontend, ipProtoICMPv6, fragmentID, fragmentSplit, false, echo[fragmentSplit:])
	for label, pkt := range map[string][]byte{"first": first, "later": later} {
		out := testService(t, objs, label+" echo fragment", pkt, tcActUnspec)
		if !bytes.Equal(out, pkt) {
			t.Errorf("%s echo fragment was mutated", label)
		}
	}
	for _, reason := range []uint32{DropReasonServiceRouteDenied, DropReasonServiceRouteFragment} {
		if got := sumPerCPU(t, objs.DropReasons, reason); got != 0 {
			t.Errorf("drop_reasons[%s] = %d, want 0", DropReasonNames[reason], got)
		}
	}
}

// A request to a service on another node is encapsulated fragment by
// fragment, each to the endpoint, so the producer's node can follow it.
func TestUsidServiceEgress_RemoteRouteForwardsFragmentedRequest(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	f := serviceFamilies[0]
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, 7)
	setServiceIdentity(t, objs, 1)
	setUpNodeSIDBase(t, objs, netip.MustParseAddr("fd00:1:2:3::"), 0x100)
	targetSID := netip.MustParseAddr("fd00:9:8:7:e000::")
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{LinkIfindex: 1}); err != nil {
		t.Fatalf("populate public uplink: %v", err)
	}
	port := bits.ReverseBytes16(fragmentDNSPort)
	if err := objs.ServiceRouteTable.Put(
		UsidServiceRouteKey{IngressIfindex: 1, Family: f.family, Protocol: ipProtoUDP, Port: port, Addr: f.frontend.As16()},
		UsidServiceRouteValue{Mode: 2, ConsumerToken: 1, GrantId: [16]byte{1}, TargetSid: targetSID.As16(),
			BackendAddr: f.backend.As16()}); err != nil {
		t.Fatalf("populate remote service route: %v", err)
	}
	if err := objs.ServiceAccessTable.Put(
		UsidServiceAccessKey{IngressIfindex: 1, Family: f.family, Protocol: ipProtoUDP, Port: port, Addr: f.frontend.As16()},
		UsidServiceAccessValue{AttachmentToken: 1}); err != nil {
		t.Fatalf("populate service access: %v", err)
	}
	first, later := fragmentUDP(f.consumer, f.frontend, fragmentClient, fragmentDNSPort)
	const encap = ip6HeaderLen + 36
	outFirst := testService(t, objs, "first fragment", first, tcActRedirect)
	outLater := testService(t, objs, "later fragment", later, tcActRedirect)
	for label, out := range map[string][]byte{"first": outFirst, "later": outLater} {
		if got := netip.AddrFrom16([16]byte(out[38:54])); got != targetSID {
			t.Errorf("%s fragment outer destination = %s, want %s", label, got, targetSID)
		}
	}
	inner := func(out []byte) []byte {
		return append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x86, 0xDD}, out[ethHeaderLen+encap:]...)
	}
	reassembleUDP(t, inner(outFirst), inner(outLater), f.consumer, f.backend)
}

// sendServiceFragments writes a tunneled UDP request, fragmented, into the
// uplink, and returns the markers its first and later fragments carry.
func (lab *redirectLab) sendServiceFragments(t *testing.T, sendFirst bool) (firstMarker, laterMarker []byte) {
	t.Helper()
	stamp := time.Now().UnixNano()
	firstMarker = fmt.Appendf(nil, "frag-first:%d", stamp)
	laterMarker = fmt.Appendf(nil, "frag-later:%d", stamp)
	seg := udpDatagram(remoteServiceConsumer, remoteServiceAddr, remoteServiceClient, remoteServicePort,
		fragmentPayloadLen)
	copy(seg[8:], firstMarker)
	copy(seg[fragmentSplit:], laterMarker)
	binary.BigEndian.PutUint16(seg[6:8], 0)
	binary.BigEndian.PutUint16(seg[6:8], udpChecksum(remoteServiceConsumer, remoteServiceAddr, seg))

	send := func(off int, more bool, part []byte) {
		inner := ipFragment(remoteServiceConsumer, remoteServiceAddr, ipProtoUDP, fragmentID, off, more, part)[ethHeaderLen:]
		tunnel := append([]byte{1, 41, 1, 0}, remoteServiceGrant[:]...)
		tunnel = append(tunnel, remoteServiceFrontend.AsSlice()...)
		outerLen := len(tunnel) + len(inner)
		frame := append([]byte{}, lab.uplinkMAC...)
		frame = append(frame, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0xDD)
		frame = append(frame, 0x60, 0x00, 0x00, 0x00, byte(outerLen>>8), byte(outerLen), 253, 64)
		frame = append(frame, remoteServiceReturn.AsSlice()...)
		dst := baseUSID.addr(t).As16()
		frame = append(frame, dst[:]...)
		frame = append(frame, tunnel...)
		frame = append(frame, inner...)
		if _, err := unix.Write(lab.uplinkFd, frame); err != nil {
			t.Fatalf("write frame into uplink tap: %v", err)
		}
	}
	if sendFirst {
		send(0, true, seg[:fragmentSplit])
	}
	send(fragmentSplit, false, seg[fragmentSplit:])
	return firstMarker, laterMarker
}

// The producer's node delivers every fragment of a tunneled request: the
// later fragment is authorized on the ports its first fragment carried.
func TestUsidIngress_RemoteServiceFragmentsReachProducer(t *testing.T) {
	lab := newRedirectLab(t)
	lab.setUpRemoteProducer(t, true)

	firstMarker, laterMarker := lab.sendServiceFragments(t, true)
	if !awaitMarker(t, lab.vethPeerCapture, firstMarker, deliveryWait, readCapture(false)) {
		t.Fatalf("first fragment never reached the producer; service_route_denied=%d",
			sumPerCPU(t, lab.objs.DropReasons, DropReasonServiceRouteDenied))
	}
	if !awaitMarker(t, lab.vethPeerCapture, laterMarker, deliveryWait, readCapture(false)) {
		t.Fatalf("later fragment never reached the producer; service_route_denied=%d",
			sumPerCPU(t, lab.objs.DropReasons, DropReasonServiceRouteDenied))
	}
}

// A later fragment whose first fragment never arrived has no ports to find
// its grant or producer by, so the producer's node does not deliver it. With
// no producer named, it takes the route lookup, which has no route to the
// endpoint's virtual address.
func TestUsidIngress_RemoteServiceOrphanFragmentRefused(t *testing.T) {
	lab := newRedirectLab(t)
	lab.setUpRemoteProducer(t, true)

	_, laterMarker := lab.sendServiceFragments(t, false)
	if awaitMarker(t, lab.vethPeerCapture, laterMarker, quietWait, readCapture(false)) {
		t.Fatal("later fragment without its first reached the producer")
	}
	var counted uint64
	for _, reason := range DropReasonMetricIndices {
		counted += sumPerCPU(t, lab.objs.DropReasons, reason)
	}
	if counted == 0 {
		t.Error("no drop reason counted the orphan fragment")
	}
}
