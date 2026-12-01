// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/coreos/go-iptables/iptables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/edgeprog"
)

// TCP flags for vtTCPFrame.
const (
	vtTCPSyn = 0x02
	vtTCPAck = 0x10
)

// vtL4Frame builds an Ethernet frame to dstMAC carrying one IPv6 or IPv4
// packet from src to dst of protocol proto, with l4 as its transport header,
// whose checksum field it fills, followed by marker. Every checksum is valid:
// connection tracking judges a packet with a bad one INVALID, which would
// pass for the drop under test.
func vtL4Frame(dstMAC net.HardwareAddr, src, dst netip.Addr, proto uint8, l4, marker []byte) []byte {
	payload := append(append([]byte(nil), l4...), marker...)
	csumOff := 16 // TCP
	if proto == unix.IPPROTO_UDP {
		csumOff = 6
		binary.BigEndian.PutUint16(payload[4:6], uint16(len(payload)))
	}
	var pseudo []byte
	pseudo = append(pseudo, src.AsSlice()...)
	pseudo = append(pseudo, dst.AsSlice()...)
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(payload)))
	pseudo = append(pseudo, 0, 0, 0, proto)
	sum := vtCsum(append(pseudo, payload...))
	if sum == 0 && proto == unix.IPPROTO_UDP {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(payload[csumOff:csumOff+2], sum)

	f := make([]byte, 12, 14+40+len(payload))
	copy(f[0:6], dstMAC)
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	if src.Is6() {
		f = binary.BigEndian.AppendUint16(f, 0x86DD)
		ip := make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:6], uint16(len(payload)))
		ip[6], ip[7] = proto, 64
		copy(ip[8:24], src.AsSlice())
		copy(ip[24:40], dst.AsSlice())
		return append(append(f, ip...), payload...)
	}
	f = binary.BigEndian.AppendUint16(f, 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(payload)))
	ip[8], ip[9] = 64, proto
	copy(ip[12:16], src.AsSlice())
	copy(ip[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], vtCsum(ip))
	return append(append(f, ip...), payload...)
}

// vtCsum is the Internet checksum of b.
func vtCsum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// vtTCPHeader is a 20-byte TCP header with flags and no options.
func vtTCPHeader(sport, dport uint16, flags uint8) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	binary.BigEndian.PutUint32(h[4:8], 1000)
	binary.BigEndian.PutUint32(h[8:12], 2000)
	h[12] = 5 << 4
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:16], 65535)
	return h
}

func vtUDPHeader(sport, dport uint16) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	return h
}

// wantForwardedOnce checks the captured packet's hop limit or TTL is one less
// than the 64 it was sent with, and an IPv4 header's checksum still valid.
func wantForwardedOnce(t *testing.T, what string, w vtWire) {
	t.Helper()
	off := 12
	for {
		if et := binary.BigEndian.Uint16(w.frame[off:]); et != 0x8100 && et != 0x88a8 {
			break
		}
		off += 4
	}
	ip := w.frame[off+2:]
	if w.ether == 0x86DD {
		if ip[7] != 63 {
			t.Errorf("%s: hop limit %d, want 63", what, ip[7])
		}
		return
	}
	if ip[8] != 63 {
		t.Errorf("%s: TTL %d, want 63", what, ip[8])
	}
	if vtCsum(ip[:20]) != 0 {
		t.Errorf("%s: IPv4 header checksum invalid", what)
	}
}

// vtInvalidDrop installs, in the current namespace, the rule kube-proxy puts
// first in KUBE-FORWARD: a forwarded packet connection tracking judges INVALID
// is dropped. It returns a reader for the rule's packet count.
func vtInvalidDrop(t *testing.T, n ns.NetNS, v6 bool) func() uint64 {
	t.Helper()
	proto, bin := iptables.ProtocolIPv4, "iptables"
	if v6 {
		proto, bin = iptables.ProtocolIPv6, "ip6tables"
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Skipf("%s not installed: %v", bin, err)
	}
	var ipt *iptables.IPTables
	in(t, n, func() error {
		var err error
		if ipt, err = iptables.NewWithProtocol(proto); err != nil {
			return fmt.Errorf("open %s: %w", bin, err)
		}
		if err := ipt.Insert("filter", "FORWARD", 1, "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"); err != nil {
			return fmt.Errorf("add the INVALID drop rule: %w", err)
		}
		return nil
	})
	return func() uint64 {
		t.Helper()
		var count uint64
		in(t, n, func() error {
			stats, err := ipt.Stats("filter", "FORWARD")
			if err != nil || len(stats) == 0 {
				return fmt.Errorf("read FORWARD counters (%d rules): %w", len(stats), err)
			}
			count, err = strconv.ParseUint(stats[0][0], 10, 64)
			return err
		})
		return count
	}
}

// TestVLANTransport_ColdNeighborReplyEscapesConntrack covers edge_return's
// cold-neighbor fallback on a node that drops conntrack INVALID packets in
// FORWARD, as kube-proxy does. The public next hop, the client's router, is unresolved, and a TCP
// SYN-ACK then a UDP reply come from the fabric, for an IPv6 and an IPv4 VIP,
// with the public side untagged and tagged, in each host mode. Connection
// tracking has no entry for a DSR flow, so the kernel's forwarding path drops
// the SYN-ACK as INVALID before it can resolve the neighbor.
//
// With edge_return_neigh on the fabric side's TC ingress, as galactic-gateway
// attaches it, both replies reach the router carrying exactly the public
// side's tag, the drop rule counts nothing, and the neighbor resolves. Without
// it, the control case, the rule drops the SYN-ACK and the neighbor stays
// unresolved, which shows the rule and tracking are live in this namespace.
func TestVLANTransport_ColdNeighborReplyEscapesConntrack(t *testing.T) {
	requireRoot(t)
	type family struct {
		name                string
		vip, client, router netip.Addr
		ether               uint16
	}
	families := []family{
		{name: vtFamV6, vip: vtVIP, client: vtClient, router: vtPubRtr, ether: 0x86DD},
		{name: vtFamV4, vip: vtVIP4, client: vtClient4, router: vtPubRtr4, ether: 0x0800},
	}
	for modeName, mode := range vtHostModes(t) {
		for _, topo := range []vtTopo{
			{coldPub: true}, {coldPub: true, pubTagged: true}, {coldPub: true, pubTagged: true, fabTagged: true},
			{coldPub: true, pubTagged: true, noNeighTC: true},
		} {
			for _, fam := range families {
				name := fmt.Sprintf("%s/%s/public-tagged=%v/fabric-tagged=%v/edge_return_neigh=%v", modeName,
					fam.name, topo.pubTagged, topo.fabTagged, !topo.noNeighTC)
				t.Run(name, func(t *testing.T) {
					l := newVTLab(t, topo, mode)
					invalid := vtInvalidDrop(t, l.gw, fam.vip.Is6())
					resolved := func() bool {
						var ok bool
						in(t, l.gw, func() error {
							var err error
							ok, err = vtNeighValid(l.pubLogical, fam.router)
							return err
						})
						return ok
					}
					forget := func() {
						in(t, l.gw, func() error {
							return netlink.NeighDel(&netlink.Neigh{LinkIndex: mustIndex(l.pubLogical),
								Family: vtFamily(fam.router), IP: fam.router.AsSlice()})
						})
					}

					m := marker("synack-" + fam.name)
					l.send(l.nh, l.nhLogical, vtL4Frame(l.gwFabMAC, fam.vip, fam.client, unix.IPPROTO_TCP,
						vtTCPHeader(vtPort, 40006, vtTCPSyn|vtTCPAck), m))
					// A fresh namespace's link-local address is still
					// tentative for up to two seconds, and IPv6 neighbor
					// resolution waits for it.
					w, ok := vtAwait(t, l.rtrCap, m, 3*time.Second)
					if topo.noNeighTC {
						if ok {
							t.Fatalf("the SYN-ACK reached the client router through the kernel's forwarding path; " +
								"the INVALID drop rule is not live, so this test proves nothing")
						}
						if got := invalid(); got == 0 {
							t.Errorf("INVALID drop rule counted 0 packets, want the SYN-ACK")
						}
						if resolved() {
							t.Errorf("the neighbor for %v resolved, want the dropped SYN-ACK to have started nothing", fam.router)
						}
						return
					}
					if !ok {
						t.Fatalf("the SYN-ACK never reached the unresolved client router (INVALID drops %d, "+
							"neigh_fallbacks %d)", invalid(), l.neighFallbacks())
					}
					wantWireType(t, "SYN-ACK toward the client", w, fam.ether, tagsFor(topo.pubTagged, vtPubVID)...)
					wantForwardedOnce(t, "SYN-ACK toward the client", w)
					if !resolved() {
						t.Fatalf("no valid neighbor entry for %v after the SYN-ACK", fam.router)
					}

					forget()
					if resolved() {
						t.Fatalf("the neighbor entry for %v survived its deletion", fam.router)
					}
					m = marker("udp-" + fam.name)
					l.send(l.nh, l.nhLogical, vtL4Frame(l.gwFabMAC, fam.vip, fam.client, unix.IPPROTO_UDP,
						vtUDPHeader(vtPort, 40007), m))
					w, ok = vtAwait(t, l.rtrCap, m, 2*time.Second)
					if !ok {
						t.Fatalf("the UDP reply never reached the unresolved client router")
					}
					wantWireType(t, "UDP reply toward the client", w, fam.ether, tagsFor(topo.pubTagged, vtPubVID)...)
					wantForwardedOnce(t, "UDP reply toward the client", w)

					if got := invalid(); got != 0 {
						t.Errorf("INVALID drop rule counted %d packets, want 0", got)
					}
					if got := l.neighFallbacks(); got != 2 {
						t.Errorf("neigh_fallbacks = %d, want 2: each reply met an unresolved next hop", got)
					}
					for i := range edgeprog.DropReasonCount {
						if got := l.drops(i); got != 0 {
							t.Errorf("drop_reasons[%s] = %d, want 0", edgeprog.DropReasonNames[i], got)
						}
					}
				})
			}
		}
	}
}

// TestVLANTransport_ReturnNeighIgnoresOtherVLANs sends a VIP reply tagged
// for a VLAN the gateway's untagged fabric parent does not terminate, with the
// client router's neighbor unresolved, so edge_return passes it to the kernel.
// The TC hook then sees it with the tag already out of the frame, but it is
// not the side's traffic: edge_return_neigh must leave it to the kernel, which
// has no VLAN netdevice for it and forwards nothing, rather than route it. The
// side's own reply, sent next, is delivered.
func TestVLANTransport_ReturnNeighIgnoresOtherVLANs(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{coldPub: true}, mode)
			var other string
			in(t, l.nh, func() error {
				var err error
				other, err = vtAddVLAN(l.nhLogical, vtOtherVID)
				return err
			})
			m := marker("other-vlan-return")
			l.send(l.nh, other, vtFrame(l.gwFabMAC, vtVIP, vtClient, vtPort, 40008, m))
			if _, ok := vtAwait(t, l.rtrCap, m, 3*time.Second); ok {
				t.Errorf("a VIP reply tagged %d, a VLAN the fabric side does not terminate, reached the client router",
					vtOtherVID)
			}

			m = marker("own-return")
			l.send(l.nh, l.nhLogical, vtFrame(l.gwFabMAC, vtVIP, vtClient, vtPort, 40008, m))
			if _, ok := vtAwait(t, l.rtrCap, m, 3*time.Second); !ok {
				t.Fatalf("the fabric side's own VIP reply never reached the client router")
			}
		})
	}
}
