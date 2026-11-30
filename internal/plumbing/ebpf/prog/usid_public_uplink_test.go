// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
)

// uplinkRow is a public_uplink_table or fabric_uplink_table row.
func uplinkRow(ifindex int, dmac, smac net.HardwareAddr) UsidPublicUplinkValue {
	v := UsidPublicUplinkValue{LinkIfindex: uint32(ifindex)}
	copy(v.Dmac[:], dmac)
	copy(v.Smac[:], smac)
	return v
}

// TestUsidEgress_DSRReplyLeavesTaggedPublicVLAN drives a DSR backend's reply
// through usid_egress on a real attachment and reads it off the wire. The
// node's fabric side is an untagged tap; its public side is VLAN 101 on
// another tap. public_uplink_table names the public VLAN netdevice, as
// srv6.ResolvePublicUplink fills it when the public side is named, and
// fabric_uplink_table names the fabric tap. BPF_PROG_TEST_RUN never performs
// a redirect, so only a real one shows which tag the kernel adds.
//
// The reply must leave the public parent with exactly one 802.1Q tag, ID 101,
// toward the public neighbor, and never reach the fabric. Both attachment
// kinds are covered: a veth, whose pod sends from the peer, and a tap, whose
// guest writes to the descriptor. Every name, address and MAC is synthetic.
func TestUsidEgress_DSRReplyLeavesTaggedPublicVLAN(t *testing.T) {
	for _, kind := range []string{"veth", "tap"} {
		t.Run(kind, func(t *testing.T) {
			requireRoot(t)
			runtime.LockOSThread()
			origNS := openThreadNetns(t)
			t.Cleanup(func() {
				if err := unix.Setns(origNS, unix.CLONE_NEWNET); err != nil {
					t.Errorf("restore original network namespace: %v", err)
					return
				}
				_ = unix.Close(origNS)
				runtime.UnlockOSThread()
			})
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				t.Fatalf("unshare test network namespace: %v", err)
			}

			objs := loadObjects(t)
			fabricFd, fabric := openTap(t, "fab0")
			parentFd, parent := openTap(t, "pub0")
			if err := netlink.LinkAdd(&netlink.Vlan{
				LinkAttrs:    netlink.LinkAttrs{Name: "pub0.101", ParentIndex: parent.Attrs().Index},
				VlanId:       101,
				VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
			}); err != nil {
				t.Fatalf("add public VLAN: %v", err)
			}
			public := setLinkUp(t, "pub0.101")

			// The attachment: usid_egress runs on its host side's tc ingress,
			// where the workload's frames arrive.
			var attachment netlink.Link
			var send func(frame []byte)
			switch kind {
			case "veth":
				if err := netlink.LinkAdd(&netlink.Veth{
					LinkAttrs: netlink.LinkAttrs{Name: "att0"}, PeerName: "att1",
				}); err != nil {
					t.Fatalf("add veth attachment: %v", err)
				}
				attachment = setLinkUp(t, "att0")
				pod := setLinkUp(t, "att1")
				sock := openCapture(t, pod.Attrs().Index)
				send = func(frame []byte) {
					to := &unix.SockaddrLinklayer{Ifindex: pod.Attrs().Index, Halen: 6}
					copy(to.Addr[:], frame[:6])
					if err := unix.Sendto(sock, frame, 0, to); err != nil {
						t.Fatalf("send from the pod side: %v", err)
					}
				}
			case "tap":
				var fd int
				fd, attachment = openTap(t, "att0")
				send = func(frame []byte) {
					if _, err := unix.Write(fd, frame); err != nil {
						t.Fatalf("write from the guest: %v", err)
					}
				}
			}
			attachIngress(t, attachment, objs.UsidEgress)

			block, argument := uint64(0xFEEDFA), uint16(0x501)
			ifindex := uint32(attachment.Attrs().Index)
			if err := objs.IfindexVrfTable.Put(ifindex, UsidIfindexVrfValue{Block: block, Argument: argument}); err != nil {
				t.Fatalf("populate ifindex_vrf_table: %v", err)
			}
			vrfKey, err := uformat.NewVRFKey(block, argument)
			if err != nil {
				t.Fatalf("NewVRFKey: %v", err)
			}
			if err := objs.VrfTable.Put(uint64(vrfKey), UsidVrfValue{VrfTableId: 14}); err != nil {
				t.Fatalf("populate vrf_table: %v", err)
			}
			const port = 80
			backend := netip.MustParseAddr("fd20:60:ff03::100:0")
			vip := netip.MustParseAddr("2001:db8:6060::1")
			putVIPEgressRow(t, objs, block, argument, backend, vip, port)

			publicNeighbor := net.HardwareAddr{0x02, 0, 0, 0, 0x01, 0x01}
			fabricNeighbor := net.HardwareAddr{0x02, 0, 0, 0, 0x02, 0x02}
			if err := objs.PublicUplinkTable.Put(uint32(0),
				uplinkRow(public.Attrs().Index, publicNeighbor, public.Attrs().HardwareAddr)); err != nil {
				t.Fatalf("populate public_uplink_table: %v", err)
			}
			if err := objs.FabricUplinkTable.Put(uint32(0),
				uplinkRow(fabric.Attrs().Index, fabricNeighbor, fabric.Attrs().HardwareAddr)); err != nil {
				t.Fatalf("populate fabric_uplink_table: %v", err)
			}

			reply := buildPlainV6PacketWithL4Ports(t, backend, netip.MustParseAddr("2001:db8:0:13::1"), port, 43210)
			copy(reply[0:6], attachment.Attrs().HardwareAddr)
			// The VIP, which the reply only carries once usid_egress has
			// rewritten its source, marks it on the wire.
			marker := vip.As16()
			send(reply)

			frame := awaitTapFrame(t, parentFd, marker[:], deliveryWait)
			if frame == nil {
				t.Fatalf("reply never left the public parent; nonzero drop_reasons: %v", dropReasonsOf(t, objs))
			}
			if len(frame) < 18 {
				t.Fatalf("frame on the public parent is %d bytes", len(frame))
			}
			if !bytes.Equal(frame[0:6], publicNeighbor) {
				t.Errorf("destination MAC %s, want the public neighbor %s", net.HardwareAddr(frame[0:6]), publicNeighbor)
			}
			if tpid := binary.BigEndian.Uint16(frame[12:14]); tpid != tpid8021Q {
				t.Fatalf("outer ethertype %#04x, want an 802.1Q tag", tpid)
			}
			if vid := binary.BigEndian.Uint16(frame[14:16]) & 0x0FFF; vid != 101 {
				t.Errorf("VLAN ID %d, want the public side's 101", vid)
			}
			if inner := binary.BigEndian.Uint16(frame[16:18]); inner != 0x86DD {
				t.Errorf("ethertype after the tag %#04x, want IPv6 with no second tag", inner)
			}
			if awaitTapFrame(t, fabricFd, marker[:], quietWait) != nil {
				t.Error("reply also reached the fabric")
			}
		})
	}
}

// dropReasonsOf returns every nonzero drop_reasons slot.
func dropReasonsOf(t *testing.T, objs *UsidObjects) map[uint32]uint64 {
	t.Helper()
	lab := &redirectLab{objs: objs}
	return lab.dropReasons(t)
}

// TestUsidServiceEgress_RemoteEncapUsesFabricUplink checks a private-service
// tunnel packet leaves toward fabric_uplink_table's next hop, not
// public_uplink_table's, which on an edge node is the public side. With the
// fabric row empty, as on a node whose control plane predates it, it falls
// back to the public row, and a none row, written when a public side is named
// and no fabric next hop resolves, drops the packet.
func TestUsidServiceEgress_RemoteEncapUsesFabricUplink(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	setServiceIdentity(t, objs, 1)
	setUpEgressRouteAttachment(t, objs, 0xABCDEF, 0x100, 7)
	setUpNodeSIDBase(t, objs, netip.MustParseAddr("fd00:1:2:3::"), 0x100)

	publicNeighbor := net.HardwareAddr{0x02, 0, 0, 0, 0x01, 0x01}
	fabricNeighbor := net.HardwareAddr{0x02, 0, 0, 0, 0x02, 0x02}
	smac := net.HardwareAddr{0x02, 0, 0, 0, 0x03, 0x03}
	if err := objs.PublicUplinkTable.Put(uint32(0), uplinkRow(1, publicNeighbor, smac)); err != nil {
		t.Fatal(err)
	}

	service, consumer := netip.MustParseAddr("fd20:70::100"), netip.MustParseAddr("fd20:70::2")
	value := UsidServiceRouteValue{TargetIfindex: 1, Mode: 2, ConsumerToken: 1, ProducerToken: 1,
		GrantId: [16]byte{1}, TargetSid: netip.MustParseAddr("fd00:9:8:7:e000::").As16(),
		BackendAddr: service.As16(), AuthorizationDeadlineNs: ^uint64(0)}
	if err := objs.ServiceRouteTable.Put(serviceRouteKey(service), value); err != nil {
		t.Fatal(err)
	}
	if err := objs.ServiceAccessTable.Put(UsidServiceAccessKey{IngressIfindex: 1, Family: egressRouteFamilyINET6,
		Protocol: 6, Port: bits.ReverseBytes16(8443), Addr: service.As16()},
		UsidServiceAccessValue{AttachmentToken: 1}); err != nil {
		t.Fatal(err)
	}
	request := buildPlainV6PacketWithL4Ports(t, consumer, service, 49152, 8443)

	for _, tc := range []struct {
		name   string
		fabric UsidPublicUplinkValue
		want   net.HardwareAddr
	}{
		{name: "fabric row", fabric: uplinkRow(1, fabricNeighbor, smac), want: fabricNeighbor},
		{name: "empty fabric row falls back", fabric: UsidPublicUplinkValue{}, want: publicNeighbor},
		{name: "no fabric uplink drops", fabric: UsidPublicUplinkValue{LinkIfindex: 0xFFFFFFFF}},
	} {
		if err := objs.FabricUplinkTable.Put(uint32(0), tc.fabric); err != nil {
			t.Fatal(err)
		}
		ret, out, err := objs.UsidServiceEgress.Test(request)
		if tc.want == nil {
			if err != nil || ret != tcActShot {
				t.Errorf("%s: verdict %d, err %v; want TC_ACT_SHOT", tc.name, ret, err)
			}
			continue
		}
		if err != nil || ret != tcActRedirect {
			t.Fatalf("%s: verdict %d, err %v; want TC_ACT_REDIRECT", tc.name, ret, err)
		}
		if got := net.HardwareAddr(out[0:6]); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: tunnel packet toward %s, want %s", tc.name, got, tc.want)
		}
	}
}
