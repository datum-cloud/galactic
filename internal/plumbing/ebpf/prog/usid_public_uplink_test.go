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

// publicUplinkFlows is how many client ports the public uplink tests send
// replies to: enough that a pick spreading flows over two rows leaves neither
// row empty, short of a broken hash.
const publicUplinkFlows = 64

// uplinkRowMAC is the destination MAC the public uplink tests write into row,
// so the reply's h_dest names the row it left through.
func uplinkRowMAC(row int) [6]byte {
	return [6]byte{0x02, 0xCC, 0, 0, 0, byte(row + 1)}
}

// setUpVIPReply configures a DSR backend whose reply usid_egress rewrites to
// a VIP and sends out a public uplink, and returns a function building that
// reply to the given client port.
func setUpVIPReply(t *testing.T, objs *UsidObjects) func(clientPort uint16) []byte {
	t.Helper()
	const tableID = 21
	block, argument := uint64(0xFEEDFB), uint16(0x510)
	setUpEgressRouteAttachment(t, objs, block, argument, tableID)

	backendReal := netip.MustParseAddr("fd20:61:ff03::100:0")
	vip := netip.MustParseAddr("2001:db8:6061::1")
	client := netip.MustParseAddr("2001:db8:0:21::1")
	const backendPort = 80
	if err := objs.VipXlatTable.Put(UsidVipXlatKey{
		Block: block, Argument: argument, Proto: 6,
		Direction: usidVIPXlatDirEgress, Port: bswap16(backendPort), Addr: backendReal.As16(),
	}, UsidVipXlatValue{Addr: vip.As16(), Port: bswap16(backendPort)}); err != nil {
		t.Fatalf("populate vip_xlat_table (egress row): %v", err)
	}
	return func(clientPort uint16) []byte {
		return buildPlainV6PacketWithL4Ports(t, backendReal, client, backendPort, clientPort)
	}
}

// setUplinkRows writes public_uplink_table: each row in live gets a next hop
// out the loopback with uplinkRowMAC as its destination, every other row is
// down. It fills public_uplink_slot_table as egressroutemap does, through
// AssignPublicUplinkSlots.
func setUplinkRows(t *testing.T, objs *UsidObjects, live ...int) {
	t.Helper()
	isLive := make([]bool, publicUplinkRows)
	for _, l := range live {
		isLive[l] = true
	}
	for slot, row := range AssignPublicUplinkSlots(isLive) {
		if err := objs.PublicUplinkSlotTable.Put(uint32(slot), row); err != nil {
			t.Fatalf("write public_uplink_slot_table slot %d: %v", slot, err)
		}
	}
	for row := range publicUplinkRows {
		value := UsidPublicUplinkValue{}
		for _, l := range live {
			if l == row {
				value = UsidPublicUplinkValue{
					LinkIfindex: 1, // loopback; real delivery is a live-cluster concern
					Dmac:        uplinkRowMAC(row),
					Smac:        [6]byte{0x02, 0xDD, 0, 0, 0, byte(row + 1)},
				}
			}
		}
		if err := objs.PublicUplinkTable.Put(uint32(row), value); err != nil {
			t.Fatalf("write public_uplink_table row %d: %v", row, err)
		}
	}
}

// publicUplinkRows is USID_PUBLIC_UPLINK_ROWS.
const publicUplinkRows = 8

// replyRow runs reply through usid_egress and returns the public_uplink_table
// row it left through, failing the test if it was not redirected out one.
func replyRow(t *testing.T, objs *UsidObjects, reply []byte) int {
	t.Helper()
	ret, out, err := objs.UsidEgress.Test(reply)
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActRedirect {
		t.Fatalf("verdict = %d, want TC_ACT_REDIRECT (%d)", ret, tcActRedirect)
	}
	for row := range publicUplinkRows {
		mac := uplinkRowMAC(row)
		if string(out[0:6]) == string(mac[:]) {
			return row
		}
	}
	t.Fatalf("h_dest = % x names no public_uplink_table row", out[0:6])
	return -1
}

// TestUsidEgress_PublicUplinkSpreadsFlowsAndKeepsEach: with two live rows,
// VIP replies of different flows leave through both, every packet of one flow
// through the same row, and never through a down row between them.
func TestUsidEgress_PublicUplinkSpreadsFlowsAndKeepsEach(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	setUplinkRows(t, objs, 0, 2)

	perRow := map[int]int{}
	for i := range publicUplinkFlows {
		port := uint16(40000 + i)
		row := replyRow(t, objs, reply(port))
		if row != 0 && row != 2 {
			t.Fatalf("flow %d left through row %d, want a live row (0 or 2)", port, row)
		}
		for range 3 {
			if again := replyRow(t, objs, reply(port)); again != row {
				t.Fatalf("flow %d left through row %d, then row %d; want one row per flow", port, row, again)
			}
		}
		perRow[row]++
	}
	if perRow[0] == 0 || perRow[2] == 0 {
		t.Errorf("%d flows over rows 0 and 2 = %v, want both rows used", publicUplinkFlows, perRow)
	}
	if got := sumPerCPU(t, objs.DropReasons, DropReasonPublicUplinkRedirectFailed); got != 0 {
		t.Errorf("drop_reasons[public_uplink_redirect_failed] = %d, want 0", got)
	}
}

// TestUsidEgress_PublicUplinkSkipsADownRow: once a row goes down, every flow
// leaves through the rows still live, and a flow that was on a live row stays
// on it.
func TestUsidEgress_PublicUplinkSkipsADownRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	setUplinkRows(t, objs, 0, 1, 2)

	before := make(map[uint16]int, publicUplinkFlows)
	for i := range publicUplinkFlows {
		port := uint16(41000 + i)
		before[port] = replyRow(t, objs, reply(port))
	}

	setUplinkRows(t, objs, 0, 2)
	for port, was := range before {
		row := replyRow(t, objs, reply(port))
		if row == 1 {
			t.Fatalf("flow %d left through row 1 after it went down", port)
		}
		if was != 1 && row != was {
			t.Errorf("flow %d moved from live row %d to row %d when row 1 went down; want it kept", port, was, row)
		}
	}
}

// TestUsidEgress_PublicUplinkOneRowAsBefore: with only row 0 live, as on a
// node with one uplink, every reply leaves through it. The slot table is left
// unwritten, as right after an upgrade recreates it, and reads as row 0.
func TestUsidEgress_PublicUplinkOneRowAsBefore(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	if err := objs.PublicUplinkTable.Put(uint32(0), UsidPublicUplinkValue{
		LinkIfindex: 1, Dmac: uplinkRowMAC(0), Smac: [6]byte{0x02, 0xDD, 0, 0, 0, 1},
	}); err != nil {
		t.Fatalf("write public_uplink_table row 0: %v", err)
	}

	for i := range publicUplinkFlows {
		if row := replyRow(t, objs, reply(uint16(42000+i))); row != 0 {
			t.Fatalf("flow %d left through row %d, want row 0", 42000+i, row)
		}
	}
}

// TestUsidEgress_PublicUplinkNoLiveRowFallsThrough: with every row down, a
// VIP reply is not redirected out any uplink and falls through to the egress
// route lookup, as on a node whose uplink is not configured yet.
func TestUsidEgress_PublicUplinkNoLiveRowFallsThrough(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	reply := setUpVIPReply(t, objs)
	setUplinkRows(t, objs)

	ret, out, err := objs.UsidEgress.Test(reply(43000))
	if err != nil {
		t.Fatalf("program test-run: %v", err)
	}
	if ret != tcActUnspec {
		t.Errorf("verdict = %d, want TC_ACT_UNSPEC (%d): the egress route lookup misses", ret, tcActUnspec)
	}
	for row := range publicUplinkRows {
		if mac := uplinkRowMAC(row); string(out[0:6]) == string(mac[:]) {
			t.Errorf("h_dest = % x, row %d's MAC, with every row down", out[0:6], row)
		}
	}
}
