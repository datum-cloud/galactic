// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// These tests write tagged and untagged SRv6 frames into a tap uplink and
// check what usid_ingress claims against transport_vlan_table. The kernel
// moves the outer tag of a frame written into a tap into skb metadata before
// tc ingress, as it does on a NIC or bond member, so the hook on the tap sees
// what a hook on a tagged side's parent sees.

const (
	tpid8021Q  = 0x8100
	tpid8021AD = 0x88a8
)

func tag(tpid, tci uint16) [2]uint16 { return [2]uint16{tpid, tci} }

// transportRow builds a transport_vlan_table row.
func transportRow(untagged bool, ids ...uint16) UsidTransportVlanValue {
	var v UsidTransportVlanValue
	if untagged {
		v.Allowed[0] |= 1
	}
	for _, id := range ids {
		v.Allowed[id/64] |= 1 << (id % 64)
	}
	return v
}

// awaitTapFrame returns the first frame read from the tap that contains
// marker within wait, or nil.
func awaitTapFrame(t *testing.T, fd int, marker []byte, wait time.Duration) []byte {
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
			t.Fatalf("poll tap: %v", err)
		}
		if ready == 0 {
			return nil
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("read tap: %v", err)
		}
		if bytes.Contains(buf[:n], marker) {
			return bytes.Clone(buf[:n])
		}
	}
}

// expect sends one frame with tags and checks whether it reaches the tap
// attachment. A delivered frame must carry no tag: the transit VLAN never
// reaches tenant delivery.
func (lab *redirectLab) expect(t *testing.T, deliver bool, label string, tags ...[2]uint16) {
	t.Helper()
	marker := lab.sendTagged(t, tapInnerDst, label, tags...)
	wait := quietWait
	if deliver {
		wait = deliveryWait
	}
	frame := awaitTapFrame(t, lab.tapFd, marker, wait)
	switch {
	case deliver && frame == nil:
		t.Errorf("%s: not delivered to the tenant tap; nonzero drop_reasons: %v", label, lab.dropReasons(t))
	case !deliver && frame != nil:
		t.Errorf("%s: delivered to the tenant tap, want left to the kernel", label)
	case len(frame) >= 14:
		if et := binary.BigEndian.Uint16(frame[12:14]); et == tpid8021Q || et == tpid8021AD {
			t.Errorf("%s: tenant received a tagged frame (ethertype %#04x)", label, et)
		}
	}
}

// dropReasons returns every nonzero drop_reasons slot, trace slots included,
// to say where an undelivered frame stopped.
func (lab *redirectLab) dropReasons(t *testing.T) map[uint32]uint64 {
	t.Helper()
	out := make(map[uint32]uint64)
	for i := range lab.objs.DropReasons.MaxEntries() {
		if n := sumPerCPU(t, lab.objs.DropReasons, i); n != 0 {
			out[i] = n
		}
	}
	return out
}

func (lab *redirectLab) uplinkIndex(t *testing.T) uint32 {
	t.Helper()
	link, err := netlink.LinkByName("up0")
	if err != nil {
		t.Fatalf("look up uplink: %v", err)
	}
	return uint32(link.Attrs().Index)
}

func (lab *redirectLab) unclaimed(t *testing.T, ifindex uint32) uint64 {
	t.Helper()
	var v UsidTransportVlanValue
	if err := lab.objs.TransportVlanTable.Lookup(ifindex, &v); err != nil {
		t.Fatalf("read transport_vlan_table[%d]: %v", ifindex, err)
	}
	return v.UnclaimedPackets
}

// With no row, the hook claims untagged frames only: the behaviour before the
// table existed, minus claiming other VLANs.
func TestUsidIngress_TransportVLANDefaultIsUntaggedOnly(t *testing.T) {
	requireRoot(t)
	lab := newRedirectLab(t)
	lab.registerTap(t)

	lab.expect(t, true, "untagged, no row")
	lab.expect(t, false, "VLAN 101, no row", tag(tpid8021Q, 101))
}

// A row for one VLAN on a parent claims that VLAN only, pops its tag, and
// counts what it refuses.
func TestUsidIngress_TransportVLANClaimsOnlyItsVLAN(t *testing.T) {
	requireRoot(t)
	lab := newRedirectLab(t)
	lab.registerTap(t)
	uplink := lab.uplinkIndex(t)
	if err := lab.objs.TransportVlanTable.Put(uplink, transportRow(false, 101)); err != nil {
		t.Fatalf("write transport_vlan_table: %v", err)
	}

	lab.expect(t, true, "VLAN 101", tag(tpid8021Q, 101))
	lab.expect(t, true, "VLAN 101 with priority bits", tag(tpid8021Q, 5<<13|101))
	lab.expect(t, false, "untagged")
	lab.expect(t, false, "VLAN 202", tag(tpid8021Q, 202))
	lab.expect(t, false, "802.1ad 101", tag(tpid8021AD, 101))
	lab.expect(t, false, "priority-tagged", tag(tpid8021Q, 0))
	// The kernel moves the outer tag only; the inner one stays in the frame
	// and fails the ethertype check before the locator match, uncounted.
	lab.expect(t, false, "two tags", tag(tpid8021Q, 101), tag(tpid8021Q, 202))

	if got := lab.unclaimed(t, uplink); got != 4 {
		t.Errorf("unclaimed_packets = %d, want 4 (untagged, VLAN 202, 802.1ad, priority-tagged)", got)
	}
}

// Two VLANs sharing a parent, plus untagged traffic, each claimed when the
// row lists them.
func TestUsidIngress_TransportVLANSharedParent(t *testing.T) {
	requireRoot(t)
	lab := newRedirectLab(t)
	lab.registerTap(t)
	uplink := lab.uplinkIndex(t)
	if err := lab.objs.TransportVlanTable.Put(uplink, transportRow(true, 101, 202)); err != nil {
		t.Fatalf("write transport_vlan_table: %v", err)
	}

	lab.expect(t, true, "untagged")
	lab.expect(t, true, "VLAN 101", tag(tpid8021Q, 101))
	lab.expect(t, true, "VLAN 202", tag(tpid8021Q, 202))
	lab.expect(t, false, "VLAN 303", tag(tpid8021Q, 303))
	lab.expect(t, false, "VLAN 4095", tag(tpid8021Q, 4095))
}

// A hook on the VLAN netdevice sees the frame after the kernel removed the
// tag, so the default row claims its own VLAN, and another VLAN on the same
// parent never reaches it.
func TestUsidIngress_TransportVLANOnVLANNetdevice(t *testing.T) {
	requireRoot(t)
	lab := newRedirectLab(t)
	lab.registerTap(t)

	parent, err := netlink.LinkByName("up0")
	if err != nil {
		t.Fatalf("look up uplink: %v", err)
	}
	filters, err := netlink.FilterList(parent, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		t.Fatalf("list the parent's ingress filters: %v", err)
	}
	for _, f := range filters {
		if err := netlink.FilterDel(f); err != nil {
			t.Fatalf("remove usid_ingress from the parent: %v", err)
		}
	}
	vlan := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Name: "up0.101", ParentIndex: parent.Attrs().Index},
		VlanId:       101,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	if err := netlink.LinkAdd(vlan); err != nil {
		t.Fatalf("add VLAN netdevice: %v", err)
	}
	vlanLink := setLinkUp(t, "up0.101")
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/up0.101/forwarding",
		"/proc/sys/net/ipv6/conf/up0.101/forwarding",
	} {
		if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
			t.Fatalf("enable forwarding via %s: %v", path, err)
		}
	}
	attachIngress(t, vlanLink, lab.objs.UsidIngress)

	lab.expect(t, true, "VLAN 101 on its netdevice", tag(tpid8021Q, 101))
	lab.expect(t, false, "VLAN 202 on the same parent", tag(tpid8021Q, 202))
	lab.expect(t, false, "untagged on the parent of "+vlan.Name)
}
