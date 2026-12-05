// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
)

// The same-node test below gives the gateway's node a real uSID locator, so
// galactic-cni's usid_ingress can claim what edge_lb hands up for it.
const (
	vtNode        = "edge-node-a"
	vtLocalBlock  = 0x20010db8000b // 2001:db8:b::/48
	vtLocalNodeID = 0x0001
	vtLocalArg    = 0x123
	vtTenantTable = 100
	vtEgressTap   = 1 // EGRESS_KIND_TAP
	vtEndDT46     = 1 // BEHAVIOR_END_DT46
)

var vtTenantMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x0a, 0x10}

// vtNodeUSID returns the uSID for the tenant's VPC on the gateway's node, and
// the node's encapsulation source, which shares its locator.
func vtNodeUSID(t *testing.T) (usid, encapSrc netip.Addr) {
	t.Helper()
	usid, err := uformat.Encode(uformat.Fields{Block: vtLocalBlock, NodeID: vtLocalNodeID,
		Function: uformat.FunctionEndDT46, Argument: vtLocalArg})
	if err != nil {
		t.Fatalf("encode the node's uSID: %v", err)
	}
	src, err := uformat.Encode(uformat.Fields{Block: vtLocalBlock, NodeID: vtLocalNodeID})
	if err != nil {
		t.Fatalf("encode the node's locator: %v", err)
	}
	b := src.As16()
	b[15] = 1
	return usid, netip.AddrFrom16(b)
}

// vtOpenTap creates a tap in the current namespace, owned by the returned
// descriptor, and brings it up.
func vtOpenTap(t *testing.T, name string) (int, error) {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return 0, fmt.Errorf("create tap %s: %w", name, err)
	}
	return fd, vtUp(name)
}

// vtTapFrames returns every frame read from the tap within wait that contains
// marker.
func vtTapFrames(t *testing.T, fd int, marker []byte, wait time.Duration) [][]byte {
	t.Helper()
	var out [][]byte
	deadline := time.Now().Add(wait)
	buf := make([]byte, 65536)
	for time.Now().Before(deadline) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(time.Until(deadline).Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("poll tap: %v", err)
		}
		if n == 0 {
			break
		}
		n, err = unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("read tap: %v", err)
		}
		if bytes.Contains(buf[:n], marker) {
			out = append(out, bytes.Clone(buf[:n]))
		}
	}
	return out
}

// vtUsidDrops returns usid_ingress's nonzero drop_reasons slots, trace slots
// included, to say where an undelivered packet stopped.
func vtUsidDrops(objs *prog.UsidObjects) map[uint32]uint64 {
	out := make(map[uint32]uint64)
	for i := range objs.DropReasons.MaxEntries() {
		var perCPU []uint64
		if err := objs.DropReasons.Lookup(i, &perCPU); err != nil {
			continue
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		if total != 0 {
			out[i] = total
		}
	}
	return out
}

// vtTenant loads usid_ingress and gives the gateway's namespace one tenant
// attachment, the tap dt0 in routing table vtTenantTable with a route and a
// permanent neighbor for vtVIP, registered for usid as CNI ADD registers it.
// It returns the objects and the tap's descriptor.
func (l *vtLab) vtTenant(usid netip.Addr) (*prog.UsidObjects, int) {
	t := l.t
	t.Helper()
	var objs prog.UsidObjects
	if err := prog.LoadUsidObjects(&objs, nil); err != nil {
		t.Fatalf("load usid objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	var tapFd int
	in(t, l.gw, func() error {
		var err error
		if tapFd, err = vtOpenTap(t, "dt0"); err != nil {
			return err
		}
		tap, err := netlink.LinkByName("dt0")
		if err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: tap.Attrs().Index, Table: vtTenantTable,
			Dst: &net.IPNet{IP: vtVIP.AsSlice(), Mask: net.CIDRMask(128, 128)}}); err != nil {
			return fmt.Errorf("add tenant route: %w", err)
		}
		if err := netlink.NeighAdd(&netlink.Neigh{LinkIndex: tap.Attrs().Index, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: vtVIP.AsSlice(), HardwareAddr: vtTenantMAC}); err != nil {
			return fmt.Errorf("add tenant neighbor: %w", err)
		}
		return objs.IfindexEgressKindTable.Put(uint32(tap.Attrs().Index), uint32(vtEgressTap))
	})

	locator, err := uformat.LocatorKeyFromAddr(usid)
	if err != nil {
		t.Fatal(err)
	}
	function, err := uformat.FunctionKeyFromAddr(usid)
	if err != nil {
		t.Fatal(err)
	}
	vrf, err := uformat.VRFKeyFromAddr(usid)
	if err != nil {
		t.Fatal(err)
	}
	if err := objs.LocatorTable.Put(uint64(locator), prog.UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}
	if err := objs.FunctionTable.Put(uint64(function), prog.UsidFunctionValue{Behavior: vtEndDT46}); err != nil {
		t.Fatalf("populate function_table: %v", err)
	}
	if err := objs.VrfTable.Put(uint64(vrf),
		prog.UsidVrfValue{VrfTableId: vtTenantTable, EgressKind: vtEgressTap}); err != nil {
		t.Fatalf("populate vrf_table: %v", err)
	}
	return &objs, tapFd
}

// vtAttachUsid selects usid_ingress's interfaces as galactic-cni does, from
// this node's entry in the per-node list, names (the public side's logical
// interface when empty), writes their transport_vlan_table rows and attaches
// usid_ingress to them in the gateway's namespace: the named ones and the
// members a bond under them expands to.
func (l *vtLab) vtAttachUsid(objs *prog.UsidObjects, names ...string) {
	t := l.t
	t.Helper()
	if len(names) == 0 {
		names = []string{l.pubLogical}
	}
	t.Setenv(config.EnvCNIEBPFInterfacesByNode, vtNode+"="+strings.Join(names, ","))
	t.Setenv(config.EnvCNIEBPFInterfaces, "") // ApplyNodeOverride sets it; restore after
	t.Setenv(config.EnvCNINodeName, "")
	t.Setenv(config.EnvNodeNameLegacy, vtNode)

	var targets []string
	in(t, l.gw, func() error {
		applied, err := attach.ApplyNodeOverride("")
		if err != nil {
			return err
		}
		if !slices.Equal(applied, names) {
			return fmt.Errorf("node override applied %v, want %v", applied, names)
		}
		if targets, err = attach.ResolveInterfaces(); err != nil {
			return err
		}
		contexts, err := attach.SyncTransport(objs.TransportVlanTable, targets)
		if err != nil {
			return err
		}
		t.Logf("usid_ingress targets %v, transport contexts %v", targets, contexts)
		return attach.Attach(objs.UsidIngress, targets)
	})
	if len(names) == 1 && !slices.Equal(targets, names) {
		t.Fatalf("usid_ingress resolved to %v, want only %v", targets, names)
	}
	for _, name := range names {
		if !slices.Contains(targets, name) {
			t.Fatalf("usid_ingress resolved to %v, which leaves out %s", targets, name)
		}
	}
	in(t, l.gw, func() error {
		var row prog.UsidTransportVlanValue
		if err := objs.TransportVlanTable.Lookup(uint32(mustIndex(l.pubLogical)), &row); err != nil {
			return fmt.Errorf("transport_vlan_table has no row for %s: %w", l.pubLogical, err)
		}
		if row.Allowed[0]&1 == 0 {
			return fmt.Errorf("%s's transport_vlan_table row %+v does not accept untagged frames, "+
				"which is how its own VLAN reaches a hook on the VLAN netdevice", l.pubLogical, row.Allowed)
		}
		return nil
	})
}

// TestVLANTransport_SameNodeDeliveryThroughUsidIngress covers same-node
// gateway delivery on a tagged public side end to end, in each host mode.
// edge_lb on the public VLAN netdevice encapsulates a client's VIP packet
// toward a uSID on its own node and hands it up with XDP_PASS. usid_ingress,
// attached to the same VLAN netdevice as galactic-cni selects it from the
// node's interface list, claims it for the node's locator, decapsulates it and
// delivers the client's original packet to the tenant attachment once, with no
// tag, and nothing leaves through the fabric.
func TestVLANTransport_SameNodeDeliveryThroughUsidIngress(t *testing.T) {
	requireRoot(t)
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("test requires /dev/net/tun: %v", err)
	}
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{pubTagged: true, fabTagged: true, localBackend: true}, mode)

			// The lab's own local backend and encapsulation source are the
			// node's End.DT46 uSID and locator address, so the gateway
			// already encapsulates toward a uSID usid_ingress can deliver.
			usid, encapSrc := vtNodeUSID(t)
			if usid != vtLocalUSID || encapSrc != vtFabGW {
				t.Fatalf("lab fixture uses %s from %s, want the node's uSID %s from %s",
					vtLocalUSID, vtFabGW, usid, encapSrc)
			}

			usidObjs, tapFd := l.vtTenant(usid)
			l.vtAttachUsid(usidObjs)

			m := marker("same-node")
			l.send(l.rtr, l.rtrLogical, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40005, vtPort, m))
			frames := vtTapFrames(t, tapFd, m, 2*time.Second)
			if len(frames) == 0 {
				var delivered []uint64
				_ = l.objs.LocalDeliveries.Lookup(uint32(0), &delivered)
				t.Fatalf("the client's packet never reached the tenant tap (vip packets %d, local_deliveries %v, "+
					"usid_ingress nonzero drop_reasons %v)", l.vipPackets(), delivered, vtUsidDrops(usidObjs))
			}
			if len(frames) != 1 {
				t.Errorf("the tenant received the packet %d times, want once", len(frames))
			}
			f := frames[0]
			const ether, nexthdr, saddr, daddr = 12, 14 + 6, 14 + 8, 14 + 24
			if len(f) < daddr+16 {
				t.Fatalf("tenant frame is %d bytes, too short for IPv6", len(f))
			}
			if et := binary.BigEndian.Uint16(f[ether : ether+2]); et != unix.ETH_P_IPV6 {
				t.Errorf("tenant frame's EtherType %#04x, want 0x86dd with no tag", et)
			}
			if !bytes.Equal(f[0:6], vtTenantMAC) {
				t.Errorf("tenant frame's destination MAC %x, want the tenant's %s", f[0:6], vtTenantMAC)
			}
			src := netip.AddrFrom16([16]byte(f[saddr : saddr+16]))
			dst := netip.AddrFrom16([16]byte(f[daddr : daddr+16]))
			if f[nexthdr] != unix.IPPROTO_UDP || src != vtClient || dst != vtVIP {
				t.Errorf("tenant received next header %d from %s to %s, want the client's UDP packet %s to %s",
					f[nexthdr], src, dst, vtClient, vtVIP)
			}

			var delivered []uint64
			if err := l.objs.LocalDeliveries.Lookup(uint32(0), &delivered); err != nil {
				t.Fatalf("read local_deliveries: %v", err)
			}
			var total uint64
			for _, v := range delivered {
				total += v
			}
			if total != 1 {
				t.Errorf("local_deliveries = %d, want 1", total)
			}
			if _, ok := vtAwait(t, l.nhCap, m, 300*time.Millisecond); ok {
				t.Errorf("the locally delivered packet also left through the fabric")
			}
		})
	}
}
