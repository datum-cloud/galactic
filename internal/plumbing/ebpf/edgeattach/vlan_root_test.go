// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/safchain/ethtool"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/edgeprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/vlanegress"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/transport"
)

// The VLAN transport tests below run the gateway's programs on a real kernel,
// attached the way galactic-gateway attaches them, across three namespaces:
//
//	rtr (external router)  <->  gw (edge node)  <->  nh (fabric next hop)
//
// The public side is the veth pub (gw) to rtr, the fabric side the veth fab
// (gw) to nh, or a bond fab whose one member fabm pairs with nh. A tagged side
// adds a VLAN netdevice on each end: public ID vtPubVID, fabric ID vtFabVID.
// A tagged public side also carries a second VLAN, vtOtherVID, on the same
// parent. Each case runs once per host mode, as GALACTIC_XDP_MODE forces it.
// All addresses are documentation or unique local ranges.
const (
	// The address family names that subtests are called by.
	vtFamV4 = "ipv4"
	vtFamV6 = "ipv6"

	vtPubVID   = 101
	vtOtherVID = 202
	vtFabVID   = 303
	vtPort     = 443
	vtRtr      = "rtr"
	// vtPub is the gateway's public parent, and vtPubMember its member when
	// the parent is a bond.
	vtPub       = "pub"
	vtPubMember = "pubm"
)

var (
	vtVIP     = netip.MustParseAddr("2001:db8:100::10")
	vtClient  = netip.MustParseAddr("2001:db8:ffff::1")
	vtUSID    = netip.MustParseAddr("fc00:1:2::a1b2")
	vtPubGW   = netip.MustParseAddr("fd00:a::1")
	vtPubRtr  = netip.MustParseAddr("fd00:a::2")
	vtOtherGW = netip.MustParseAddr("fd00:c::1")
	// vtFabGW, the gateway's encapsulation source, sits in its node's uSID
	// locator 2001:db8:b:1::/64 (block 2001:db8:b, node 1).
	vtFabGW = netip.MustParseAddr("2001:db8:b:1::1")
	vtFabNH = netip.MustParseAddr("2001:db8:b:1::2")
	// vtLocalUSID shares its first 64 bits with vtFabGW, which makes it a
	// uSID on the gateway's own node. It is a deliverable uFMT 48+16 uSID:
	// End.DT46 (function 0xe) with argument 0x123, since usid_ingress
	// refuses the reserved argument 0.
	vtLocalUSID = netip.MustParseAddr("2001:db8:b:1:e123::")

	// The IPv4 counterparts, for the return path: an IPv4 VIP's replies
	// cross the gateway as plain IPv4.
	vtVIP4     = netip.MustParseAddr("198.51.100.10")
	vtClient4  = netip.MustParseAddr("203.0.113.1")
	vtPubGW4   = netip.MustParseAddr("192.0.2.1")
	vtPubRtr4  = netip.MustParseAddr("192.0.2.2")
	vtFabGW4   = netip.MustParseAddr("192.0.2.129")
	vtFabNH4   = netip.MustParseAddr("192.0.2.130")
	vtV4Prefix = 25
)

// vtHostModes are the host modes each case runs in, as GALACTIC_XDP_MODE
// names them. Setting it runs only that mode.
func vtHostModes(t *testing.T) map[string]xdpmode.Mode {
	t.Helper()
	all := map[string]xdpmode.Mode{
		xdpmode.SettingNativeValue:  xdpmode.Native,
		xdpmode.SettingGenericValue: xdpmode.Generic,
	}
	v := os.Getenv(xdpmode.SettingEnv)
	if v == "" || v == xdpmode.SettingAutoValue {
		return all
	}
	s, err := xdpmode.ParseSetting(v)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return map[string]xdpmode.Mode{v: all[s.String()]}
}

type vtTopo struct {
	pubTagged, fabTagged, fabBond bool
	// fabOnPub puts the fabric VLAN on the public parent, with the next hop
	// in rtr, so a route from the public hook to the fabric leaves through
	// the ingress interface (XDP_TX).
	fabOnPub bool
	// coldFab leaves the fabric next hop's neighbor entry to the kernel.
	coldFab bool
	// coldPub leaves the public next hop's (rtr's) neighbor entries, IPv6
	// and IPv4, to the kernel.
	coldPub bool
	// dispatch runs the programs from the node's XDP dispatcher slots
	// instead of attaching them directly.
	dispatch bool
	// localBackend puts the VIP's only backend on the gateway's own node.
	localBackend bool
	// pubBond makes the public parent a bond pub whose one member pubm
	// pairs with rtr.
	pubBond bool
	// noNeighTC leaves edge_return_neigh off the fabric side's TC ingress
	// hook, which galactic-gateway attaches next to edge_return.
	noNeighTC bool
}

type vtLab struct {
	t           *testing.T
	gw, rtr, nh ns.NetNS
	objs        *edgeprog.EdgedsrObjects
	// pubLogical and fabLogical are the sides' logical interfaces in gw;
	// rtrLogical and nhLogical their peers.
	pubLogical, fabLogical string
	rtrLogical, nhLogical  string
	rtrNS, nhNS            ns.NetNS // where rtrLogical and nhLogical live
	rtrCap, nhCap          int      // captures on the physical peers
	gwPubMAC, gwFabMAC     net.HardwareAddr
	// dispatcher is the node's XDP dispatcher in a dispatch topology.
	dispatcher *xdpdispatch.Dispatcher
}

func newNS(t *testing.T) ns.NetNS {
	t.Helper()
	n, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create namespace: %v", err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func in(t *testing.T, n ns.NetNS, fn func() error) {
	t.Helper()
	if err := n.Do(func(ns.NetNS) error { return fn() }); err != nil {
		t.Fatal(err)
	}
}

func vtUp(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(l)
}

func vtAddVLAN(parent string, vid int) (string, error) {
	p, err := netlink.LinkByName(parent)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s.%d", parent, vid)
	if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: p.Attrs().Index},
		VlanId: vid, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}); err != nil {
		return "", fmt.Errorf("add VLAN %s: %w", name, err)
	}
	return name, vtUp(name)
}

// vtAddr assigns a, as a /64 or an IPv4 /vtV4Prefix, to name.
func vtAddr(name string, a netip.Addr) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	mask := net.CIDRMask(64, 128)
	if a.Is4() {
		mask = net.CIDRMask(vtV4Prefix, 32)
	}
	return netlink.AddrAdd(l, &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: mask},
		Flags: unix.IFA_F_NODAD})
}

func vtRoute(name string, dst, via netip.Addr) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: via.AsSlice(),
		Dst: &net.IPNet{IP: dst.AsSlice(), Mask: net.CIDRMask(dst.BitLen(), dst.BitLen())}})
}

func vtFamily(ip netip.Addr) int {
	if ip.Is4() {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

func vtNeigh(name string, ip netip.Addr, mac net.HardwareAddr) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.NeighSet(&netlink.Neigh{LinkIndex: l.Attrs().Index, Family: vtFamily(ip),
		State: netlink.NUD_PERMANENT, IP: ip.AsSlice(), HardwareAddr: mac})
}

// vtNeighValid reports whether name holds a usable neighbor entry for ip.
func vtNeighValid(name string, ip netip.Addr) (bool, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return false, err
	}
	neighs, err := netlink.NeighList(l.Attrs().Index, vtFamily(ip))
	if err != nil {
		return false, err
	}
	const valid = netlink.NUD_PERMANENT | netlink.NUD_NOARP | netlink.NUD_REACHABLE |
		netlink.NUD_STALE | netlink.NUD_DELAY | netlink.NUD_PROBE
	for _, n := range neighs {
		if n.IP.Equal(ip.AsSlice()) && n.State&valid != 0 {
			return true, nil
		}
	}
	return false, nil
}

func vtSysctl(key, val string) error {
	return os.WriteFile("/proc/sys/"+strings.ReplaceAll(key, ".", "/"), []byte(val), 0o644)
}

// vtVethTo creates a veth name in the current namespace whose peer, peerName,
// moves to peer, and brings both up.
func vtVethTo(name, peerName string, peer ns.NetNS) error {
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: peerName}); err != nil {
		return fmt.Errorf("add veth %s: %w", name, err)
	}
	p, err := netlink.LinkByName(peerName)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetNsFd(p, int(peer.Fd())); err != nil {
		return err
	}
	if err := vtUp(name); err != nil {
		return err
	}
	return peer.Do(func(ns.NetNS) error { return vtUp(peerName) })
}

// vtPassProgram is an XDP program that passes everything. On a veth it lets
// the peer take natively redirected frames, as a real NIC would.
func vtPassProgram(t *testing.T) *ebpf.Program {
	t.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()}})
	if err != nil {
		t.Fatalf("load pass program: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func newVTLab(t *testing.T, topo vtTopo, mode xdpmode.Mode) *vtLab {
	t.Helper()
	l := &vtLab{t: t, gw: newNS(t), rtr: newNS(t), nh: newNS(t)}
	l.rtrNS, l.nhNS = l.rtr, l.nh
	l.pubLogical, l.rtrLogical, l.fabLogical, l.nhLogical = vtPub, vtRtr, "fab", "nh"
	in(t, l.gw, func() error { return l.links(topo) })
	l.vlans(topo)
	l.addressing(topo, vtPassProgram(t))
	in(t, l.gw, func() error { return l.load(topo, mode) })
	return l
}

// links creates the gateway's parents and their peers.
func (l *vtLab) links(topo vtTopo) error {
	for k, v := range map[string]string{
		"net.ipv6.conf.all.forwarding": "1", "net.ipv6.conf.default.forwarding": "1",
		"net.ipv4.ip_forward": "1",
		// An IPv4 VIP's reply arrives from the fabric with a source this
		// namespace has no route back to.
		"net.ipv4.conf.all.rp_filter": "0", "net.ipv4.conf.default.rp_filter": "0",
	} {
		if err := vtSysctl(k, v); err != nil {
			return err
		}
	}
	if topo.pubBond {
		if err := vtBond(vtPub, vtPubMember, vtRtr, l.rtr); err != nil {
			return err
		}
	} else if err := vtVethTo(vtPub, vtRtr, l.rtr); err != nil {
		return err
	}
	if !topo.fabBond {
		return vtVethTo("fab", "nh", l.nh)
	}
	return vtBond("fab", "fabm", "nh", l.nh)
}

// vtBond creates an active-backup bond name whose one member, member, is a
// veth paired with peerName in peer.
func vtBond(name, member, peerName string, peer ns.NetNS) error {
	b := netlink.NewLinkBond(netlink.LinkAttrs{Name: name})
	b.Mode, b.Miimon = netlink.BOND_MODE_ACTIVE_BACKUP, 100
	if err := netlink.LinkAdd(b); err != nil {
		return fmt.Errorf("add bond: %w", err)
	}
	if err := vtVethTo(member, peerName, peer); err != nil {
		return err
	}
	m, err := netlink.LinkByName(member)
	if err != nil {
		return err
	}
	_ = netlink.LinkSetDown(m)
	if err := netlink.LinkSetMasterByIndex(m, mustIndex(name)); err != nil {
		return fmt.Errorf("enslave %s: %w", member, err)
	}
	if err := vtUp(member); err != nil {
		return err
	}
	if err := vtUp(name); err != nil {
		return err
	}
	return vtWaitBondActive(name)
}

// vtWaitBondActive blocks until the active-backup bond name has elected its
// member as the active slave and is operationally up. The bond only notices
// its member's carrier at its next miimon pass, and until it elects an active
// slave it drops frames in both directions, so a probe sent earlier (a
// multicast neighbor solicitation, say) is lost and not retried for a second.
// It waits on link events from the current namespace, with a deadline only as
// a guard against a bond that never comes up.
func vtWaitBondActive(name string) error {
	updates := make(chan netlink.LinkUpdate, 256)
	done := make(chan struct{})
	defer close(done)
	// Subscribe before the first check so a change between the two is seen.
	if err := netlink.LinkSubscribe(updates, done); err != nil {
		return fmt.Errorf("subscribe to link events: %w", err)
	}
	deadline := time.After(10 * time.Second)
	for {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		if b, ok := l.(*netlink.Bond); ok && b.ActiveSlave > 0 && b.OperState == netlink.OperUp {
			return nil
		}
		select {
		case <-updates:
		case <-deadline:
			return fmt.Errorf("bond %s has no active slave and operational up state", name)
		}
	}
}

// vlans adds each tagged side's VLAN netdevices on both ends.
func (l *vtLab) vlans(topo vtTopo) {
	t := l.t
	in(t, l.gw, func() error {
		var err error
		if topo.pubTagged {
			if l.pubLogical, err = vtAddVLAN(vtPub, vtPubVID); err != nil {
				return err
			}
			other, err := vtAddVLAN(vtPub, vtOtherVID)
			if err != nil {
				return err
			}
			if err := vtAddr(other, vtOtherGW); err != nil {
				return err
			}
		}
		switch {
		case topo.fabOnPub:
			l.fabLogical, err = vtAddVLAN(vtPub, vtFabVID)
		case topo.fabTagged:
			l.fabLogical, err = vtAddVLAN("fab", vtFabVID)
		}
		return err
	})
	if topo.fabOnPub {
		l.nhNS, l.nhLogical = l.rtr, vtRtr
	}
	in(t, l.rtr, func() error {
		if !topo.pubTagged {
			return nil
		}
		var err error
		if l.rtrLogical, err = vtAddVLAN(vtRtr, vtPubVID); err != nil {
			return err
		}
		_, err = vtAddVLAN(vtRtr, vtOtherVID)
		return err
	})
	in(t, l.nhNS, func() error {
		if !topo.fabTagged && !topo.fabOnPub {
			return nil
		}
		var err error
		l.nhLogical, err = vtAddVLAN(l.nhLogical, vtFabVID)
		return err
	})
}

// vtPeer gives the physical peer pass an XDP program, as natively redirected
// frames need on a veth, and opens a capture on it.
func vtPeer(t *testing.T, name string, pass *ebpf.Program) (net.HardwareAddr, int, error) {
	pl, err := netlink.LinkByName(name)
	if err != nil {
		return nil, 0, err
	}
	xl, err := link.AttachXDP(link.XDPOptions{Program: pass, Interface: pl.Attrs().Index, Flags: link.XDPDriverMode})
	if err != nil {
		return nil, 0, err
	}
	t.Cleanup(func() { _ = xl.Close() })
	return pl.Attrs().HardwareAddr, vtCapture(t, pl.Attrs().Index), nil
}

// addressing adds addresses, routes and neighbors. The routes go through each
// side's logical interface, as infrastructure configures them.
func (l *vtLab) addressing(topo vtTopo, pass *ebpf.Program) {
	t := l.t
	var rtrMAC, nhMAC net.HardwareAddr
	in(t, l.rtrNS, func() error {
		if err := vtAddr(l.rtrLogical, vtPubRtr); err != nil {
			return err
		}
		if err := vtAddr(l.rtrLogical, vtPubRtr4); err != nil {
			return err
		}
		var err error
		rtrMAC, l.rtrCap, err = vtPeer(t, vtRtr, pass)
		return err
	})
	in(t, l.nhNS, func() error {
		if err := vtAddr(l.nhLogical, vtFabNH); err != nil {
			return err
		}
		if err := vtAddr(l.nhLogical, vtFabNH4); err != nil {
			return err
		}
		if topo.fabOnPub {
			nhMAC, l.nhCap = rtrMAC, l.rtrCap
			return nil
		}
		var err error
		nhMAC, l.nhCap, err = vtPeer(t, "nh", pass)
		return err
	})
	in(t, l.gw, func() error {
		if err := vtAddr(l.pubLogical, vtPubGW); err != nil {
			return err
		}
		if err := vtAddr(l.fabLogical, vtFabGW); err != nil {
			return err
		}
		if err := vtAddr(l.pubLogical, vtPubGW4); err != nil {
			return err
		}
		if err := vtAddr(l.fabLogical, vtFabGW4); err != nil {
			return err
		}
		if err := vtRoute(l.pubLogical, vtClient, vtPubRtr); err != nil {
			return err
		}
		if err := vtRoute(l.pubLogical, vtClient4, vtPubRtr4); err != nil {
			return err
		}
		if err := vtRoute(l.fabLogical, vtUSID, vtFabNH); err != nil {
			return err
		}
		if !topo.coldPub {
			for _, rtr := range []netip.Addr{vtPubRtr, vtPubRtr4} {
				if err := vtNeigh(l.pubLogical, rtr, rtrMAC); err != nil {
					return err
				}
			}
		}
		if !topo.coldFab {
			if err := vtNeigh(l.fabLogical, vtFabNH, nhMAC); err != nil {
				return err
			}
		}
		pl, _ := netlink.LinkByName(l.pubLogical)
		fl, _ := netlink.LinkByName(l.fabLogical)
		l.gwPubMAC, l.gwFabMAC = pl.Attrs().HardwareAddr, fl.Attrs().HardwareAddr
		return nil
	})
}

// load loads and attaches the programs the way galactic-gateway does: resolve
// each side's targets, attach in the host mode, fill vlan_egress from the
// sides.
func (l *vtLab) load(topo vtTopo, mode xdpmode.Mode) error {
	t := l.t
	var (
		objs       edgeprog.EdgedsrObjects
		dispatcher *xdpdispatch.Dispatcher
		opts       *ebpf.CollectionOptions
	)
	if topo.dispatch {
		var err error
		if dispatcher, err = vtDispatcher(t, mode); err != nil {
			return err
		}
		l.dispatcher = dispatcher
		opts = &ebpf.CollectionOptions{MapReplacements: dispatcher.Maps()}
	}
	if err := edgeprog.LoadEdgedsrObjects(&objs, opts); err != nil {
		return fmt.Errorf("load edge objects: %w", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	l.objs = &objs
	if err := l.vip(topo.localBackend); err != nil {
		return err
	}
	sides := map[*ebpf.Program]string{l.objs.EdgeLb: l.pubLogical}
	if !topo.fabOnPub { // with the fabric VLAN on the public parent, only edge_lb runs
		sides[l.objs.EdgeReturn] = l.fabLogical
	}
	for prog, side := range sides {
		targets, err := ResolveTargets(side)
		if err != nil {
			return err
		}
		if dispatcher != nil {
			err = l.dispatch(dispatcher, prog, targets)
		} else {
			err = l.attach(prog, targets, mode)
		}
		if err != nil {
			return err
		}
		if err := vtCheckModes(targets, mode); err != nil {
			return err
		}
		if prog == l.objs.EdgeReturn && !topo.noNeighTC {
			neigh := NewNeighSet(l.objs.EdgeReturnNeigh)
			t.Cleanup(func() { _ = neigh.Close() })
			if _, err := neigh.Reconcile(targets); err != nil {
				return err
			}
		}
	}
	set, ifindexes, err := vlanegress.Resolve(
		vlanegress.Side{Side: transport.SidePublic, Names: []string{l.pubLogical}},
		vlanegress.Side{Side: transport.SideFabric, Names: []string{l.fabLogical}},
	)
	if err != nil {
		return err
	}
	return vlanegress.Sync(l.objs.VlanEgress, set, ifindexes)
}

// vip loads one UDP VIP whose only backend is vtUSID, or vtLocalUSID on
// this node.
func (l *vtLab) vip(local bool) error {
	if err := l.objs.EncapConfigTable.Put(uint32(0), edgeprog.EdgedsrEncapConfig{EncapSrc: vtFabGW.As16()}); err != nil {
		return err
	}
	var backend edgeprog.EdgedsrVipValue
	backend.BackendCount = 1
	backend.Backends[0].Usid = vtUSID.As16()
	if local {
		backend.Backends[0].Usid = vtLocalUSID.As16()
	}
	key := edgeprog.EdgedsrVipKey{Proto: unix.IPPROTO_UDP, Port: vtSwap(vtPort), Vip: vtVIP.As16()}
	if err := l.objs.VipTable.Put(key, backend); err != nil {
		return err
	}
	for _, vip := range []netip.Addr{vtVIP, netip.AddrFrom16(vtVIP4.As16())} {
		if err := l.objs.VipAddrTable.Put(edgeprog.EdgedsrVipAddrKey{Vip: vip.As16()},
			edgeprog.EdgedsrVipAddrValue{Generation: 1}); err != nil {
			return err
		}
	}
	return nil
}

func (l *vtLab) attach(prog *ebpf.Program, targets []string, mode xdpmode.Mode) error {
	links, err := Attach(prog, targets, mode)
	if err != nil {
		return err
	}
	for _, xl := range links {
		l.t.Cleanup(func() { _ = xl.Close() })
	}
	return nil
}

// vtDispatcher opens a dispatcher pinned under a fresh bpffs directory.
func vtDispatcher(t *testing.T, mode xdpmode.Mode) (*xdpdispatch.Dispatcher, error) {
	dir := fmt.Sprintf("/sys/fs/bpf/vlan-transport-test-%d", time.Now().UnixNano())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("bpffs not writable: %w", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	d, err := xdpdispatch.Open(context.Background(), dir, mode)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, nil
}

// dispatch runs prog from its gateway slot on targets, as galactic-gateway's
// dispatch mode does.
func (l *vtLab) dispatch(d *xdpdispatch.Dispatcher, prog *ebpf.Program, targets []string) error {
	slot, role := xdpdispatch.SlotGatewayLB, xdpdispatch.RolePublicLB
	if prog == l.objs.EdgeReturn {
		slot, role = xdpdispatch.SlotGatewayReturn, xdpdispatch.RoleInternalReturn
	}
	lock, err := d.Lock(context.Background())
	if err != nil {
		return err
	}
	err = lock.Fill(slot, prog)
	lock.Unlock()
	if err != nil {
		return err
	}
	if err := d.Renew(slot); err != nil {
		return err
	}
	set, err := xdpattach.NewDispatchSet(d, slot, role, prog)
	if err != nil {
		return err
	}
	if missing := set.Reconcile(context.Background(), targets); len(missing) > 0 {
		return fmt.Errorf("dispatcher does not cover %v", missing)
	}
	return nil
}

// vtCheckModes checks each target holds its XDP program in the mode the host
// mode gives it: generic on a VLAN netdevice, the host mode anywhere else.
func vtCheckModes(targets []string, mode xdpmode.Mode) error {
	for _, target := range targets {
		want := mode
		if strings.Contains(target, ".") {
			want = xdpmode.Generic
		}
		tl, err := netlink.LinkByName(target)
		if err != nil {
			return err
		}
		if x := tl.Attrs().Xdp; x == nil || !want.Matches(x.AttachMode) {
			return fmt.Errorf("%s holds XDP %+v, want %s mode", target, x, want)
		}
	}
	return nil
}

func mustIndex(name string) int {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return 0
	}
	return l.Attrs().Index
}

func vtSwap(v uint16) uint16 { return v<<8 | v>>8 }

// vtCapture opens a packet socket on ifindex that reports a tag the kernel
// moved out of the frame (PACKET_AUXDATA), so a capture sees every tag a frame
// carried on the wire.
func vtCapture(t *testing.T, ifindex int) int {
	t.Helper()
	proto := vtSwap(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		t.Fatalf("open packet socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		t.Fatalf("enable PACKET_AUXDATA: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifindex}); err != nil {
		t.Fatalf("bind packet socket: %v", err)
	}
	return fd
}

// vtWire is one captured frame: its tags, outermost first, wherever the kernel
// kept them, and the EtherType after the last.
type vtWire struct {
	tags  []uint16
	ether uint16
	frame []byte
}

// vtAwait returns the first frame on fd containing marker within wait.
func vtAwait(t *testing.T, fd int, marker []byte, wait time.Duration) (vtWire, bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	for time.Now().Before(deadline) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(time.Until(deadline).Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			break
		}
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, unix.MSG_DONTWAIT)
		if err != nil || !bytes.Contains(buf[:n], marker) {
			continue
		}
		// A frame this end sent is not one it received.
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		w := vtWire{frame: append([]byte(nil), buf[:n]...)}
		msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
		for _, m := range msgs {
			// struct tpacket_auxdata: status, len, snaplen (u32), mac, net,
			// vlan_tci, vlan_tpid (u16). TP_STATUS_VLAN_VALID is 0x10.
			if m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA && len(m.Data) >= 20 {
				if binary.NativeEndian.Uint32(m.Data[0:4])&unix.TP_STATUS_VLAN_VALID != 0 {
					w.tags = append(w.tags, binary.NativeEndian.Uint16(m.Data[16:18])&0x0fff)
				}
			}
		}
		off := 12
		for {
			et := binary.BigEndian.Uint16(buf[off : off+2])
			if et != 0x8100 && et != 0x88a8 {
				w.ether = et
				break
			}
			w.tags = append(w.tags, binary.BigEndian.Uint16(buf[off+2:off+4])&0x0fff)
			off += 4
		}
		return w, true
	}
	return vtWire{}, false
}

// vtFrame4 builds an Ethernet, IPv4 and UDP frame to dstMAC carrying marker,
// with a valid header checksum and a zero UDP checksum.
func vtFrame4(dstMAC net.HardwareAddr, src, dst netip.Addr, sport, dport uint16, marker []byte) []byte {
	f := make([]byte, 14+20+8, 14+20+8+len(marker))
	copy(f[0:6], dstMAC)
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(marker)))
	ip[8], ip[9] = 64, unix.IPPROTO_UDP
	s, d := src.As4(), dst.As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(f[34:36], sport)
	binary.BigEndian.PutUint16(f[36:38], dport)
	binary.BigEndian.PutUint16(f[38:40], uint16(8+len(marker)))
	return append(f, marker...)
}

// vtFrame builds an Ethernet, IPv6 and UDP frame to dstMAC carrying marker.
func vtFrame(dstMAC net.HardwareAddr, src, dst netip.Addr, sport, dport uint16, marker []byte) []byte {
	f := make([]byte, 14+40+8, 14+40+8+len(marker))
	copy(f[0:6], dstMAC)
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x86DD)
	f[14] = 0x60
	binary.BigEndian.PutUint16(f[18:20], uint16(8+len(marker)))
	f[20], f[21] = unix.IPPROTO_UDP, 64
	s, d := src.As16(), dst.As16()
	copy(f[22:38], s[:])
	copy(f[38:54], d[:])
	binary.BigEndian.PutUint16(f[54:56], sport)
	binary.BigEndian.PutUint16(f[56:58], dport)
	binary.BigEndian.PutUint16(f[58:60], uint16(8+len(marker)))
	return append(f, marker...)
}

// send writes frame out of iface in n, through a packet socket: on a VLAN
// netdevice the kernel tags it as it would any other frame.
func (l *vtLab) send(n ns.NetNS, iface string, frame []byte) {
	l.t.Helper()
	in(l.t, n, func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd) //nolint:errcheck // test socket
		proto := vtSwap(binary.BigEndian.Uint16(frame[12:14]))
		return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: mustIndex(iface), Protocol: proto})
	})
}

func (l *vtLab) vipPackets() uint64 {
	l.t.Helper()
	var s edgeprog.EdgedsrVipStatsValue
	key := edgeprog.EdgedsrVipKey{Proto: unix.IPPROTO_UDP, Port: vtSwap(vtPort), Vip: vtVIP.As16()}
	if err := l.objs.VipStatsTable.Lookup(key, &s); err != nil {
		return 0
	}
	return s.Packets
}

func marker(label string) []byte {
	return fmt.Appendf(nil, "vlan-transport:%s:%d", label, time.Now().UnixNano())
}

// wantWire checks a captured frame carries exactly the tags want, outermost
// first, and IPv6 after them.
func wantWire(t *testing.T, what string, w vtWire, want ...uint16) {
	t.Helper()
	wantWireType(t, what, w, 0x86DD, want...)
}

// wantWireType is wantWire for a frame of EtherType ether.
func wantWireType(t *testing.T, what string, w vtWire, ether uint16, want ...uint16) {
	t.Helper()
	if fmt.Sprint(w.tags) != fmt.Sprint(want) || w.ether != ether {
		t.Errorf("%s: wire tags %v then EtherType %#04x, want tags %v then %#04x", what, w.tags, w.ether, want, ether)
	}
}

func tagsFor(tagged bool, vid uint16) []uint16 {
	if tagged {
		return []uint16{vid}
	}
	return nil
}

// TestVLANTransport_GatewayPaths covers gateway ingress and DSR return in all
// four public/fabric combinations, with a single NIC and a bond as the fabric
// parent, in each host mode: each frame leaves with exactly its egress side's
// tag, or none, and never the ingress side's.
func TestVLANTransport_GatewayPaths(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		for _, topo := range []vtTopo{
			{}, {pubTagged: true}, {fabTagged: true}, {pubTagged: true, fabTagged: true},
			{fabBond: true}, {pubTagged: true, fabBond: true}, {fabTagged: true, fabBond: true},
			{pubTagged: true, fabTagged: true, fabBond: true},
			{pubTagged: true, dispatch: true}, {fabTagged: true, dispatch: true},
			{pubTagged: true, fabTagged: true, fabBond: true, dispatch: true},
		} {
			name := fmt.Sprintf("%s/public-tagged=%v/fabric-tagged=%v/bond=%v/dispatch=%v", modeName,
				topo.pubTagged, topo.fabTagged, topo.fabBond, topo.dispatch)
			t.Run(name, func(t *testing.T) {
				l := newVTLab(t, topo, mode)

				m := marker("ingress")
				l.send(l.rtr, l.rtrLogical, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40000, vtPort, m))
				w, ok := vtAwait(t, l.nhCap, m, 2*time.Second)
				if !ok {
					t.Fatalf("encapsulated request never reached the fabric next hop (vip packets %d)", l.vipPackets())
				}
				wantWire(t, "gateway ingress at the fabric next hop", w, tagsFor(topo.fabTagged, vtFabVID)...)

				m = marker("return")
				l.send(l.nh, l.nhLogical, vtFrame(l.gwFabMAC, vtVIP, vtClient, vtPort, 40000, m))
				w, ok = vtAwait(t, l.rtrCap, m, 2*time.Second)
				if !ok {
					t.Fatalf("DSR reply never reached the external router")
				}
				wantWire(t, "DSR return at the external router", w, tagsFor(topo.pubTagged, vtPubVID)...)
			})
		}
	}
}

// TestVLANTransport_OtherVLANNotClaimed sends VIP traffic on a second VLAN of
// the public parent and untagged on the parent itself. Neither reaches
// edge_lb, which runs on the public VLAN netdevice only, whatever the
// sender's transmit VLAN offload left in the frame.
func TestVLANTransport_OtherVLANNotClaimed(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		for _, txOffload := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/tx-vlan-offload=%v", modeName, txOffload), func(t *testing.T) {
				l := newVTLab(t, vtTopo{pubTagged: true, fabTagged: true}, mode)
				vtFeatures(t, l.rtr, vtRtr, txOffload)

				for _, iface := range []string{fmt.Sprintf("%s.%d", vtRtr, vtOtherVID), vtRtr} {
					m := marker("other-" + iface)
					before := l.vipPackets()
					l.send(l.rtr, iface, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40001, vtPort, m))
					if _, ok := vtAwait(t, l.nhCap, m, 500*time.Millisecond); ok {
						t.Errorf("VIP traffic sent on %s reached the fabric", iface)
					}
					if got := l.vipPackets(); got != before {
						t.Errorf("VIP traffic sent on %s was claimed: vip packets %d, want %d", iface, got, before)
					}
				}

				m := marker("own")
				l.send(l.rtr, l.rtrLogical, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40001, vtPort, m))
				w, ok := vtAwait(t, l.nhCap, m, 2*time.Second)
				if !ok {
					t.Fatalf("VIP traffic on the public VLAN never reached the fabric")
				}
				wantWire(t, "gateway ingress", w, vtFabVID)
			})
		}
	}
}

func vtEthtool(iface string, cfg map[string]bool) error {
	e, err := ethtool.NewEthtool()
	if err != nil {
		return err
	}
	defer e.Close()
	return e.Change(iface, cfg)
}

func vtFeatures(t *testing.T, n ns.NetNS, iface string, txVLAN bool) {
	t.Helper()
	in(t, n, func() error {
		return vtEthtool(iface, map[string]bool{"tx-vlan-hw-insert": txVLAN})
	})
}

// TestVLANTransport_TagPushWithXDPTX routes the fabric through a VLAN on the
// public parent, which the untagged public hook received the request on: the
// program pushes the fabric tag and transmits with XDP_TX.
func TestVLANTransport_TagPushWithXDPTX(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{fabOnPub: true}, mode)
			m := marker("xdp-tx")
			l.send(l.rtr, vtRtr, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40002, vtPort, m))
			w, ok := vtAwait(t, l.rtrCap, m, 2*time.Second)
			if !ok {
				t.Fatalf("encapsulated request never came back out of the public parent")
			}
			wantWire(t, "XDP_TX toward the fabric VLAN", w, vtFabVID)
		})
	}
}

// TestVLANTransport_ColdNeighborFallsBackInVLANContext leaves the fabric next
// hop unresolved. edge_lb, running on the public VLAN netdevice, hands the
// encapsulated packet to the kernel with XDP_PASS, which forwards it as
// received on the public VLAN: out of the fabric VLAN with only the fabric tag.
func TestVLANTransport_ColdNeighborFallsBackInVLANContext(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{pubTagged: true, fabTagged: true, coldFab: true}, mode)
			m := marker("cold")
			l.send(l.rtr, l.rtrLogical, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40003, vtPort, m))
			w, ok := vtAwait(t, l.nhCap, m, 3*time.Second)
			if !ok {
				t.Fatalf("encapsulated request never reached the unresolved fabric next hop")
			}
			wantWire(t, "kernel fallback toward the fabric", w, vtFabVID)
			var fallbacks []uint64
			if err := l.objs.NeighFallbacks.Lookup(uint32(0), &fallbacks); err != nil {
				t.Fatalf("read neigh_fallbacks: %v", err)
			}
			var total uint64
			for _, v := range fallbacks {
				total += v
			}
			if total == 0 {
				t.Errorf("neigh_fallbacks = 0, want the request counted as a kernel fallback")
			}
		})
	}
}

// TestVLANTransport_ColdClientNeighborReturnFallsBack leaves the public next
// hop, the client's router, unresolved and sends a DSR reply from the fabric,
// for an IPv6 and an IPv4 VIP, with the public side untagged and tagged.
// edge_return hands the first reply to the kernel with XDP_PASS, counted as a
// fallback and not as a fib_no_neigh drop. The kernel resolves the neighbor
// and delivers that reply to the router with exactly the public side's tag,
// and the next reply stays in XDP.
func TestVLANTransport_ColdClientNeighborReturnFallsBack(t *testing.T) {
	requireRoot(t)
	type family struct {
		name                string
		vip, client, router netip.Addr
		ether               uint16
		frame               func(net.HardwareAddr, netip.Addr, netip.Addr, uint16, uint16, []byte) []byte
	}
	families := []family{
		{name: vtFamV6, vip: vtVIP, client: vtClient, router: vtPubRtr, ether: 0x86DD, frame: vtFrame},
		{name: vtFamV4, vip: vtVIP4, client: vtClient4, router: vtPubRtr4, ether: 0x0800, frame: vtFrame4},
	}
	for modeName, mode := range vtHostModes(t) {
		for _, topo := range []vtTopo{
			{coldPub: true}, {coldPub: true, pubTagged: true}, {coldPub: true, pubTagged: true, fabTagged: true},
		} {
			for _, fam := range families {
				name := fmt.Sprintf("%s/%s/public-tagged=%v/fabric-tagged=%v", modeName, fam.name,
					topo.pubTagged, topo.fabTagged)
				t.Run(name, func(t *testing.T) {
					l := newVTLab(t, topo, mode)
					resolved := func() bool {
						var ok bool
						in(t, l.gw, func() error {
							var err error
							ok, err = vtNeighValid(l.pubLogical, fam.router)
							return err
						})
						return ok
					}
					if resolved() {
						t.Fatalf("a neighbor entry for %v exists before the first reply", fam.router)
					}

					m := marker("cold-return-" + fam.name)
					l.send(l.nh, l.nhLogical, fam.frame(l.gwFabMAC, fam.vip, fam.client, vtPort, 40005, m))
					w, ok := vtAwait(t, l.rtrCap, m, 3*time.Second)
					if !ok {
						t.Fatalf("the first DSR reply never reached the unresolved client router "+
							"(neigh_fallbacks=%d, fib_no_neigh=%d)", l.neighFallbacks(), l.drops(edgeprog.DropReasonFibNoNeigh))
					}
					wantWireType(t, "kernel fallback toward the client", w, fam.ether, tagsFor(topo.pubTagged, vtPubVID)...)
					if got := l.neighFallbacks(); got != 1 {
						t.Errorf("neigh_fallbacks after the first reply = %d, want 1", got)
					}
					if got := l.drops(edgeprog.DropReasonFibNoNeigh); got != 0 {
						t.Errorf("drop_reasons[fib_no_neigh] = %d, want 0", got)
					}
					if !resolved() {
						t.Fatalf("no valid neighbor entry for %v after the first reply, want one the kernel resolved", fam.router)
					}

					m = marker("warm-return-" + fam.name)
					l.send(l.nh, l.nhLogical, fam.frame(l.gwFabMAC, fam.vip, fam.client, vtPort, 40005, m))
					w, ok = vtAwait(t, l.rtrCap, m, 2*time.Second)
					if !ok {
						t.Fatalf("the second DSR reply never reached the client router")
					}
					wantWireType(t, "XDP return toward the client", w, fam.ether, tagsFor(topo.pubTagged, vtPubVID)...)
					if got := l.neighFallbacks(); got != 1 {
						t.Errorf("neigh_fallbacks after the second reply = %d, want 1: a resolved next hop stays in XDP", got)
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

// neighFallbacks sums neigh_fallbacks across CPUs.
func (l *vtLab) neighFallbacks() uint64 {
	l.t.Helper()
	return vtSumPerCPU(l.t, l.objs.NeighFallbacks, 0)
}

// drops sums one drop_reasons bucket across CPUs.
func (l *vtLab) drops(reason uint32) uint64 {
	l.t.Helper()
	return vtSumPerCPU(l.t, l.objs.DropReasons, reason)
}

func vtSumPerCPU(t *testing.T, m *ebpf.Map, key uint32) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := m.Lookup(key, &perCPU); err != nil {
		t.Fatalf("read %s[%d]: %v", m, key, err)
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

// TestVLANTransport_LocalDeliveryStaysOnThePublicVLAN covers same-node
// delivery (GALACTIC_GATEWAY_LOCAL_DELIVERY) on a tagged public side. edge_lb
// pushes the outer header and hands the packet to the kernel with XDP_PASS,
// framed as it arrived. A capture on the public VLAN netdevice, which taps the
// frame after its generic XDP hook, sees the encapsulated packet there with no
// tag: the kernel continues it in the public VLAN's receive path, where
// galactic-cni's usid_ingress on that VLAN netdevice claims it. The claim
// itself belongs to usid_ingress and is not run here.
func TestVLANTransport_LocalDeliveryStaysOnThePublicVLAN(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{pubTagged: true, fabTagged: true, localBackend: true}, mode)
			var capture int
			in(t, l.gw, func() error {
				capture = vtCapture(t, mustIndex(l.pubLogical))
				return nil
			})
			m := marker("local")
			l.send(l.rtr, l.rtrLogical, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40004, vtPort, m))
			w, ok := vtAwait(t, capture, m, 2*time.Second)
			if !ok {
				t.Fatalf("the locally delivered packet never reached %s's receive path", l.pubLogical)
			}
			wantWire(t, "local delivery on the public VLAN", w)
			const nexthdr, daddr = 14 + 6, 14 + 24
			if got := netip.AddrFrom16([16]byte(w.frame[daddr : daddr+16])); w.frame[nexthdr] != 41 || got != vtLocalUSID {
				t.Errorf("handed-up packet has next header %d to %s, want 41 to the local uSID %s",
					w.frame[nexthdr], got, vtLocalUSID)
			}
			if !bytes.Equal(w.frame[0:6], l.gwPubMAC) {
				t.Errorf("handed-up packet's destination MAC %x, want the gateway's %s", w.frame[0:6], l.gwPubMAC)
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
