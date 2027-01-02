// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/edgeprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// The exchange test below puts a real backend behind the gateway's own node:
// a namespace be whose eth0 pairs with the host link hl0 in gw, as an Edge
// listener's pod link does. The client is rtr itself, holding vtClient and
// vtClient4, so a UDP or TCP exchange through the VIP runs between real
// sockets and covers the reply as well as the request.
const (
	vxHostLink = "hl0"
	vxPodLink  = "eth0"
	// vxBackendPort is the backend's own port, which the VIP's port 443
	// translates to.
	vxBackendPort = 8443
	// vxSlot is the backend slot the gateway writes into the uSID.
	vxSlot = 1
	// vxVIPXlat* are usid.c's USID_VIP_XLAT_DIR_* directions.
	vxVIPXlatIngress    = 0
	vxVIPXlatEgress     = 1
	vxVIPXlatEgressXlat = 2
)

var (
	// vxBackend is the backend's own address, inside its tenant VRF.
	vxBackend = netip.MustParseAddr("fd00:ed95:0:1::1")
	// vxPodGateway is the backend's default gateway, as a pod link has it.
	vxPodGateway = netip.MustParseAddr("fe80::1")
)

// vxUSID returns the backend's uSID on the gateway's own node, with the
// backend slot the gateway's rule names it by.
func vxUSID(t *testing.T) netip.Addr {
	t.Helper()
	usid, err := uformat.Encode(uformat.Fields{Block: vtLocalBlock, NodeID: vtLocalNodeID,
		Function: uformat.FunctionEndDT46, Argument: vtLocalArg, Slot: vxSlot})
	if err != nil {
		t.Fatalf("encode the backend's uSID: %v", err)
	}
	return usid
}

// vxFamily is one VIP family of the exchange.
type vxFamily struct {
	name        string
	vip, client netip.Addr
	// seen is the client's address as the IPv6-only backend sees it.
	seen netip.Addr
}

func vxFamilies() []vxFamily {
	c4 := vtClient4.As4()
	seen := [16]byte{0, 0x64, 0xff, 0x9b}
	copy(seen[12:], c4[:])
	return []vxFamily{
		{name: vtFamV6, vip: vtVIP, client: vtClient, seen: vtClient},
		{name: vtFamV4, vip: vtVIP4, client: vtClient4, seen: netip.AddrFrom16(seen)},
	}
}

// vxRules gives the gateway one rule per VIP family and protocol, each with
// the local backend as its only backend.
func (l *vtLab) vxRules(usid netip.Addr) {
	t := l.t
	t.Helper()
	for _, vip := range []netip.Addr{vtVIP, netip.AddrFrom16(vtVIP4.As16())} {
		for _, proto := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
			var backend edgeprog.EdgedsrVipValue
			backend.BackendCount = 1
			backend.Backends[0].Usid = usid.As16()
			key := edgeprog.EdgedsrVipKey{Proto: proto, Port: vtSwap(vtPort), Vip: vip.As16()}
			if err := l.objs.VipTable.Put(key, backend); err != nil {
				t.Fatalf("load the rule for %s/%d: %v", vip, proto, err)
			}
		}
	}
}

// vxBackendNS creates be, its pod link to hl0 in gw, and the backend's
// address and default route. It returns be and hl0's index.
func (l *vtLab) vxBackendNS() (ns.NetNS, int) {
	t := l.t
	t.Helper()
	be := newNS(t)
	var hostMAC, podMAC net.HardwareAddr
	var hostIndex int
	in(t, l.gw, func() error {
		if err := vtVethTo(vxHostLink, vxPodLink, be); err != nil {
			return err
		}
		hl, err := netlink.LinkByName(vxHostLink)
		if err != nil {
			return err
		}
		hostMAC, hostIndex = hl.Attrs().HardwareAddr, hl.Attrs().Index
		return nil
	})
	in(t, be, func() error {
		pod, err := netlink.LinkByName(vxPodLink)
		if err != nil {
			return err
		}
		podMAC = pod.Attrs().HardwareAddr
		if err := netlink.AddrAdd(pod, &netlink.Addr{IPNet: &net.IPNet{IP: vxBackend.AsSlice(),
			Mask: net.CIDRMask(128, 128)}, Flags: unix.IFA_F_NODAD}); err != nil {
			return err
		}
		if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: pod.Attrs().Index, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: vxPodGateway.AsSlice(), HardwareAddr: hostMAC}); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: pod.Attrs().Index, Gw: vxPodGateway.AsSlice(),
			Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}})
	})
	in(t, l.gw, func() error {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: hostIndex, Table: vtTenantTable,
			Dst: &net.IPNet{IP: vxBackend.AsSlice(), Mask: net.CIDRMask(128, 128)}}); err != nil {
			return fmt.Errorf("add the backend's tenant route: %w", err)
		}
		return netlink.NeighSet(&netlink.Neigh{LinkIndex: hostIndex, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: vxBackend.AsSlice(), HardwareAddr: podMAC})
	})
	return be, hostIndex
}

// vxUsid loads the uSID datapath for the backend's VRF as galactic-cni and
// galactic-edge write it: the node's locator, End.DT46 and the VRF, the host
// link's VRF and egress kind, the VIP translation rows for both families and
// protocols, usid_egress on hl0, and usid_ingress on the node's selected
// interfaces. public_uplink_table holds what srv6.ResolvePublicUplink returns
// for the public side the node names.
func (l *vtLab) vxUsid(usid netip.Addr, hostIndex int) *prog.UsidObjects {
	t := l.t
	t.Helper()
	var objs prog.UsidObjects
	if err := prog.LoadUsidObjects(&objs, nil); err != nil {
		t.Fatalf("load usid objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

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
	const egressVeth = 0 // EGRESS_KIND_VETH
	for _, put := range []struct {
		what string
		err  error
	}{
		{"locator_table", objs.LocatorTable.Put(uint64(locator), prog.UsidLocatorValue{Generation: 1})},
		{"function_table", objs.FunctionTable.Put(uint64(function), prog.UsidFunctionValue{Behavior: vtEndDT46})},
		{"vrf_table", objs.VrfTable.Put(uint64(vrf), prog.UsidVrfValue{VrfTableId: vtTenantTable, EgressKind: egressVeth})},
		{"ifindex_vrf_table", objs.IfindexVrfTable.Put(uint32(hostIndex),
			prog.UsidIfindexVrfValue{Block: vtLocalBlock, Argument: vtLocalArg})},
		{"ifindex_egress_kind_table", objs.IfindexEgressKindTable.Put(uint32(hostIndex), uint32(egressVeth))},
	} {
		if put.err != nil {
			t.Fatalf("populate %s: %v", put.what, put.err)
		}
	}
	for _, proto := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
		rows := []struct {
			key prog.UsidVipXlatKey
			val prog.UsidVipXlatValue
		}{
			{prog.UsidVipXlatKey{Slot: vxSlot, Direction: vxVIPXlatIngress, Port: vtSwap(vtPort), Addr: vtVIP.As16()},
				prog.UsidVipXlatValue{Addr: vxBackend.As16(), Port: vtSwap(vxBackendPort)}},
			{prog.UsidVipXlatKey{Direction: vxVIPXlatEgress, Port: vtSwap(vxBackendPort), Addr: vxBackend.As16()},
				prog.UsidVipXlatValue{Addr: vtVIP.As16(), Port: vtSwap(vtPort)}},
			{prog.UsidVipXlatKey{Slot: vxSlot, Direction: vxVIPXlatIngress, Port: vtSwap(vtPort), Addr: vtVIP4.As16()},
				prog.UsidVipXlatValue{Addr: vxBackend.As16(), Port: vtSwap(vxBackendPort)}},
			{prog.UsidVipXlatKey{Direction: vxVIPXlatEgressXlat, Port: vtSwap(vxBackendPort), Addr: vxBackend.As16()},
				prog.UsidVipXlatValue{Addr: vtVIP4.As16(), Port: vtSwap(vtPort)}},
		}
		for _, r := range rows {
			r.key.Block, r.key.Argument, r.key.Proto = vtLocalBlock, vtLocalArg, proto
			if err := objs.VipXlatTable.Put(r.key, r.val); err != nil {
				t.Fatalf("populate vip_xlat_table %+v: %v", r.key, err)
			}
		}
	}

	l.vtAttachUsid(&objs, l.pubLogical, l.fabLogical)
	t.Setenv(config.EnvCNIEBPFPublicInterface, vtNode+"="+l.pubLogical)
	in(t, l.gw, func() error {
		if err := attach.AttachEgress(objs.UsidServiceEgress, objs.UsidEgress, vxHostLink); err != nil {
			return fmt.Errorf("attach usid_egress to %s: %w", vxHostLink, err)
		}
		index, dmac, smac, err := srv6.ResolvePublicUplink()
		if err != nil {
			return fmt.Errorf("resolve the public uplink: %w", err)
		}
		if index != mustIndex(l.pubLogical) {
			return fmt.Errorf("public uplink resolved to ifindex %d, want %s's %d", index, l.pubLogical,
				mustIndex(l.pubLogical))
		}
		var row prog.UsidPublicUplinkValue
		row.LinkIfindex = uint32(index)
		copy(row.Dmac[:], dmac)
		copy(row.Smac[:], smac)
		return objs.PublicUplinkTable.Put(uint32(0), row)
	})
	return &objs
}

// vxClient gives rtr the client's addresses, a route to each VIP through the
// gateway's public side, and the gateway's neighbor entries.
func (l *vtLab) vxClient() {
	t := l.t
	t.Helper()
	in(t, l.rtrNS, func() error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		for _, c := range []netip.Addr{vtClient, vtClient4} {
			if err := netlink.AddrAdd(lo, &netlink.Addr{IPNet: &net.IPNet{IP: c.AsSlice(),
				Mask: net.CIDRMask(c.BitLen(), c.BitLen())}, Flags: unix.IFA_F_NODAD}); err != nil {
				return err
			}
		}
		// The interface's own setting is not a dotted sysctl key: a VLAN
		// netdevice's name holds a dot.
		for _, iface := range []string{"all", "default", l.rtrLogical} {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+iface+"/rp_filter", []byte("0"), 0o644); err != nil {
				return err
			}
		}
		for _, r := range []struct{ vip, gw netip.Addr }{{vtVIP, vtPubGW}, {vtVIP4, vtPubGW4}} {
			if err := vtRoute(l.rtrLogical, r.vip, r.gw); err != nil {
				return err
			}
			if err := vtNeigh(l.rtrLogical, r.gw, l.gwPubMAC); err != nil {
				return err
			}
		}
		return nil
	})
}

// vxServe runs a UDP and a TCP echo server on the backend's port in be. Each
// answers with the address it saw the client as and the payload.
func vxServe(t *testing.T, be ns.NetNS) {
	t.Helper()
	var (
		udp *net.UDPConn
		tcp *net.TCPListener
	)
	in(t, be, func() error {
		var err error
		if udp, err = net.ListenUDP("udp6", &net.UDPAddr{Port: vxBackendPort}); err != nil {
			return err
		}
		tcp, err = net.ListenTCP("tcp6", &net.TCPAddr{Port: vxBackendPort})
		return err
	})
	t.Cleanup(func() { _ = udp.Close(); _ = tcp.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			reply := fmt.Appendf(nil, "%s|%s", from.Addr().Unmap(), buf[:n])
			_, _ = udp.WriteToUDPAddrPort(reply, from)
		}
	}()
	go func() {
		for {
			c, err := tcp.AcceptTCP()
			if err != nil {
				return
			}
			go func() {
				defer c.Close() //nolint:errcheck // test echo
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 2048)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				from := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
				_, _ = c.Write(fmt.Appendf(nil, "%s|%s", from, buf[:n]))
			}()
		}
	}()
}

// vtAwaitOperUp waits until each named link in n reports IF_OPER_UP. A veth
// brought up before its peer gets its carrier later, from the peer's open, and
// the kernel attaches its TX qdisc only when the linkwatch work handles that
// carrier event, asynchronously and under RTNL. Until then the link transmits
// through noop_qdisc, which drops every packet, while it still receives.
// Linkwatch sets the operational state and then activates the qdisc, both
// under one hold of RTNL, and announces the change after both. A read can see
// IF_OPER_UP between the two, so once every link reports it, a no-op
// LinkSetUp on each, which takes RTNL, waits out any linkwatch step still in
// progress. Each named link must be one that reports IF_OPER_UP when up, such
// as a veth, a VLAN or a bond: one that reports IF_OPER_UNKNOWN, such as lo,
// never satisfies the wait.
func vtAwaitOperUp(t *testing.T, n ns.NetNS, names ...string) {
	t.Helper()
	const wait = 10 * time.Second
	updates := make(chan netlink.LinkUpdate, 64)
	done := make(chan struct{})
	defer close(done)
	pending := map[int]string{}
	in(t, n, func() error {
		// Subscribe before reading each link, so a change between the two
		// still arrives as an update.
		if err := netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{}); err != nil {
			return fmt.Errorf("subscribe to link updates: %w", err)
		}
		for _, name := range names {
			l, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}
			if l.Attrs().OperState != netlink.OperUp {
				pending[l.Attrs().Index] = name
			}
		}
		return nil
	})
	deadline := time.After(wait)
	for len(pending) > 0 {
		select {
		case u, ok := <-updates:
			if !ok {
				t.Fatalf("link updates ended while waiting for %v to come up", pending)
			}
			if u.Attrs().OperState == netlink.OperUp {
				delete(pending, u.Attrs().Index)
			}
		case <-deadline:
			t.Fatalf("links %v not operationally up after %s", pending, wait)
		}
	}
	in(t, n, func() error {
		for _, name := range names {
			if err := vtUp(name); err != nil {
				return fmt.Errorf("wait for %s's activation under RTNL: %w", name, err)
			}
		}
		return nil
	})
}

// vxAwaitPath waits for every link the exchange's packets cross to be able to
// send: the gateway's public side and the backend's host link in gw, the pod
// link in be, and the client's links in rtr. The reply is the first packet the
// lab sends through the public side's qdisc.
func (l *vtLab) vxAwaitPath(be ns.NetNS, topo vtTopo) {
	l.t.Helper()
	gw := []string{vtPub, l.pubLogical, vxHostLink}
	if topo.pubBond {
		gw = append(gw, vtPubMember)
	}
	vtAwaitOperUp(l.t, l.gw, gw...)
	vtAwaitOperUp(l.t, be, vxPodLink)
	vtAwaitOperUp(l.t, l.rtrNS, vtRtr, l.rtrLogical)
}

// vxExchange sends payload from the client in rtr to f's VIP over proto and
// returns the reply.
func (l *vtLab) vxExchange(f vxFamily, proto string, payload []byte) ([]byte, error) {
	network := proto + "6"
	if f.vip.Is4() {
		network = proto + "4"
	}
	local := netip.AddrPortFrom(f.client, 0)
	remote := netip.AddrPortFrom(f.vip, vtPort)
	var conn net.Conn
	err := l.rtrNS.Do(func(ns.NetNS) error {
		var err error
		d := net.Dialer{Timeout: 3 * time.Second}
		if proto == "udp" {
			d.LocalAddr = net.UDPAddrFromAddrPort(local)
		} else {
			d.LocalAddr = net.TCPAddrFromAddrPort(local)
		}
		conn, err = d.Dial(network, remote.String())
		return err
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close() //nolint:errcheck // test client
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// vxClusterCNI stands in for a cluster CNI's host program, such as Cilium's
// cil_from_netdev: a tcx ingress program that passes every packet with
// TC_ACT_OK, on each interface of the gateway's node that holds an address,
// which is where such a CNI attaches. Bond members hold none and get none. The
// kernel runs tcx programs ahead of every clsact filter, and a TC_ACT_OK from
// one ends classification there.
func (l *vtLab) vxClusterCNI() {
	t := l.t
	t.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatalf("load the cluster CNI stand-in: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	in(t, l.gw, func() error {
		for _, name := range []string{l.pubLogical, l.fabLogical} {
			tl, err := link.AttachTCX(link.TCXOptions{Program: p, Attach: ebpf.AttachTCXIngress,
				Interface: mustIndex(name)})
			if err != nil {
				return fmt.Errorf("attach the cluster CNI stand-in to %s: %w", name, err)
			}
			t.Cleanup(func() { _ = tl.Close() })
		}
		return nil
	})
}

// in2 runs f inside n and returns its result.
func in2(n ns.NetNS, f func() string) string {
	var out string
	_ = n.Do(func(ns.NetNS) error { out = f(); return nil })
	return out
}

// vxSnap holds every counter an exchange can move, by name: each link's packet
// counters and each datapath drop or trace counter.
type vxSnap map[string]uint64

// vxSnapshot reads the counters of the links the exchange crosses and of the
// datapath's maps.
func (l *vtLab) vxSnapshot(usid *prog.UsidObjects, be ns.NetNS, topo vtTopo) vxSnap {
	s := vxSnap{}
	links := func(where string, n ns.NetNS, names ...string) {
		_ = n.Do(func(ns.NetNS) error {
			for _, name := range names {
				lk, err := netlink.LinkByName(name)
				if err != nil {
					continue
				}
				st := lk.Attrs().Statistics
				if st == nil {
					continue
				}
				p := where + ":" + name + " "
				s[p+"tx"], s[p+"tx_dropped"], s[p+"rx"], s[p+"rx_dropped"] = st.TxPackets, st.TxDropped,
					st.RxPackets, st.RxDropped
			}
			return nil
		})
	}
	gw := []string{vtPub, l.pubLogical, vxHostLink}
	if topo.pubBond {
		gw = append(gw, vtPubMember)
	}
	links("gw", l.gw, gw...)
	links("backend", be, vxPodLink)
	links("client", l.rtrNS, vtRtr, l.rtrLogical)
	// A datagram the stack discards, such as one with a bad UDP checksum, moves
	// no link counter and only a protocol counter.
	for where, n := range map[string]ns.NetNS{"gw": l.gw, "backend": be, "client": l.rtrNS} {
		_ = n.Do(func(ns.NetNS) error {
			raw, err := os.ReadFile("/proc/thread-self/net/snmp6")
			if err != nil {
				return nil
			}
			for _, line := range strings.Split(string(raw), "\n") {
				f := strings.Fields(line)
				if len(f) != 2 || strings.Contains(f[0], "Octets") {
					continue
				}
				var v uint64
				if _, err := fmt.Sscan(f[1], &v); err == nil {
					s[where+" snmp6 "+f[0]] = v
				}
			}
			return nil
		})
	}
	var delivered []uint64
	_ = l.objs.LocalDeliveries.Lookup(uint32(0), &delivered)
	for _, v := range delivered {
		s["local_deliveries"] += v
	}
	for i := range edgeprog.DropReasonCount {
		var perCPU []uint64
		if l.objs.DropReasons.Lookup(i, &perCPU) != nil {
			continue
		}
		for _, v := range perCPU {
			s["edge drop "+edgeprog.DropReasonNames[i]] += v
		}
	}
	for i, v := range vtUsidDrops(usid) {
		s[fmt.Sprintf("usid slot %d", i)] = v
	}
	return s
}

// vxClientFrames drains the client's packet socket and describes the last
// frames it saw, UDP and ICMPv6 ones with the addresses, ports and whether the
// checksum holds, so a reply the client received and discarded shows up.
func vxClientFrames(fd int) string {
	buf := make([]byte, 65536)
	var frames []string
	for {
		n, _, _, from, err := unix.Recvmsg(fd, buf, nil, unix.MSG_DONTWAIT)
		if err != nil {
			break
		}
		dir := "in"
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			dir = "out"
		}
		frames = append(frames, dir+" "+vxDescribeFrame(buf[:n]))
	}
	if len(frames) > 16 {
		frames = frames[len(frames)-16:]
	}
	return strings.Join(frames, "\n        ")
}

// vxDescribeFrame summarizes an Ethernet frame carrying IPv6.
func vxDescribeFrame(frame []byte) string {
	if len(frame) < 14 {
		return fmt.Sprintf("short frame of %d bytes", len(frame))
	}
	off, ether := 14, uint16(frame[12])<<8|uint16(frame[13])
	for ether == 0x8100 && len(frame) >= off+4 {
		ether = uint16(frame[off+2])<<8 | uint16(frame[off+3])
		off += 4
	}
	if ether != 0x86dd || len(frame) < off+40 {
		return fmt.Sprintf("ethertype 0x%04x, %d bytes", ether, len(frame))
	}
	ip := frame[off:]
	src, dst := netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
	plen, nh := int(ip[4])<<8|int(ip[5]), ip[6]
	out := fmt.Sprintf("ipv6 %s > %s next=%d len=%d hop=%d", src, dst, nh, plen, ip[7])
	if plen > len(ip)-40 {
		return out + " truncated"
	}
	seg := ip[40 : 40+plen]
	switch nh {
	case unix.IPPROTO_UDP:
		if len(seg) < 8 {
			return out + " short udp"
		}
		sum := uint32(0)
		add := func(b []byte) {
			for i := 0; i+1 < len(b); i += 2 {
				sum += uint32(b[i])<<8 | uint32(b[i+1])
			}
			if len(b)%2 == 1 {
				sum += uint32(b[len(b)-1]) << 8
			}
		}
		add(ip[8:40])
		sum += uint32(len(seg)) + uint32(nh)
		add(seg)
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		verdict := "checksum ok"
		if sum != 0xffff {
			verdict = "checksum BAD"
		}
		return fmt.Sprintf("%s udp %d>%d csum=0x%02x%02x %s", out, int(seg[0])<<8|int(seg[1]),
			int(seg[2])<<8|int(seg[3]), seg[6], seg[7], verdict)
	case unix.IPPROTO_ICMPV6:
		return fmt.Sprintf("%s icmpv6 type=%d", out, seg[0])
	}
	return out
}

// since lists each counter that differs from before, as name and change.
func (s vxSnap) since(before vxSnap) string {
	var out []string
	for k, v := range s {
		if v != before[k] {
			out = append(out, fmt.Sprintf("%s %+d", k, int64(v)-int64(before[k])))
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// vxDiagnose describes the datapath's counters, to say where an exchange
// stopped.
func (l *vtLab) vxDiagnose(usid *prog.UsidObjects, be ns.NetNS, topo vtTopo) string {
	var b strings.Builder
	var delivered []uint64
	_ = l.objs.LocalDeliveries.Lookup(uint32(0), &delivered)
	var local uint64
	for _, v := range delivered {
		local += v
	}
	fmt.Fprintf(&b, "local_deliveries %d; edge drop_reasons", local)
	for i := range edgeprog.DropReasonCount {
		var perCPU []uint64
		if l.objs.DropReasons.Lookup(i, &perCPU) != nil {
			continue
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		if total != 0 {
			fmt.Fprintf(&b, " %s=%d", edgeprog.DropReasonNames[i], total)
		}
	}
	fmt.Fprintf(&b, "; usid nonzero drop_reasons %v", vtUsidDrops(usid))
	gw := []string{vtPub, l.pubLogical, vxHostLink}
	if topo.pubBond {
		gw = append(gw, vtPubMember)
	}
	fmt.Fprintf(&b, "\ngw links: %s\nbackend links: %s\nclient links: %s",
		vxLinkState(l.t, l.gw, gw...), vxLinkState(l.t, be, vxPodLink),
		vxLinkState(l.t, l.rtrNS, vtRtr, l.rtrLogical))
	return b.String()
}

// vxLinkState describes each named link in n as the exchange's reply sees it:
// carrier and operational state, qdisc, and the transmit and receive counters
// that say whether a link dropped a frame. A bond adds its active member.
func vxLinkState(t *testing.T, n ns.NetNS, names ...string) string {
	t.Helper()
	var parts []string
	_ = n.Do(func(ns.NetNS) error {
		for _, name := range names {
			l, err := netlink.LinkByName(name)
			if err != nil {
				parts = append(parts, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			a := l.Attrs()
			var qdiscs []string
			if qs, err := netlink.QdiscList(l); err == nil {
				for _, q := range qs {
					qdiscs = append(qdiscs, q.Type())
				}
			}
			s := fmt.Sprintf("%s: oper=%s qdisc=%v flags=%s", name, a.OperState, qdiscs, a.Flags)
			if st := a.Statistics; st != nil {
				s += fmt.Sprintf(" tx=%d/%d/%d rx=%d/%d/%d (packets/dropped/errors)", st.TxPackets,
					st.TxDropped, st.TxErrors, st.RxPackets, st.RxDropped, st.RxErrors)
			}
			if b, ok := l.(*netlink.Bond); ok {
				s += fmt.Sprintf(" active_slave=%d", b.ActiveSlave)
			}
			s += fmt.Sprintf(" index=%d parent=%d master=%d mtu=%d txqlen=%d", a.Index, a.ParentIndex,
				a.MasterIndex, a.MTU, a.TxQLen)
			if sl, ok := a.Slave.(*netlink.BondSlave); ok {
				s += fmt.Sprintf(" slave{state=%s mii=%d link_failures=%d}", sl.State, sl.MiiStatus,
					sl.LinkFailureCount)
			}
			s += " neigh[" + vxNeighbors(l) + "]"
			parts = append(parts, s)
		}
		return nil
	})
	return strings.Join(parts, "; ")
}

// vxNeighbors lists the neighbor entries l holds, IPv6 then IPv4, as address,
// link-layer address and state, since a reply that the node forwards but no
// neighbor entry resolves is lost without a drop counter moving.
func vxNeighbors(l netlink.Link) string {
	var out []string
	for _, family := range []int{netlink.FAMILY_V6, netlink.FAMILY_V4} {
		neighs, err := netlink.NeighList(l.Attrs().Index, family)
		if err != nil {
			out = append(out, fmt.Sprintf("list: %v", err))
			continue
		}
		for _, n := range neighs {
			out = append(out, fmt.Sprintf("%s %s state=0x%x", n.IP, n.HardwareAddr, n.State))
		}
	}
	return strings.Join(out, ", ")
}

// vxProbeAfterFailure repeats a failed exchange once, after the counters were
// read, and reports whether the second attempt got its reply. A reply that
// arrives now points to the loss of the first packet alone, and none, to a
// path that stays broken. It only describes the failure: the test has already
// failed and never passes on this result.
func (l *vtLab) vxProbeAfterFailure(f vxFamily, proto string) string {
	reply, err := l.vxExchange(f, proto, marker(f.name+"-"+proto+"-probe"))
	if err != nil {
		return fmt.Sprintf("second attempt failed too: %v", err)
	}
	return fmt.Sprintf("second attempt got a %d byte reply", len(reply))
}

// TestVLANTransport_SameNodeExchange covers same-node gateway delivery end to
// end with real sockets: a client's UDP and TCP exchanges with an IPv6 and an
// IPv4 VIP whose only backend sits on the gateway's own node, in each host
// mode, with the public side untagged as the control and tagged over a single
// NIC, a bond, and a bond with the XDP dispatcher. The request crosses
// edge_lb's hand-up to the kernel, usid_ingress's claim on the node's selected
// interfaces and its VIP translation into the backend's namespace; the reply
// crosses usid_egress on the backend's host link and leaves through the
// public uplink the node names, with the public side's tag.
func TestVLANTransport_SameNodeExchange(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		for _, topo := range []vtTopo{
			{fabTagged: true},
			{fabTagged: true, pubBond: true},
			{pubTagged: true, fabTagged: true},
			{pubTagged: true, fabTagged: true, pubBond: true},
			{pubTagged: true, fabTagged: true, pubBond: true, dispatch: true},
		} {
			topo.localBackend = true
			name := fmt.Sprintf("%s/public-tagged=%v/bond=%v/dispatch=%v", modeName, topo.pubTagged,
				topo.pubBond, topo.dispatch)
			t.Run(name, func(t *testing.T) {
				l := newVTLab(t, topo, mode)
				l.vxClusterCNI()
				usid := vxUSID(t)
				l.vxRules(usid)
				be, hostIndex := l.vxBackendNS()
				usidObjs := l.vxUsid(usid, hostIndex)
				in(t, l.gw, func() error {
					if err := attach.IngressAttachedTo(l.pubLogical); err != nil {
						return fmt.Errorf("the gateway would not report local delivery: %w", err)
					}
					return nil
				})
				l.vxClient()
				vxServe(t, be)
				l.vxAwaitPath(be, topo)

				for _, f := range vxFamilies() {
					for _, proto := range []string{"udp", "tcp"} {
						m := marker(f.name + "-" + proto)
						before := l.vxSnapshot(usidObjs, be, topo)
						reply, err := l.vxExchange(f, proto, m)
						if err != nil {
							failed := l.vxSnapshot(usidObjs, be, topo)
							// Drain before the second attempt, so what is left is the failed one.
							clientFrames := in2(l.rtrNS, func() string { return vxClientFrames(l.rtrCap) })
							diag := l.vxDiagnose(usidObjs, be, topo)
							probe := l.vxProbeAfterFailure(f, proto)
							second := l.vxSnapshot(usidObjs, be, topo)
							t.Errorf("%s %s exchange through %s: %v (%s)\nmoved during the failed attempt: %s\n"+
								"after the failure: %s\nmoved during the second attempt: %s\n%s\nclient frames:\n        %s",
								f.name, proto, f.vip, err, diag, failed.since(before), probe, second.since(failed),
								l.vxDiagnose(usidObjs, be, topo), clientFrames)
							continue
						}
						want := fmt.Appendf(nil, "%s|%s", f.seen, m)
						if !bytes.Equal(reply, want) {
							t.Errorf("%s %s reply %q, want %q", f.name, proto, reply, want)
						}
					}
				}
				if _, ok := vtAwait(t, l.nhCap, []byte("vlan-transport:"), 200*time.Millisecond); ok {
					t.Errorf("a locally delivered exchange also crossed the fabric")
				}
			})
		}
	}
}
