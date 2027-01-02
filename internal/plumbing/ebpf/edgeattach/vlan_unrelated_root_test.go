// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/natattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
)

// vtUnrelatedVID is a VLAN added to a tagged side's parent after Galactic's
// hooks attach. It is not a side, so every hook must leave its frames to the
// kernel (contract §6).
const vtUnrelatedVID = 505

var (
	vtUnrelatedGW    = netip.MustParseAddr("fd00:e::1")
	vtUnrelatedRtr   = netip.MustParseAddr("fd00:e::2")
	vtFabUnrelatedGW = netip.MustParseAddr("fd00:f::1")
	vtFabUnrelatedNH = netip.MustParseAddr("fd00:f::2")
)

// vtUDPEcho listens on addr:port in n and echoes every datagram back until
// the test ends.
func vtUDPEcho(t *testing.T, n ns.NetNS, addr netip.Addr, port int) {
	t.Helper()
	var conn *net.UDPConn
	in(t, n, func() error {
		var err error
		conn, err = net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, uint16(port))))
		return err
	})
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:k], from)
		}
	}()
}

// vtUDPRoundTrips sends count datagrams from src in n to dst:port, each
// waiting up to wait for its echo, and returns how many came back.
func vtUDPRoundTrips(t *testing.T, n ns.NetNS, src, dst netip.Addr, port, count int, wait time.Duration) int {
	t.Helper()
	var conn *net.UDPConn
	in(t, n, func() error {
		var err error
		conn, err = net.DialUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)),
			net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, uint16(port))))
		return err
	})
	defer func() { _ = conn.Close() }()
	got := 0
	buf := make([]byte, 2048)
	for i := range count {
		msg := fmt.Appendf(nil, "unrelated-vlan-%d", i)
		if _, err := conn.Write(msg); err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		// A late echo of an earlier datagram is skipped; a timeout or any
		// other error ends the wait for this one.
		for {
			k, err := conn.Read(buf)
			if err != nil {
				break
			}
			if string(buf[:k]) == string(msg) {
				got++
				break
			}
		}
	}
	return got
}

// vtAttachUsidSides loads usid_ingress with the node's locator and attaches
// it as galactic-cni does when the node's list names both sides' logical
// interfaces: the VLAN netdevices and, since their parents are bonds, the
// bonds' members.
func (l *vtLab) vtAttachUsidSides() {
	t := l.t
	t.Helper()
	var objs prog.UsidObjects
	if err := prog.LoadUsidObjects(&objs, nil); err != nil {
		t.Fatalf("load usid objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	locator, err := uformat.LocatorKeyFromAddr(vtLocalUSID)
	if err != nil {
		t.Fatal(err)
	}
	if err := objs.LocatorTable.Put(uint64(locator), prog.UsidLocatorValue{Generation: 1}); err != nil {
		t.Fatalf("populate locator_table: %v", err)
	}

	t.Setenv(config.EnvCNIEBPFInterfacesByNode, vtNode+"="+l.pubLogical+","+l.fabLogical)
	t.Setenv(config.EnvCNIEBPFInterfaces, "")
	t.Setenv(config.EnvCNINodeName, "")
	t.Setenv(config.EnvNodeNameLegacy, vtNode)
	var targets []string
	in(t, l.gw, func() error {
		if _, err := attach.ApplyNodeOverride(""); err != nil {
			return err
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
	want := []string{l.pubLogical, vtPubMember, l.fabLogical, "fabm"}
	if !slices.Equal(targets, want) {
		t.Fatalf("usid_ingress resolved to %v, want %v", targets, want)
	}
}

// vtLinkNames lists the current namespace's links, marking those with an XDP
// program and its attach mode.
func vtLinkNames() string {
	ls, _ := netlink.LinkList()
	names := make([]string, 0, len(ls))
	for _, l := range ls {
		a := l.Attrs()
		x := ""
		if a.Xdp != nil && a.Xdp.Attached {
			x = fmt.Sprintf("[xdp %d]", a.Xdp.AttachMode)
		}
		names = append(names, a.Name+x)
	}
	return strings.Join(names, " ")
}

// vtAttachNAT loads the NAT shard's programs and runs nat_ingress from its
// slot in the node's dispatcher on the public side, as galactic-nat does.
func (l *vtLab) vtAttachNAT() {
	t := l.t
	t.Helper()
	var objs natprog.NatObjects
	if err := natprog.LoadNatObjects(&objs, nil); err != nil {
		t.Fatalf("load nat objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	if err := natattach.PopulateProgArray(&objs); err != nil {
		t.Fatal(err)
	}
	in(t, l.gw, func() error {
		targets, err := natattach.ResolveTargets([]string{l.pubLogical})
		if err != nil {
			return err
		}
		lock, err := l.dispatcher.Lock(context.Background())
		if err != nil {
			return err
		}
		err = lock.Fill(xdpdispatch.SlotNAT, objs.NatIngress)
		lock.Unlock()
		if err != nil {
			return err
		}
		if err := l.dispatcher.Renew(xdpdispatch.SlotNAT); err != nil {
			return err
		}
		set, err := xdpattach.NewDispatchSet(l.dispatcher, xdpdispatch.SlotNAT, xdpdispatch.RoleEgress, objs.NatIngress)
		if err != nil {
			return err
		}
		if missing := set.Reconcile(context.Background(), targets); len(missing) > 0 {
			return fmt.Errorf("dispatcher does not cover %v for NAT", missing)
		}
		return nil
	})
}

// vtFlushNeigh empties name's IPv6 neighbor cache.
func vtFlushNeigh(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	neighs, err := netlink.NeighList(l.Attrs().Index, netlink.FAMILY_V6)
	if err != nil {
		return err
	}
	for _, n := range neighs {
		_ = netlink.NeighDel(&n)
	}
	return nil
}

// TestVLANTransport_UnrelatedVLANHostTraffic covers contract §6's unrelated
// trunk traffic (#1557). Each tagged side's parent is a bond. With every
// Galactic hook a tagged edge node runs attached (galactic-cni's usid_ingress
// on both sides' VLAN netdevices and bond members, the gateway's edge_lb and
// edge_return and the NAT shard's nat_ingress from the node's XDP
// dispatcher), a VLAN that is not a side is then added to each parent with
// host addresses on both ends. Host traffic on it must work in both
// directions, each from cold neighbor caches, in each host mode: the hooks
// leave its frames, multicast neighbor solicitations included, to the kernel.
func TestVLANTransport_UnrelatedVLANHostTraffic(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{pubTagged: true, pubBond: true, fabTagged: true, fabBond: true,
				dispatch: true}, mode)
			l.vtAttachUsidSides()
			l.vtAttachNAT()

			type end struct {
				n            ns.NetNS
				parent, vlan string
				ip           netip.Addr
			}
			pairs := []struct {
				name      string
				node, far end
			}{
				{"public-parent",
					end{l.gw, vtPub, fmt.Sprintf("%s.%d", vtPub, vtUnrelatedVID), vtUnrelatedGW},
					end{l.rtr, vtRtr, fmt.Sprintf("%s.%d", vtRtr, vtUnrelatedVID), vtUnrelatedRtr}},
				{"fabric-parent",
					end{l.gw, "fab", fmt.Sprintf("fab.%d", vtUnrelatedVID), vtFabUnrelatedGW},
					end{l.nh, "nh", fmt.Sprintf("nh.%d", vtUnrelatedVID), vtFabUnrelatedNH}},
			}
			for _, p := range pairs {
				for _, e := range []end{p.node, p.far} {
					in(t, e.n, func() error {
						if _, err := vtAddVLAN(e.parent, vtUnrelatedVID); err != nil {
							return err
						}
						return vtAddr(e.vlan, e.ip)
					})
				}
			}
			in(t, l.gw, func() error { t.Logf("node links: %s", vtLinkNames()); return nil })

			const port, count = 7, 10
			flush := func(ends ...end) {
				for _, e := range ends {
					in(t, e.n, func() error { return vtFlushNeigh(e.vlan) })
				}
			}
			for _, p := range pairs {
				vtUDPEcho(t, p.node.n, p.node.ip, port)
				vtUDPEcho(t, p.far.n, p.far.ip, port)

				flush(p.node, p.far)
				if got := vtUDPRoundTrips(t, p.far.n, p.far.ip, p.node.ip, port, count, time.Second); got != count {
					t.Errorf("%s: peer to node on VLAN %d: %d of %d echoes", p.name, vtUnrelatedVID, got, count)
				}
				flush(p.node, p.far)
				if got := vtUDPRoundTrips(t, p.node.n, p.node.ip, p.far.ip, port, count, time.Second); got != count {
					t.Errorf("%s: node to peer on VLAN %d: %d of %d echoes", p.name, vtUnrelatedVID, got, count)
				}
			}
		})
	}
}
