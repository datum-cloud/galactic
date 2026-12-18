// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/edge/hostattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/forwardgatemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tpmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/trafficpolicy"
	"go.datum.net/galactic/internal/worker/module"
)

// The edge link of a connector claim, as galactic-edge creates it: a veth
// from the VPC's VRF to a provider pod, stamped with the attachment's ID.
var edgeLinkAddr = netip.MustParseAddr("2001:db8:4135:e::10")

const (
	edgeHostEnd = "Eedge0"
	edgeProvEnd = "pe0"
	edgeUID     = "00000000-0000-4000-8000-0000000000ee"
)

// edgeRig adds an edge link to v's VRF and a provider namespace on its far
// side, and writes the link's gate row, as galactic-edge does before it
// claims the link. It returns the provider namespace and the host end's
// ifindex.
func (r *rig) edgeRig(v *vpcRig) (ns.NetNS, uint32) {
	r.t.Helper()
	prov, err := ns.TempNetNS()
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = prov.Close() })
	var idx uint32
	r.in(r.node, func() error {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: edgeHostEnd}, PeerName: edgeProvEnd}
		if err := netlink.LinkAdd(veth); err != nil {
			return err
		}
		l, err := netlink.LinkByName(edgeHostEnd)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(l, hostattach.Alias(hostattach.LinkID(v.vpc, edgeUID))); err != nil {
			return err
		}
		vrf, err := netlink.LinkByName(intf.GenerateInterfaceNameVRF(v.vpc))
		if err != nil {
			return err
		}
		if err := netlink.LinkSetMaster(l, vrf); err != nil {
			return err
		}
		peer, err := netlink.LinkByName(edgeProvEnd)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(peer, int(prov.Fd())); err != nil {
			return err
		}
		idx = uint32(l.Attrs().Index)
		gates, err := forwardgatemap.OpenPinned(r.pin + "/usid")
		if err != nil {
			return err
		}
		defer func() { _ = gates.Close() }()
		return gates.SetLink(idx, edgeLinkAddr)
	})
	return prov, idx
}

func edgeClaimOf(v *vpcRig, gen uint64) module.Claim {
	return module.Claim{Key: module.ClaimKey{Node: testNode, VPC: v.vpc, AttachmentUID: edgeUID},
		Owner: "galactic-system/galactic-edge", Generation: gen, Handoff: workerv1alpha1.Handoff_HANDOFF_ROUTED_LINK,
		Destinations: []module.Destination{{ID: "attachment/" + edgeUID, Mode: workerv1alpha1.Mode_MODE_LOCAL,
			VPC: v.vpc, Node: testNode, Addresses: []netip.Addr{edgeLinkAddr}, HostInterface: edgeHostEnd}},
		EdgeLink: &module.EdgeLink{Name: edgeHostEnd, Address: edgeLinkAddr}}
}

// allowAll binds an allow-everything policy to ifindex under its token, as
// galactic-router binds the attachment's snapshots.
func (r *rig) allowAll(ifindex uint32) {
	r.t.Helper()
	var row prog.UsidTpIfaceValue
	if err := r.tp.Interfaces.Lookup(ifindex, &row); err != nil {
		r.t.Fatalf("the edge link has no policy row: %v", err)
	}
	allow := []trafficpolicy.Entry{{Flags: trafficpolicy.FlagAllow, Rule: 0}}
	for _, dir := range []uint32{tpmap.DirIngress, tpmap.DirEgress} {
		if err := r.tp.Publish(ifindex, dir, row.PolicyToken, ifindex*4, allow); err != nil {
			r.t.Fatal(err)
		}
	}
}

// TestEdgeLinkRevocationRoot registers a connector claim's edge link,
// delivers a provider's packet through it to the tenant guest, and stops
// delivery to the guest once the claim is withdrawn, as Worker withdraws it
// when its EdgeAttachment loses Admitted, while the link stays up and the
// provider keeps sending.
func TestEdgeLinkRevocationRoot(t *testing.T) {
	r := newRig(t, "edge", xdpmode.Native)
	v := r.vpcs[0]
	prov, idx := r.edgeRig(v)
	claims := []module.Claim{edgeClaimOf(v, 1)}
	// CNI's pass-through entry for the guest, which a workload's attach
	// writes, so the guest's traffic reaches the kernel's VRF route.
	if err := r.routes.RegisterPassThrough(v.table, ipnet(netip.PrefixFrom(guestAddr, 128))); err != nil {
		t.Fatal(err)
	}

	st := r.reconcile(v.vpc, claims)
	wantState(t, st, claims[0], true, false, false, workerv1alpha1.ReasonHandoffInterfaceMissing)
	if !r.planEmpty(v.vpc, claims) {
		t.Fatal("a registered edge link plans another change")
	}
	r.allowAll(idx)

	// galactic-edge brings the link up once the claim is Programmed, and
	// the provider routes the tenant's address over it.
	var hostMAC net.HardwareAddr
	r.in(r.node, func() error {
		if err := up(edgeHostEnd); err != nil {
			return err
		}
		l, err := netlink.LinkByName(edgeHostEnd)
		if err == nil {
			hostMAC = l.Attrs().HardwareAddr
		}
		return err
	})
	var conn *net.UDPConn
	if err := prov.Do(func(ns.NetNS) error {
		if err := up("lo"); err != nil {
			return err
		}
		if err := addrOn(edgeProvEnd, netip.PrefixFrom(edgeLinkAddr, 128)); err != nil {
			return err
		}
		if err := up(edgeProvEnd); err != nil {
			return err
		}
		l, err := netlink.LinkByName(edgeProvEnd)
		if err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index,
			Dst: ipnet(netip.PrefixFrom(guestAddr, 128))}); err != nil {
			return err
		}
		if err := netlink.NeighAdd(&netlink.Neigh{LinkIndex: l.Attrs().Index, Family: netlink.FAMILY_V6,
			IP: net.IP(guestAddr.AsSlice()), HardwareAddr: hostMAC, State: netlink.NUD_PERMANENT}); err != nil {
			return err
		}
		conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IP(edgeLinkAddr.AsSlice()), Port: 4443})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	st = r.reconcile(v.vpc, claims)
	wantReady(t, st, claims)

	to := &net.UDPAddr{IP: net.IP(guestAddr.AsSlice()), Port: 8080}
	send := func(payload string) {
		t.Helper()
		if _, err := conn.WriteToUDP([]byte(payload), to); err != nil {
			t.Fatal(err)
		}
	}
	send("before-revocation")
	if f := v.guest.expect(t, "before-revocation"); f.src != edgeLinkAddr {
		t.Fatalf("the guest received the provider's packet from %s", f.src)
	}

	// Worker withdraws the revoked claim: its scope's desired state no
	// longer holds it. The link stays up and the provider keeps sending.
	st = r.reconcile(v.vpc, nil)
	if _, left := st[claims[0].Key]; left {
		t.Fatalf("the withdrawn claim is still reported: %+v", st[claims[0].Key])
	}
	r.in(r.node, func() error {
		has, err := pinnedEdgeHost{pinDir: r.pin + "/usid"}.HasRows(idx)
		if err == nil && has {
			t.Error("the withdrawn edge link still has its ifindex_vrf_table row")
		}
		return err
	})
	send("after-revocation")
	v.guest.absent(t, "after-revocation")
}

// TestEdgeLinkSurvivesReleaseRoot keeps an edge link registered, and its
// pass-through entry, when a handback releases the scope's Local state:
// galactic-edge takes the link back and registers it again with the same
// rows, so its traffic never stops during a rollback.
func TestEdgeLinkSurvivesReleaseRoot(t *testing.T) {
	r := newRig(t, "edge-release", xdpmode.Native)
	v := r.vpcs[0]
	_, idx := r.edgeRig(v)
	claims := []module.Claim{edgeClaimOf(v, 1)}
	st := r.reconcile(v.vpc, claims)
	if got := st[claims[0].Key]["attachment/"+edgeUID]; !got.Programmed {
		t.Fatalf("edge link not programmed: %+v", got)
	}
	h := pinnedEdgeHost{pinDir: r.pin + "/usid"}
	r.in(r.node, func() error {
		if err := r.mod.Release(context.Background(), module.Scope{VPC: v.vpc}); err != nil {
			return err
		}
		reg, err := h.Registered(v.table, idx, edgeHostEnd, edgeLinkAddr)
		if err != nil {
			return err
		}
		if !reg {
			t.Error("the release unregistered galactic-edge's link")
		}
		pass, err := h.PassThrough(v.table)
		if err != nil {
			return err
		}
		if !pass[netip.PrefixFrom(edgeLinkAddr, 128)] {
			t.Errorf("the release removed the link's pass-through entry: %v", pass)
		}
		return nil
	})
}

// edgeLocalState is what the Local pass programmed on an edge link for the
// VPC's Local shard.
type edgeLocalState struct {
	link     localprog.LocalLtLinkValue
	hasLink  bool
	filter   string
	prefixes []netip.Prefix
}

// edgeLocal reads the edge link ifindex's lt_link row and Local filter, and
// the lt_guest_prefix rows of table that name it.
func (r *rig) edgeLocal(table, ifindex uint32) edgeLocalState {
	r.t.Helper()
	var st edgeLocalState
	objs := r.kernel.objs
	st.hasLink = objs.Maps.Link.Lookup(ifindex, &st.link) == nil
	r.in(r.node, func() error {
		name, _, ok, err := attach.LocalFilter(int(ifindex))
		if ok {
			st.filter = name
		}
		return err
	})
	var (
		k localprog.LocalLtGuestPrefixKey
		v localprog.LocalLtGuestPrefixValue
	)
	it := objs.Maps.GuestPrefix.Iterate()
	for it.Next(&k, &v) {
		if k.TableId != table || v.LinkIfindex != ifindex {
			continue
		}
		if v.Nh != edgeLinkAddr.As16() {
			r.t.Errorf("guest prefix row of ifindex %d resolves %s", ifindex, netip.AddrFrom16(v.Nh))
		}
		st.prefixes = append(st.prefixes, netip.PrefixFrom(netip.AddrFrom16(k.Addr), int(k.Prefixlen)-guestPrefixFixedBits))
	}
	if err := it.Err(); err != nil {
		r.t.Fatal(err)
	}
	slices.SortFunc(st.prefixes, comparePrefix)
	return st
}

// TestEdgeLinkTakesLocalShardRoot gives a connector's edge link what a tenant
// interface has while its VPC has a Local NAT shard on the node: an lt_link
// row naming the shard's pair, local_link_rx, which hands the flows
// usid_egress places on the shard into the pair, and a guest prefix row for
// its address and the /96 it carries, which return replies to any address
// the connector uses. Withdrawing the pair, the claim or the link leaves none
// of it behind.
func TestEdgeLinkTakesLocalShardRoot(t *testing.T) {
	r := newRig(t, "edge-shard", xdpmode.Native)
	v := r.vpcs[0]
	_, idx := r.edgeRig(v)
	connector := netip.MustParsePrefix("2001:db8:4135:c0::1:0:0/96")
	edge := edgeClaimOf(v, 1)
	edge.EdgeLink.Prefixes = []netip.Prefix{connector}
	pair, edgeOnly, both := []module.Claim{shardClaim(v)}, []module.Claim{edge}, []module.Claim{shardClaim(v), edge}
	wantPrefixes := []netip.Prefix{netip.PrefixFrom(edgeLinkAddr, 128), connector}
	slices.SortFunc(wantPrefixes, comparePrefix)

	present := func(when string) {
		t.Helper()
		var tenant, nat netlink.Link
		r.in(r.node, func() error {
			var err error
			if tenant, err = netlink.LinkByName(linkName(v.vpc, v.natUID, intf.LocalRolePairTenant)); err != nil {
				return err
			}
			nat, err = netlink.LinkByName(linkName(v.vpc, v.natUID, intf.LocalRolePairNAT))
			return err
		})
		st := r.edgeLocal(v.table, idx)
		pairIdx := uint32(tenant.Attrs().Index) //nolint:gosec // a kernel ifindex
		if !st.hasLink || st.link.TableId != v.table || st.link.PairIfindex != pairIdx ||
			!slices.Equal(st.link.PairSmac[:], tenant.Attrs().HardwareAddr) ||
			!slices.Equal(st.link.PairDmac[:], nat.Attrs().HardwareAddr) {
			t.Fatalf("%s: lt_link row of the edge link = %+v (%t), want table %d toward pair %d",
				when, st.link, st.hasLink, v.table, tenant.Attrs().Index)
		}
		if st.filter != filterLinkRx {
			t.Fatalf("%s: the edge link's Local filter is %q, want %q", when, st.filter, filterLinkRx)
		}
		if !slices.Equal(st.prefixes, wantPrefixes) {
			t.Fatalf("%s: guest prefix rows of the edge link = %v, want %v", when, st.prefixes, wantPrefixes)
		}
	}
	absent := func(when string) {
		t.Helper()
		if st := r.edgeLocal(v.table, idx); st.hasLink || st.filter != "" || len(st.prefixes) > 0 {
			t.Fatalf("%s: the edge link keeps Local state %+v", when, st)
		}
	}

	r.reconcile(v.vpc, edgeOnly)
	absent("with no Local shard")
	r.reconcile(v.vpc, both)
	present("with the Local shard")
	if !r.planEmpty(v.vpc, both) {
		t.Fatal("a programmed edge link plans another change")
	}

	r.reconcile(v.vpc, edgeOnly)
	absent("after the pair is withdrawn")
	r.reconcile(v.vpc, both)
	present("with the pair back")
	r.reconcile(v.vpc, pair)
	absent("after the connector's claim is withdrawn")
	r.reconcile(v.vpc, both)
	present("with the claim back")

	r.in(r.node, func() error {
		l, err := netlink.LinkByName(edgeHostEnd)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
	r.reconcile(v.vpc, both)
	absent("after the edge link is deleted")
}
