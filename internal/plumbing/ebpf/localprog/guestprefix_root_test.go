// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package localprog

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
)

const (
	gpPairTenant = "gpairt0"
	gpPairNAT    = "gpairn0"
	gpEdgeHost   = "gedgeh0"
	gpEdgeProv   = "gedgep0"
	gpTable      = 88

	gpAcceptDAD        = "net/ipv6/conf/all/accept_dad"
	gpAcceptDADDefault = "net/ipv6/conf/default/accept_dad"
	gpClsact           = "clsact"
)

var (
	// gpLinkAddr is the edge link's own address, the gateway of its prefix.
	gpLinkAddr = netip.MustParseAddr("2001:db8:88:e::10")
	// gpPrefix is a /96 the connector behind the link uses.
	gpPrefix = netip.MustParsePrefix("2001:db8:c0::1:0:0/96")
	gpRemote = netip.MustParseAddr("2001:db8:ffff::1")
)

// guestPrefixRig is a VPC's service-internal veth pair whose tenant end runs
// local_pair_rx, and a connector's edge link: a veth whose far end stands in
// for the provider.
type guestPrefixRig struct {
	t       *testing.T
	n       ns.NetNS
	local   *Objects
	pairT   netlink.Link
	pairNAT netlink.Link
	edge    netlink.Link
	prov    netlink.Link
	rx, tx  int // AF_PACKET sockets on the provider end and the NAT end
}

func newGuestPrefixRig(t *testing.T) *guestPrefixRig {
	t.Helper()
	requireRoot(t)
	base := fmt.Sprintf("/sys/fs/bpf/galactic-guestprefix-test-%d", os.Getpid())
	_ = os.RemoveAll(base)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	usid, err := attach.Load(filepath.Join(base, "usid"))
	if err != nil {
		t.Fatalf("load the uSID datapath: %v", err)
	}
	t.Cleanup(func() { _ = usid.Close() })
	local, err := Load(filepath.Join(base, "usid"), filepath.Join(base, "local"))
	if err != nil {
		t.Fatalf("load the Local programs: %v", err)
	}
	t.Cleanup(func() { _ = local.Close() })

	g := &guestPrefixRig{t: t, local: local}
	if g.n, err = ns.TempNetNS(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.n.Close() })
	g.in(func() error {
		for _, k := range []string{gpAcceptDAD, gpAcceptDADDefault} {
			if err := os.WriteFile(filepath.Join("/proc/sys", k), []byte("0"), 0o644); err != nil {
				return err
			}
		}
		for _, v := range []*netlink.Veth{
			{LinkAttrs: netlink.LinkAttrs{Name: gpPairTenant}, PeerName: gpPairNAT},
			{LinkAttrs: netlink.LinkAttrs{Name: gpEdgeHost}, PeerName: gpEdgeProv},
		} {
			if err := netlink.LinkAdd(v); err != nil {
				return err
			}
		}
		links := map[string]*netlink.Link{gpPairTenant: &g.pairT, gpPairNAT: &g.pairNAT,
			gpEdgeHost: &g.edge, gpEdgeProv: &g.prov}
		for name, dst := range links {
			l, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}
			if err := netlink.LinkSetUp(l); err != nil {
				return err
			}
			*dst = l
		}
		if err := netlink.QdiscAdd(&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: g.pairT.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT,
		}, QdiscType: gpClsact}); err != nil {
			return err
		}
		if err := netlink.FilterAdd(&netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{LinkIndex: g.pairT.Attrs().Index, Parent: netlink.HANDLE_MIN_INGRESS,
				Priority: 1, Protocol: unix.ETH_P_ALL},
			Fd: local.Programs.PairRx.FD(), Name: "pair-rx", DirectAction: true,
		}); err != nil {
			return err
		}
		// galactic-edge's neighbor for the provider's end of the link.
		if err := netlink.NeighAdd(&netlink.Neigh{LinkIndex: g.edge.Attrs().Index, Family: netlink.FAMILY_V6,
			IP: net.IP(gpLinkAddr.AsSlice()), HardwareAddr: g.prov.Attrs().HardwareAddr,
			State: netlink.NUD_PERMANENT}); err != nil {
			return err
		}
		var err error
		if g.rx, err = packetSocket(g.prov.Attrs().Index); err != nil {
			return err
		}
		g.tx, err = packetSocket(g.pairNAT.Attrs().Index)
		return err
	})
	t.Cleanup(func() { _ = unix.Close(g.rx); _ = unix.Close(g.tx) })

	pairIdx := uint32(g.pairT.Attrs().Index) //nolint:gosec // a kernel ifindex
	if err := local.Maps.Pair.Put(pairIdx, LocalLtPairValue{TableId: gpTable}); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *guestPrefixRig) in(fn func() error) {
	g.t.Helper()
	if err := g.n.Do(func(ns.NetNS) error { return fn() }); err != nil {
		g.t.Fatal(err)
	}
}

// putPrefix routes pfx in table through the edge link toward gpLinkAddr.
func (g *guestPrefixRig) putPrefix(table uint32, pfx netip.Prefix) {
	g.t.Helper()
	k := LocalLtGuestPrefixKey{Prefixlen: 32 + uint32(pfx.Bits()), TableId: table, //nolint:gosec // 0-128
		Addr: pfx.Masked().Addr().As16()}
	edge := uint32(g.edge.Attrs().Index) //nolint:gosec // a kernel ifindex
	v := LocalLtGuestPrefixValue{LinkIfindex: edge, Nh: gpLinkAddr.As16()}
	if err := g.local.Maps.GuestPrefix.Put(k, v); err != nil {
		g.t.Fatal(err)
	}
}

// sendReturn writes a UDP reply from the internet to dst into the pair, as
// the NAT shard returns it after translation.
func (g *guestPrefixRig) sendReturn(dst netip.Addr, payload string) {
	g.t.Helper()
	udpLen := 8 + len(payload)
	frame := make([]byte, 0, 14+40+udpLen)
	frame = append(frame, g.pairT.Attrs().HardwareAddr...)
	frame = append(frame, g.pairNAT.Attrs().HardwareAddr...)
	frame = append(frame, 0x86, 0xDD, 0x60, 0, 0, 0)
	frame = binary.BigEndian.AppendUint16(frame, uint16(udpLen)) //nolint:gosec // small
	frame = append(frame, 17, 64)
	s, d := gpRemote.As16(), dst.As16()
	frame = append(frame, s[:]...)
	frame = append(frame, d[:]...)
	frame = binary.BigEndian.AppendUint16(frame, 53)
	frame = binary.BigEndian.AppendUint16(frame, 40000)
	frame = binary.BigEndian.AppendUint16(frame, uint16(udpLen)) //nolint:gosec // small
	frame = append(frame, 0, 0)
	frame = append(frame, payload...)
	if err := unix.Sendto(g.tx, frame, 0, &unix.SockaddrLinklayer{Ifindex: g.pairNAT.Attrs().Index,
		Halen: 6, Addr: [8]byte(append(append([]byte{}, g.pairT.Attrs().HardwareAddr...), 0, 0))}); err != nil {
		g.t.Fatal(err)
	}
}

// arrived reports whether a frame carrying payload reached the provider end
// within wait, and returns it.
func (g *guestPrefixRig) arrived(payload string, wait time.Duration) ([]byte, bool) {
	buf := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, _, err := unix.Recvfrom(g.rx, buf, 0)
		if err != nil {
			continue
		}
		if bytes.Contains(buf[:n], []byte(payload)) {
			return append([]byte(nil), buf[:n]...), true
		}
	}
	return nil, false
}

// TestPairRxRoot_EdgePrefixReturnsThroughTheLink returns NAT replies through
// a connector's edge link for any address of the prefix the link carries,
// not only an address a claim names: the reply leaves the link toward the
// link's own address, galactic-edge's gateway for the prefix. A destination
// outside the prefix, or the same prefix in another VPC's table, is refused.
func TestPairRxRoot_EdgePrefixReturnsThroughTheLink(t *testing.T) {
	g := newGuestPrefixRig(t)
	g.putPrefix(gpTable, gpPrefix)
	g.putPrefix(gpTable, netip.PrefixFrom(gpLinkAddr, 128))
	// Another VPC's row for a prefix the pair's VPC does not use.
	other := netip.MustParsePrefix("2001:db8:c1::/96")
	g.putPrefix(gpTable+1, other)

	// Neither address is the one the connector was assigned.
	for _, dst := range []netip.Addr{netip.MustParseAddr("2001:db8:c0::1:1:1"),
		netip.MustParseAddr("2001:db8:c0::1:2:2")} {
		payload := "reply-to-" + dst.String()
		g.sendReturn(dst, payload)
		frame, ok := g.arrived(payload, time.Second)
		if !ok {
			t.Fatalf("the reply to %s never left the edge link; Local stats %v", dst,
				mustStats(t, g.local.Maps.Stats))
		}
		if !bytes.Equal(frame[0:6], g.prov.Attrs().HardwareAddr) ||
			!bytes.Equal(frame[6:12], g.edge.Attrs().HardwareAddr) {
			t.Errorf("reply to %s addressed %x from %x, want the provider end from the edge link",
				dst, frame[0:6], frame[6:12])
		}
		if !bytes.Equal(frame[14+24:14+40], dst.AsSlice()) {
			t.Errorf("reply to %s carries destination %x", dst, frame[14+24:14+40])
		}
	}
	if got := mustStats(t, g.local.Maps.Stats)["pair_deliver"]; got != 2 {
		t.Errorf("lt_stats[pair_deliver] = %d, want 2", got)
	}

	for _, dst := range []netip.Addr{netip.MustParseAddr("2001:db8:c0::2:0:1"),
		netip.MustParseAddr("2001:db8:c1::1")} {
		before := mustStats(t, g.local.Maps.Stats)["pair_unclaimed"]
		payload := "refused-" + dst.String()
		g.sendReturn(dst, payload)
		if _, ok := g.arrived(payload, 300*time.Millisecond); ok {
			t.Fatalf("a reply to %s, outside the VPC's edge prefixes, left the edge link", dst)
		}
		if mustStats(t, g.local.Maps.Stats)["pair_unclaimed"] == before {
			t.Errorf("the reply to %s was not counted unclaimed", dst)
		}
	}
}
