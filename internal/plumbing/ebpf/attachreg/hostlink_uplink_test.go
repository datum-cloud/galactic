// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachreg

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
)

// TestRegisterHostLinkRecordsPublicUplink registers a host link on a node
// where nothing else has written public_uplink_table, as on an edge node with
// no CNI attachment. A link registers even while the uplink cannot be
// resolved, leaving the row unset, and once it can be, registration writes it.
func TestRegisterHostLinkRecordsPublicUplink(t *testing.T) {
	requireRoot(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(); _ = netns.Set(orig) }()

	pinDir := fmt.Sprintf("/sys/fs/bpf/galactic-attachreg-hostlink-uplink-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	objs, err := attach.Load(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "edge-h"}, PeerName: "edge-hp"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName("edge-h")
	if err != nil {
		t.Fatal(err)
	}
	ifindex := uint32(link.Attrs().Index)

	const table, block = 4011, 0xfc0000010000
	registry, closer, err := usidmap.OpenPinnedRegistry(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	if err := registry.VRF.Register(block, 0x11, table, usidmap.EgressKindVeth); err != nil {
		t.Fatal(err)
	}
	uplink, uplinkCloser, err := egressroutemap.OpenPinnedPublicUplink(pinDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uplinkCloser.Close() }()

	origResolve := resolvePublicUplink
	t.Cleanup(func() { resolvePublicUplink = origResolve })
	addr := netip.MustParseAddr("fd00:10::7")

	resolvePublicUplink = func() ([]egressroutemap.UplinkRow, error) {
		return nil, errors.New("no IPv6 neighbor on the uplink yet")
	}
	if err := RegisterHostLink(pinDir, table, ifindex, "edge-h", addr); err != nil {
		t.Fatalf("register with an unresolvable uplink = %v, want success", err)
	}
	if _, anyLive, err := uplink.Rows(); err != nil || anyLive {
		t.Fatalf("public uplink rows after an unresolvable uplink = %v, %v, want unset", anyLive, err)
	}

	wantDmac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	wantSmac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}
	resolvePublicUplink = func() ([]egressroutemap.UplinkRow, error) {
		return []egressroutemap.UplinkRow{{LinkIndex: int(ifindex), DMAC: wantDmac, SMAC: wantSmac}}, nil
	}
	if err := RegisterHostLink(pinDir, table, ifindex, "edge-h", addr); err != nil {
		t.Fatal(err)
	}
	rows, anyLive, err := uplink.Rows()
	if err != nil || !anyLive {
		t.Fatalf("public uplink rows after registration = %v, %v, want set", anyLive, err)
	}
	gotIndex, gotDmac, gotSmac := rows[0].LinkIndex, rows[0].DMAC, rows[0].SMAC
	if gotIndex != int(ifindex) || !bytes.Equal(gotDmac, wantDmac) || !bytes.Equal(gotSmac, wantSmac) {
		t.Errorf("public uplink row = %d %s %s, want %d %s %s",
			gotIndex, gotDmac, gotSmac, ifindex, wantDmac, wantSmac)
	}
}
