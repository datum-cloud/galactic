// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

// testCaseIPv6Zero names the shared "IPv6 zero" test-table-case fixture
// used across RouteEgressAdd/PlainRouteReplace/EgressDefaultRouteAdd's own
// unspecified-gateway/SID rejection tests (goconst).
const testCaseIPv6Zero = "IPv6 zero"

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_NET_ADMIN) to create a test network namespace and install routes; re-run via sudo")
	}
}

// setUpTestPinDir loads the real usid.c program (attach.Load, the same
// production loader every other integration test in this codebase that
// needs a real pinned map uses -- e.g. usidmap's own
// TestOpenPinnedRegistry_RoundTrip) into a fresh, throwaway bpffs
// directory, points this package's own pinDir seam at it for the
// duration of the calling test, and registers cleanup for both. Returns
// the directory so the calling test can also open its own independent
// second handle (egressroutemap.OpenPinnedEgressRouteTable) to verify
// what RouteEgressAdd/EgressDefaultRouteAdd actually installed.
func setUpTestPinDir(t *testing.T) string {
	t.Helper()

	testPinDir := fmt.Sprintf("/sys/fs/bpf/galactic-srv6-egress-test-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(testPinDir) })

	objs, err := attach.Load(testPinDir)
	if err != nil {
		t.Fatalf("attach.Load: %v", err)
	}
	t.Cleanup(func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close loader-side objects: %v", err)
		}
	})

	prevPinDir := pinDir
	pinDir = testPinDir
	t.Cleanup(func() { pinDir = prevPinDir })

	return testPinDir
}

// setUpResolvableSID creates a fresh test netns with a dummy interface
// (ifaceName/ifaceAddr) that has an on-link route to sid and a static,
// already-resolved neighbor entry for it -- everything
// egressroutemap.EgressRouteTable.Register's own resolveLinkAndL2 needs
// to succeed (a route via netlink.RouteGet, then a matching neighbor
// cache entry with a real hardware address), the same two-part
// requirement srv6.RouteEgressAdd's own pre-TC-BPF resolveNextHop had
// for exactly the same reason (see that function's own doc comment).
// Returns the netns so callers can run RouteEgressAdd/EgressDefaultRouteAdd
// inside it via nsObj.Do.
func setUpResolvableSID(t *testing.T, ifaceName, ifaceAddr, sid string) ns.NetNS {
	t.Helper()

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	t.Cleanup(func() { _ = nsObj.Close() })

	// The dummy is this namespace's SRv6 uplink. Egress route resolution
	// rejects a route leaving through any other link, and auto-detection
	// cannot name one here: a fresh namespace carries no default or
	// BGP-learned IPv6 route to infer it from. So state it explicitly, the
	// same override a multi-homed node uses.
	//
	// The resolved set is cached, and it is keyed on nothing that
	// distinguishes one namespace from another, so it is dropped on the way
	// in as well as out: each test resolves its own dummy's ifindex inside
	// its own namespace rather than inheriting the previous test's.
	t.Setenv(config.EnvCNIEBPFInterfaces, ifaceName)
	attach.InvalidateUplinkIndexes()
	t.Cleanup(attach.InvalidateUplinkIndexes)

	err = nsObj.Do(func(_ ns.NetNS) error {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: ifaceName}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return fmt.Errorf("add dummy link: %w", err)
		}
		if err := netlink.LinkSetUp(dummy); err != nil {
			return fmt.Errorf("set link up: %w", err)
		}
		addr, err := netlink.ParseAddr(ifaceAddr)
		if err != nil {
			return fmt.Errorf("parse addr: %w", err)
		}
		if err := netlink.AddrAdd(dummy, addr); err != nil {
			return fmt.Errorf("add addr: %w", err)
		}
		_, sidDst, err := net.ParseCIDR(sid + "/128")
		if err != nil {
			return fmt.Errorf("parse sid %q: %w", sid, err)
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: dummy.Attrs().Index, Dst: sidDst}); err != nil {
			return fmt.Errorf("add on-link route for sid %q: %w", sid, err)
		}
		neigh := &netlink.Neigh{
			LinkIndex:    dummy.Attrs().Index,
			Family:       netlink.FAMILY_V6,
			State:        netlink.NUD_PERMANENT,
			IP:           net.ParseIP(sid),
			HardwareAddr: net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA},
		}
		if err := netlink.NeighAdd(neigh); err != nil {
			return fmt.Errorf("add static neighbor entry for sid %q: %w", sid, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("setUpResolvableSID: %v", err)
	}
	return nsObj
}

// TestRouteEgressAddRejectsUnspecifiedGateway verifies that RouteEgressAdd
// refuses to install an egress_route_table entry when it isn't handed a
// real SRv6 SID. This is the defense-in-depth backstop for the bug where a
// missing/zero SID upstream (e.g. an EVPN path with no Prefix-SID
// attribute) got fed straight through and silently installed a route
// encapsulating to "::ffff:0.0.0.0" — a route to nowhere — instead of
// failing loudly. The check runs before this function ever opens a pinned
// map, so this test needs no privileges and no real bpffs mount.
func TestRouteEgressAddRejectsUnspecifiedGateway(t *testing.T) {
	_, prefix, err := net.ParseCIDR("172.20.20.2/32")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	tests := []struct {
		name    string
		gateway net.IP
	}{
		{name: "nil gateway", gateway: nil},
		{name: "IPv4 zero", gateway: net.IPv4zero},
		{name: "IPv4-mapped IPv6 zero (::ffff:0.0.0.0)", gateway: net.ParseIP("0.0.0.0").To16()},
		{name: testCaseIPv6Zero, gateway: net.IPv6unspecified},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := RouteEgressAdd(prefix, tt.gateway, 1); err == nil {
				t.Errorf("RouteEgressAdd(%v) = nil error, want an error rejecting the unusable gateway", tt.gateway)
			}
		})
	}
}

// TestRouteEgressAdd_InstallsForBothPrefixFamilies covers the TC-BPF
// replacement's own analog of what used to be a netlink Via-vs-Gw
// distinction: an IPv4 VPC prefix and an IPv6 VPC prefix must both
// install correctly into egress_route_table, landing in the right LPM
// slot (egress_route_key's own family field, not a route attribute
// choice) so usid_egress's dual-stack match (usid.c) finds each one for
// its own inner packet's address family and not the other's.
//
// Loads the real usid.c program (attach.Load, the real production
// loader) into a throwaway pin directory -- the same integration pattern
// usidmap's own TestOpenPinnedRegistry_RoundTrip already establishes --
// points this package's own pinDir seam at it, calls RouteEgressAdd, and
// reads the installed entry back through a second, independent handle
// (egressroutemap.OpenPinnedEgressRouteTable) to prove cross-process
// visibility, the whole point of pinning.
func TestRouteEgressAdd_InstallsForBothPrefixFamilies(t *testing.T) {
	requireRoot(t)
	testPinDir := setUpTestPinDir(t)

	const (
		ifaceName = "srv6egtest0"
		ifaceAddr = "2001:db8:1::1/64"
		sid       = "2001:db8:9::9"
		table     = 100
	)

	nsObj := setUpResolvableSID(t, ifaceName, ifaceAddr, sid)

	// Family/address-byte-layout correctness within the key itself is
	// covered by egressroutemap's own
	// TestEgressRouteTable_IPv4PrefixStoresAddressLeftJustified and
	// TestEgressRouteTable_SameTableIDDifferentFamilyDoNotCollide; this
	// test's own job is proving RouteEgressAdd actually reaches a real,
	// cross-process-visible pinned map entry at all, for both families.
	tests := []struct {
		name   string
		prefix string
	}{
		{name: "IPv4 VPC prefix", prefix: "172.20.20.2/32"},
		{name: "IPv6 VPC prefix", prefix: "fd20:10:ff02::/96"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, prefix, err := net.ParseCIDR(tt.prefix)
			if err != nil {
				t.Fatalf("ParseCIDR(%q): %v", tt.prefix, err)
			}

			err = nsObj.Do(func(_ ns.NetNS) error {
				return RouteEgressAdd(prefix, net.ParseIP(sid), table)
			})
			if err != nil {
				t.Fatalf("RouteEgressAdd(%s) = %v, want success", tt.prefix, err)
			}

			entryTable, closer, err := egressroutemap.OpenPinnedEgressRouteTable(testPinDir)
			if err != nil {
				t.Fatalf("open pinned egress_route_table: %v", err)
			}
			defer func() { _ = closer.Close() }()

			gotSID, ok, err := entryTable.Lookup(table, prefix)
			if err != nil {
				t.Fatalf("lookup installed entry: %v", err)
			}
			if !ok {
				t.Fatalf("installed entry not found for %s", tt.prefix)
			}
			if !gotSID.Equal(net.ParseIP(sid)) {
				t.Errorf("installed sid = %s, want %s", gotSID, sid)
			}
		})
	}
}

// TestRouteEgressDel_RemovesInstalledEntry covers RouteEgressAdd's
// counterpart: an installed entry must actually disappear from
// egress_route_table, not merely stop being returned by some
// higher-level cache.
func TestRouteEgressDel_RemovesInstalledEntry(t *testing.T) {
	requireRoot(t)
	testPinDir := setUpTestPinDir(t)

	const (
		ifaceName = "srv6egtest1"
		ifaceAddr = "2001:db8:2::1/64"
		sid       = "2001:db8:9::9"
		table     = 101
	)
	_, prefix, err := net.ParseCIDR("fd20:10:ff03::/96")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	nsObj := setUpResolvableSID(t, ifaceName, ifaceAddr, sid)

	err = nsObj.Do(func(_ ns.NetNS) error {
		return RouteEgressAdd(prefix, net.ParseIP(sid), table)
	})
	if err != nil {
		t.Fatalf("RouteEgressAdd: %v", err)
	}
	if err := RouteEgressDel(prefix, table); err != nil {
		t.Fatalf("RouteEgressDel: %v", err)
	}

	entryTable, closer, err := egressroutemap.OpenPinnedEgressRouteTable(testPinDir)
	if err != nil {
		t.Fatalf("open pinned egress_route_table: %v", err)
	}
	defer func() { _ = closer.Close() }()

	if _, ok, err := entryTable.Lookup(table, prefix); err != nil {
		t.Fatalf("lookup after delete: %v", err)
	} else if ok {
		t.Error("entry still present after RouteEgressDel")
	}
}

// TestRouteEgressDel_KeepsEdgePassThrough: withdrawing a remote route keeps
// the pass-through entry galactic-edge holds for the same prefix, and a
// remote route more specific than one is still removed.
func TestRouteEgressDel_KeepsEdgePassThrough(t *testing.T) {
	requireRoot(t)
	testPinDir := setUpTestPinDir(t)
	entryTable, closer, err := egressroutemap.OpenPinnedEgressRouteTable(testPinDir)
	if err != nil {
		t.Fatalf("open pinned egress_route_table: %v", err)
	}
	defer func() { _ = closer.Close() }()

	const table = 102
	_, held, _ := net.ParseCIDR("fd00:5::/48")
	_, inside, _ := net.ParseCIDR("fd00:5::9/128")
	if err := entryTable.RegisterPassThroughAs(table, held, egressroutemap.PassThroughEdge); err != nil {
		t.Fatal(err)
	}
	if err := entryTable.RegisterPassThrough(table, inside); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*net.IPNet{held, inside} {
		if err := RouteEgressDel(p, table); err != nil {
			t.Fatalf("RouteEgressDel(%s): %v", p, err)
		}
	}
	entries, err := entryTable.Entries(table)
	if err != nil {
		t.Fatal(err)
	}
	want := egressroutemap.Entry{PassThrough: true, Owner: egressroutemap.PassThroughEdge}
	if len(entries) != 1 || entries[netip.MustParsePrefix(held.String())] != want {
		t.Errorf("entries after RouteEgressDel %v, want only the edge entry for %s", entries, held)
	}
}

// TestEgressDefaultRouteAdd_EmptyShardListIsANoop covers the "no shard
// configured yet" case config.EnvCNIEgressShardSIDs's own doc comment
// describes as normal, not an error -- no root needed since nothing ever
// reaches netlink.
func TestEgressDefaultRouteAdd_EmptyShardListIsANoop(t *testing.T) {
	if err := EgressDefaultRouteAdd(1, nil); err != nil {
		t.Errorf("EgressDefaultRouteAdd(nil) = %v, want nil for an empty shard list", err)
	}
	if err := EgressDefaultRouteAdd(1, []net.IP{}); err != nil {
		t.Errorf("EgressDefaultRouteAdd([]) = %v, want nil for an empty shard list", err)
	}
}

// TestEgressDefaultRouteAddRejectsUnspecifiedShardSID mirrors
// TestRouteEgressAddRejectsUnspecifiedGateway/TestPlainRouteReplaceRejectsUnspecifiedGateway:
// a shard SID that is nil or the unspecified address would otherwise
// install a route to nowhere.
func TestEgressDefaultRouteAddRejectsUnspecifiedShardSID(t *testing.T) {
	tests := []struct {
		name string
		sids []net.IP
	}{
		{name: "nil shard SID", sids: []net.IP{nil}},
		{name: testCaseIPv6Zero, sids: []net.IP{net.IPv6unspecified}},
		{name: "one good, one unspecified", sids: []net.IP{net.ParseIP("2001:db8:ff01::1"), net.IPv6unspecified}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := EgressDefaultRouteAdd(1, tt.sids); err == nil {
				t.Errorf("EgressDefaultRouteAdd(%v) = nil error, want an error rejecting the unusable shard SID", tt.sids)
			}
		})
	}
}

// TestEgressDefaultRouteAdd_InstallsDefaultEntryForFirstShard proves
// EgressDefaultRouteAdd installs egress_route_table's ::/0 entry
// encapsulating toward the first configured shard SID, and that
// EgressDefaultRouteDel removes it cleanly -- the mechanism that finally
// gives a tenant VRF somewhere to send a packet with no more specific
// route, closing the gap nat.c's own shard-receive side was always
// able to answer but nothing ever fed traffic into.
//
// Unlike this function's pre-TC-BPF implementation, no live route to
// each shard SID needs to exist first: usid_egress's own bpf_fib_lookup
// resolves the chosen SID fresh, per packet, so EgressDefaultRouteAdd
// itself no longer needs to (and no longer can, having no netlink
// dependency left at all) verify reachability at install time -- see
// this function's own doc comment for the "skip unresolvable shards"
// behavior this replaces and why it's no longer needed.
func TestEgressDefaultRouteAdd_InstallsDefaultEntryForFirstShard(t *testing.T) {
	requireRoot(t)
	testPinDir := setUpTestPinDir(t)

	const (
		ifaceName = "srv6egtest2"
		ifaceAddr = "2001:db8:4::1/64"
		shardSID1 = "2001:db8:ff01:1:e001::"
		shardSID2 = "2001:db8:ff03:1:e001::"
		table     = 42
	)
	nsObj := setUpResolvableSID(t, ifaceName, ifaceAddr, shardSID1)
	// shardSID2 is deliberately left unresolvable (no route/neighbor for
	// it at all): this test's own job is proving the first *resolvable*
	// shard wins, not that every configured shard must resolve.
	shardSIDs := []net.IP{net.ParseIP(shardSID1), net.ParseIP(shardSID2)}

	err := nsObj.Do(func(_ ns.NetNS) error {
		return EgressDefaultRouteAdd(table, shardSIDs)
	})
	if err != nil {
		t.Fatalf("EgressDefaultRouteAdd(%v) = %v, want success", shardSIDs, err)
	}

	entryTable, closer, err := egressroutemap.OpenPinnedEgressRouteTable(testPinDir)
	if err != nil {
		t.Fatalf("open pinned egress_route_table: %v", err)
	}
	defer func() { _ = closer.Close() }()

	gotSID, ok, err := entryTable.Lookup(table, egressroutemap.DefaultPrefix)
	if err != nil {
		t.Fatalf("lookup default entry: %v", err)
	}
	if !ok {
		t.Fatal("no default entry installed")
	}
	if !gotSID.Equal(net.ParseIP(shardSID1)) {
		t.Errorf("installed default entry sid = %s, want %s (the first configured shard)", gotSID, shardSID1)
	}

	if err := EgressDefaultRouteDel(table); err != nil {
		t.Fatalf("EgressDefaultRouteDel(%d) = %v, want success", table, err)
	}
	if _, ok, err := entryTable.Lookup(table, egressroutemap.DefaultPrefix); err != nil {
		t.Fatalf("lookup after delete: %v", err)
	} else if ok {
		t.Error("default entry still present after EgressDefaultRouteDel")
	}
}

// TestResolvePublicUplink_ReturnsInterfaceIndexAndNeighborMAC covers the
// happy path: given a resolvable fabric-uplink interface with exactly one
// resolved IPv6 neighbor (this codebase's own topology never has more
// than one on a point-to-point uplink -- see ResolvePublicUplink's own
// doc comment), it must return that interface's own index, the
// neighbor's MAC as dmac, and the interface's own MAC as smac.
func TestResolvePublicUplink_ReturnsInterfaceIndexAndNeighborMAC(t *testing.T) {
	requireRoot(t)

	const (
		ifaceName = "srv6puptest0"
		ifaceAddr = "2001:db8:8::2/64"
		neighAddr = "2001:db8:8::1"
	)
	neighMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}

	t.Setenv(config.EnvCNIEBPFInterfaces, ifaceName)

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	var wantIndex int
	var wantSmac net.HardwareAddr
	err = nsObj.Do(func(_ ns.NetNS) error {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: ifaceName}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return fmt.Errorf("add dummy link: %w", err)
		}
		if err := netlink.LinkSetUp(dummy); err != nil {
			return fmt.Errorf("set link up: %w", err)
		}
		addr, err := netlink.ParseAddr(ifaceAddr)
		if err != nil {
			return fmt.Errorf("parse addr: %w", err)
		}
		if err := netlink.AddrAdd(dummy, addr); err != nil {
			return fmt.Errorf("add addr: %w", err)
		}
		link, err := netlink.LinkByName(ifaceName)
		if err != nil {
			return fmt.Errorf("look up link: %w", err)
		}
		wantIndex = link.Attrs().Index
		wantSmac = link.Attrs().HardwareAddr
		return netlink.NeighAdd(&netlink.Neigh{
			LinkIndex:    wantIndex,
			Family:       netlink.FAMILY_V6,
			State:        netlink.NUD_PERMANENT,
			IP:           net.ParseIP(neighAddr),
			HardwareAddr: neighMAC,
		})
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	var gotIndex int
	var gotDmac, gotSmac net.HardwareAddr
	err = nsObj.Do(func(_ ns.NetNS) error {
		var doErr error
		gotIndex, gotDmac, gotSmac, doErr = ResolvePublicUplink()
		return doErr
	})
	if err != nil {
		t.Fatalf("ResolvePublicUplink: %v", err)
	}

	if gotIndex != wantIndex {
		t.Errorf("ResolvePublicUplink() linkIndex = %d, want %d", gotIndex, wantIndex)
	}
	if gotDmac.String() != neighMAC.String() {
		t.Errorf("ResolvePublicUplink() dmac = %s, want %s (the resolved neighbor's own MAC)", gotDmac, neighMAC)
	}
	if gotSmac.String() != wantSmac.String() {
		t.Errorf("ResolvePublicUplink() smac = %s, want %s (the interface's own MAC)", gotSmac, wantSmac)
	}
}

// TestResolvePublicUplink_NoResolvedNeighborFailsLoudly covers the
// underlay-not-converged-yet case: the interface exists and is
// resolvable, but has no neighbor entry with a resolved link-layer
// address yet (e.g. this node just booted, before the underlay's own
// neighbor discovery has completed) -- must fail with an actionable
// error, not silently return a zero linkIndex/nil dmac/smac that
// public_uplink_table's own "link_ifindex == 0 means not configured"
// convention would otherwise treat as ambiguous with a genuine miss.
func TestResolvePublicUplink_NoResolvedNeighborFailsLoudly(t *testing.T) {
	requireRoot(t)

	const (
		ifaceName = "srv6puptest1"
		ifaceAddr = "2001:db8:9::2/64"
	)

	t.Setenv(config.EnvCNIEBPFInterfaces, ifaceName)

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	err = nsObj.Do(func(_ ns.NetNS) error {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: ifaceName}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return fmt.Errorf("add dummy link: %w", err)
		}
		if err := netlink.LinkSetUp(dummy); err != nil {
			return fmt.Errorf("set link up: %w", err)
		}
		addr, err := netlink.ParseAddr(ifaceAddr)
		if err != nil {
			return fmt.Errorf("parse addr: %w", err)
		}
		return netlink.AddrAdd(dummy, addr)
		// Deliberately no neighbor added -- see this test's own doc comment.
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	err = nsObj.Do(func(_ ns.NetNS) error {
		_, _, _, doErr := ResolvePublicUplink()
		return doErr
	})
	if err == nil {
		t.Error("ResolvePublicUplink() = nil error with no resolved neighbor, want an error")
	}
}

// TestResolvePublicUplink_SkipsAnUplinkWithoutCarrier covers a compute node
// dual-homed to two edge nodes that loses the first: that uplink keeps its
// stale neighbor entry but has no carrier, and replies must go out the second.
func TestResolvePublicUplink_SkipsAnUplinkWithoutCarrier(t *testing.T) {
	requireRoot(t)

	const (
		downName = "srv6puptest2"
		upName   = "srv6puptest3"
	)
	downMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x02}
	upMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x03}

	t.Setenv(config.EnvCNIEBPFInterfaces, downName+","+upName)

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	var wantIndex int
	err = nsObj.Do(func(_ ns.NetNS) error {
		for i, uplink := range []struct {
			name string
			mac  net.HardwareAddr
		}{{downName, downMAC}, {upName, upMAC}} {
			dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: uplink.name}}
			if err := netlink.LinkAdd(dummy); err != nil {
				return fmt.Errorf("add dummy link: %w", err)
			}
			link, err := netlink.LinkByName(uplink.name)
			if err != nil {
				return fmt.Errorf("look up link: %w", err)
			}
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex:    link.Attrs().Index,
				Family:       netlink.FAMILY_V6,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP(fmt.Sprintf("2001:db8:a:%d::1", i)),
				HardwareAddr: uplink.mac,
			}); err != nil {
				return fmt.Errorf("add neighbor: %w", err)
			}
			if uplink.name == upName {
				if err := netlink.LinkSetUp(link); err != nil {
					return fmt.Errorf("set link up: %w", err)
				}
				wantIndex = link.Attrs().Index
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	var gotIndex int
	var gotDmac net.HardwareAddr
	err = nsObj.Do(func(_ ns.NetNS) error {
		var doErr error
		gotIndex, gotDmac, _, doErr = ResolvePublicUplink()
		return doErr
	})
	if err != nil {
		t.Fatalf("ResolvePublicUplink: %v", err)
	}
	if gotIndex != wantIndex || gotDmac.String() != upMAC.String() {
		t.Errorf("ResolvePublicUplink() = %d %s, want %d %s (the uplink with carrier)", gotIndex, gotDmac,
			wantIndex, upMAC)
	}
}

// TestResolvePublicUplinks_OneRowPerUplink covers an edge node with routed
// uplinks to several upstream routers: every uplink gets its own row, in
// attach.ResolveInterfaces order, and one without carrier gets a down row
// rather than being dropped, so the rows after it keep their positions.
func TestResolvePublicUplinks_OneRowPerUplink(t *testing.T) {
	requireRoot(t)

	names := []string{"srv6pups0", "srv6pups1", "srv6pups2"}
	macs := []net.HardwareAddr{
		{0xAA, 0xAA, 0xAA, 0xAA, 0xAB, 0x00},
		{0xAA, 0xAA, 0xAA, 0xAA, 0xAB, 0x01},
		{0xAA, 0xAA, 0xAA, 0xAA, 0xAB, 0x02},
	}
	const downIndex = 1
	t.Setenv(config.EnvCNIEBPFInterfaces, strings.Join(names, ","))

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	wantIndex := make([]int, len(names))
	err = nsObj.Do(func(_ ns.NetNS) error {
		for i, name := range names {
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
				return fmt.Errorf("add dummy link: %w", err)
			}
			link, err := netlink.LinkByName(name)
			if err != nil {
				return fmt.Errorf("look up link: %w", err)
			}
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex:    link.Attrs().Index,
				Family:       netlink.FAMILY_V6,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP(fmt.Sprintf("2001:db8:b:%d::1", i)),
				HardwareAddr: macs[i],
			}); err != nil {
				return fmt.Errorf("add neighbor: %w", err)
			}
			if i == downIndex {
				continue
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return fmt.Errorf("set link up: %w", err)
			}
			wantIndex[i] = link.Attrs().Index
		}
		return nil
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	var rows []egressroutemap.UplinkRow
	err = nsObj.Do(func(_ ns.NetNS) error {
		var doErr error
		rows, doErr = ResolvePublicUplinks()
		return doErr
	})
	if err != nil {
		t.Fatalf("ResolvePublicUplinks: %v", err)
	}
	if len(rows) != len(names) {
		t.Fatalf("ResolvePublicUplinks() = %d rows, want %d", len(rows), len(names))
	}
	for i, r := range rows {
		if i == downIndex {
			if r.Live() {
				t.Errorf("row %d = %+v, want down (no carrier)", i, r)
			}
			continue
		}
		if r.LinkIndex != wantIndex[i] || r.DMAC.String() != macs[i].String() {
			t.Errorf("row %d = %d %s, want %d %s", i, r.LinkIndex, r.DMAC, wantIndex[i], macs[i])
		}
	}
}

// TestResolvePublicUplinks_DefaultRouteUplinkOutranksSoleNeighbor covers a
// node with one public uplink, whose router is its IPv6 default gateway, and
// one private segment found through BGP-learned routes, with a single peer
// node resolved on it. The peer is not a router, so its row stays down while
// the public uplink resolves. Once the public uplink's gateway is unresolved,
// the private segment takes over, the failover a single row gave before.
func TestResolvePublicUplinks_DefaultRouteUplinkOutranksSoleNeighbor(t *testing.T) {
	requireRoot(t)

	const (
		publicName  = "srv6pubdef0"
		privateName = "srv6privsole0"
		gateway     = "2001:db8:c::1"
	)
	gwMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAC, 0x01}
	peerMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAC, 0x02}
	t.Setenv(config.EnvCNIEBPFInterfaces, publicName+","+privateName)

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	defer func() { _ = nsObj.Close() }()

	var publicIndex, privateIndex int
	addLink := func(name, addr string) (netlink.Link, error) {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			return nil, fmt.Errorf("add dummy link: %w", err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			return nil, fmt.Errorf("look up link: %w", err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return nil, fmt.Errorf("set link up: %w", err)
		}
		a, err := netlink.ParseAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("parse addr: %w", err)
		}
		a.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, a); err != nil {
			return nil, fmt.Errorf("add addr: %w", err)
		}
		return link, nil
	}
	err = nsObj.Do(func(_ ns.NetNS) error {
		public, err := addLink(publicName, "2001:db8:c::2/64")
		if err != nil {
			return err
		}
		publicIndex = public.Attrs().Index
		if err := netlink.NeighAdd(&netlink.Neigh{
			LinkIndex: publicIndex, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
			IP: net.ParseIP(gateway), HardwareAddr: gwMAC,
		}); err != nil {
			return fmt.Errorf("add gateway neighbor: %w", err)
		}
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: publicIndex, Family: netlink.FAMILY_V6, Gw: net.ParseIP(gateway),
		}); err != nil {
			return fmt.Errorf("add default route: %w", err)
		}

		private, err := addLink(privateName, "2001:db8:d::2/64")
		if err != nil {
			return err
		}
		privateIndex = private.Attrs().Index
		if err := netlink.NeighAdd(&netlink.Neigh{
			LinkIndex: privateIndex, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
			IP: net.ParseIP("2001:db8:d::3"), HardwareAddr: peerMAC,
		}); err != nil {
			return fmt.Errorf("add peer neighbor: %w", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	resolve := func() []egressroutemap.UplinkRow {
		t.Helper()
		var rows []egressroutemap.UplinkRow
		if err := nsObj.Do(func(_ ns.NetNS) error {
			var doErr error
			rows, doErr = ResolvePublicUplinks()
			return doErr
		}); err != nil {
			t.Fatalf("ResolvePublicUplinks: %v", err)
		}
		if len(rows) != 2 {
			t.Fatalf("ResolvePublicUplinks() = %d rows, want 2", len(rows))
		}
		return rows
	}

	rows := resolve()
	if rows[0].LinkIndex != publicIndex || rows[0].DMAC.String() != gwMAC.String() {
		t.Errorf("public row = %d %s, want %d %s (its default gateway)", rows[0].LinkIndex, rows[0].DMAC,
			publicIndex, gwMAC)
	}
	if rows[1].Live() {
		t.Errorf("private row = %+v, want down while the public uplink resolves through its default route", rows[1])
	}

	// The public uplink's gateway goes unresolved: the private segment is the
	// only uplink left and takes the replies.
	if err := nsObj.Do(func(_ ns.NetNS) error {
		return netlink.NeighDel(&netlink.Neigh{
			LinkIndex: publicIndex, Family: netlink.FAMILY_V6, IP: net.ParseIP(gateway),
		})
	}); err != nil {
		t.Fatalf("delete gateway neighbor: %v", err)
	}
	rows = resolve()
	if rows[0].Live() {
		t.Errorf("public row = %+v, want down with its gateway unresolved", rows[0])
	}
	if rows[1].LinkIndex != privateIndex || rows[1].DMAC.String() != peerMAC.String() {
		t.Errorf("private row = %d %s, want %d %s (the fallback)", rows[1].LinkIndex, rows[1].DMAC, privateIndex,
			peerMAC)
	}
}

// uplinkNeigh is one neighbor entry resolveUplinkCase installs.
type uplinkNeigh struct {
	ip  string
	mac net.HardwareAddr
}

// resolveUplinkCase creates a dummy uplink named name with address addr in a
// fresh netns, adds neighs in order, then the routes returned by routes for
// the uplink's link index, and runs ResolvePublicUplink there.
func resolveUplinkCase(
	t *testing.T, name, addr string, neighs []uplinkNeigh, routes func(linkIndex int) []*netlink.Route,
) (net.HardwareAddr, error) {
	t.Helper()
	requireRoot(t)
	t.Setenv(config.EnvCNIEBPFInterfaces, name)

	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	t.Cleanup(func() { _ = nsObj.Close() })

	err = nsObj.Do(func(_ ns.NetNS) error {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			return fmt.Errorf("add dummy link: %w", err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			return fmt.Errorf("look up link: %w", err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return fmt.Errorf("set link up: %w", err)
		}
		a, err := netlink.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("parse addr: %w", err)
		}
		a.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, a); err != nil {
			return fmt.Errorf("add addr: %w", err)
		}
		for _, n := range neighs {
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex:    link.Attrs().Index,
				Family:       netlink.FAMILY_V6,
				State:        netlink.NUD_PERMANENT,
				IP:           net.ParseIP(n.ip),
				HardwareAddr: n.mac,
			}); err != nil {
				return fmt.Errorf("add neighbor %s: %w", n.ip, err)
			}
		}
		if routes == nil {
			return nil
		}
		for _, r := range routes(link.Attrs().Index) {
			if err := netlink.RouteAdd(r); err != nil {
				return fmt.Errorf("add route %+v: %w", r, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	var dmac net.HardwareAddr
	err = nsObj.Do(func(_ ns.NetNS) error {
		var doErr error
		_, dmac, _, doErr = ResolvePublicUplink()
		return doErr
	})
	return dmac, err
}

// defaultVia returns a resolveUplinkCase routes func installing an IPv6
// default route through the uplink via gw.
func defaultVia(gw string) func(int) []*netlink.Route {
	return func(linkIndex int) []*netlink.Route {
		return []*netlink.Route{{LinkIndex: linkIndex, Family: netlink.FAMILY_V6, Gw: net.ParseIP(gw)}}
	}
}

// TestResolvePublicUplink_PicksDefaultGatewayOnSharedSubnet covers an uplink
// on a shared subnet: other hosts' neighbor entries sit next to the router's,
// and the default route's gateway must win whatever order they are listed in.
func TestResolvePublicUplink_PicksDefaultGatewayOnSharedSubnet(t *testing.T) {
	gwMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x01}
	gateway := uplinkNeigh{"2001:db8:b::1", gwMAC}
	others := []uplinkNeigh{
		{"2001:db8:b::10", net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x10}},
		{"2001:db8:b::11", net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x11}},
	}
	for _, tc := range []struct {
		name   string
		neighs []uplinkNeigh
	}{
		{"gateway listed first", append([]uplinkNeigh{gateway}, others...)},
		{"gateway listed last", append(append([]uplinkNeigh{}, others...), gateway)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dmac, err := resolveUplinkCase(t, "srv6puptest4", "2001:db8:b::2/64", tc.neighs, defaultVia(gateway.ip))
			if err != nil {
				t.Fatalf("ResolvePublicUplink: %v", err)
			}
			if dmac.String() != gwMAC.String() {
				t.Errorf("ResolvePublicUplink() dmac = %s, want %s (the default gateway's)", dmac, gwMAC)
			}
		})
	}
}

// TestResolvePublicUplink_UnresolvedDefaultGatewayFails covers a default
// gateway with no neighbor entry yet: another host's resolved entry must not
// be used in its place.
func TestResolvePublicUplink_UnresolvedDefaultGatewayFails(t *testing.T) {
	neighs := []uplinkNeigh{{"2001:db8:c::10", net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x10}}}
	dmac, err := resolveUplinkCase(t, "srv6puptest5", "2001:db8:c::2/64", neighs, defaultVia("2001:db8:c::1"))
	if err == nil {
		t.Fatalf("ResolvePublicUplink() dmac = %s, nil error; want an error for the unresolved gateway", dmac)
	}
	if !strings.Contains(err.Error(), "hasn't converged") {
		t.Errorf("ResolvePublicUplink() error = %q, want the not-converged error", err)
	}
}

// TestResolvePublicUplink_NoDefaultRouteOneRouter covers today's
// point-to-point uplink with no default route: one router listed under both a
// link-local and a global address is still one router.
func TestResolvePublicUplink_NoDefaultRouteOneRouter(t *testing.T) {
	mac := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x01}
	neighs := []uplinkNeigh{{"fe80::1", mac}, {"2001:db8:d::1", mac}}
	dmac, err := resolveUplinkCase(t, "srv6puptest6", "2001:db8:d::2/64", neighs, nil)
	if err != nil {
		t.Fatalf("ResolvePublicUplink: %v", err)
	}
	if dmac.String() != mac.String() {
		t.Errorf("ResolvePublicUplink() dmac = %s, want %s", dmac, mac)
	}
}

// TestResolvePublicUplink_NoDefaultRouteAmbiguousNeighborsFails covers a
// shared subnet with no default route: the router cannot be told apart from
// the other hosts, so it must fail and name the interface.
func TestResolvePublicUplink_NoDefaultRouteAmbiguousNeighborsFails(t *testing.T) {
	const name = "srv6puptest7"
	neighs := []uplinkNeigh{
		{"2001:db8:e::1", net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x01}},
		{"2001:db8:e::10", net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x10}},
	}
	dmac, err := resolveUplinkCase(t, name, "2001:db8:e::2/64", neighs, nil)
	if err == nil {
		t.Fatalf("ResolvePublicUplink() dmac = %s, nil error; want an ambiguity error", dmac)
	}
	if !strings.Contains(err.Error(), name) {
		t.Errorf("ResolvePublicUplink() error = %q, want it to name %s", err, name)
	}
}

// TestResolvePublicUplink_MultipathDefaultRoute covers a multipath default
// route: the first of its gateways on the uplink with a resolved entry wins.
func TestResolvePublicUplink_MultipathDefaultRoute(t *testing.T) {
	gwMAC := net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x02}
	neighs := []uplinkNeigh{
		{"2001:db8:f::10", net.HardwareAddr{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x10}},
		{"2001:db8:f::3", gwMAC},
	}
	// netlink refuses a multipath route with no Dst, so name ::/0 explicitly.
	_, defaultDst, _ := net.ParseCIDR("::/0")
	routes := func(linkIndex int) []*netlink.Route {
		return []*netlink.Route{{Family: netlink.FAMILY_V6, Dst: defaultDst, MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: linkIndex, Gw: net.ParseIP("2001:db8:f::1")},
			{LinkIndex: linkIndex, Gw: net.ParseIP("2001:db8:f::3")},
		}}}
	}
	dmac, err := resolveUplinkCase(t, "srv6puptest8", "2001:db8:f::2/64", neighs, routes)
	if err != nil {
		t.Fatalf("ResolvePublicUplink: %v", err)
	}
	if dmac.String() != gwMAC.String() {
		t.Errorf("ResolvePublicUplink() dmac = %s, want %s (the resolved multipath gateway's)", dmac, gwMAC)
	}
}
