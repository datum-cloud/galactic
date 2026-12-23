// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package vlanegress

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/transport"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_BPF/CAP_NET_ADMIN) to create a BPF map and VLAN netdevices; " +
			"re-run via task test:unit-root")
	}
}

// rows returns every vlan_egress row in m.
func rows(t *testing.T, m *ebpf.Map) map[uint32]Value {
	t.Helper()
	out := map[uint32]Value{}
	var (
		k uint32
		v Value
	)
	iter := m.Iterate()
	for iter.Next(&k, &v) {
		out[k] = v
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate vlan_egress: %v", err)
	}
	return out
}

// TestSyncFollowsVLANRecreation walks one tagged side through the contract's
// reconfiguration events on a real kernel, re-syncing after each the way the
// gateway's and NAT's link watchers do: the VLAN netdevice recreated with a
// new ID (and so a new ifindex), the side moved to untagged, and back. After
// each, vlan_egress holds exactly the current side's row and nothing keyed by
// an old ifindex.
func TestSyncFollowsVLANRecreation(t *testing.T) {
	requireRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock limit: %v", err)
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 16,
	})
	if err != nil {
		t.Fatalf("create vlan_egress stand-in: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	netns, err := testutils.NewNS()
	if err != nil {
		t.Fatalf("create netns: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Close()
		_ = testutils.UnmountNS(netns)
	})

	err = netns.Do(func(ns.NetNS) error {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "pub0"}, PeerName: "pub0p"}); err != nil {
			t.Fatalf("add parent: %v", err)
		}
		parent, err := netlink.LinkByName("pub0")
		if err != nil {
			t.Fatal(err)
		}
		addVLAN := func(vid int) int {
			t.Helper()
			err := netlink.LinkAdd(&netlink.Vlan{
				LinkAttrs:    netlink.LinkAttrs{Name: "pub0.v", ParentIndex: parent.Attrs().Index},
				VlanId:       vid,
				VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
			})
			if err != nil {
				t.Fatalf("add VLAN %d: %v", vid, err)
			}
			l, err := netlink.LinkByName("pub0.v")
			if err != nil {
				t.Fatal(err)
			}
			return l.Attrs().Index
		}
		sync := func(name string) {
			t.Helper()
			set, ifindexes, err := Resolve(Side{Side: transport.SidePublic, Names: []string{name}})
			if err != nil {
				t.Fatalf("resolve %s: %v", name, err)
			}
			if err := Sync(m, set, ifindexes); err != nil {
				t.Fatalf("sync: %v", err)
			}
		}
		want := func(stage string, expect map[uint32]Value) {
			t.Helper()
			got := rows(t, m)
			if len(got) != len(expect) {
				t.Fatalf("%s: vlan_egress = %v, want %v", stage, got, expect)
			}
			for k, v := range expect {
				if got[k] != v {
					t.Fatalf("%s: vlan_egress = %v, want %v", stage, got, expect)
				}
			}
		}
		lower := uint32(parent.Attrs().Index)

		first := addVLAN(101)
		sync("pub0.v")
		want("tagged", map[uint32]Value{uint32(first): {LowerIfindex: lower, VID: 101}})

		// Infrastructure replaces the VLAN netdevice with a new ID.
		old, _ := netlink.LinkByName("pub0.v")
		if err := netlink.LinkDel(old); err != nil {
			t.Fatal(err)
		}
		second := addVLAN(111)
		if second == first {
			t.Fatalf("recreated VLAN kept ifindex %d; the test needs a new one", first)
		}
		sync("pub0.v")
		want("recreated", map[uint32]Value{uint32(second): {LowerIfindex: lower, VID: 111}})

		// The side moves to untagged: the setting names the parent.
		sync("pub0")
		want("untagged", map[uint32]Value{})

		// And back to tagged.
		sync("pub0.v")
		want("tagged again", map[uint32]Value{uint32(second): {LowerIfindex: lower, VID: 111}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
