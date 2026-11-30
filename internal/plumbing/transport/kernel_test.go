// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/vishvananda/netlink"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_NET_ADMIN) to create network namespaces, bonds and VLANs; " +
			"re-run via task test:unit-root")
	}
}

// inNetNS runs f in a fresh network namespace that is removed afterwards.
func inNetNS(t *testing.T, f func()) {
	t.Helper()
	n, err := testutils.NewNS()
	if err != nil {
		t.Fatalf("create netns: %v", err)
	}
	t.Cleanup(func() {
		_ = n.Close()
		_ = testutils.UnmountNS(n)
	})
	if err := n.Do(func(ns.NetNS) error { f(); return nil }); err != nil {
		t.Fatal(err)
	}
}

func addLink(t *testing.T, l netlink.Link) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(l); err != nil {
		t.Fatalf("add %s %q: %v", l.Type(), l.Attrs().Name, err)
	}
	got, err := netlink.LinkByName(l.Attrs().Name)
	if err != nil {
		t.Fatalf("find %q: %v", l.Attrs().Name, err)
	}
	return got
}

func addVLAN(t *testing.T, name string, parent netlink.Link, vid int, proto netlink.VlanProtocol) netlink.Link {
	t.Helper()
	return addLink(t, &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Name: name, ParentIndex: parent.Attrs().Index},
		VlanId:       vid,
		VlanProtocol: proto,
	})
}

// kernelTopology builds, in the current netns, a veth "NIC" and an 802.3ad
// bond of two veths, a valid VLAN on each, and every invalid VLAN the kernel
// accepts: ID 0, 802.1ad, and 802.1Q stacked on 802.1ad.
func kernelTopology(t *testing.T) {
	t.Helper()
	nicLink := addLink(t, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: nicName}, PeerName: "nic0p"})
	b := netlink.NewLinkBond(netlink.LinkAttrs{Name: bondName})
	b.Mode = netlink.BOND_MODE_802_3AD
	bondLink := addLink(t, b)
	for _, m := range []string{"m0", "m1"} {
		ml := addLink(t, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: m}, PeerName: m + "p"})
		if err := netlink.LinkSetBondSlave(ml, bondLink.(*netlink.Bond)); err != nil {
			t.Fatalf("enslave %s: %v", m, err)
		}
	}
	q := netlink.VLAN_PROTOCOL_8021Q
	addVLAN(t, "nic0.101", nicLink, 101, q)
	addVLAN(t, "bond0.101", bondLink, 101, q)
	addVLAN(t, "bond0.202", bondLink, 202, q)
	addVLAN(t, "nic0.0", nicLink, 0, q)
	qinq := addVLAN(t, "nic0.ad", nicLink, 300, netlink.VLAN_PROTOCOL_8021AD)
	addVLAN(t, "nic0.ad.301", qinq, 301, q)
}

func TestKernelResolve(t *testing.T) {
	requireRoot(t)
	inNetNS(t, func() {
		kernelTopology(t)

		pub, err := Resolve(SidePublic, "bond0.101")
		if err != nil {
			t.Fatalf("resolve bond0.101: %v", err)
		}
		if !pub.Tagged() || pub.VLANID != 101 || pub.Parent != bondName || pub.ParentType != "bond" ||
			!slices.Equal(pub.Members, []string{"m0", "m1"}) {
			t.Fatalf("bond0.101 resolved to %+v", pub)
		}
		fab, err := Resolve(SideFabric, "nic0.101")
		if err != nil {
			t.Fatalf("resolve nic0.101: %v", err)
		}
		if fab.Parent != nicName || fab.ParentType != "veth" || !slices.Equal(fab.Members, []string{nicName}) {
			t.Fatalf("nic0.101 resolved to %+v", fab)
		}
		untagged, err := Resolve(SideFabric, bondName)
		if err != nil || untagged.Tagged() || !slices.Equal(untagged.Members, []string{"m0", "m1"}) {
			t.Fatalf("bond0 resolved to %+v, %v", untagged, err)
		}

		for name, rule := range map[string]Rule{
			"nic0.0":      RuleVLANID,
			"nic0.ad":     RuleVLANProtocol,
			"nic0.ad.301": RuleStackedVLAN,
			"absent0":     RuleNotFound,
		} {
			_, err := Resolve(SidePublic, name)
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Rule != rule {
				t.Errorf("Resolve(%q) err = %v, want rule %s", name, err, rule)
			}
		}

		set, err := NewSet(pub, mustResolve(t, Netlink, SideFabric, "bond0.202"))
		if err != nil {
			t.Fatalf("two VLANs on one bond: %v", err)
		}
		if lower, vid, ok := set.VLANLower(pub.Index); !ok || lower != pub.ParentIndex || vid != 101 {
			t.Fatalf("VLANLower = %d, %d, %v", lower, vid, ok)
		}
	})
}

// TestKernelRecreateAndMemberReplacement drives the lifecycle events the
// contract's reconfiguration table lists through real netlink: a VLAN deleted
// and recreated with a new ID, and a bond member replaced. Diff must name each.
func TestKernelRecreateAndMemberReplacement(t *testing.T) {
	requireRoot(t)
	inNetNS(t, func() {
		kernelTopology(t)
		before, err := NewSet(mustResolve(t, Netlink, SidePublic, "bond0.101"))
		if err != nil {
			t.Fatal(err)
		}

		old, _ := netlink.LinkByName("bond0.101")
		if err := netlink.LinkDel(old); err != nil {
			t.Fatal(err)
		}
		if _, err := Resolve(SidePublic, "bond0.101"); !isRule(err, RuleNotFound) {
			t.Fatalf("resolve after delete: %v, want %s", err, RuleNotFound)
		}
		bondLink, _ := netlink.LinkByName(bondName)
		addVLAN(t, "bond0.101", bondLink, 111, netlink.VLAN_PROTOCOL_8021Q)

		m1, _ := netlink.LinkByName("m1")
		if err := netlink.LinkSetNoMaster(m1); err != nil {
			t.Fatal(err)
		}
		m2 := addLink(t, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "m2"}, PeerName: "m2p"})
		if err := netlink.LinkSetBondSlave(m2, bondLink.(*netlink.Bond)); err != nil {
			t.Fatal(err)
		}

		after, err := NewSet(mustResolve(t, Netlink, SidePublic, "bond0.101"))
		if err != nil {
			t.Fatal(err)
		}
		kinds := changeKinds(Diff(before, after))
		want := []ChangeKind{ChangeRecreated, ChangeVLANID, ChangeMembers}
		if !slices.Equal(kinds, want) {
			t.Fatalf("Diff kinds = %v, want %v", kinds, want)
		}
		if _, _, ok := after.VLANLower(before.VLANs()[0].Index); ok && before.VLANs()[0].Index != after.VLANs()[0].Index {
			t.Fatal("the deleted VLAN's ifindex still resolves")
		}
	})
}

func changeKinds(changes []Change) []ChangeKind {
	kinds := make([]ChangeKind, 0, len(changes))
	for _, c := range changes {
		kinds = append(kinds, c.Kind)
	}
	return kinds
}

func isRule(err error, rule Rule) bool {
	var ve *ValidationError
	return errors.As(err, &ve) && ve.Rule == rule
}
