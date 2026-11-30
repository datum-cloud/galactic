// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package vlanegress fills the vlan_egress map that the edge gateway
// (edgedsr.c) and the egress translation shard (nat.c) read when a route
// leaves through a tagged transport side's VLAN netdevice.
//
// A native XDP redirect to a VLAN netdevice drops every frame, since a VLAN
// netdevice has no ndo_xdp_xmit. For each configured tagged side the map holds
// the VLAN netdevice's lower device and VLAN ID, and the program pushes the tag
// and redirects to the lower device instead. Rows are derived from netlink
// only, never from a separate setting, and only for the logical interfaces the
// component is configured with: see docs/designs/vlan-transport/contract.md.
package vlanegress

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
)

// Lowers resolves a configured tagged side's VLAN netdevice to its lower
// device and VLAN ID. ok is false for any ifindex that is not a configured
// tagged side. The shared transport resolution's Set implements it; Netlink is
// a minimal implementation over netlink for the named logical interfaces.
type Lowers interface {
	VLANLower(ifindex int) (lower int, vid uint16, ok bool)
}

// Value is a vlan_egress row: struct vlan_egress_value in edgedsr.c and nat.c.
type Value struct {
	LowerIfindex uint32
	VID          uint16
	Pad          uint16
}

// Table is the part of an *ebpf.Map Sync uses.
type Table interface {
	Put(key, value any) error
	Delete(key any) error
	Iterate() *ebpf.MapIterator
}

// Sync makes m hold exactly one row for every ifindex in ifindexes that lowers
// reports as a tagged side, and no other row. A row whose side became
// untagged, or whose VLAN netdevice is gone, is deleted, so the program falls
// back to the FIB's own egress interface.
func Sync(m Table, lowers Lowers, ifindexes []int) error {
	want := make(map[uint32]Value, len(ifindexes))
	for _, ifindex := range ifindexes {
		lower, vid, ok := lowers.VLANLower(ifindex)
		if !ok {
			continue
		}
		want[uint32(ifindex)] = Value{LowerIfindex: uint32(lower), VID: vid}
	}

	var (
		stale []uint32
		key   uint32
		val   Value
		errs  []error
	)
	iter := m.Iterate()
	for iter.Next(&key, &val) {
		if w, ok := want[key]; !ok || w != val {
			stale = append(stale, key)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("vlanegress: read vlan_egress: %w", err)
	}
	for _, k := range stale {
		if _, ok := want[k]; ok {
			continue // overwritten below
		}
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("vlanegress: delete row for ifindex %d: %w", k, err))
		}
	}
	for k, v := range want {
		if err := m.Put(k, v); err != nil {
			errs = append(errs, fmt.Errorf("vlanegress: write row for ifindex %d: %w", k, err))
		}
	}
	return errors.Join(errs...)
}

// linkByNameFn and linkByIndexFn are override points so tests can substitute a
// fake netlink view.
var (
	linkByNameFn  = netlink.LinkByName
	linkByIndexFn = netlink.LinkByIndex
)

// Netlink is Lowers over netlink for a fixed set of logical interfaces.
type Netlink struct {
	rows map[int]Value
}

// VLANLower implements Lowers.
func (n *Netlink) VLANLower(ifindex int) (int, uint16, bool) {
	v, ok := n.rows[ifindex]
	return int(v.LowerIfindex), v.VID, ok
}

// FromNetlink resolves each of names, the logical interfaces of a component's
// configured sides. It returns their ifindexes, in order, and a Lowers holding
// every one that is an 802.1Q VLAN netdevice with an ID from 1 to 4094 on a
// parent that exists and is not itself a VLAN: a usable tagged side. An empty
// name is skipped.
//
// A name that does not resolve, or a VLAN netdevice that is not a usable
// tagged side, is left out and reported in the returned error; the caller
// decides whether that is fatal. Without a row, the datapath redirects to the
// VLAN netdevice as the FIB names it, which transmits only in generic mode.
func FromNetlink(names []string) (*Netlink, []int, error) {
	n := &Netlink{rows: map[int]Value{}}
	var (
		ifindexes []int
		errs      []error
	)
	for _, name := range names {
		if name == "" {
			continue
		}
		l, err := linkByNameFn(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("vlanegress: find link %q: %w", name, err))
			continue
		}
		ifindex := l.Attrs().Index
		ifindexes = append(ifindexes, ifindex)
		vlan, ok := l.(*netlink.Vlan)
		if !ok {
			continue
		}
		if err := usable(vlan); err != nil {
			errs = append(errs, err)
			continue
		}
		n.rows[ifindex] = Value{LowerIfindex: uint32(vlan.ParentIndex), VID: uint16(vlan.VlanId)}
	}
	return n, ifindexes, errors.Join(errs...)
}

// usable reports why vlan cannot carry a tagged side, or nil.
func usable(vlan *netlink.Vlan) error {
	name := vlan.Attrs().Name
	if vlan.VlanProtocol != netlink.VLAN_PROTOCOL_UNKNOWN && vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		return fmt.Errorf("vlanegress: %s uses VLAN protocol %s; only 802.1Q is a supported transport tag",
			name, vlan.VlanProtocol)
	}
	if vlan.VlanId < 1 || vlan.VlanId > 4094 {
		return fmt.Errorf("vlanegress: %s has VLAN ID %d, outside 1 to 4094", name, vlan.VlanId)
	}
	parent, err := linkByIndexFn(vlan.ParentIndex)
	if err != nil {
		return fmt.Errorf("vlanegress: find parent %d of %s: %w", vlan.ParentIndex, name, err)
	}
	if _, stacked := parent.(*netlink.Vlan); stacked {
		return fmt.Errorf("vlanegress: %s sits on VLAN %s; stacked tags are not supported", name, parent.Attrs().Name)
	}
	return nil
}
