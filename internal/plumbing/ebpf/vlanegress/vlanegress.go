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
// only, through internal/plumbing/transport, never from a separate setting,
// and only for the logical interfaces the component is configured with: see
// docs/designs/vlan-transport/contract.md.
package vlanegress

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/transport"
)

// Lowers resolves a configured tagged side's VLAN netdevice to its lower
// device and VLAN ID. ok is false for any ifindex that is not a configured
// tagged side. *transport.Set implements it.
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

// Side names the logical interfaces a component is configured with for one
// transport side. transport.SideUnassigned is for a list that may hold both
// sides, such as the egress translation shard's uplinks.
type Side struct {
	Side  transport.Side
	Names []string
}

// links is the netlink view Resolve reads; tests substitute a fake.
var links = transport.Netlink

// Resolve resolves every named logical interface through the shared transport
// resolution and returns the resulting Set, which is the Lowers Sync takes,
// and every resolved interface's ifindex. An empty name is skipped.
//
// A name that does not resolve, or that breaks the transport contract (VLAN ID
// 0, 802.1ad, stacked tags, a missing or unsupported parent), is left out and
// reported in the returned error; the caller decides whether that is fatal.
// Without a row, the datapath redirects to the VLAN netdevice as the FIB names
// it, which transmits only in generic mode. When the sides themselves conflict
// (public and fabric on one interface), the Set is nil and holds no rows.
func Resolve(sides ...Side) (*transport.Set, []int, error) {
	return ResolveWith(links, sides...)
}

// ResolveWith is Resolve over view, the netlink view a component's tests
// substitute.
func ResolveWith(view transport.Links, sides ...Side) (*transport.Set, []int, error) {
	var (
		resolved  []transport.Resolution
		ifindexes []int
		errs      []error
	)
	for _, s := range sides {
		for _, name := range s.Names {
			if name == "" {
				continue
			}
			r, err := transport.ResolveWith(view, s.Side, name)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			resolved = append(resolved, r)
			ifindexes = append(ifindexes, r.Index)
		}
	}
	set, err := transport.NewSet(resolved...)
	if err != nil {
		errs = append(errs, err)
	}
	return set, ifindexes, errors.Join(errs...)
}
