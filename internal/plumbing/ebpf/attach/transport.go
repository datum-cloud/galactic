// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/bond"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// Transport VLAN context for usid_ingress.
//
// A side of the node, fabric or public, is untagged or carries one 802.1Q tag
// (docs/designs/vlan-transport/contract.md). Infrastructure creates the VLAN
// netdevice; Galactic derives the mode, VLAN ID and parent from the interface
// it is pointed at and has no setting of its own for either.
//
// usid_ingress runs on the selected interface and, for a bond or a VLAN on a
// bond, on the bond's members. On a member or parent the kernel has already
// moved a single 802.1Q tag into skb metadata, so that hook sees every VLAN of
// the parent. transport_vlan_table tells it which of them, and whether
// untagged frames, belong to a selected side. This file derives those rows.

// transportResolution is one selected interface's derived transport context.
// It has the shape of the per-side resolution the transport configuration
// work (#1404) adds, which is expected to replace it.
type transportResolution struct {
	Interface   string
	Index       int
	Tagged      bool
	VLANID      uint16
	Parent      string
	ParentIndex int
	// Members are the bond members under Parent (tagged) or Interface
	// (untagged), empty when that is not a bond.
	Members []string
}

// vlanIDMin and vlanIDMax bound a usable transport VLAN ID: 0 marks a
// priority-tagged frame and 4095 is reserved.
const (
	vlanIDMin = 1
	vlanIDMax = 4094
)

// resolveTransport derives name's transport context from netlink. A VLAN
// netdevice is tagged with its own ID and parent; anything else is untagged.
// An 802.1ad VLAN, an ID outside 1 to 4094 and a VLAN stacked on another VLAN
// are errors: the contract excludes them.
//
// transportPolicy calls it through resolveTransportFn, the seam the shared
// transport resolution (#1404) replaces it through.
var resolveTransportFn = resolveTransport

func resolveTransport(name string, links []netlink.Link) (transportResolution, error) {
	link, err := linkByNameFn(name)
	if err != nil {
		return transportResolution{}, fmt.Errorf("look up %q: %w", name, err)
	}
	r := transportResolution{Interface: name, Index: link.Attrs().Index}
	if link.Type() != vlanLinkType {
		if bond.IsMaster(link) {
			r.Members = bond.SlaveNames(link, links)
		}
		return r, nil
	}

	vlan, ok := link.(*netlink.Vlan)
	if !ok {
		return transportResolution{}, fmt.Errorf("%q reports type vlan but carries no VLAN attributes", name)
	}
	if vlan.VlanProtocol != netlink.VLAN_PROTOCOL_UNKNOWN && vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		return transportResolution{}, fmt.Errorf("%q uses VLAN protocol %s; only 802.1Q is a transport VLAN",
			name, vlan.VlanProtocol)
	}
	if vlan.VlanId < vlanIDMin || vlan.VlanId > vlanIDMax {
		return transportResolution{}, fmt.Errorf("%q has VLAN ID %d, outside %d to %d",
			name, vlan.VlanId, vlanIDMin, vlanIDMax)
	}
	parent, err := linkByIndexFn(link.Attrs().ParentIndex)
	if err != nil {
		return transportResolution{}, fmt.Errorf("look up parent %d of %q: %w", link.Attrs().ParentIndex, name, err)
	}
	if parent.Type() == vlanLinkType {
		return transportResolution{}, fmt.Errorf("%q is stacked on VLAN %q; stacked tags are not a transport VLAN",
			name, parent.Attrs().Name)
	}
	r.Tagged = true
	r.VLANID = uint16(vlan.VlanId)
	r.Parent = parent.Attrs().Name
	r.ParentIndex = parent.Attrs().Index
	if bond.IsMaster(parent) {
		r.Members = bond.SlaveNames(parent, links)
	}
	return r, nil
}

// transportAccept is the transport VLAN context one hook accepts.
type transportAccept struct {
	untagged bool
	vlanIDs  []uint16
}

func (a *transportAccept) addVLAN(id uint16) {
	if !slices.Contains(a.vlanIDs, id) {
		a.vlanIDs = append(a.vlanIDs, id)
		slices.Sort(a.vlanIDs)
	}
}

// value encodes a as a transport_vlan_table row with a zero counter.
func (a transportAccept) value() prog.UsidTransportVlanValue {
	var v prog.UsidTransportVlanValue
	if a.untagged {
		v.Allowed[0] |= 1
	}
	for _, id := range a.vlanIDs {
		v.Allowed[id/64] |= 1 << (id % 64)
	}
	return v
}

func (a transportAccept) String() string {
	var parts []string
	if a.untagged {
		parts = append(parts, "untagged")
	}
	for _, id := range a.vlanIDs {
		parts = append(parts, strconv.Itoa(int(id)))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

// transportPolicy returns, per hook interface name, the transport VLAN context
// usid_ingress accepts there, for the interfaces in selected:
//
//   - A VLAN netdevice accepts untagged frames: the kernel removed the tag
//     before its hook runs. Its parent and the parent's bond members accept
//     the VLAN's ID.
//   - Any other interface, and its bond members when it is a bond, accepts
//     untagged frames.
//
// Two selected VLANs on one parent give the parent the union of their IDs.
// An interface that fails to resolve or validate contributes nothing and is
// returned in errs; its hooks keep the table's default, untagged only.
func transportPolicy(selected []string) (policy map[string]*transportAccept, errs []error) {
	policy = make(map[string]*transportAccept)
	at := func(name string) *transportAccept {
		if policy[name] == nil {
			policy[name] = &transportAccept{}
		}
		return policy[name]
	}

	links, err := linkListFn()
	if err != nil {
		return policy, []error{fmt.Errorf("enumerate links for bond members: %w", err)}
	}
	for _, name := range selected {
		r, err := resolveTransportFn(name, links)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		at(r.Interface).untagged = true
		if !r.Tagged {
			for _, m := range r.Members {
				at(m).untagged = true
			}
			continue
		}
		at(r.Parent).addVLAN(r.VLANID)
		for _, m := range r.Members {
			at(m).addVLAN(r.VLANID)
		}
	}
	return policy, errs
}

// resolveSelectedFn returns the interfaces selected for usid_ingress before
// bond expansion: the override, or auto-detection. It is the first half of
// ResolveInterfaces and an override point for tests.
var resolveSelectedFn = func() ([]string, error) {
	if override := os.Getenv(config.EnvCNIEBPFInterfaces); override != "" {
		names := parseInterfaceList(override)
		if len(names) == 0 {
			return nil, fmt.Errorf("attach: %s is set to %q but contains no usable interface names",
				config.EnvCNIEBPFInterfaces, override)
		}
		return names, nil
	}
	return autoDetectInterfaces()
}

// transportTable is the part of *ebpf.Map SyncTransport uses, so tests can
// substitute a fake without root.
type transportTable interface {
	Lookup(key, valueOut any) error
	Put(key, value any) error
	Delete(key any) error
	Keys() ([]uint32, error)
}

// ebpfTransportTable adapts *ebpf.Map to transportTable.
type ebpfTransportTable struct{ *ebpf.Map }

func (t ebpfTransportTable) Keys() ([]uint32, error) {
	var (
		keys  []uint32
		key   uint32
		value prog.UsidTransportVlanValue
	)
	iter := t.Iterate()
	for iter.Next(&key, &value) {
		keys = append(keys, key)
	}
	return keys, iter.Err()
}

// SyncTransport writes transport_vlan_table for the attached interfaces from
// the current interface selection, and returns the context written per
// interface for logging.
//
// Each attached interface the selection covers gets its row, keeping the
// row's unclaimed-frame counter. An attached interface the selection does not
// resolve to, one Watch holds through its hold-down, keeps whatever row it
// had. A row for an ifindex no longer attached is removed.
//
// An interface whose VLAN fails validation, and the parent and members that
// VLAN would have covered, are logged and have their rows removed, which
// leaves them at the default, untagged only: their tagged traffic is not
// claimed rather than claimed from a stale VLAN.
//
// Callers write the rows before attaching, so a new hook on a tagged parent
// never runs with the default in place of its side's VLAN.
func SyncTransport(table *ebpf.Map, attached []string) (map[string]string, error) {
	if table == nil {
		return nil, errors.New("attach: transport_vlan_table is nil")
	}
	return syncTransport(ebpfTransportTable{table}, attached)
}

func syncTransport(table transportTable, attached []string) (map[string]string, error) {
	selected, err := resolveSelectedFn()
	if err != nil {
		return nil, fmt.Errorf("attach: resolve interfaces for transport VLAN context: %w", err)
	}
	policy, errs := transportPolicy(selected)
	for _, e := range errs {
		slog.Warn("attach: interface has no usable transport VLAN context; its hooks claim untagged frames only",
			"err", e)
	}

	// The hook targets the current selection resolves to. An attached
	// interface outside it is held; one inside it with no policy failed
	// validation, or belongs to a VLAN that did.
	resolved := make(map[string]bool)
	expanded, err := expandBondSlaves(selected)
	if err != nil {
		// Without the expansion every uncovered interface counts as held and
		// keeps its row until the next pass.
		slog.Warn("attach: expand selected interfaces for transport VLAN context; keeping uncovered rows",
			"err", err)
	}
	for _, name := range expanded {
		resolved[name] = true
	}

	written := make(map[string]string)
	keep := make(map[uint32]bool)
	var failed []error
	for _, name := range attached {
		link, err := linkByNameFn(name)
		if err != nil {
			continue
		}
		ifindex := uint32(link.Attrs().Index)
		accept, ok := policy[name]
		if !ok {
			// A held interface keeps its row. Any other loses it, falling
			// back to the default, so a stale row cannot keep accepting a
			// VLAN that no longer validates.
			if !resolved[name] {
				keep[ifindex] = true
			}
			continue
		}
		keep[ifindex] = true
		value := accept.value()
		var prev prog.UsidTransportVlanValue
		if table.Lookup(ifindex, &prev) == nil {
			value.UnclaimedPackets = prev.UnclaimedPackets
		}
		if err := table.Put(ifindex, value); err != nil {
			failed = append(failed, fmt.Errorf("write transport_vlan_table[%s]: %w", name, err))
			continue
		}
		written[name] = accept.String()
	}

	keys, err := table.Keys()
	if err != nil {
		failed = append(failed, fmt.Errorf("iterate transport_vlan_table: %w", err))
	}
	for _, k := range keys {
		if keep[k] {
			continue
		}
		if err := table.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			failed = append(failed, fmt.Errorf("delete transport_vlan_table[%d]: %w", k, err))
		}
	}
	return written, errors.Join(failed...)
}
