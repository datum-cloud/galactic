// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/bond"
	"go.datum.net/galactic/internal/plumbing/nldump"
)

// Side is one of a node's two routed transport segments.
type Side string

const (
	// SidePublic is the routed adjacency to the external router.
	SidePublic Side = "public"
	// SideFabric is the SRv6 underlay between edge and compute nodes.
	SideFabric Side = "fabric"
	// SideUnassigned is an interface a component selected without knowing
	// which side it is on, such as galactic-cni's GALACTIC_CNI_EBPF_INTERFACES
	// list, which may name both. It is never compared with another side.
	SideUnassigned Side = "unassigned"
)

// Mode is whether a side carries one 802.1Q tag or none.
type Mode string

const (
	ModeUntagged Mode = "untagged"
	ModeTagged   Mode = "tagged"
)

// netlink Link.Type() values this package distinguishes.
const (
	linkTypeVLAN   = "vlan"
	linkTypeDevice = "device"
	linkTypeVeth   = "veth"
)

// Resolution is one side's derived transport state.
type Resolution struct {
	Side Side
	// Interface and Index name the selected logical interface: the VLAN
	// netdevice in tagged mode, the NIC or bond in untagged mode.
	Interface string
	Index     int
	Mode      Mode
	// VLANID is the logical interface's own 802.1Q ID, 0 when untagged.
	VLANID uint16
	// Parent and ParentIndex name the device a VLAN netdevice sits on. Both
	// are empty when untagged.
	Parent      string
	ParentIndex int
	// ParentType is the parent's netlink type ("device", "bond" or "veth"),
	// empty when untagged. A veth parent is accepted for tests and never
	// qualified.
	ParentType string
	// Members are the physical devices under the logical interface, where a
	// native XDP hook can attach: a bond's slaves, or else the NIC itself (the
	// parent when tagged, the interface when untagged). A bond with no slaves
	// has none.
	Members []string
}

// Tagged reports whether r is a tagged side.
func (r Resolution) Tagged() bool { return r.Mode == ModeTagged }

// LogValue renders r for slog, so a startup or change log carries a side's
// whole derived state under one key.
func (r Resolution) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("side", string(r.Side)),
		slog.String("interface", r.Interface),
		slog.Int("ifindex", r.Index),
		slog.String("mode", string(r.Mode)),
	}
	if r.Tagged() {
		attrs = append(attrs,
			slog.Int("vlanID", int(r.VLANID)),
			slog.String("parent", r.Parent),
			slog.String("parentType", r.ParentType),
		)
	}
	attrs = append(attrs, slog.Any("members", r.Members))
	return slog.GroupValue(attrs...)
}

// vlanLabel is r's VLAN ID as a metric label value, empty when untagged.
func (r Resolution) vlanLabel() string {
	if !r.Tagged() {
		return ""
	}
	return strconv.Itoa(int(r.VLANID))
}

// Links is the read-only netlink view Resolve needs. The production view is
// Netlink; tests substitute a fake.
type Links interface {
	LinkByName(name string) (netlink.Link, error)
	LinkByIndex(index int) (netlink.Link, error)
	LinkList() ([]netlink.Link, error)
}

// Netlink is the host's netlink view, in the caller's network namespace.
var Netlink Links = hostLinks{}

type hostLinks struct{}

func (hostLinks) LinkByName(name string) (netlink.Link, error) { return netlink.LinkByName(name) }
func (hostLinks) LinkByIndex(index int) (netlink.Link, error)  { return netlink.LinkByIndex(index) }
func (hostLinks) LinkList() ([]netlink.Link, error)            { return nldump.LinkList() }

// Resolve resolves and validates name as side's logical interface on the host.
func Resolve(side Side, name string) (Resolution, error) {
	return ResolveWith(Netlink, side, name)
}

// ResolveAll resolves every name in names as one of side's logical interfaces,
// stopping at the first failure.
func ResolveAll(side Side, names []string) ([]Resolution, error) {
	return ResolveAllWith(Netlink, side, names)
}

// ResolveAllWith is ResolveAll over links.
func ResolveAllWith(links Links, side Side, names []string) ([]Resolution, error) {
	out := make([]Resolution, 0, len(names))
	for _, name := range names {
		r, err := ResolveWith(links, side, name)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// ResolveWith resolves and validates name as side's logical interface over
// links. A broken contract rule returns a *ValidationError; a netlink failure
// other than a missing link returns a plain wrapped error, since retrying it
// may succeed.
func ResolveWith(links Links, side Side, name string) (Resolution, error) {
	fail := func(rule Rule, format string, args ...any) (Resolution, error) {
		return Resolution{}, &ValidationError{
			Side: side, Interface: name, Rule: rule, Detail: fmt.Sprintf(format, args...),
		}
	}

	link, err := links.LinkByName(name)
	if err != nil {
		if isNotFound(err) {
			return fail(RuleNotFound, "no such interface")
		}
		return Resolution{}, fmt.Errorf("transport: %s side: find link %q: %w", side, name, err)
	}
	attrs := link.Attrs()
	r := Resolution{Side: side, Interface: attrs.Name, Index: attrs.Index, Mode: ModeUntagged}

	vlan, isVLAN := link.(*netlink.Vlan)
	if !isVLAN && link.Type() != linkTypeVLAN {
		members, err := membersOf(links, link)
		if err != nil {
			return Resolution{}, fmt.Errorf("transport: %s side: %w", side, err)
		}
		r.Members = members
		return r, nil
	}
	if !isVLAN {
		// A VLAN the netlink library could not decode carries no ID or
		// protocol to check.
		return fail(RuleVLANProtocol, "VLAN attributes are unreadable")
	}

	if vlan.VlanId < 1 || vlan.VlanId > 4094 {
		return fail(RuleVLANID, "VLAN ID %d is outside 1 to 4094", vlan.VlanId)
	}
	if vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q && vlan.VlanProtocol != netlink.VLAN_PROTOCOL_UNKNOWN {
		return fail(RuleVLANProtocol, "VLAN protocol is %s, only 802.1Q is supported", vlan.VlanProtocol)
	}
	r.Mode = ModeTagged
	r.VLANID = uint16(vlan.VlanId)

	if attrs.ParentIndex <= 0 {
		return fail(RuleParentMissing, "VLAN has no parent")
	}
	parent, err := links.LinkByIndex(attrs.ParentIndex)
	if err != nil {
		if isNotFound(err) {
			return fail(RuleParentMissing, "parent ifindex %d does not exist", attrs.ParentIndex)
		}
		return Resolution{}, fmt.Errorf("transport: %s side: find parent of %q: %w", side, name, err)
	}
	r.Parent = parent.Attrs().Name
	r.ParentIndex = parent.Attrs().Index
	r.ParentType = parent.Type()
	switch r.ParentType {
	case linkTypeVLAN:
		return fail(RuleStackedVLAN, "parent %q is itself a VLAN", r.Parent)
	case linkTypeDevice, bond.LinkType, linkTypeVeth:
	default:
		return fail(RuleParentType, "parent %q is a %q, not a NIC or bond", r.Parent, r.ParentType)
	}
	if parent.Attrs().MasterIndex > 0 && r.ParentType != bond.LinkType {
		if master, err := links.LinkByIndex(parent.Attrs().MasterIndex); err == nil && bond.IsMaster(master) {
			return fail(RuleParentType, "parent %q is a member of bond %q, which owns it",
				r.Parent, master.Attrs().Name)
		}
	}

	members, err := membersOf(links, parent)
	if err != nil {
		return Resolution{}, fmt.Errorf("transport: %s side: %w", side, err)
	}
	r.Members = members
	return r, nil
}

// membersOf returns link's physical members: its slaves when it is a bond,
// else link itself.
func membersOf(links Links, link netlink.Link) ([]string, error) {
	if !bond.IsMaster(link) {
		return []string{link.Attrs().Name}, nil
	}
	all, err := links.LinkList()
	if err != nil {
		return nil, fmt.Errorf("enumerate members of bond %q: %w", link.Attrs().Name, err)
	}
	members := bond.SlaveNames(link, all)
	slices.Sort(members)
	return members, nil
}

func isNotFound(err error) bool {
	var nf netlink.LinkNotFoundError
	return errors.As(err, &nf)
}
