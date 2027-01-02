// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpmode

import "github.com/vishvananda/netlink"

// ForLink returns the mode an XDP attachment to l uses on a host whose mode is
// host.
//
// A VLAN netdevice always uses generic mode. The kernel offers it no native
// XDP (it has no driver hook), and a tagged transport side's hooks run on its
// VLAN netdevice so that the kernel has already matched the frame's VLAN ID,
// whatever the parent's VLAN receive offload: see
// docs/designs/vlan-transport/contract.md. Every other interface uses host.
//
// The rule depends only on the interface, so every Galactic component on a
// host resolves the same mode for it, and the host-wide mode Claim records is
// unchanged.
func ForLink(host Mode, l netlink.Link) Mode {
	if IsVLAN(l) {
		return Generic
	}
	return host
}

// IsVLAN reports whether l is a VLAN netdevice.
func IsVLAN(l netlink.Link) bool {
	return l != nil && l.Type() == "vlan"
}
