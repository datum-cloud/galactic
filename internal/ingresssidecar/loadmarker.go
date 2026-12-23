// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"fmt"

	"github.com/vishvananda/netlink"
)

const loadedMarker = "galactic-vrf loaded"

// The load marker is the alias of the pod's loopback link. The kernel keeps it
// exactly as long as the VRFs and routes it vouches for: it outlives a sidecar
// container, and goes with the pod's network namespace, as in a new pod or
// after a node reboot. A file in an emptyDir would outlive a reboot.

// setLoadMarker writes marker, in the calling process's network namespace.
func setLoadMarker(marker string) error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("look up lo: %w", err)
	}
	if lo.Attrs().Alias == marker {
		return nil
	}
	if err := netlink.LinkSetAlias(lo, marker); err != nil {
		return fmt.Errorf("set the alias of lo: %w", err)
	}
	return nil
}

// loadMarker returns the marker, or "" without one.
func loadMarker() string {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return ""
	}
	return lo.Attrs().Alias
}
