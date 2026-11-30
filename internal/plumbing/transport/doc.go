// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package transport resolves the public and fabric sides of a node's transport
// from the logical interface each component was pointed at, as the
// tagged/untagged transport contract (docs/designs/vlan-transport/contract.md)
// requires.
//
// A side's mode, VLAN ID, parent and physical members are derived from netlink
// only. There is no setting for any of them: a VLAN netdevice is tagged with
// its own ID and parent, and anything else is untagged. Infrastructure creates
// and persists the netdevices; this package only reads them.
//
// Resolve validates one side and returns a typed *ValidationError naming the
// side, the interface and the broken Rule. NewSet checks the sides of one
// component against each other, and its VLANs and VLANLower give the XDP and tc
// attach paths the tag context a hook on a parent or bond member needs. Report
// and Tracker publish the derived per-side state, its changes and validation
// failures as logs and metrics, so an operator can see what each side resolved
// to and when it moved.
package transport
