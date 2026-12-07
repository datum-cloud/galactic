// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package datapath is the tailnet provider's per-attachment data path: a
// WireGuard engine from the pinned tailscale.com module, running over a TUN
// device that filters every packet between the engine and the attachment's
// packet device.
//
// The engine's own checks come first. Each device peer's WireGuard
// AllowedIPs is exactly its /128, so the engine drops a packet whose source
// is not the sending peer's address before the filter sees it. The filter
// then forwards a packet from a device into the VPC only while:
//
//   - the instance holds its lease (Table.SetForwarding);
//   - the source is a device the Table lists, so the device is in the
//     current netmap, in a shard this instance holds;
//   - the device's lease, renewed by the netmap stream, has not lapsed;
//   - the destination is one the device may reach.
//
// A packet from the packet device goes to the engine only when its
// destination is such a device. Everything else is dropped and counted in
// galactic_tailnet_provider_dropped_packets_total.
//
// On an external tailnet (Table.SetExternal) the engine is a subnet router
// for the gVPC, and the filter checks peers instead of devices. A packet
// from the tailnet forwards into the gVPC only while the instance holds its
// lease and the route, its source is a peer in the current netmap, and its
// destination is in the advertised prefixes. A packet from the gVPC goes to
// the engine only while the lease holds, its destination is such a peer and
// its source is in the advertised prefixes. Neither address is rewritten.
// The engine's own packet filter enforces the tailnet's ACL first, and
// Engine.ACLDenied counts what it drops.
package datapath
