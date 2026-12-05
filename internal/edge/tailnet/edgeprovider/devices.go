// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"net/netip"
	"slices"
	"time"

	"tailscale.com/types/key"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

// shardsInUse returns how many of t's shards have issued an address.
func shardsInUse(t *galacticv1alpha1.Tailnet) int {
	n := t.Status.NextDeviceIndex
	if n <= 0 {
		return 0
	}
	return int(min((n+tailnet.SlotsPerShard-1)/tailnet.SlotsPerShard, tailnet.Shards))
}

// assignedShards returns the shards of t in use that slot of slots holds:
// shard j when j mod slots is slot.
func assignedShards(t *galacticv1alpha1.Tailnet, slot, slots int) ([]netip.Prefix, error) {
	all, err := tailnet.ShardPrefixes(t)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for j := range shardsInUse(t) {
		if j%slots == slot {
			out = append(out, all[j])
		}
	}
	return out, nil
}

// destinations parses the tailnet's destinations.
func destinations(t *galacticv1alpha1.Tailnet) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range t.Spec.Destinations {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() {
			out = append(out, p.Masked())
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return slices.Compact(out)
}

// joinDevices returns the devices the attachment forwards for: each peer
// of nm whose node key is an active TailnetDevice of t, at that device's
// /128, in a shard of held. A device's destinations are its allowed
// destinations that t still lists. now is the wall clock, against which a
// device's registration expires.
//
// The netmap decides which devices are present and the API decides what
// they may do, so deleting or disabling a device stops it even when the
// control server's netmap lags.
func joinDevices(t *galacticv1alpha1.Tailnet, nm datapath.Netmap, devices []galacticv1alpha1.TailnetDevice,
	held map[netip.Prefix]bool, now time.Time) []datapath.Device {
	byKey := map[key.NodePublic]*galacticv1alpha1.TailnetDevice{}
	for i := range devices {
		d := &devices[i]
		var k key.NodePublic
		if k.UnmarshalText([]byte(d.Spec.NodeKey)) != nil || tailnet.CheckReference(t, d.Spec.TailnetRef) != nil {
			continue
		}
		byKey[k] = d
	}
	tailnetDests := destinations(t)
	var out []datapath.Device
	for _, p := range nm.Peers {
		d := byKey[p.Key]
		if d == nil || !d.Spec.Enabled || !now.Before(d.Spec.ExpiresAt.Time) {
			continue
		}
		addr, err := netip.ParseAddr(d.Spec.Address)
		if err != nil || !addr.Is6() {
			continue
		}
		shard, err := netip.ParsePrefix(d.Spec.Shard)
		if err != nil || !held[shard] || !shard.Contains(addr) {
			continue
		}
		// The netmap gives the peer exactly the device's /128.
		if len(p.Addresses) != 1 || p.Addresses[0] != netip.PrefixFrom(addr, 128) {
			continue
		}
		var dests []netip.Prefix
		for _, s := range d.Spec.AllowedDestinations {
			if pp, err := netip.ParsePrefix(s); err == nil && slices.Contains(tailnetDests, pp.Masked()) {
				dests = append(dests, pp.Masked())
			}
		}
		out = append(out, datapath.Device{Key: p.Key, Address: addr, Destinations: dests})
	}
	return out
}
