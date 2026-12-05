// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"cmp"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// allowAll is every node's packet filter. Traffic policy applies in the
// provider and the VPC, not in the clients.
var allowAll = []tailcfg.FilterRule{{
	SrcIPs:   []string{"*"},
	DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRangeAny}},
}}

// builtMap is one node's map and the time it next changes without an API
// change: the earliest expiry among the node and its peers.
type builtMap struct {
	res  *tailcfg.MapResponse
	wake time.Time
}

// active reports whether d may forward at now: enabled and not expired.
func active(d *galacticv1alpha1.TailnetDevice, now time.Time) bool {
	return d.Spec.Enabled && now.Before(d.Spec.ExpiresAt.Time)
}

// buildNetmap returns n's map at now.
func (s *Server) buildNetmap(ctx context.Context, n *node, now time.Time) (*builtMap, error) {
	t := n.tailnet
	self, err := s.selfNode(n)
	if err != nil {
		return nil, err
	}
	nm := &builtMap{res: &tailcfg.MapResponse{
		Node:         self,
		DERPMap:      &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{}, OmitDefaultRegions: true},
		PacketFilter: allowAll,
		Domain:       t.Name,
		UserProfiles: []tailcfg.UserProfile{{ID: userID(t), LoginName: t.Name, DisplayName: t.Name}},
	}}
	if n.device != nil {
		err = s.devicePeers(ctx, n, now, nm)
	} else {
		err = s.holderPeers(ctx, n, now, nm)
	}
	if err != nil {
		return nil, err
	}
	slices.SortFunc(nm.res.Peers, func(a, b *tailcfg.Node) int { return cmp.Compare(a.ID, b.ID) })
	nm.res.Peers = slices.CompactFunc(nm.res.Peers, func(a, b *tailcfg.Node) bool { return a.ID == b.ID })
	return nm, nil
}

// baseNode is the part of a node's tailcfg.Node common to its self and peer
// views.
func (s *Server) baseNode(n *node, name string) *tailcfg.Node {
	lv := s.live.get(n.key)
	tn := &tailcfg.Node{
		ID:                nodeID(n.stableID()),
		StableID:          n.stableID(),
		Name:              name + ".",
		User:              userID(n.tailnet),
		Key:               n.key,
		Machine:           n.machine,
		DiscoKey:          lv.disco,
		Endpoints:         lv.endpoints,
		HomeDERP:          lv.homeDERP,
		MachineAuthorized: true,
		Online:            new(s.sessions.online(n.key)),
		Cap:               lv.version,
	}
	if lv.hostinfo != nil {
		tn.Hostinfo = lv.hostinfo.View()
	}
	return tn
}

// selfNode is n's view of itself.
func (s *Server) selfNode(n *node) (*tailcfg.Node, error) {
	if n.device != nil {
		addr, err := deviceAddress(n.device)
		if err != nil {
			return nil, err
		}
		tn := s.baseNode(n, n.device.Name)
		tn.Addresses = []netip.Prefix{addr}
		tn.AllowedIPs = []netip.Prefix{addr}
		tn.KeyExpiry = n.device.Spec.ExpiresAt.Time
		return tn, nil
	}
	tn := s.baseNode(n, n.instance)
	tn.Addresses = []netip.Prefix{}
	tn.AllowedIPs = []netip.Prefix{}
	return tn, nil
}

// devicePeers adds a device's only peer, the accepted holder of its shard,
// reachable at the tailnet destinations the device may send to.
func (s *Server) devicePeers(ctx context.Context, n *node, now time.Time, nm *builtMap) error {
	d := n.device
	nm.wake = d.Spec.ExpiresAt.Time
	if !active(d, now) {
		return nil
	}
	shard, err := netip.ParsePrefix(d.Spec.Shard)
	if err != nil {
		return refusef("device %s/%s has shard %q", d.Namespace, d.Name, d.Spec.Shard)
	}
	holder, err := s.shardHolder(ctx, n.tailnet, shard)
	if err != nil || holder == nil {
		return err
	}
	tn := s.baseNode(holder, holder.instance)
	tn.Addresses = []netip.Prefix{holderAddress(shard)}
	tn.AllowedIPs = destinations(n.tailnet, d)
	// The holder's pod is reachable only through its slot's listener, not
	// at the addresses it reports from inside the cell.
	if s.Slots.Enabled() {
		tn.Endpoints = nil
		if slot, ok := s.slotOfInstance(ctx, holder.instance); ok {
			tn.Endpoints = s.Slots.Endpoints(slot)
		} else {
			s.Log.Debug("holder has no slot; giving its device no endpoint", "instance", holder.instance)
		}
	}
	nm.res.Peers = append(nm.res.Peers, tn)
	return nil
}

// holderPeers adds, for a provider node, every active device in the shards
// its instance holds. The node's own addresses are the first address of
// each held shard.
func (s *Server) holderPeers(ctx context.Context, n *node, now time.Time, nm *builtMap) error {
	shards, err := tailnet.ShardPrefixes(n.tailnet)
	if err != nil {
		return err
	}
	held := map[netip.Prefix]bool{}
	for _, sh := range shards {
		inst, err := s.acceptedInstance(ctx, n.tailnet, sh)
		if err != nil {
			return err
		}
		if inst == n.instance {
			held[sh] = true
			nm.res.Node.Addresses = append(nm.res.Node.Addresses, holderAddress(sh))
		}
	}
	nm.res.Node.AllowedIPs = slices.Clone(nm.res.Node.Addresses)
	if len(held) == 0 {
		return nil
	}
	var devices galacticv1alpha1.TailnetDeviceList
	if err := s.Cache.List(ctx, &devices, client.InNamespace(n.tailnet.Namespace),
		client.MatchingFields{indexDeviceTailnet: string(n.tailnet.UID)}); err != nil {
		return err
	}
	for i := range devices.Items {
		d := &devices.Items[i]
		shard, err := netip.ParsePrefix(d.Spec.Shard)
		if err != nil || !held[shard] || tailnet.CheckReference(n.tailnet, d.Spec.TailnetRef) != nil {
			continue
		}
		exp := d.Spec.ExpiresAt.Time
		if !active(d, now) {
			continue
		}
		if nm.wake.IsZero() || exp.Before(nm.wake) {
			nm.wake = exp
		}
		// The CRD keeps the address in the shard and off slot 0; checking
		// again keeps a hand-edited or corrupt device from taking another
		// node's address.
		addr, err := deviceAddress(d)
		if err != nil || !shard.Contains(addr.Addr()) || addr == holderAddress(shard) {
			continue
		}
		var nk key.NodePublic
		if nk.UnmarshalText([]byte(d.Spec.NodeKey)) != nil {
			continue
		}
		var mk key.MachinePublic
		_ = mk.UnmarshalText([]byte(d.Annotations[MachineKeyAnnotation]))
		dn := &node{key: nk, machine: mk, tailnet: n.tailnet, device: d}
		tn := s.baseNode(dn, d.Name)
		tn.Addresses = []netip.Prefix{addr}
		tn.AllowedIPs = []netip.Prefix{addr}
		tn.KeyExpiry = exp
		nm.res.Peers = append(nm.res.Peers, tn)
	}
	return nil
}

// acceptedInstance returns the EdgeInstance that holds shard's EdgeRoute
// for this provider, or "" while no holder is accepted.
func (s *Server) acceptedInstance(ctx context.Context, t *galacticv1alpha1.Tailnet, shard netip.Prefix) (
	string, error) {
	var r galacticv1alpha1.EdgeRoute
	err := s.Cache.Get(ctx, client.ObjectKey{
		Namespace: s.ProviderNamespace, Name: provider.RouteName(t.Spec.VPCRef.UID, shard),
	}, &r)
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if r.Spec.ProviderRef.Name != s.Provider || r.Spec.VPCUID != t.Spec.VPCRef.UID || r.Spec.Prefix != shard.String() ||
		r.Status.Accepted == nil || !meta.IsStatusConditionTrue(r.Status.Conditions, galacticv1alpha1.EdgeRouteAccepted) {
		return "", nil
	}
	return r.Status.Accepted.Instance, nil
}

// shardHolder returns the registered node of the instance holding shard in
// t, or nil while there is none.
func (s *Server) shardHolder(ctx context.Context, t *galacticv1alpha1.Tailnet, shard netip.Prefix) (*node, error) {
	inst, err := s.acceptedInstance(ctx, t, shard)
	if err != nil || inst == "" {
		return nil, err
	}
	var svc galacticv1alpha1.EdgeService
	if err := s.Cache.Get(ctx, client.ObjectKeyFromObject(t), &svc); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(&svc, t) {
		return nil, nil
	}
	pn, ok := providerNodes(&svc)[inst]
	if !ok {
		return nil, nil
	}
	return &node{key: pn.NodeKey, machine: pn.MachineKey, tailnet: t, instance: inst}, nil
}

// destinations are the prefixes d may send to: its allowed destinations
// that its tailnet still lists.
func destinations(t *galacticv1alpha1.Tailnet, d *galacticv1alpha1.TailnetDevice) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range d.Spec.AllowedDestinations {
		if !slices.Contains(t.Spec.Destinations, p) {
			continue
		}
		if pp, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pp)
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return out
}

// deviceAddress is d's /128.
func deviceAddress(d *galacticv1alpha1.TailnetDevice) (netip.Prefix, error) {
	a, err := netip.ParseAddr(d.Spec.Address)
	if err != nil || !a.Is6() {
		return netip.Prefix{}, refusef("device %s/%s has address %q", d.Namespace, d.Name, d.Spec.Address)
	}
	return netip.PrefixFrom(a, 128), nil
}

// holderAddress is the address a shard's holder has in the shard: its
// first address, slot 0, which no device is issued. It clears the low 32
// bits, the slot field of the allocator's /96 shards; a wider slot field
// must change both.
func holderAddress(shard netip.Prefix) netip.Prefix {
	b := shard.Masked().Addr().As16()
	binary.BigEndian.PutUint32(b[12:16], 0)
	return netip.PrefixFrom(netip.AddrFrom16(b), 128)
}
