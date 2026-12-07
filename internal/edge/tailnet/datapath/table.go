// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/types/key"
)

// DefaultDeviceLease is how long a device forwards after the netmap stream
// last renewed it.
const DefaultDeviceLease = 10 * time.Minute

// Clock returns a monotonic instant that never steps with wall-clock
// changes, such as internal/edge/timing.BootClock.
type Clock func() time.Duration

// Device is one device the attachment forwards for.
type Device struct {
	// Key is the device's node key, for logs.
	Key key.NodePublic
	// Address is the device's /128, its only source address.
	Address netip.Addr
	// Destinations are the VPC prefixes the device may send to.
	Destinations []netip.Prefix
}

// Table holds the devices one attachment forwards for, each with a lease,
// and whether the instance may forward at all. The packet path reads it
// without locks.
type Table struct {
	clock Clock
	lease time.Duration

	// mu serializes writers.
	mu      sync.Mutex
	devices atomic.Pointer[map[netip.Addr]*entry]
	// forwardUntil is the instant, on the table's clock, the attachment
	// stops forwarding: the instance lease's deadline.
	forwardUntil atomic.Int64
	// external, once set, replaces the device checks with an external
	// tailnet's (SetExternal).
	external atomic.Pointer[externalTable]
}

// External is what the table of an external tailnet's attachment forwards
// by. Packets pass between the tailnet's peers and the gVPC's advertised
// prefixes. In Routed mode neither address is rewritten. In Translated mode
// a peer's tailnet address is rewritten to its gVPC address and back, by
// Mappings; gVPC addresses never are.
type External struct {
	// Peers are the tailnet addresses of the peers in the engine's current
	// netmap. In Translated mode a peer forwards only with a mapping too.
	Peers []netip.Addr
	// Translated maps peers to their gVPC addresses by Mappings.
	Translated bool
	// Mappings are the gVPC address of each peer, by its current tailnet
	// address, in Translated mode.
	Mappings []Mapping
	// Advertised are the gVPC prefixes the engine advertises.
	Advertised []netip.Prefix
	// Primary is set while the instance holds the tailnet's route to the
	// gVPC: the tailnet has made its engine the primary router for every
	// advertised prefix.
	Primary bool
}

// Mapping is one tailnet peer's address in the gVPC.
type Mapping struct {
	// Tailnet is the peer's current tailnet address.
	Tailnet netip.Addr
	// Mapped is the peer's /128 in the gVPC.
	Mapped netip.Addr
}

type externalTable struct {
	peers      map[netip.Addr]struct{}
	advertised []netip.Prefix
	primary    bool
	// translated tables rewrite by toMapped and toTailnet, which hold only
	// peers.
	translated bool
	toMapped   map[netip.Addr]netip.Addr
	toTailnet  map[netip.Addr]netip.Addr
}

// SetExternal makes the table an external tailnet's and replaces what it
// forwards by with x. A peer not in x stops forwarding at once. Peers have
// no lease of their own: the instance lease bounds them all. In Translated
// mode a peer without a mapping does not forward, and a mapping whose
// tailnet or gVPC address another mapping also holds is dropped.
func (t *Table) SetExternal(x External) {
	e := &externalTable{peers: make(map[netip.Addr]struct{}, len(x.Peers)),
		advertised: slices.Clone(x.Advertised), primary: x.Primary, translated: x.Translated}
	for _, a := range x.Peers {
		if a.Is6() && !a.Is4In6() {
			e.peers[a] = struct{}{}
		}
	}
	if x.Translated {
		e.toMapped, e.toTailnet = translations(x.Mappings, e.peers)
		for a := range e.peers {
			if _, ok := e.toMapped[a]; !ok {
				delete(e.peers, a)
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.external.Store(e)
}

// NarrowAdvertised drops from an external table's advertised prefixes
// every one not in advertised, keeping its peers and primary state. It
// never adds a prefix, so it can withdraw a prefix before the netmap that
// SetExternal needs has been read. A table that is not external is left
// alone.
func (t *Table) NarrowAdvertised(advertised []netip.Prefix) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.external.Load()
	if cur == nil {
		return
	}
	kept := slices.DeleteFunc(slices.Clone(cur.advertised), func(p netip.Prefix) bool {
		return !slices.Contains(advertised, p)
	})
	if len(kept) == len(cur.advertised) {
		return
	}
	next := *cur
	next.advertised = kept
	t.external.Store(&next)
}

// HasPeer reports whether the table is an external tailnet's and forwards
// for the peer at addr.
func (t *Table) HasPeer(addr netip.Addr) bool {
	e := t.external.Load()
	if e == nil {
		return false
	}
	_, ok := e.peers[addr]
	return ok
}

type entry struct {
	key          key.NodePublic
	destinations []netip.Prefix
	// deadline is the instant, on the table's clock, the device stops
	// forwarding unless renewed.
	deadline atomic.Int64
}

// NewTable returns an empty table that does not forward. lease is how long
// a renewal keeps a device forwarding; zero uses DefaultDeviceLease.
func NewTable(clock Clock, lease time.Duration) *Table {
	if lease <= 0 {
		lease = DefaultDeviceLease
	}
	t := &Table{clock: clock, lease: lease}
	t.devices.Store(&map[netip.Addr]*entry{})
	return t
}

// Update replaces the table's devices with ds. A device not in ds stops
// forwarding at once. A device new to the table gets a full lease, since
// the netmap that lists it has just arrived. A device already in the table
// keeps its deadline unless renew is set, so an update made for an API
// change does not stand in for the netmap stream.
func (t *Table) Update(ds []Device, renew bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.devices.Load()
	next := make(map[netip.Addr]*entry, len(ds))
	deadline := int64(t.clock() + t.lease)
	for _, d := range ds {
		if !d.Address.Is6() || d.Address.Is4In6() {
			continue
		}
		e := &entry{key: d.Key, destinations: slices.Clone(d.Destinations)}
		if prev, ok := old[d.Address]; ok && prev.key == d.Key && !renew {
			e.deadline.Store(prev.deadline.Load())
		} else {
			e.deadline.Store(deadline)
		}
		next[d.Address] = e
	}
	t.devices.Store(&next)
}

// Renew extends the lease of every device in the table, as the netmap
// stream does while it is up.
func (t *Table) Renew() {
	t.mu.Lock()
	defer t.mu.Unlock()
	deadline := int64(t.clock() + t.lease)
	for _, e := range *t.devices.Load() {
		e.deadline.Store(deadline)
	}
}

// ForwardUntil lets the attachment forward until deadline, on the table's
// clock: the instance lease's deadline. Each renewal moves it on, so the
// packet path stops at the deadline even when renewals stall.
func (t *Table) ForwardUntil(deadline time.Duration) { t.forwardUntil.Store(int64(deadline)) }

// SetForwarding lets the attachment forward with no deadline, or stops it.
func (t *Table) SetForwarding(on bool) {
	if on {
		t.forwardUntil.Store(math.MaxInt64)
		return
	}
	t.forwardUntil.Store(0)
}

// Forwarding reports whether the attachment forwards now.
func (t *Table) Forwarding() bool { return int64(t.clock()) < t.forwardUntil.Load() }

// Len returns how many devices the table holds, live or lapsed.
func (t *Table) Len() int { return len(*t.devices.Load()) }

// Has reports whether the table holds a device at addr with node key k,
// live or lapsed.
func (t *Table) Has(addr netip.Addr, k key.NodePublic) bool {
	e, ok := (*t.devices.Load())[addr]
	return ok && e.key == k
}

// Drop reasons, the reason label of droppedPackets. The device reasons are
// a hosted tailnet's; the peer reasons an external tailnet's.
const (
	dropNotForwarding     = "not_forwarding"
	dropMalformed         = "malformed"
	dropUnsupportedHeader = "unsupported_header"
	dropUnknownDevice     = "unknown_device"
	dropLeaseExpired      = "device_lease_expired"
	dropNotAllowed        = "destination_not_allowed"
	dropNotPrimary        = "not_primary"
	dropUnknownPeer       = "unknown_peer"
	dropNotAdvertised     = "source_not_advertised"
	dropACLDenied         = "acl_denied"
	directionToVPC        = "to_vpc"
	directionToDevices    = "to_devices"
)

// dropReasons are the reasons a packet can be dropped for in each
// direction. acl_denied is the engine's own filter's, toward the gVPC.
var dropReasons = map[string][]string{
	directionToVPC: {dropNotForwarding, dropMalformed, dropUnknownDevice, dropLeaseExpired, dropNotAllowed,
		dropNotPrimary, dropUnknownPeer, dropACLDenied, dropUnsupportedHeader},
	directionToDevices: {dropNotForwarding, dropMalformed, dropUnknownDevice, dropLeaseExpired, dropUnknownPeer,
		dropNotAdvertised, dropUnsupportedHeader},
}

// live returns the device at addr if it may forward at now, or the reason
// it may not.
func (t *Table) live(addr netip.Addr, now int64) (*entry, string) {
	e, ok := (*t.devices.Load())[addr]
	if !ok {
		return nil, dropUnknownDevice
	}
	if now >= e.deadline.Load() {
		return nil, dropLeaseExpired
	}
	return e, ""
}

// checkToVPC returns "" when pkt, which the engine decrypted from a
// device, may go to the packet device, or the reason it may not. In
// Translated mode it rewrites a packet it passes to its gVPC addresses.
func (t *Table) checkToVPC(pkt []byte) string {
	now := int64(t.clock())
	if now >= t.forwardUntil.Load() {
		return dropNotForwarding
	}
	src, dst, ok := addresses(pkt)
	if !ok {
		return dropMalformed
	}
	if x := t.external.Load(); x != nil {
		reason := x.checkToVPC(src, dst)
		if reason == "" && x.translated {
			reason = translateToVPC(pkt, x.toMapped)
		}
		return reason
	}
	e, reason := t.live(src, now)
	if e == nil {
		return reason
	}
	for _, p := range e.destinations {
		if p.Contains(dst) {
			return ""
		}
	}
	return dropNotAllowed
}

// checkToDevice returns "" when pkt, read from the packet device, may go to
// the engine, or the reason it may not. In Translated mode it rewrites a
// packet it passes to its tailnet addresses.
func (t *Table) checkToDevice(pkt []byte) string {
	now := int64(t.clock())
	if now >= t.forwardUntil.Load() {
		return dropNotForwarding
	}
	src, dst, ok := addresses(pkt)
	if !ok {
		return dropMalformed
	}
	if x := t.external.Load(); x != nil {
		if !x.translated {
			return x.checkToTailnet(src, dst)
		}
		peer, ok := x.toTailnet[dst]
		if !ok {
			return dropUnknownPeer
		}
		reason := x.checkToTailnet(src, peer)
		if reason == "" {
			reason = translateToTailnet(pkt, x.toTailnet)
		}
		return reason
	}
	_, reason := t.live(dst, now)
	return reason
}

// checkToVPC checks a packet from a tailnet peer to the gVPC: the instance
// must hold the route, the source must be a current peer, and the
// destination must be advertised.
func (x *externalTable) checkToVPC(src, dst netip.Addr) string {
	if !x.primary {
		return dropNotPrimary
	}
	if _, ok := x.peers[src]; !ok {
		return dropUnknownPeer
	}
	if !containsAddr(x.advertised, dst) {
		return dropNotAllowed
	}
	return ""
}

// checkToTailnet checks a packet from the gVPC to a tailnet peer: the
// destination must be a current peer, and the source must be advertised.
func (x *externalTable) checkToTailnet(src, dst netip.Addr) string {
	if _, ok := x.peers[dst]; !ok {
		return dropUnknownPeer
	}
	if !containsAddr(x.advertised, src) {
		return dropNotAdvertised
	}
	return ""
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// addresses returns an IPv6 packet's source and destination. Devices have
// no IPv4 address, so anything else is malformed.
func addresses(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 40 || pkt[0]>>4 != 6 {
		return netip.Addr{}, netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40])), true
}
