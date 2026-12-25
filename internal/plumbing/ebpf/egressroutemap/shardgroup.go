// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"go.datum.net/galactic/internal/maglev"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
)

// The shard group layout, mirroring usid.c's USID_EGRESS_* constants. bpf2go
// generates no symbol for a #define, so each value is named once here.
const (
	// NAT66ShardGroup is the group a node with no published group gives the
	// ::/0 route. Every group keeps its class once published, so a group ID
	// is a class's identity and not a position in the configured list.
	NAT66ShardGroup uint32 = 0

	// MaxShardGroups is how many groups egress_shard_groups holds: NAT66 and
	// up to MaxNAT64Groups NAT64 prefixes.
	MaxShardGroups = 4

	// MaxNAT64Groups is how many NAT64 prefixes hashed mode can serve.
	MaxNAT64Groups = MaxShardGroups - 1

	// MaxShardsPerGroup is how many shards one group holds.
	MaxShardsPerGroup = 32

	// ShardMaglevTableSize is the number of slots in a group's Maglev table.
	ShardMaglevTableSize = 1021

	// groupSentinelIfindex marks an egress_route_table entry that names a
	// shard group rather than one shard.
	groupSentinelIfindex uint32 = math.MaxUint32

	// shardSlotNone marks a Maglev slot with no shard.
	shardSlotNone uint8 = 0xFF

	groupFlagEnabled     uint32 = 1 << 0
	groupFlagHashFlow    uint32 = 1 << 1
	groupFlagClosing     uint32 = 1 << 2
	groupFlagPreferLocal uint32 = 1 << 3
	groupFlagSoleShard   uint32 = 1 << 4

	shardFlagAlive    uint32 = 1 << 0
	shardFlagDraining uint32 = 1 << 1
	shardFlagLocal    uint32 = 1 << 2
	shardFlagStandby  uint32 = 1 << 3
	shardFlagHeld     uint32 = 1 << 4

	classKindNAT66 uint8 = 1
	classKindNAT64 uint8 = 2
)

// DefaultPinIdle is how long a tenant address stays pinned to its shard after
// its last packet: the egress shard's longest idle timeout, the 2 h 4 min
// RFC 5382 asks for an established TCP session. A pin then never outlives the
// shard session it protects.
const DefaultPinIdle = 2*time.Hour + 4*time.Minute

// WellKnownPrefix is the RFC 6052 NAT64 Well-Known Prefix, which a shard
// translates when its status says translatesWellKnownPrefix.
var WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// HashMode selects what a shard group hashes to place a packet.
type HashMode uint8

const (
	// HashSource hashes the tenant's source address, so every connection
	// from one address uses one shard and one public address (RFC 4787
	// REQ-2, paired pooling). The default.
	HashSource HashMode = iota

	// HashFlow hashes the 5-tuple, spreading one heavy tenant address over
	// every shard. It gives up paired pooling: one address appears from
	// several public addresses.
	HashFlow
)

// String returns the mode's configuration spelling.
func (m HashMode) String() string {
	if m == HashFlow {
		return "flow"
	}
	return "source"
}

// TranslationClass is what a group translates: NAT66, for the ::/0 route, or
// NAT64 toward one prefix, for that prefix's route. A group's members are only
// the shards that can translate its class.
type TranslationClass struct {
	// NAT64 is false for NAT66.
	NAT64 bool
	// Prefix is the NAT64 /96. Unset for NAT66.
	Prefix netip.Prefix
}

// NAT66Class is the class of the ::/0 route.
var NAT66Class = TranslationClass{}

// NAT64Class is the class of the route toward prefix.
func NAT64Class(prefix netip.Prefix) TranslationClass {
	return TranslationClass{NAT64: true, Prefix: prefix.Masked()}
}

// String returns the class as a metric label: nat66, or nat64:<prefix>.
func (c TranslationClass) String() string {
	if !c.NAT64 {
		return "nat66"
	}
	return "nat64:" + c.Prefix.String()
}

func (c TranslationClass) encode(value *prog.UsidEgressShardGroupValue) {
	value.ClassKind = classKindNAT66
	value.ClassPrefix = [16]byte{}
	if c.NAT64 {
		value.ClassKind = classKindNAT64
		value.ClassPrefix = c.Prefix.Addr().As16()
	}
}

func decodeClass(value prog.UsidEgressShardGroupValue) (TranslationClass, bool) {
	switch value.ClassKind {
	case classKindNAT66:
		return NAT66Class, true
	case classKindNAT64:
		return NAT64Class(netip.PrefixFrom(netip.AddrFrom16(value.ClassPrefix), 96)), true
	}
	return TranslationClass{}, false
}

// ClassForRoute returns the class an egress route toward prefix needs: NAT66
// for the IPv6 default, NAT64 for any other IPv6 prefix.
func ClassForRoute(prefix *net.IPNet) (TranslationClass, bool) {
	addr, ok := netip.AddrFromSlice(prefix.IP)
	if !ok {
		return TranslationClass{}, false
	}
	ones, bits := prefix.Mask.Size()
	if bits != 128 || addr.Unmap().Is4() {
		return TranslationClass{}, false
	}
	if ones == 0 {
		return NAT66Class, true
	}
	return NAT64Class(netip.PrefixFrom(addr, ones)), true
}

// GroupPolicy is how a shard group places tenants and what it translates.
type GroupPolicy struct {
	Class TranslationClass
	Hash  HashMode
	// PinIdle is how long a pin outlives its last packet. Zero turns pins
	// off, leaving placement to the Maglev table alone.
	PinIdle time.Duration
	// Closing marks the group as being retired; see ShardGroupTable.Close.
	Closing bool
	// Ineligible is how many of the cluster's shards cannot translate Class.
	// Recorded for the metrics only.
	Ineligible int
	// PreferLocal makes the local view send every new tenant address to the
	// local member while it is alive and not draining, instead of giving it
	// one Maglev share. Otherwise the local view's Maglev table spreads
	// tenants over the remote members alone, as the base view does. The base
	// view is the same either way, and a live pin still wins.
	PreferLocal bool
	// SoleClusterShard records that the cluster has exactly one EgressShard,
	// counted before any readiness or translation filter, and that it runs
	// on this node: a single-node site. Only CNI ADD reads it, through
	// GroupStatus.OnlyLocal; the datapath ignores it.
	SoleClusterShard bool
}

// ShardCandidate is one shard a group may use. SID's Argument is ignored: the
// group stores each shard's base SID and the datapath writes each tenant's
// Argument into it per packet.
type ShardCandidate struct {
	SID net.IP
	// Draining keeps the shard out of the Maglev table, so it takes no new
	// tenant address, while its pins keep working.
	Draining bool
	// Local marks a shard running on this node. Its SID is not resolved:
	// this node originates the shard's locator itself, so the SID has no
	// route over an uplink and never will. A local shard is never alive in
	// the base view and takes no tenant from this node over the underlay, the
	// same as in ordered mode, but it is reported as local rather than
	// unreachable, since nothing is wrong. It is alive in the local view,
	// which serves the VPCs with an egress_local_shard row.
	Local bool
	// Standby marks a NAT64 standby shard: its IPv4 address is attracted to
	// a sibling shard's node while that sibling is up, so replies to it never
	// reach it. In a NAT64 group, Apply holds a standby out of the class while
	// any shard without the flag is alive, and lets it serve only when none
	// is. A NAT66 group ignores it.
	Standby bool
}

// ShardState reports one group member.
type ShardState struct {
	// SID is the shard's base SID.
	SID netip.Addr
	// Slot is the shard's index within its group.
	Slot int
	// Generation identifies the shard's tenure of its slot.
	Generation uint32
	// Alive reports that the SID resolved to an uplink neighbor.
	Alive bool
	// Draining echoes the candidate's Draining.
	Draining bool
	// Local echoes the candidate's Local.
	Local bool
	// Standby echoes the candidate's Standby.
	Standby bool
	// Held reports that a standby shard is held out of the class because a
	// shard without Standby is alive to serve it. A held shard resolves but
	// is not alive: it takes no new tenant and no pin to it is honoured.
	Held bool
	// Stale reports that the shard's neighbor entry did not resolve and it
	// stays alive on the next hop the group last published for it, for up to
	// ShardNeighborGrace. Err says why it did not resolve.
	Stale bool
	// Err is why the SID did not resolve, when it did not.
	Err error
	// Assigned reports that this Apply gave the shard its slot, so nothing
	// counted in the slot before belongs to it.
	Assigned bool
}

// Active reports whether the shard takes new tenant addresses. A held shard
// is never alive, so it is never active.
func (s ShardState) Active() bool { return s.Alive && !s.Draining }

// GroupResult reports what Apply found and published.
type GroupResult struct {
	// Changed reports that Apply published a new snapshot.
	Changed bool
	// LocalView reports that the group has a local view, published for the
	// VPCs with an egress_local_shard row: a local candidate exists and the
	// table has a local view store.
	LocalView bool
	// LocalChanged reports that Apply published a new local view, or
	// disabled the one it had.
	LocalChanged bool
	// Generation is the group's publication count after Apply.
	Generation uint32
	// Shards is every candidate, ordered by base SID.
	Shards []ShardState
}

// Active counts the shards taking new tenant addresses.
func (r GroupResult) Active() int {
	n := 0
	for _, s := range r.Shards {
		if s.Active() {
			n++
		}
	}
	return n
}

// Stale counts the shards serving on their last published next hop; see
// ShardState.Stale.
func (r GroupResult) Stale() int {
	n := 0
	for _, s := range r.Shards {
		if s.Stale {
			n++
		}
	}
	return n
}

// GroupStatus is a group's published state, as CNI ADD and the metrics read
// it.
type GroupStatus struct {
	// Present reports that a snapshot has ever been published for the group.
	Present bool
	// Enabled reports that the group carries traffic.
	Enabled bool
	// Closing reports that the cluster is moving back to ordered mode: no
	// new route should name the group.
	Closing bool
	// Class is what the group translates.
	Class TranslationClass
	// Candidates counts the shards eligible for Class.
	Candidates int
	// Active counts the shards taking new tenant addresses.
	Active int
	// Ineligible counts the cluster's shards that cannot translate Class.
	Ineligible int
	// Local counts the members that run on this node.
	Local int
	// LocalActive counts the members taking new tenant addresses in the
	// group's local view, which a VPC with an egress_local_shard row reads.
	// It is 0 when the table publishes no local view, the group has none, or
	// the local view cannot be read.
	LocalActive int
	// SoleClusterShard echoes GroupPolicy.SoleClusterShard.
	SoleClusterShard bool
	// Generation is the publication count.
	Generation uint32
}

// Open reports whether a new route may name the group.
func (s GroupStatus) Open() bool { return s.Enabled && !s.Closing }

// OnlyLocal reports a single-node site: the cluster's only EgressShard runs
// on this node, it is the group's one candidate, and it takes new tenant
// addresses through the local view, where it serves the node's tenants
// through each VPC's service-internal veth pair. The base view never makes a
// local member active, so Active is 0 there. A draining shard is not
// counted. Nor is a group on a cluster with any other EgressShard, even one
// that is not ready and so not a candidate.
func (s GroupStatus) OnlyLocal() bool {
	return s.SoleClusterShard && s.Candidates == 1 && s.Local == 1 && s.Active == 0 && s.LocalActive > 0
}

// GroupStore reads and publishes whole group snapshots. Publish must make the
// new snapshot visible to the datapath in one step, or not at all.
type GroupStore interface {
	// Load returns groupID's published snapshot, and false when none has
	// been published.
	Load(groupID uint32) (prog.UsidEgressShardGroupValue, bool, error)
	// Publish replaces groupID's snapshot with value.
	Publish(groupID uint32, value prog.UsidEgressShardGroupValue) error
}

// ShardGroupTable builds and publishes the egress shard groups. galactic-cni's
// installer is the only writer; CNI ADD and the metrics only read.
//
// Slot generations. Every member slot carries a generation identifying the
// shard's tenure of it, and a pin is honoured only while the slot still
// carries the generation it recorded. A generation is allocated from the
// group's next_slot_generation, which is published in the snapshot, and from
// highWater, which also counts generations allocated for snapshots this
// process built but failed to publish. Neither ever goes down: disabling a
// group keeps next_slot_generation, and a restarted process starts from the
// published value. A generation the published value does not cover was only
// ever in a snapshot that was never published, so no packet saw it and no pin
// can hold it. The counter is 32 bits and skips 0 on wrap, which takes four
// billion slot assignments; a pin lives at most PinIdle, so a wrapped value
// cannot meet a pin still holding it.
type ShardGroupTable struct {
	store GroupStore
	// local, when set, holds each group's local view
	// (egress_shard_local_groups): the same members, slots and generations,
	// built as if this node's own shard resolved. Nil publishes none.
	local GroupStore

	mu        sync.Mutex
	highWater [MaxShardGroups]uint32
	grace     *NeighborGrace
}

// UseNeighborGrace makes Apply keep a member whose neighbor entry stops
// resolving alive on its last published next hop, for ShardNeighborGrace as
// tracked by grace. Without it, such a member stops being alive at once.
func (g *ShardGroupTable) UseNeighborGrace(grace *NeighborGrace) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.grace = grace
}

// NewShardGroupTable wraps store. Production callers use
// OpenPinnedShardGroupTable; tests pass a fake.
func NewShardGroupTable(store GroupStore) *ShardGroupTable {
	return &ShardGroupTable{store: store}
}

// WithLocalView makes g publish each group's local view into local, and
// returns g. Without it Apply publishes the base view alone.
func (g *ShardGroupTable) WithLocalView(local GroupStore) *ShardGroupTable {
	g.local = local
	return g
}

// BaseShardSID returns sid with its Argument and Slot cleared: the identity a
// group stores a shard under. An address that is not a well-formed uSID is an
// error.
func BaseShardSID(sid net.IP) (netip.Addr, error) {
	fields, err := decodeSID(sid)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("egress shard SID %s: %w", sid, err)
	}
	fields.Argument, fields.Slot = 0, 0
	base, err := uformat.Encode(fields)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("egress shard SID %s: %w", sid, err)
	}
	return base, nil
}

func checkGroup(groupID uint32) error {
	if groupID >= MaxShardGroups {
		return fmt.Errorf("egressroutemap: shard group %d out of range", groupID)
	}
	return nil
}

// load reads groupID's snapshot, an absent one reading as the zero value.
func (g *ShardGroupTable) load(groupID uint32) (prog.UsidEgressShardGroupValue, bool, error) {
	if err := checkGroup(groupID); err != nil {
		return prog.UsidEgressShardGroupValue{}, false, err
	}
	value, ok, err := g.store.Load(groupID)
	if err != nil {
		return prog.UsidEgressShardGroupValue{}, false, fmt.Errorf("egressroutemap: read shard group %d: %w", groupID, err)
	}
	return value, ok, nil
}

// Status reads groupID's published state: the base view, and for a group
// with a local member the local view's Active as well. A local view that
// cannot be read leaves LocalActive at 0 rather than fail the status, which
// FindClass and the sweeps need.
func (g *ShardGroupTable) Status(groupID uint32) (GroupStatus, error) {
	value, ok, err := g.load(groupID)
	if err != nil || !ok {
		return GroupStatus{}, err
	}
	class, _ := decodeClass(value)
	status := GroupStatus{
		Present:    true,
		Enabled:    value.Flags&groupFlagEnabled != 0,
		Closing:    value.Flags&groupFlagClosing != 0,
		Class:      class,
		Candidates: int(value.Candidates),
		Active:     int(value.Active),
		Ineligible: int(value.Ineligible),
		Generation: value.Generation,

		SoleClusterShard: value.Flags&groupFlagSoleShard != 0,
	}
	for _, s := range value.Shards {
		if slotOccupied(s) && s.Flags&shardFlagLocal != 0 {
			status.Local++
		}
	}
	if status.Local == 0 || g.local == nil {
		return status, nil
	}
	view, ok, err := g.local.Load(groupID)
	if viewClass, known := decodeClass(view); err == nil && ok && known && viewClass == class &&
		view.Flags&groupFlagEnabled != 0 {
		status.LocalActive = int(view.Active)
	}
	return status, nil
}

// FindClass returns the group whose published class is class: the open one
// when there is one, since a retired group of the same class is closing, and
// otherwise the lowest-numbered.
func (g *ShardGroupTable) FindClass(class TranslationClass) (uint32, GroupStatus, bool, error) {
	var (
		foundID     uint32
		foundStatus GroupStatus
		found       bool
	)
	for id := range uint32(MaxShardGroups) {
		status, err := g.Status(id)
		if err != nil {
			return 0, GroupStatus{}, false, err
		}
		if !status.Present || status.Class != class {
			continue
		}
		if status.Open() {
			return id, status, true, nil
		}
		if !found {
			foundID, foundStatus, found = id, status, true
		}
	}
	return foundID, foundStatus, found, nil
}

// AnyOpen reports whether any group may take new routes: hashed mode is in
// force on this node.
func (g *ShardGroupTable) AnyOpen() (bool, error) {
	for id := range uint32(MaxShardGroups) {
		status, err := g.Status(id)
		if err != nil {
			return false, err
		}
		if status.Open() {
			return true, nil
		}
	}
	return false, nil
}

// Members returns groupID's occupied slots, ordered by slot.
func (g *ShardGroupTable) Members(groupID uint32) ([]ShardState, error) {
	value, _, err := g.load(groupID)
	if err != nil {
		return nil, err
	}
	var members []ShardState
	for i, s := range value.Shards {
		if !slotOccupied(s) {
			continue
		}
		members = append(members, ShardState{
			SID:        netip.AddrFrom16(s.Sid),
			Slot:       i,
			Generation: s.Generation,
			Alive:      s.Flags&shardFlagAlive != 0,
			Draining:   s.Flags&shardFlagDraining != 0,
			Local:      s.Flags&shardFlagLocal != 0,
			Standby:    s.Flags&shardFlagStandby != 0,
			Held:       s.Flags&shardFlagHeld != 0,
		})
	}
	return members, nil
}

func slotOccupied(s prog.UsidEgressShardMember) bool {
	return s.Sid != [16]byte{}
}

// shardBackend is one active shard as a Maglev backend.
type shardBackend struct {
	sid  netip.Addr
	slot int
}

func (b shardBackend) Key() string { return b.sid.String() }

// allocator hands out slot generations for one build: from the larger of the
// published counter and this process's high-water mark, never 0.
type allocator struct{ next uint32 }

func (a *allocator) take() uint32 {
	if a.next == 0 {
		a.next = 1
	}
	g := a.next
	a.next++
	return g
}

// Apply makes groupID serve exactly candidates under policy and publishes the
// result as one snapshot.
//
// Every candidate's SID is resolved to an uplink next hop here, as Register
// does for a single shard, and only a shard that resolves is alive. With a
// NeighborGrace in use, a shard that was alive and whose route still leaves
// through the same link stays alive on its published next hop while only its
// neighbor entry fails to resolve, for up to ShardNeighborGrace. A local
// candidate is not resolved and is never alive. The Maglev
// table spreads tenant addresses over the alive shards that are not draining.
// Every node computes the same table from the same set, whatever slots the
// shards occupy locally.
//
// In a NAT64 group, a standby candidate that resolves is held rather than
// alive while any candidate without Standby is alive, draining or not: a
// draining sibling still attracts the standby's replies. A held shard keeps
// its slot and generation but is not alive, so it gets no share of the Maglev
// table and the datapath stops honouring every pin to it. Each Apply decides
// afresh, so a standby takes tenants as soon as its last alive sibling stops
// resolving and is held again once one resolves.
//
// A shard keeps its slot, and the slot keeps its generation, for as long as
// the shard stays a candidate of the same class, so a rebuild leaves its pins
// intact. A new shard takes the lowest free slot under a fresh generation.
// Nothing is published when nothing changed.
func (g *ShardGroupTable) Apply(groupID uint32, policy GroupPolicy, candidates []ShardCandidate) (GroupResult, error) {
	wanted, err := canonicalCandidates(candidates)
	if err != nil {
		return GroupResult{}, err
	}
	if len(wanted) > MaxShardsPerGroup {
		return GroupResult{}, fmt.Errorf("egressroutemap: %d egress shards exceed the group limit of %d",
			len(wanted), MaxShardsPerGroup)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	current, _, err := g.load(groupID)
	if err != nil {
		return GroupResult{}, err
	}
	previous := current.Shards
	if class, ok := decodeClass(current); ok && class.String() != policy.Class.String() {
		// A group that changes class starts afresh: no member keeps its
		// slot, so no pin made for the old class survives.
		previous = [MaxShardsPerGroup]prog.UsidEgressShardMember{}
	}
	alloc := allocator{next: max(current.NextSlotGeneration, g.highWater[groupID])}

	assignment := assignSlots(previous, wanted)
	resolved := resolveShards(wanted)
	stale := g.grace.hold(groupID, previous, assignment, wanted, resolved)
	hold := policy.Class.NAT64 && anyPrimaryAlive(wanted, resolved)

	var (
		value       prog.UsidEgressShardGroupValue
		result      = GroupResult{Generation: current.Generation}
		backends    []maglev.Backend
		generations = make(map[netip.Addr]uint32, len(wanted))
	)
	for _, c := range wanted {
		slot := assignment[c.sid]
		hop := resolved[c.sid]
		member := prog.UsidEgressShardMember{Sid: c.sid.As16(), Generation: previous[slot].Generation}
		assigned := !slotOccupied(previous[slot]) || netip.AddrFrom16(previous[slot].Sid) != c.sid ||
			member.Generation == 0
		if assigned {
			member.Generation = alloc.take()
		}
		held := hold && c.standby && !c.local && hop.err == nil
		alive := !c.local && hop.err == nil && !held
		if alive {
			member.Flags |= shardFlagAlive
			member.LinkIfindex = uint32(hop.hop.link) //nolint:gosec // a kernel ifindex
			copy(member.Dmac[:], hop.hop.dmac)
			copy(member.Smac[:], hop.hop.smac)
		}
		if c.draining {
			member.Flags |= shardFlagDraining
		}
		if c.local {
			member.Flags |= shardFlagLocal
		}
		if c.standby && policy.Class.NAT64 {
			member.Flags |= shardFlagStandby
		}
		if held {
			member.Flags |= shardFlagHeld
		}
		value.Shards[slot] = member
		generations[c.sid] = member.Generation

		state := ShardState{
			SID: c.sid, Slot: slot, Generation: member.Generation, Alive: alive,
			Draining: c.draining, Local: c.local, Standby: member.Flags&shardFlagStandby != 0, Held: held,
			Err: hop.err, Assigned: assigned,
		}
		if err, ok := stale[c.sid]; ok {
			state.Stale, state.Err = true, err
		}
		result.Shards = append(result.Shards, state)
		if state.Active() {
			backends = append(backends, shardBackend{sid: c.sid, slot: slot})
		}
	}
	// The high-water mark moves before publishing, so a failed publication
	// never hands the same generation out twice.
	g.highWater[groupID] = alloc.next

	if err := fillGroupValue(&value, policy, len(wanted), backends); err != nil {
		return GroupResult{}, err
	}
	value.NextSlotGeneration = alloc.next
	value.Generation = current.Generation
	if value != current {
		value.Generation = current.Generation + 1
		if err := g.store.Publish(groupID, value); err != nil {
			return result, fmt.Errorf("egressroutemap: publish shard group %d: %w", groupID, err)
		}
		result.Generation = value.Generation
		result.Changed = true
	}
	if g.local == nil {
		return result, nil
	}
	view, changed, err := g.applyLocalView(groupID, policy, wanted, assignment, generations, resolved, alloc.next)
	result.LocalView, result.LocalChanged = view, changed
	if err != nil {
		return result, err
	}
	return result, nil
}

// applyLocalView publishes groupID's local view: the members, slots and
// generations Apply just gave the base view, with each local candidate
// resolved as alive. It has no link or L2 addresses, since the datapath
// never encapsulates toward it, and the NAT64 standby hold counts it as a
// primary that resolved. Under policy.PreferLocal, a local member that is
// alive and not draining takes every Maglev slot, and when it is not, the
// slots go to the remote members alone. With no local candidate the local
// view is disabled, so the datapath reads the base view. It reports whether
// a local view is published and whether anything changed. Called with g.mu
// held.
func (g *ShardGroupTable) applyLocalView(
	groupID uint32, policy GroupPolicy, wanted []candidate, assignment map[netip.Addr]int,
	generations map[netip.Addr]uint32, resolved map[netip.Addr]resolution, nextGeneration uint32,
) (bool, bool, error) {
	current, _, err := g.local.Load(groupID)
	if err != nil {
		return false, false, fmt.Errorf("egressroutemap: read local view of shard group %d: %w", groupID, err)
	}
	hasLocal := false
	for _, c := range wanted {
		hasLocal = hasLocal || c.local
	}
	if !hasLocal {
		if current.Flags&groupFlagEnabled == 0 {
			return false, false, nil
		}
		disabled := disabledValue(current, nextGeneration)
		disabled.Generation = current.Generation + 1
		if err := g.local.Publish(groupID, disabled); err != nil {
			return false, false, fmt.Errorf("egressroutemap: disable local view of shard group %d: %w", groupID, err)
		}
		return false, true, nil
	}

	resolvedHere := func(c candidate) bool { return c.local || resolved[c.sid].err == nil }
	hold := false
	if policy.Class.NAT64 {
		for _, c := range wanted {
			if !c.standby && resolvedHere(c) {
				hold = true
			}
		}
	}
	var (
		value    prog.UsidEgressShardGroupValue
		backends []maglev.Backend
	)
	for _, c := range wanted {
		slot := assignment[c.sid]
		member := prog.UsidEgressShardMember{Sid: c.sid.As16(), Generation: generations[c.sid]}
		held := hold && c.standby && resolvedHere(c)
		alive := resolvedHere(c) && !held
		if alive {
			member.Flags |= shardFlagAlive
			if !c.local {
				hop := resolved[c.sid].hop
				member.LinkIfindex = uint32(hop.link) //nolint:gosec // a kernel ifindex
				copy(member.Dmac[:], hop.dmac)
				copy(member.Smac[:], hop.smac)
			}
		}
		if c.draining {
			member.Flags |= shardFlagDraining
		}
		if c.local {
			member.Flags |= shardFlagLocal
		}
		if c.standby && policy.Class.NAT64 {
			member.Flags |= shardFlagStandby
		}
		if held {
			member.Flags |= shardFlagHeld
		}
		value.Shards[slot] = member
		if alive && !c.draining {
			backends = append(backends, shardBackend{sid: c.sid, slot: slot})
		}
	}
	if policy.PreferLocal {
		backends = preferLocalBackends(backends, wanted)
	}
	if err := fillGroupValue(&value, policy, len(wanted), backends); err != nil {
		return true, false, err
	}
	if policy.PreferLocal {
		// Recorded so Close can rebuild the same local view.
		value.Flags |= groupFlagPreferLocal
	}
	value.NextSlotGeneration = nextGeneration
	value.Generation = current.Generation
	if value == current {
		return true, false, nil
	}
	value.Generation = current.Generation + 1
	if err := g.local.Publish(groupID, value); err != nil {
		return true, false, fmt.Errorf("egressroutemap: publish local view of shard group %d: %w", groupID, err)
	}
	return true, true, nil
}

// preferLocalBackends returns the local members among backends, the alive
// and not draining members, so they take every Maglev slot, and returns
// backends unchanged, the remote members alone, when there are none. The
// remote members keep their flags and next hops, so their pins stay live.
// The local view's Active then counts the local members, not the pool;
// Status reads the base view for that.
func preferLocalBackends(backends []maglev.Backend, wanted []candidate) []maglev.Backend {
	local := map[netip.Addr]bool{}
	for _, c := range wanted {
		if c.local {
			local[c.sid] = true
		}
	}
	var preferred []maglev.Backend
	for _, b := range backends {
		if sb, ok := b.(shardBackend); ok && local[sb.sid] {
			preferred = append(preferred, b)
		}
	}
	if len(preferred) == 0 {
		return backends
	}
	return preferred
}

// disabledValue is current with no members and traffic off, keeping its
// class and generation counter.
func disabledValue(current prog.UsidEgressShardGroupValue, nextGeneration uint32) prog.UsidEgressShardGroupValue {
	disabled := prog.UsidEgressShardGroupValue{
		Generation:         current.Generation,
		NextSlotGeneration: max(current.NextSlotGeneration, nextGeneration),
		ClassKind:          current.ClassKind,
		ClassPrefix:        current.ClassPrefix,
	}
	for i := range disabled.Maglev {
		disabled.Maglev[i] = shardSlotNone
	}
	return disabled
}

// Close marks groupID as being retired, for the move back to ordered mode. The
// datapath keeps forwarding through it, with its members' next hops
// re-resolved, so a route still naming it works; CNI ADD sees it closing and
// writes no new route naming it. A group that is not enabled is left alone.
// It reports whether the group is closing afterwards.
func (g *ShardGroupTable) Close(groupID uint32) (bool, error) {
	value, ok, err := g.load(groupID)
	if err != nil || !ok || value.Flags&groupFlagEnabled == 0 {
		return false, err
	}
	class, _ := decodeClass(value)
	policy := GroupPolicy{
		Class:      class,
		PinIdle:    time.Duration(value.PinIdleSec) * time.Second,
		Closing:    true,
		Ineligible: int(value.Ineligible),

		SoleClusterShard: value.Flags&groupFlagSoleShard != 0,
	}
	if value.Flags&groupFlagHashFlow != 0 {
		policy.Hash = HashFlow
	}
	if g.local != nil {
		// Only the local view records PreferLocal; the base view is the
		// same either way.
		lv, _, err := g.local.Load(groupID)
		if err != nil {
			return false, fmt.Errorf("egressroutemap: read local view of shard group %d: %w", groupID, err)
		}
		policy.PreferLocal = lv.Flags&groupFlagEnabled != 0 && lv.Flags&groupFlagPreferLocal != 0
	}
	var candidates []ShardCandidate
	for _, s := range value.Shards {
		if slotOccupied(s) {
			candidates = append(candidates, ShardCandidate{
				SID:      net.IP(netip.AddrFrom16(s.Sid).AsSlice()),
				Draining: s.Flags&shardFlagDraining != 0,
				Local:    s.Flags&shardFlagLocal != 0,
				Standby:  s.Flags&shardFlagStandby != 0,
			})
		}
	}
	if _, err := g.Apply(groupID, policy, candidates); err != nil {
		return false, err
	}
	return true, nil
}

// Disable publishes groupID with no members and traffic off, which is what
// ordered mode leaves behind. A route still naming it drops until Refresh
// moves it back onto a single shard, so callers disable a group only once no
// route names it. The class and the generation counter are kept. It reports
// whether anything changed.
func (g *ShardGroupTable) Disable(groupID uint32) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	current, ok, err := g.load(groupID)
	if err != nil || !ok {
		return false, err
	}
	changed := false
	// The local view goes first: a packet that still reads it while the
	// base view is being disabled is placed as before, never on a member
	// the base view has already dropped.
	if g.local != nil {
		lv, _, err := g.local.Load(groupID)
		if err != nil {
			return false, fmt.Errorf("egressroutemap: read local view of shard group %d: %w", groupID, err)
		}
		if lv.Flags&groupFlagEnabled != 0 {
			ld := disabledValue(lv, g.highWater[groupID])
			ld.Generation = lv.Generation + 1
			if err := g.local.Publish(groupID, ld); err != nil {
				return false, fmt.Errorf("egressroutemap: disable local view of shard group %d: %w", groupID, err)
			}
			changed = true
		}
	}
	disabled := disabledValue(current, g.highWater[groupID])
	if disabled == current {
		return changed, nil
	}
	disabled.Generation = current.Generation + 1
	if err := g.store.Publish(groupID, disabled); err != nil {
		return false, fmt.Errorf("egressroutemap: disable shard group %d: %w", groupID, err)
	}
	return true, nil
}

// candidate is a ShardCandidate reduced to its base SID.
type candidate struct {
	sid      netip.Addr
	draining bool
	local    bool
	standby  bool
}

// canonicalCandidates reduces candidates to base SIDs, ordered by SID. A
// shard listed twice is draining, local, or a standby, if either listing says
// so.
func canonicalCandidates(candidates []ShardCandidate) ([]candidate, error) {
	bySID := map[netip.Addr]candidate{}
	for _, c := range candidates {
		base, err := BaseShardSID(c.SID)
		if err != nil {
			return nil, fmt.Errorf("egressroutemap: %w", err)
		}
		prev := bySID[base]
		bySID[base] = candidate{
			sid: base, draining: prev.draining || c.Draining, local: prev.local || c.Local,
			standby: prev.standby || c.Standby,
		}
	}
	out := make([]candidate, 0, len(bySID))
	for _, c := range bySID {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].sid.Less(out[j].sid) })
	return out, nil
}

// assignSlots keeps every wanted shard already in a slot there, and gives each
// new one the lowest slot no wanted shard holds.
func assignSlots(slots [MaxShardsPerGroup]prog.UsidEgressShardMember, wanted []candidate) map[netip.Addr]int {
	assignment := make(map[netip.Addr]int, len(wanted))
	taken := map[int]bool{}
	isWanted := make(map[netip.Addr]bool, len(wanted))
	for _, c := range wanted {
		isWanted[c.sid] = true
	}
	for i, s := range slots {
		sid := netip.AddrFrom16(s.Sid)
		if slotOccupied(s) && isWanted[sid] {
			if _, dup := assignment[sid]; !dup {
				assignment[sid] = i
				taken[i] = true
			}
		}
	}
	next := 0
	for _, c := range wanted {
		if _, ok := assignment[c.sid]; ok {
			continue
		}
		for taken[next] {
			next++
		}
		assignment[c.sid] = next
		taken[next] = true
	}
	return assignment
}

// anyPrimaryAlive reports whether a wanted shard without Standby resolved, so
// it can serve the class and the standbys are held. A local shard does not
// count: this node cannot send it tenants.
func anyPrimaryAlive(wanted []candidate, resolved map[netip.Addr]resolution) bool {
	for _, c := range wanted {
		if !c.standby && !c.local && resolved[c.sid].err == nil {
			return true
		}
	}
	return false
}

// resolveShards resolves every wanted shard's next hop, except a local one's.
func resolveShards(wanted []candidate) map[netip.Addr]resolution {
	out := make(map[netip.Addr]resolution, len(wanted))
	for _, c := range wanted {
		if c.local {
			continue
		}
		link, dmac, smac, err := resolveLinkAndL2Fn(net.IP(c.sid.AsSlice()), rejectDefault)
		out[c.sid] = resolution{hop: nextHop{link: link, dmac: dmac, smac: smac}, err: err}
	}
	return out
}

// fillGroupValue fills an enabled group's header and Maglev table over
// backends. With no backend every slot is shardSlotNone.
func fillGroupValue(
	value *prog.UsidEgressShardGroupValue, policy GroupPolicy, candidates int, backends []maglev.Backend,
) error {
	value.Flags = groupFlagEnabled
	if policy.Hash == HashFlow {
		value.Flags |= groupFlagHashFlow
	}
	if policy.Closing {
		value.Flags |= groupFlagClosing
	}
	if policy.SoleClusterShard {
		value.Flags |= groupFlagSoleShard
	}
	policy.Class.encode(value)
	value.Candidates = uint16(candidates)                             //nolint:gosec // bounded by MaxShardsPerGroup
	value.Active = uint16(len(backends))                              //nolint:gosec // bounded by MaxShardsPerGroup
	value.Ineligible = uint16(min(policy.Ineligible, math.MaxUint16)) //nolint:gosec // clamped
	value.PinIdleSec = uint32(policy.PinIdle / time.Second)           //nolint:gosec // a configured duration
	for i := range value.Maglev {
		value.Maglev[i] = shardSlotNone
	}
	if len(backends) == 0 {
		return nil
	}
	table, err := maglev.New(backends, ShardMaglevTableSize)
	if err != nil {
		return fmt.Errorf("egressroutemap: build shard Maglev table: %w", err)
	}
	for i := range value.Maglev {
		value.Maglev[i] = uint8(table.Lookup(uint64(i)).(shardBackend).slot) //nolint:gosec // slot < MaxShardsPerGroup
	}
	return nil
}
