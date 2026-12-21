// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sort"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
)

const (
	// ecmpSentinelIfindex marks an egress_route_table entry that names an
	// ECMP group rather than one SID. It mirrors usid.c's
	// USID_EGRESS_ECMP_SENTINEL.
	ecmpSentinelIfindex uint32 = 0xFFFFFFFE

	// MaxECMPPaths is how many paths one ECMP group holds, mirroring
	// USID_EGRESS_ECMP_MAX_PATHS.
	MaxECMPPaths = 8

	// ecmpAllocAttempts bounds how many random group IDs RegisterECMP tries
	// before giving up. The map holds at most 16384 of 2^32 IDs, so a second
	// attempt is already rare.
	ecmpAllocAttempts = 16
)

// ErrECMPPathsUnresolved is wrapped by RegisterECMP's error when it wrote the
// route but left out at least one SID whose next hop did not resolve. The
// caller should try again later to add the missing paths.
var ErrECMPPathsUnresolved = errors.New("some ECMP paths did not resolve")

// ECMPGroupStore is egress_ecmp_groups' storage. Create must fail with an
// error matching ebpf.ErrKeyExist when key is present, which makes claiming a
// group ID atomic across writers.
type ECMPGroupStore interface {
	Create(key, value any) error
	Lookup(key, valueOut any) error
	Delete(key any) error
	Iterate() usidmap.Iterator
}

// KernelECMPGroupStore adapts the loaded egress_ecmp_groups map to
// ECMPGroupStore.
type KernelECMPGroupStore struct {
	Map *ebpf.Map
}

func (k KernelECMPGroupStore) Create(key, value any) error {
	return k.Map.Update(key, value, ebpf.UpdateNoExist)
}
func (k KernelECMPGroupStore) Lookup(key, valueOut any) error { return k.Map.Lookup(key, valueOut) }
func (k KernelECMPGroupStore) Delete(key any) error           { return k.Map.Delete(key) }
func (k KernelECMPGroupStore) Iterate() usidmap.Iterator      { return k.Map.Iterate() }

// WithECMPGroups gives t the egress_ecmp_groups store RegisterECMP publishes
// into, and returns t. Without one, as against a datapath older than the map,
// RegisterECMP installs only the first SID that resolves.
func (t *EgressRouteTable) WithECMPGroups(store ECMPGroupStore) *EgressRouteTable {
	t.ecmp = store
	return t
}

// ecmpSentinel builds the sentinel value naming groupID.
func ecmpSentinel(groupID uint32) prog.UsidEgressRouteValue {
	value := prog.UsidEgressRouteValue{LinkIfindex: ecmpSentinelIfindex}
	binary.NativeEndian.PutUint32(value.Sid[0:4], groupID)
	return value
}

func isECMPSentinel(value prog.UsidEgressRouteValue) bool {
	return value.LinkIfindex == ecmpSentinelIfindex
}

func sentinelECMPGroup(value prog.UsidEgressRouteValue) uint32 {
	return binary.NativeEndian.Uint32(value.Sid[0:4])
}

// RegisterECMP installs or replaces egress_route_table's entry for prefix in
// Linux VRF table tableID, encapsulating toward sids, which the caller lists
// in its order of preference.
//
// Each SID's next hop is resolved here, as Register does, and a SID that does
// not resolve is left out. With no SID resolving, the entry is left as it was
// and the error says why. With one, or with no ECMP group store, the entry
// encapsulates toward the first SID that resolves. With two or more, the
// entry becomes an ECMP sentinel naming a new group of them, sorted by SID so
// every node spreads flows the same way, and capped at MaxECMPPaths. The old
// group, if the entry named one, is deleted once nothing points at it.
//
// An entry already naming a group with exactly these paths is left alone, so
// calling this again with nothing changed writes nothing.
//
// When it wrote the entry but left out a SID, the error wraps
// ErrECMPPathsUnresolved.
//
// A SID matching only a default route is left out unless opts include
// AllowDefaultRoute. Even then it is left out, and counts as unresolved, when
// another SID has a specific route; see dropDefaultOnlyPaths.
func (t *EgressRouteTable) RegisterECMP(
	tableID uint32, prefix *net.IPNet, sids []net.IP, opts ...ResolveOption,
) error {
	policy := newResolveConfig(opts).policy
	key, err := buildKey(tableID, prefix)
	if err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register ecmp: %w", err)
	}
	if len(sids) == 0 {
		return fmt.Errorf("egressroutemap: egress_route_table: register ecmp table=%d prefix=%s: no SID given",
			tableID, prefix)
	}

	var (
		paths      []prog.UsidEgressRouteValue
		unresolved []error
		seen       = map[[16]byte]bool{}
	)
	for _, sid := range sids {
		rawSID, err := sidTo16(sid)
		if err != nil {
			return fmt.Errorf("egressroutemap: egress_route_table: register ecmp: %w", err)
		}
		if seen[rawSID] {
			continue
		}
		seen[rawSID] = true
		linkIndex, dmac, smac, err := resolveLinkAndL2Fn(sid, policy)
		if err != nil {
			unresolved = append(unresolved, fmt.Errorf("sid %s: %w", sid, err))
			continue
		}
		path := prog.UsidEgressRouteValue{Sid: rawSID, LinkIfindex: uint32(linkIndex)} //nolint:gosec // a kernel ifindex
		copy(path.Dmac[:], dmac)
		copy(path.Smac[:], smac)
		paths = append(paths, path)
	}
	if policy == allowDefault {
		paths, unresolved = dropDefaultOnlyPaths(paths, unresolved)
	}
	if len(paths) == 0 {
		return fmt.Errorf("egressroutemap: egress_route_table: register ecmp table=%d prefix=%s: no SID resolved: %w",
			tableID, prefix, errors.Join(unresolved...))
	}

	oldGroup, hadGroup := t.ownedECMPGroup(key)

	var value prog.UsidEgressRouteValue
	switch {
	case len(paths) == 1 || t.ecmp == nil:
		value = paths[0]
	default:
		sort.Slice(paths, func(i, j int) bool { return bytes.Compare(paths[i].Sid[:], paths[j].Sid[:]) < 0 })
		if len(paths) > MaxECMPPaths {
			slog.Warn("egressroutemap: register ecmp: more SIDs resolved than a group holds; using the lowest",
				"table", tableID, "prefix", prefix, "resolved", len(paths), "max", MaxECMPPaths)
			paths = paths[:MaxECMPPaths]
		}
		group := prog.UsidEgressEcmpGroupValue{Count: uint32(len(paths)), Owner: key} //nolint:gosec // at most MaxECMPPaths
		copy(group.Paths[:], paths)
		if hadGroup && t.sameECMPGroup(oldGroup, group) {
			return unresolvedErr(tableID, prefix, unresolved)
		}
		groupID, err := t.createECMPGroup(group)
		if err != nil {
			return fmt.Errorf("egressroutemap: egress_route_table: register ecmp table=%d prefix=%s: %w",
				tableID, prefix, err)
		}
		value = ecmpSentinel(groupID)
		if err := t.table.Put(key, value); err != nil {
			_ = t.ecmp.Delete(groupID)
			return fmt.Errorf("egressroutemap: egress_route_table: register ecmp table=%d prefix=%s: %w",
				tableID, prefix, err)
		}
		t.deleteECMPGroup(oldGroup, hadGroup)
		return unresolvedErr(tableID, prefix, unresolved)
	}

	if err := t.table.Put(key, value); err != nil {
		return fmt.Errorf("egressroutemap: egress_route_table: register ecmp table=%d prefix=%s: %w",
			tableID, prefix, err)
	}
	t.deleteECMPGroup(oldGroup, hadGroup)
	return unresolvedErr(tableID, prefix, unresolved)
}

// specificRouteFn fails when sid matches only a default route. It is an
// override point so tests can say which SIDs those are without a host routing
// table.
var specificRouteFn = rejectDefaultRoute

// dropDefaultOnlyPaths leaves out every path whose SID matches only a default
// route when another path's SID has a specific route, adding one error per path
// left out to unresolved. The fabric advertises a specific route to every SID
// it reaches, so a SID beside them left with only the default has lost that
// route, most likely because its node died. Keeping it would send it a share of
// the flows until BGP withdraws the route.
//
// A SID at a site reached over the Internet matches only the default too, so
// when no path has a specific route every path is kept.
func dropDefaultOnlyPaths(
	paths []prog.UsidEgressRouteValue, unresolved []error,
) ([]prog.UsidEgressRouteValue, []error) {
	if len(paths) < 2 {
		return paths, unresolved
	}
	var (
		specific []prog.UsidEgressRouteValue
		dropped  []error
	)
	for _, path := range paths {
		sid := net.IP(path.Sid[:])
		if err := specificRouteFn(sid); err != nil {
			dropped = append(dropped, fmt.Errorf("sid %s: %w", sid, err))
			continue
		}
		specific = append(specific, path)
	}
	if len(specific) == 0 || len(dropped) == 0 {
		return paths, unresolved
	}
	return specific, append(unresolved, dropped...)
}

func unresolvedErr(tableID uint32, prefix *net.IPNet, unresolved []error) error {
	if len(unresolved) == 0 {
		return nil
	}
	return fmt.Errorf("egressroutemap: egress_route_table: register ecmp table=%d prefix=%s: %w: %w",
		tableID, prefix, ErrECMPPathsUnresolved, errors.Join(unresolved...))
}

// ownedECMPGroup returns the group key's own entry names, if it is an ECMP
// sentinel. The trie's lookup can answer with a shorter prefix's entry, so a
// group counts only when it records key as its owner.
func (t *EgressRouteTable) ownedECMPGroup(key prog.UsidEgressRouteKey) (uint32, bool) {
	if t.ecmp == nil {
		return 0, false
	}
	var value prog.UsidEgressRouteValue
	if err := t.table.Lookup(key, &value); err != nil || !isECMPSentinel(value) {
		return 0, false
	}
	groupID := sentinelECMPGroup(value)
	var group prog.UsidEgressEcmpGroupValue
	if err := t.ecmp.Lookup(groupID, &group); err != nil || group.Owner != key {
		return 0, false
	}
	return groupID, true
}

func (t *EgressRouteTable) sameECMPGroup(groupID uint32, want prog.UsidEgressEcmpGroupValue) bool {
	var got prog.UsidEgressEcmpGroupValue
	if err := t.ecmp.Lookup(groupID, &got); err != nil {
		return false
	}
	return got == want
}

// createECMPGroup publishes group under an unused random ID.
func (t *EgressRouteTable) createECMPGroup(group prog.UsidEgressEcmpGroupValue) (uint32, error) {
	var errs []error
	for range ecmpAllocAttempts {
		groupID := rand.Uint32() //nolint:gosec // an identifier, not a secret
		err := t.ecmp.Create(groupID, group)
		if err == nil {
			return groupID, nil
		}
		if !errors.Is(err, ebpf.ErrKeyExist) {
			return 0, fmt.Errorf("create ecmp group: %w", err)
		}
		errs = append(errs, err)
	}
	return 0, fmt.Errorf("create ecmp group: no free ID after %d attempts: %w", ecmpAllocAttempts, errors.Join(errs...))
}

// deleteECMPGroup deletes a group nothing points at any more. A failure leaves
// an orphan, which PruneECMPGroups removes later, so it is logged rather than
// returned.
func (t *EgressRouteTable) deleteECMPGroup(groupID uint32, ok bool) {
	if !ok {
		return
	}
	if err := t.ecmp.Delete(groupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		slog.Warn("egressroutemap: could not delete a replaced ECMP group; it is pruned later",
			"group", groupID, "err", err)
	}
}

// ecmpGroupHasSID reports whether the group key's own entry names includes
// sid.
func (t *EgressRouteTable) ecmpGroupHasSID(key prog.UsidEgressRouteKey, sid [16]byte) bool {
	groupID, ok := t.ownedECMPGroup(key)
	if !ok {
		return false
	}
	var group prog.UsidEgressEcmpGroupValue
	if err := t.ecmp.Lookup(groupID, &group); err != nil {
		return false
	}
	for i := 0; i < int(group.Count) && i < MaxECMPPaths; i++ {
		if group.Paths[i].Sid == sid {
			return true
		}
	}
	return false
}

// PruneECMPGroups deletes every group no egress_route_table entry names, such
// as one left behind when its writer exited between publishing a new group
// and deleting the old one, and returns how many it deleted. The caller must
// hold off its own RegisterECMP calls meanwhile, since a group it has just
// created is not named by its route until the write after.
func (t *EgressRouteTable) PruneECMPGroups() (int, error) {
	if t.ecmp == nil {
		return 0, nil
	}
	var (
		groupID uint32
		group   prog.UsidEgressEcmpGroupValue
		orphans []uint32
	)
	iter := t.ecmp.Iterate()
	for iter.Next(&groupID, &group) {
		var value prog.UsidEgressRouteValue
		err := t.table.Lookup(group.Owner, &value)
		if err == nil && isECMPSentinel(value) && sentinelECMPGroup(value) == groupID {
			continue
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, fmt.Errorf("egressroutemap: egress_ecmp_groups: prune: look up owner: %w", err)
		}
		orphans = append(orphans, groupID)
	}
	if err := iter.Err(); err != nil {
		return 0, fmt.Errorf("egressroutemap: egress_ecmp_groups: prune: iterate: %w", err)
	}
	pruned := 0
	for _, id := range orphans {
		if err := t.ecmp.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return pruned, fmt.Errorf("egressroutemap: egress_ecmp_groups: prune group %d: %w", id, err)
		}
		pruned++
	}
	return pruned, nil
}
