// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"errors"
	"net"
	"testing"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// fakeECMPStore is an in-memory egress_ecmp_groups: a fakeTable whose Create
// refuses a present key, as BPF_NOEXIST does.
type fakeECMPStore struct {
	*fakeTable
}

func newFakeECMPStore() *fakeECMPStore { return &fakeECMPStore{fakeTable: newFakeTable()} }

func (f *fakeECMPStore) Create(key, value any) error {
	if _, ok := f.entries[key]; ok {
		return ebpf.ErrKeyExist
	}
	return f.Put(key, value)
}

var (
	ecmpPrefix = &net.IPNet{IP: net.ParseIP("2001:db8:100::"), Mask: net.CIDRMask(64, 128)}
	ecmpSIDA   = net.ParseIP("fc00:0:a:42::")
	ecmpSIDB   = net.ParseIP("fc00:0:b:42::")
	ecmpSIDC   = net.ParseIP("fc00:0:c:42::")
)

// resolvable stubs the resolver so each SID in ok resolves to its own link and
// every other SID fails.
func resolvable(t *testing.T, ok ...net.IP) {
	t.Helper()
	links := map[string]int{}
	for i, sid := range ok {
		links[sid.String()] = 10 + i
	}
	prev := resolveLinkAndL2Fn
	resolveLinkAndL2Fn = func(sid net.IP, _ defaultRoutePolicy) (int, net.HardwareAddr, net.HardwareAddr, error) {
		link, found := links[sid.String()]
		if !found {
			return 0, nil, nil, errors.New("unreachable in this test")
		}
		return link, net.HardwareAddr{0xAA, 0, 0, 0, 0, byte(link)}, net.HardwareAddr{0xBB, 0, 0, 0, 0, 1}, nil
	}
	t.Cleanup(func() { resolveLinkAndL2Fn = prev })
}

type ecmpFixture struct {
	routes *fakeTable
	groups *fakeECMPStore
	table  *EgressRouteTable
}

func newECMPFixture() *ecmpFixture {
	f := &ecmpFixture{routes: newFakeTable(), groups: newFakeECMPStore()}
	f.table = NewEgressRouteTable(f.routes).WithECMPGroups(f.groups)
	return f
}

// entry returns the route entry for prefix in table 42.
func (f *ecmpFixture) entry(t *testing.T, prefix *net.IPNet) (prog.UsidEgressRouteValue, bool) {
	t.Helper()
	key, err := buildKey(42, prefix)
	if err != nil {
		t.Fatalf("buildKey: %v", err)
	}
	v, ok := f.routes.entries[key]
	if !ok {
		return prog.UsidEgressRouteValue{}, false
	}
	return v.(prog.UsidEgressRouteValue), true
}

// paths returns the SIDs of the group prefix's entry names, in group order,
// with the group ID.
func (f *ecmpFixture) paths(t *testing.T, prefix *net.IPNet) ([]string, uint32) {
	t.Helper()
	v, ok := f.entry(t, prefix)
	if !ok {
		t.Fatalf("no entry for %s", prefix)
	}
	if !isECMPSentinel(v) {
		t.Fatalf("entry for %s is not an ECMP sentinel: %+v", prefix, v)
	}
	id := sentinelECMPGroup(v)
	g, ok := f.groups.entries[id]
	if !ok {
		t.Fatalf("entry for %s names group %d, which does not exist", prefix, id)
	}
	group := g.(prog.UsidEgressEcmpGroupValue)
	key, _ := buildKey(42, prefix)
	if group.Owner != key {
		t.Errorf("group %d owner = %+v, want the route's key %+v", id, group.Owner, key)
	}
	sids := make([]string, 0, int(group.Count))
	for i := range int(group.Count) {
		sids = append(sids, net.IP(group.Paths[i].Sid[:]).String())
	}
	return sids, id
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRegisterECMP_PublishesEveryResolvedPathSorted(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDB, ecmpSIDA}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	sids, _ := f.paths(t, ecmpPrefix)
	if want := []string{ecmpSIDA.String(), ecmpSIDB.String()}; !equalStrings(sids, want) {
		t.Errorf("group paths = %v, want %v sorted by SID", sids, want)
	}
	if n := len(f.groups.entries); n != 1 {
		t.Errorf("%d groups, want 1", n)
	}
}

func TestRegisterECMP_UnchangedPathsWriteNothing(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	_, first := f.paths(t, ecmpPrefix)
	// Order of preference changes, the path set does not.
	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDB, ecmpSIDA}); err != nil {
		t.Fatalf("RegisterECMP again: %v", err)
	}
	if _, second := f.paths(t, ecmpPrefix); second != first {
		t.Errorf("group moved from %d to %d with an unchanged path set", first, second)
	}
}

func TestRegisterECMP_ReplacesGroupAndDeletesOld(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB, ecmpSIDC)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	_, old := f.paths(t, ecmpPrefix)
	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB, ecmpSIDC}); err != nil {
		t.Fatalf("RegisterECMP with a third SID: %v", err)
	}
	sids, current := f.paths(t, ecmpPrefix)
	if len(sids) != 3 {
		t.Errorf("group paths = %v, want all three", sids)
	}
	if current == old {
		t.Errorf("group %d was rewritten in place; a published group must never change", old)
	}
	if _, ok := f.groups.entries[old]; ok {
		t.Errorf("replaced group %d was not deleted", old)
	}
}

func TestRegisterECMP_LeavesOutUnresolvedPaths(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDC)
	f := newECMPFixture()

	err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB, ecmpSIDC})
	if !errors.Is(err, ErrECMPPathsUnresolved) {
		t.Fatalf("RegisterECMP error = %v, want ErrECMPPathsUnresolved", err)
	}
	sids, _ := f.paths(t, ecmpPrefix)
	if want := []string{ecmpSIDA.String(), ecmpSIDC.String()}; !equalStrings(sids, want) {
		t.Errorf("group paths = %v, want the resolved %v", sids, want)
	}
}

func TestRegisterECMP_NoneResolvedLeavesEntry(t *testing.T) {
	resolvable(t, ecmpSIDA)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	before, _ := f.entry(t, ecmpPrefix)
	resolvable(t)
	err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDB, ecmpSIDC})
	if err == nil || errors.Is(err, ErrECMPPathsUnresolved) {
		t.Fatalf("RegisterECMP error = %v, want a failure that wrote nothing", err)
	}
	if after, _ := f.entry(t, ecmpPrefix); after != before {
		t.Errorf("entry changed to %+v though no SID resolved", after)
	}
}

func TestRegisterECMP_OnePathIsAPlainEntryAndFreesGroup(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP with one SID: %v", err)
	}
	v, _ := f.entry(t, ecmpPrefix)
	if isECMPSentinel(v) || !net.IP(v.Sid[:]).Equal(ecmpSIDB) {
		t.Errorf("entry = %+v, want a plain entry toward %s", v, ecmpSIDB)
	}
	if n := len(f.groups.entries); n != 0 {
		t.Errorf("%d groups left, want the replaced one deleted", n)
	}
}

func TestRegisterECMP_WithoutGroupStoreUsesFirstResolved(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDC)
	routes := newFakeTable()
	table := NewEgressRouteTable(routes)

	err := table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDB, ecmpSIDC, ecmpSIDA})
	if !errors.Is(err, ErrECMPPathsUnresolved) {
		t.Fatalf("RegisterECMP error = %v, want ErrECMPPathsUnresolved for the unresolved SID", err)
	}
	key, _ := buildKey(42, ecmpPrefix)
	v := routes.entries[key].(prog.UsidEgressRouteValue)
	if !net.IP(v.Sid[:]).Equal(ecmpSIDC) {
		t.Errorf("entry SID = %s, want %s, the first in order that resolves", net.IP(v.Sid[:]), ecmpSIDC)
	}
}

func TestUnregister_DeletesECMPGroup(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	if err := f.table.Unregister(42, ecmpPrefix); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if _, ok := f.entry(t, ecmpPrefix); ok {
		t.Errorf("entry kept after Unregister")
	}
	if n := len(f.groups.entries); n != 0 {
		t.Errorf("%d groups left after Unregister, want 0", n)
	}
}

// TestUnregister_KeepsGroupOwnedByAnotherRoute checks a group is freed only
// for the route recorded as its owner, as the kernel trie's lookup can answer
// for one prefix with a shorter prefix's sentinel.
func TestUnregister_KeepsGroupOwnedByAnotherRoute(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	_, id := f.paths(t, ecmpPrefix)
	// Another prefix's entry naming the same group, as a trie lookup bounded
	// by that prefix would answer if only the shorter one existed.
	other := mustCIDR(t, "2001:db8:100:1::/80")
	otherKey, _ := buildKey(42, other)
	f.routes.entries[otherKey] = ecmpSentinel(id)
	f.routes.order = append(f.routes.order, otherKey)

	if err := f.table.Unregister(42, other); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if _, ok := f.groups.entries[id]; !ok {
		t.Errorf("group %d deleted by a route that does not own it", id)
	}
}

func TestUnregisterIfSID_MatchesAnyECMPPath(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	if err := f.table.UnregisterIfSID(42, ecmpPrefix, ecmpSIDC, PassThroughEdge); err != nil {
		t.Fatalf("UnregisterIfSID(other SID): %v", err)
	}
	if _, ok := f.entry(t, ecmpPrefix); !ok {
		t.Fatalf("entry removed for a SID none of its paths uses")
	}
	if err := f.table.UnregisterIfSID(42, ecmpPrefix, ecmpSIDB, PassThroughEdge); err != nil {
		t.Fatalf("UnregisterIfSID(path SID): %v", err)
	}
	if _, ok := f.entry(t, ecmpPrefix); ok {
		t.Errorf("entry kept though one of its paths uses the SID")
	}
	if n := len(f.groups.entries); n != 0 {
		t.Errorf("%d groups left, want 0", n)
	}
}

func TestUnregisterIfSID_PlainEntry(t *testing.T) {
	resolvable(t, ecmpSIDA)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	if err := f.table.UnregisterIfSID(42, ecmpPrefix, ecmpSIDB, PassThroughEdge); err != nil {
		t.Fatalf("UnregisterIfSID: %v", err)
	}
	if _, ok := f.entry(t, ecmpPrefix); !ok {
		t.Fatalf("entry toward %s removed for another SID", ecmpSIDA)
	}
	if err := f.table.UnregisterIfSID(42, ecmpPrefix, ecmpSIDA, PassThroughEdge); err != nil {
		t.Fatalf("UnregisterIfSID: %v", err)
	}
	if _, ok := f.entry(t, ecmpPrefix); ok {
		t.Errorf("entry toward %s kept", ecmpSIDA)
	}
}

func TestPruneECMPGroups_DeletesOnlyOrphans(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	_, live := f.paths(t, ecmpPrefix)
	key, _ := buildKey(42, ecmpPrefix)
	orphan := live + 1
	f.groups.entries[orphan] = prog.UsidEgressEcmpGroupValue{Count: 1, Owner: key}
	f.groups.order = append(f.groups.order, orphan)

	n, err := f.table.PruneECMPGroups()
	if err != nil {
		t.Fatalf("PruneECMPGroups: %v", err)
	}
	if n != 1 {
		t.Errorf("pruned %d groups, want 1", n)
	}
	if _, ok := f.groups.entries[orphan]; ok {
		t.Errorf("orphan group %d kept", orphan)
	}
	if _, ok := f.groups.entries[live]; !ok {
		t.Errorf("live group %d pruned", live)
	}
}

func TestRefresh_LeavesECMPSentinelsAlone(t *testing.T) {
	resolvable(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	before, _ := f.entry(t, ecmpPrefix)
	result, err := f.table.Refresh(map[uint32]struct{}{}, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if result.Refreshed != 0 || result.Unresolved != 0 {
		t.Errorf("Refresh touched the ECMP entry: %+v", result)
	}
	if after, _ := f.entry(t, ecmpPrefix); after != before {
		t.Errorf("entry changed from %+v to %+v", before, after)
	}
}
