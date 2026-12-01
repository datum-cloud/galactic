// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpattach

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
)

// fakeRetire is a dispatcher's role rows and pinned links for retire's tests.
type fakeRetire struct {
	rows     map[int]xdpdispatch.Role
	pinned   []int
	released []int
}

func (f *fakeRetire) roleRows() (map[int]xdpdispatch.Role, error) { return maps.Clone(f.rows), nil }
func (f *fakeRetire) pinnedLinks() ([]int, error)                 { return slices.Clone(f.pinned), nil }

func (f *fakeRetire) removeRole(ifindex int, role xdpdispatch.Role) error {
	if next := f.rows[ifindex] &^ role; next != 0 {
		f.rows[ifindex] = next
	} else {
		delete(f.rows, ifindex)
	}
	return nil
}

func (f *fakeRetire) release(ifindex int) error {
	f.released = append(f.released, ifindex)
	f.pinned = slices.DeleteFunc(f.pinned, func(i int) bool { return i == ifindex })
	delete(f.rows, ifindex)
	return nil
}

func indexed(l netlink.Link, index int) netlink.Link {
	l.Attrs().Index = index
	return l
}

// TestRetire_TakesOnlyTheRoleOffAndReleasesWhatNobodyUses is issue #1552:
// after a side moves from its bond members to a VLAN netdevice, the members
// lose the datapath's role, and the dispatcher comes off each one no other
// datapath uses. The VLAN keeps both, and so does the other datapath's
// interface.
func TestRetire_TakesOnlyTheRoleOffAndReleasesWhatNobodyUses(t *testing.T) {
	const (
		vlan, member1, member2, shared, foreign = 10, 11, 12, 13, 14
	)
	newSetHost(t,
		plainLink("bond0.101", vlan), plainLink("eth1", member1), plainLink("eth2", member2),
		plainLink("eth3", shared), plainLink("eth4", foreign))
	f := &fakeRetire{
		rows: map[int]xdpdispatch.Role{
			vlan:    xdpdispatch.RolePublicLB,
			member1: xdpdispatch.RolePublicLB,
			member2: xdpdispatch.RolePublicLB,
			shared:  xdpdispatch.RolePublicLB | xdpdispatch.RoleEgress,
			foreign: xdpdispatch.RoleEgress,
		},
		pinned: []int{vlan, member1, member2, shared, foreign},
	}

	pending, err := retire(f, xdpdispatch.RolePublicLB, []int{vlan})
	if err != nil || len(pending) != 0 {
		t.Fatalf("retire = %v, %v; want nothing pending", pending, err)
	}
	if !slices.Equal(f.released, []int{member1, member2}) {
		t.Errorf("released %v, want the members %v only", f.released, []int{member1, member2})
	}
	want := map[int]xdpdispatch.Role{
		vlan: xdpdispatch.RolePublicLB, shared: xdpdispatch.RoleEgress, foreign: xdpdispatch.RoleEgress,
	}
	if !maps.Equal(f.rows, want) {
		t.Errorf("roles %v, want %v", f.rows, want)
	}
}

// TestRetire_ReleasesARolelessLinkLeftBehind covers a link an earlier pass
// took the role off but could not detach: it carries no role, so the next pass
// releases it.
func TestRetire_ReleasesARolelessLinkLeftBehind(t *testing.T) {
	newSetHost(t, plainLink("eth0", 5), plainLink("eth1", 6))
	f := &fakeRetire{rows: map[int]xdpdispatch.Role{6: xdpdispatch.RoleEgress}, pinned: []int{5, 6}}

	if pending, err := retire(f, xdpdispatch.RoleEgress, []int{6}); err != nil || len(pending) != 0 {
		t.Fatalf("retire = %v, %v", pending, err)
	}
	if !slices.Equal(f.released, []int{5}) {
		t.Errorf("released %v, want [5]", f.released)
	}
}

// TestRetire_KeepsAMemberWhoseBounceWouldIsolateTheBond detaches through the
// attach guard: a member that is the only one of its bond carrying traffic
// loses the role at once, so it claims nothing, but keeps the dispatcher until
// a sibling carries traffic again.
func TestRetire_KeepsAMemberWhoseBounceWouldIsolateTheBond(t *testing.T) {
	h := newSetHost(t, lacpMaster(),
		indexed(slaveLink(gateSlave, netlink.BondLinkUp, lacpCarrying), 21),
		indexed(slaveLink(gateSlaveSib, netlink.BondLinkDown, 0), 22),
	)
	f := &fakeRetire{rows: map[int]xdpdispatch.Role{21: xdpdispatch.RoleEgress}, pinned: []int{21}}

	pending, err := retire(f, xdpdispatch.RoleEgress, nil)
	if err != nil || !slices.Equal(pending, []string{gateSlave}) {
		t.Fatalf("retire = %v, %v; want [%s] pending", pending, err, gateSlave)
	}
	if len(f.released) != 0 || len(f.rows) != 0 {
		t.Errorf("released %v, roles %v; want the role gone and the link kept", f.released, f.rows)
	}

	h.links[gateSlaveSib] = indexed(slaveLink(gateSlaveSib, netlink.BondLinkUp, lacpCarrying), 22)
	if pending, err := retire(f, xdpdispatch.RoleEgress, nil); err != nil || len(pending) != 0 {
		t.Fatalf("retire = %v, %v once a sibling carries traffic", pending, err)
	}
	if !slices.Equal(f.released, []int{21}) {
		t.Errorf("released %v, want [21]", f.released)
	}
}

// TestRetire_WaitsForEachMemberBeforeTheNext defers the rest of the bond
// while a detached member has not rejoined it.
func TestRetire_WaitsForEachMemberBeforeTheNext(t *testing.T) {
	newSetHost(t, lacpMaster(),
		indexed(slaveLink(gateSlave, netlink.BondLinkUp, lacpSyncOnly), 31),
		indexed(slaveLink(gateSlaveSib, netlink.BondLinkUp, lacpCarrying), 32),
	)
	orig := BondReadyTimeout
	BondReadyTimeout = 0
	t.Cleanup(func() { BondReadyTimeout = orig })
	f := &fakeRetire{rows: map[int]xdpdispatch.Role{}, pinned: []int{31, 32}}

	pending, err := retire(f, xdpdispatch.RoleEgress, nil)
	if err != nil || !slices.Equal(pending, []string{gateSlaveSib}) {
		t.Fatalf("retire = %v, %v; want [%s] deferred", pending, err, gateSlaveSib)
	}
	if !slices.Equal(f.released, []int{31}) {
		t.Errorf("released %v, want only [31] while it has not rejoined", f.released)
	}
}

// TestSet_RetireDetachesWhatIsNoLongerDesired is the direct-mode side of
// issue #1552: Reconcile never detaches, Retire does.
func TestSet_RetireDetachesWhatIsNoLongerDesired(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 2), plainLink(testUplink1, 3))
	s, fakes := newTestSet(t, testUplink0, testUplink1)

	s.Reconcile([]string{testUplink1})
	if fakes[0].closed {
		t.Fatalf("Reconcile detached %s", testUplink0)
	}
	if pending := s.Retire([]string{testUplink1}); len(pending) != 0 {
		t.Fatalf("Retire pending %v", pending)
	}
	if !fakes[0].closed || fakes[1].closed {
		t.Errorf("closed %s=%v %s=%v, want only %s", testUplink0, fakes[0].closed, testUplink1, fakes[1].closed,
			testUplink0)
	}
	if got := s.Attached(); !slices.Equal(got, []string{testUplink1}) {
		t.Errorf("Attached = %v, want [%s]", got, testUplink1)
	}
}

// TestSet_RetireKeepsAMemberWhoseBounceWouldIsolateTheBond applies the
// attach guard to a detach.
func TestSet_RetireKeepsAMemberWhoseBounceWouldIsolateTheBond(t *testing.T) {
	newSetHost(t, lacpMaster(),
		slaveLink(gateSlave, netlink.BondLinkUp, lacpCarrying),
		slaveLink(gateSlaveSib, netlink.BondLinkDown, 0),
	)
	s, fakes := newTestSet(t, gateSlave)

	if pending := s.Retire(nil); !slices.Equal(pending, []string{gateSlave}) {
		t.Errorf("Retire pending %v, want [%s]", pending, gateSlave)
	}
	if fakes[0].closed {
		t.Error("detached the only member of its bond carrying traffic")
	}
}

func TestDispatchSet_RetireKeepsTheGivenInterfaces(t *testing.T) {
	f := newFakeDispatch()
	s := &DispatchSet{backend: f}
	s.Retire(context.Background(), []string{"bond0.101"})
	if len(f.retired) != 1 || !slices.Equal(f.retired[0], []string{"bond0.101"}) {
		t.Errorf("retired %v, want one call keeping [bond0.101]", f.retired)
	}
}
