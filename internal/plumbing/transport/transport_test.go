// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
)

// Synthetic interface names shared by the fake and kernel topologies.
const (
	nicName  = "nic0"
	bondName = "bond0"
)

// fakeLinks is an in-memory Links. Names and IDs are synthetic.
type fakeLinks struct {
	links   []netlink.Link
	listErr error
}

func (f *fakeLinks) LinkByName(name string) (netlink.Link, error) {
	for _, l := range f.links {
		if l.Attrs().Name == name {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f *fakeLinks) LinkByIndex(index int) (netlink.Link, error) {
	for _, l := range f.links {
		if l.Attrs().Index == index {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f *fakeLinks) LinkList() ([]netlink.Link, error) { return f.links, f.listErr }

func attrs(name string, index int) netlink.LinkAttrs {
	return netlink.LinkAttrs{Name: name, Index: index}
}

func nic(name string, index int) netlink.Link {
	return &netlink.Device{LinkAttrs: attrs(name, index)}
}

func member(name string, index, master int) netlink.Link {
	a := attrs(name, index)
	a.MasterIndex = master
	return &netlink.Device{LinkAttrs: a}
}

func bondLink(name string, index int) netlink.Link {
	return &netlink.Bond{LinkAttrs: attrs(name, index)}
}

func vlan(name string, index, parent, vid int, proto netlink.VlanProtocol) netlink.Link {
	a := attrs(name, index)
	a.ParentIndex = parent
	return &netlink.Vlan{LinkAttrs: a, VlanId: vid, VlanProtocol: proto}
}

// topology: a NIC, a two-member bond, VLANs on each, and every invalid case.
func topology() *fakeLinks {
	q := netlink.VLAN_PROTOCOL_8021Q
	return &fakeLinks{links: []netlink.Link{
		nic(nicName, 2),
		bondLink(bondName, 3),
		member("m1", 4, 3),
		member("m0", 5, 3),
		vlan("nic0.101", 10, 2, 101, q),
		vlan("bond0.101", 11, 3, 101, q),
		vlan("bond0.202", 12, 3, 202, q),
		vlan("prio0", 13, 2, 0, q),
		vlan("qinq", 14, 2, 300, netlink.VLAN_PROTOCOL_8021AD),
		vlan("stacked", 15, 14, 301, q),
		vlan("orphan", 16, 99, 102, q),
		vlan("onmember", 17, 4, 103, q),
		&netlink.Veth{LinkAttrs: attrs("veth0", 18)},
		vlan("veth0.104", 19, 18, 104, q),
		&netlink.Dummy{LinkAttrs: attrs("dummy0", 20)},
		vlan("dummy0.105", 21, 20, 105, q),
		vlan("noparent", 22, 0, 106, q),
	}}
}

func TestResolveDerivesModeFromNetlink(t *testing.T) {
	links := topology()
	tests := []struct {
		name string
		want Resolution
	}{
		{nicName, Resolution{Interface: nicName, Index: 2, Mode: ModeUntagged, Members: []string{nicName}}},
		{bondName, Resolution{Interface: bondName, Index: 3, Mode: ModeUntagged, Members: []string{"m0", "m1"}}},
		{"nic0.101", Resolution{
			Interface: "nic0.101", Index: 10, Mode: ModeTagged, VLANID: 101,
			Parent: nicName, ParentIndex: 2, ParentType: "device", Members: []string{nicName},
		}},
		{"bond0.202", Resolution{
			Interface: "bond0.202", Index: 12, Mode: ModeTagged, VLANID: 202,
			Parent: bondName, ParentIndex: 3, ParentType: "bond", Members: []string{"m0", "m1"},
		}},
		{"veth0.104", Resolution{
			Interface: "veth0.104", Index: 19, Mode: ModeTagged, VLANID: 104,
			Parent: "veth0", ParentIndex: 18, ParentType: "veth", Members: []string{"veth0"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolveWith(links, SideFabric, tt.name)
			if err != nil {
				t.Fatalf("ResolveWith: %v", err)
			}
			tt.want.Side = SideFabric
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestResolveRejectsContractViolations(t *testing.T) {
	links := topology()
	tests := map[string]Rule{
		"missing":    RuleNotFound,
		"prio0":      RuleVLANID,
		"qinq":       RuleVLANProtocol,
		"stacked":    RuleStackedVLAN,
		"orphan":     RuleParentMissing,
		"noparent":   RuleParentMissing,
		"onmember":   RuleParentType,
		"dummy0.105": RuleParentType,
	}
	for name, rule := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ResolveWith(links, SidePublic, name)
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v, want a *ValidationError", err)
			}
			if ve.Rule != rule || ve.Side != SidePublic || ve.Interface != name {
				t.Fatalf("got %+v, want rule %s on public %q", ve, rule, name)
			}
		})
	}
}

func TestResolveBondListFailureIsNotValidation(t *testing.T) {
	links := topology()
	links.listErr = errors.New("netlink dump interrupted")
	_, err := ResolveWith(links, SideFabric, "bond0.101")
	var ve *ValidationError
	if err == nil || errors.As(err, &ve) {
		t.Fatalf("err = %v, want a plain error", err)
	}
}

func mustResolve(t *testing.T, links Links, side Side, name string) Resolution {
	t.Helper()
	r, err := ResolveWith(links, side, name)
	if err != nil {
		t.Fatalf("resolve %s %s: %v", side, name, err)
	}
	return r
}

func TestNewSetChecksSidesAgainstEachOther(t *testing.T) {
	links := topology()
	r := func(side Side, name string) Resolution { return mustResolve(t, links, side, name) }

	tests := []struct {
		name    string
		sides   []Resolution
		overlap bool
	}{
		{"two VLANs on one bond", []Resolution{r(SidePublic, "bond0.101"), r(SideFabric, "bond0.202")}, false},
		{"tagged and untagged on separate parents", []Resolution{r(SidePublic, "nic0.101"), r(SideFabric, bondName)}, false},
		{"native plus tagged on one parent (Q8)", []Resolution{r(SidePublic, bondName), r(SideFabric, "bond0.202")}, false},
		{"same interface twice on one side", []Resolution{r(SideFabric, bondName), r(SideFabric, bondName)}, false},
		{"same logical interface on both sides", []Resolution{r(SidePublic, "bond0.101"), r(SideFabric, "bond0.101")}, true},
		{"untagged bond and its member", []Resolution{r(SidePublic, bondName), r(SideFabric, "m0")}, true},
		{"unassigned between public and fabric on one VLAN", []Resolution{
			r(SidePublic, "bond0.101"), r(SideUnassigned, "bond0.101"), r(SideFabric, "bond0.101"),
		}, true},
		{"unassigned between public and fabric on one bond", []Resolution{
			r(SidePublic, bondName), r(SideUnassigned, bondName), r(SideFabric, bondName),
		}, true},
		{"unassigned overlaps nothing", []Resolution{
			r(SidePublic, bondName), r(SideUnassigned, bondName), r(SideUnassigned, "m0"),
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewSet(tt.sides...)
			var ve *ValidationError
			if got := errors.As(err, &ve) && ve.Rule == RuleSidesOverlap; got != tt.overlap {
				t.Fatalf("NewSet err = %v, want overlap %v", err, tt.overlap)
			}
		})
	}
}

func TestVLANLowerCoversConfiguredSidesOnly(t *testing.T) {
	links := topology()
	s, err := NewSet(mustResolve(t, links, SidePublic, "bond0.101"), mustResolve(t, links, SideFabric, nicName))
	if err != nil {
		t.Fatal(err)
	}
	if lower, vid, ok := s.VLANLower(11); !ok || lower != 3 || vid != 101 {
		t.Fatalf("VLANLower(11) = %d, %d, %v; want 3, 101, true", lower, vid, ok)
	}
	// bond0.202 exists on the same parent but is not configured.
	for _, idx := range []int{12, 2, 3, 0} {
		if _, _, ok := s.VLANLower(idx); ok {
			t.Fatalf("VLANLower(%d) ok, want only configured tagged sides", idx)
		}
	}
	if got := s.VLANs(); len(got) != 1 || got[0] != (VLAN{Side: SidePublic, Index: 11, Lower: 3, VID: 101}) {
		t.Fatalf("VLANs() = %+v", got)
	}
	// An assigned side names the VLAN whichever order the entries arrive in.
	mixed, err := NewSet(
		mustResolve(t, links, SideUnassigned, "bond0.101"),
		mustResolve(t, links, SidePublic, "bond0.101"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := mixed.VLANs(); len(got) != 1 || got[0].Side != SidePublic {
		t.Fatalf("VLANs() = %+v, want the public side", got)
	}

	var nilSet *Set
	if _, _, ok := nilSet.VLANLower(11); ok || nilSet.VLANs() != nil {
		t.Fatal("nil Set must be empty")
	}
}

func TestDiffReportsEachKindOfChange(t *testing.T) {
	before := topology()
	prev, _ := NewSet(
		mustResolve(t, before, SidePublic, "bond0.101"),
		mustResolve(t, before, SideFabric, nicName),
	)

	// The public VLAN is recreated on nic0 with a new ID and ifindex, a bond
	// member is replaced, and the fabric side is gone.
	after := topology()
	after.links = slices.DeleteFunc(after.links, func(l netlink.Link) bool {
		n := l.Attrs().Name
		return n == "bond0.101" || n == nicName
	})
	after.links = append(after.links,
		nic("nic9", 2),
		vlan("bond0.101", 30, 2, 111, netlink.VLAN_PROTOCOL_8021Q),
	)
	next, _ := NewSet(mustResolve(t, after, SidePublic, "bond0.101"))

	kinds := changeKinds(Diff(prev, next))
	want := []ChangeKind{ChangeRecreated, ChangeVLANID, ChangeParent, ChangeMembers, ChangeRemoved}
	if !slices.Equal(kinds, want) {
		t.Fatalf("Diff kinds = %v, want %v", kinds, want)
	}
	if got := Diff(prev, prev); len(got) != 0 {
		t.Fatalf("Diff(prev, prev) = %v, want none", got)
	}
	if got := Diff(nil, prev); len(got) != 2 || got[0].Kind != ChangeAdded {
		t.Fatalf("Diff(nil, prev) = %v, want two additions", got)
	}
}

func TestTrackerReplacesInfoSeriesAndCounts(t *testing.T) {
	sideInfo.Reset()
	sideChanges.Reset()
	validationFailures.Reset()

	links := topology()
	tr := NewTracker("test")
	first, _ := NewSet(mustResolve(t, links, SidePublic, "bond0.101"))
	if c := tr.Observe(first); len(c) != 1 || c[0].Kind != ChangeAdded {
		t.Fatalf("first Observe = %v", c)
	}
	if v := testutil.ToFloat64(sideInfo.WithLabelValues("public", "bond0.101", "tagged", "101", bondName)); v != 1 {
		t.Fatalf("side info = %v, want 1", v)
	}
	if n := testutil.CollectAndCount(sideChanges); n != 0 {
		t.Fatalf("first Observe counted %d changes, want none", n)
	}

	second, _ := NewSet(mustResolve(t, links, SidePublic, "nic0.101"))
	tr.Observe(second)
	if n := testutil.CollectAndCount(sideInfo); n != 1 {
		t.Fatalf("side info has %d series after a move, want 1", n)
	}
	if v := testutil.ToFloat64(sideChanges.WithLabelValues("public", string(ChangeRemoved))); v != 1 {
		t.Fatalf("removed changes = %v, want 1", v)
	}
	if tr.Current() != second {
		t.Fatal("Current is not the last observed Set")
	}

	_, err := ResolveWith(links, SideFabric, "qinq")
	tr.Fail(err)
	tr.Fail(errors.New("transient"))
	tr.Fail(nil)
	if v := testutil.ToFloat64(validationFailures.WithLabelValues("fabric", string(RuleVLANProtocol))); v != 1 {
		t.Fatalf("validation failures = %v, want 1", v)
	}
	if tr.Current() != second {
		t.Fatal("Fail must keep the observed sides")
	}
}

func TestTrackerRecordReportsAFailureOnceAndKeepsItForReadiness(t *testing.T) {
	sideInfo.Reset()
	validationFailures.Reset()

	links := topology()
	tr := NewTracker("test")
	good, _ := NewSet(mustResolve(t, links, SidePublic, "bond0.101"))
	if invalid, changed := tr.Record(good, nil); invalid != nil || changed {
		t.Fatalf("Record(valid) = %v, %v; want nil, false", invalid, changed)
	}
	if tr.Current() != good {
		t.Fatal("Record did not observe the set")
	}

	_, err := ResolveWith(links, SideFabric, "qinq")
	for i := range 3 {
		invalid, changed := tr.Record(nil, fmt.Errorf("wrapped: %w", err))
		if invalid == nil || invalid.Rule != RuleVLANProtocol || changed != (i == 0) {
			t.Fatalf("Record(invalid) #%d = %v, %v; want %s, %v", i, invalid, changed, RuleVLANProtocol, i == 0)
		}
	}
	if v := testutil.ToFloat64(validationFailures.WithLabelValues("fabric", string(RuleVLANProtocol))); v != 1 {
		t.Fatalf("a persisting failure was counted %v times, want 1", v)
	}
	if tr.Invalid() == nil || tr.Current() != good {
		t.Fatal("Record(invalid) must keep the failure and the observed sides")
	}

	if invalid, changed := tr.Record(nil, errors.New("transient")); invalid != nil || !changed {
		t.Fatalf("Record(transient) = %v, %v; want nil, true", invalid, changed)
	}
	if invalid, changed := tr.Record(good, nil); invalid != nil || changed {
		t.Fatalf("Record(valid again) = %v, %v; want nil, false", invalid, changed)
	}
	_, _ = tr.Record(nil, err)
	if v := testutil.ToFloat64(validationFailures.WithLabelValues("fabric", string(RuleVLANProtocol))); v != 2 {
		t.Fatalf("a failure after a success was counted %v times in all, want 2", v)
	}
}
