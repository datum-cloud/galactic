// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"testing"
)

// nicVLAN is VLAN 101 on the NIC in topology.
const nicVLAN = "nic0.101"

// sideOf returns the side s resolved name to, or "" when s does not hold it.
func sideOf(s *Set, name string) Side {
	for _, r := range s.Sides() {
		if r.Interface == name {
			return r.Side
		}
	}
	return ""
}

func TestResolveSelection(t *testing.T) {
	links := topology()

	t.Run("unset on a single-interface node leaves it unassigned", func(t *testing.T) {
		set, err := ResolveSelection(links, []string{bondName}, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := sideOf(set, bondName); got != SideUnassigned {
			t.Fatalf("side = %q, want %q", got, SideUnassigned)
		}
		if len(set.Side(SidePublic)) != 0 {
			t.Fatal("unset setting produced a public side")
		}
	})

	t.Run("public listed second", func(t *testing.T) {
		set, err := ResolveSelection(links, []string{nicName, bondName}, bondName)
		if err != nil {
			t.Fatal(err)
		}
		if sideOf(set, nicName) != SideFabric || sideOf(set, bondName) != SidePublic {
			t.Fatalf("sides = %s", set)
		}
		if pub := set.Side(SidePublic); len(pub) != 1 || pub[0].Interface != bondName {
			t.Fatalf("public side = %+v", pub)
		}
	})

	t.Run("tagged public VLAN with an untagged fabric", func(t *testing.T) {
		set, err := ResolveSelection(links, []string{bondName, nicVLAN}, nicVLAN)
		if err != nil {
			t.Fatal(err)
		}
		pub := set.Side(SidePublic)
		if len(pub) != 1 || !pub[0].Tagged() || pub[0].VLANID != 101 || pub[0].Parent != nicName {
			t.Fatalf("public side = %+v, want %s tagged 101 on %s", pub, nicVLAN, nicName)
		}
		fab := set.Side(SideFabric)
		if len(fab) != 1 || fab[0].Tagged() || fab[0].Interface != bondName {
			t.Fatalf("fabric side = %+v, want %s untagged", fab, bondName)
		}
		if lower, vid, ok := set.VLANLower(pub[0].Index); !ok || lower != 2 || vid != 101 {
			t.Fatalf("VLANLower = %d, %d, %v", lower, vid, ok)
		}
	})

	t.Run("public not selected is rejected", func(t *testing.T) {
		_, err := ResolveSelection(links, []string{bondName}, nicName)
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Rule != RulePublicNotSelected || ve.Side != SidePublic ||
			ve.Interface != nicName {
			t.Fatalf("err = %v, want %s for %s", err, RulePublicNotSelected, nicName)
		}
	})

	t.Run("public overlapping the fabric is rejected", func(t *testing.T) {
		// m0 is a member of bond0: the same physical port on both sides.
		_, err := ResolveSelection(links, []string{bondName, "m0"}, "m0")
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Rule != RuleSidesOverlap {
			t.Fatalf("err = %v, want %s", err, RuleSidesOverlap)
		}
	})

	t.Run("an invalid public VLAN fails as the public side", func(t *testing.T) {
		_, err := ResolveSelection(links, []string{bondName, "prio0"}, "prio0")
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Rule != RuleVLANID || ve.Side != SidePublic {
			t.Fatalf("err = %v, want %s on the public side", err, RuleVLANID)
		}
	})
}
