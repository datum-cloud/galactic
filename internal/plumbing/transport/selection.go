// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"fmt"
	"slices"
)

// ResolveSelection resolves a component's selected interfaces, names, over
// links and checks them against each other with NewSet.
//
// public names the one selected interface that is the public side; the others
// are then the fabric side. Empty leaves every interface SideUnassigned, as
// for a component that cannot tell the sides apart. A public name that is not
// in names fails with RulePublicNotSelected, and one that overlaps a fabric
// interface fails NewSet with RuleSidesOverlap. Only the logical interface is
// named: its mode and VLAN ID are derived from it, like every other side's.
func ResolveSelection(links Links, names []string, public string) (*Set, error) {
	if public == "" {
		rs, err := ResolveAllWith(links, SideUnassigned, names)
		if err != nil {
			return nil, err
		}
		return NewSet(rs...)
	}
	if !slices.Contains(names, public) {
		return nil, &ValidationError{
			Side: SidePublic, Interface: public, Rule: RulePublicNotSelected,
			Detail: fmt.Sprintf("not among the selected interfaces %v", names),
		}
	}
	rs := make([]Resolution, 0, len(names))
	for _, name := range names {
		side := SideFabric
		if name == public {
			side = SidePublic
		}
		r, err := ResolveWith(links, side, name)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	return NewSet(rs...)
}
