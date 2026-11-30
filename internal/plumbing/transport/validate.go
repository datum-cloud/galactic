// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import "fmt"

// Rule names a transport contract rule a side broke. Its value is stable and
// is the reason label on galactic_transport_validation_failures_total.
type Rule string

const (
	// RuleNotFound: the selected interface does not exist.
	RuleNotFound Rule = "interface_not_found"
	// RuleVLANID: VLAN ID 0 (priority tagged) or outside 1 to 4094. The
	// kernel accepts ID 0, so only this check catches it.
	RuleVLANID Rule = "vlan_id_out_of_range"
	// RuleVLANProtocol: an 802.1ad (QinQ) VLAN, or one whose attributes
	// cannot be read.
	RuleVLANProtocol Rule = "vlan_protocol_unsupported"
	// RuleParentMissing: a VLAN with no parent, or one that cannot be found.
	RuleParentMissing Rule = "parent_missing"
	// RuleStackedVLAN: a VLAN whose parent is itself a VLAN.
	RuleStackedVLAN Rule = "stacked_vlan"
	// RuleParentType: a parent that is not a NIC, a bond or a (test-only)
	// veth, or is a member of a bond, which owns its members.
	RuleParentType Rule = "parent_type_unsupported"
	// RuleSidesOverlap: the public and fabric sides resolve to the same
	// logical interface, or two untagged sides share a physical member, so
	// one side's hooks would overwrite the other's.
	RuleSidesOverlap Rule = "sides_overlap"
	// RulePublicNotSelected: the interface named as the public side is not
	// one of the interfaces the component is pointed at.
	RulePublicNotSelected Rule = "public_not_selected"
)

// ValidationError reports a side whose derived configuration breaks a rule of
// the transport contract. It names the side, the interface and the rule, as
// the contract's validation section requires.
type ValidationError struct {
	Side      Side
	Interface string
	Rule      Rule
	Detail    string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("transport: %s side interface %q: %s: %s", e.Side, e.Interface, e.Rule, e.Detail)
}
