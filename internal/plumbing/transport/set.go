// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"fmt"
	"slices"
	"strings"
)

// Set is one component's resolved sides, checked against each other.
type Set struct {
	sides []Resolution
	// vlans indexes the tagged sides by their VLAN netdevice's ifindex.
	vlans map[int]VLAN
}

// VLAN is the tag context of one configured tagged side.
type VLAN struct {
	Side Side
	// Index is the VLAN netdevice's ifindex.
	Index int
	// Lower is the parent's ifindex: the device a frame is redirected to
	// after the program pushes the tag itself.
	Lower int
	VID   uint16
}

// NewSet checks rs against each other and returns them as a Set. A logical
// interface listed twice for one side is kept once.
//
// It rejects, as RuleSidesOverlap:
//   - the same logical interface on two sides, since one side's hooks and tag
//     context would overwrite the other's;
//   - two untagged sides sharing a physical member, which is the same
//     interface by another route (a bond and one of its members).
//
// Two VLANs on one parent, one per side, are allowed (contract topology C5).
// An untagged side on the parent of the other side's VLAN is not rejected; the
// contract leaves it to an epic decision (question Q8).
//
// SideUnassigned entries are never compared with another side.
func NewSet(rs ...Resolution) (*Set, error) {
	type sideIndex struct {
		side  Side
		index int
	}
	s := &Set{vlans: make(map[int]VLAN)}
	seen := make(map[sideIndex]bool)
	// assigned holds the first public or fabric entry per ifindex. Unassigned
	// entries never go in it, so one between a public and a fabric entry for
	// the same interface cannot hide the overlap.
	assigned := make(map[int]Resolution)
	untaggedMember := make(map[string]Resolution)

	for _, r := range rs {
		k := sideIndex{r.Side, r.Index}
		if seen[k] {
			continue
		}
		seen[k] = true

		if r.Side != SideUnassigned {
			if prev, ok := assigned[r.Index]; ok {
				return nil, overlap(r, "also selected for the %s side", prev.Side)
			}
			assigned[r.Index] = r
			if !r.Tagged() {
				for _, m := range r.Members {
					if prev, ok := untaggedMember[m]; ok && prev.Side != r.Side {
						return nil, overlap(r, "member %q is also under %s side interface %q",
							m, prev.Side, prev.Interface)
					}
					untaggedMember[m] = r
				}
			}
		}
		s.sides = append(s.sides, r)
		// A public or fabric entry names the VLAN's side over an unassigned
		// one, whatever order they arrive in.
		if prev, ok := s.vlans[r.Index]; r.Tagged() && (!ok || prev.Side == SideUnassigned) {
			s.vlans[r.Index] = VLAN{Side: r.Side, Index: r.Index, Lower: r.ParentIndex, VID: r.VLANID}
		}
	}
	return s, nil
}

func overlap(r Resolution, format string, args ...any) error {
	return &ValidationError{
		Side: r.Side, Interface: r.Interface, Rule: RuleSidesOverlap, Detail: fmt.Sprintf(format, args...),
	}
}

// Sides returns the resolved sides in the order NewSet received them.
func (s *Set) Sides() []Resolution {
	if s == nil {
		return nil
	}
	return slices.Clone(s.sides)
}

// Side returns the resolutions for one side.
func (s *Set) Side(side Side) []Resolution {
	if s == nil {
		return nil
	}
	var out []Resolution
	for _, r := range s.sides {
		if r.Side == side {
			out = append(out, r)
		}
	}
	return out
}

// VLANLower returns the parent ifindex and VLAN ID of the configured tagged
// side whose VLAN netdevice has ifindex, and false for any other ifindex,
// including an unconfigured VLAN on the same parent.
func (s *Set) VLANLower(ifindex int) (lower int, vid uint16, ok bool) {
	if s == nil {
		return 0, 0, false
	}
	v, ok := s.vlans[ifindex]
	return v.Lower, v.VID, ok
}

// VLANs returns the tag context of every configured tagged side, sorted by
// ifindex.
//
// A map keyed by VLAN ifindex is reconciled against this list, not patched
// from a diff: write every entry, then delete every key not in it. That one
// rule clears a deleted VLAN's row and survives ifindex reuse, since a reused
// ifindex either names a configured VLAN again (and is rewritten with its own
// parent and ID) or names something else (and is deleted).
func (s *Set) VLANs() []VLAN {
	if s == nil {
		return nil
	}
	out := make([]VLAN, 0, len(s.vlans))
	for _, v := range s.vlans {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b VLAN) int { return a.Index - b.Index })
	return out
}

// String renders s for a log line or a status message.
func (s *Set) String() string {
	if s == nil {
		return "<none>"
	}
	parts := make([]string, 0, len(s.sides))
	for _, r := range s.sides {
		p := fmt.Sprintf("%s=%s(%s", r.Side, r.Interface, r.Mode)
		if r.Tagged() {
			p += fmt.Sprintf(" vid=%d parent=%s", r.VLANID, r.Parent)
		}
		parts = append(parts, p+")")
	}
	return strings.Join(parts, " ")
}
