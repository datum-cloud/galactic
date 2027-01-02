// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"net/netip"
	"slices"
	"sort"
)

// interval is the address range of a prefix, ends included.
type interval struct {
	lo, hi netip.Addr
}

func intervalOf(p netip.Prefix) interval {
	p = p.Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		for i := p.Bits(); i < 32; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		return interval{lo: p.Addr(), hi: netip.AddrFrom4(b)}
	}
	b := p.Addr().As16()
	for i := p.Bits(); i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return interval{lo: p.Addr(), hi: netip.AddrFrom16(b)}
}

// coalesce returns the disjoint, sorted intervals that cover prefixes.
func coalesce(prefixes []netip.Prefix) []interval {
	iv := make([]interval, 0, len(prefixes))
	for _, p := range prefixes {
		iv = append(iv, intervalOf(p))
	}
	sort.Slice(iv, func(i, j int) bool { return iv[i].lo.Less(iv[j].lo) })
	var out []interval
	for _, x := range iv {
		if n := len(out); n > 0 && (!out[n-1].hi.Next().IsValid() || !out[n-1].hi.Next().Less(x.lo)) {
			if out[n-1].hi.Less(x.hi) {
				out[n-1].hi = x.hi
			}
			continue
		}
		out = append(out, x)
	}
	return out
}

// intervalSet holds disjoint intervals of one address family sorted by start.
type intervalSet struct {
	items []interval
	owner []string
}

// overlap returns the owner of an interval that overlaps x, if any.
func (s *intervalSet) overlap(x interval) (string, bool) {
	i := sort.Search(len(s.items), func(i int) bool { return !s.items[i].hi.Less(x.lo) })
	if i < len(s.items) && !x.hi.Less(s.items[i].lo) {
		return s.owner[i], true
	}
	return "", false
}

// add inserts x, which must not overlap anything in the set.
func (s *intervalSet) add(x interval, owner string) {
	i := sort.Search(len(s.items), func(i int) bool { return !s.items[i].lo.Less(x.lo) })
	s.items = slices.Insert(s.items, i, x)
	s.owner = slices.Insert(s.owner, i, owner)
}
