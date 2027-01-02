// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"net/netip"
	"testing"
)

func pfx(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s))
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func TestIntervalSetOverlap(t *testing.T) {
	var s intervalSet
	for _, x := range coalesce(pfx("192.0.2.0/25", "192.0.2.128/25", "10.0.0.0/8")) {
		s.add(x, "a")
	}
	if len(s.items) != 2 {
		t.Fatalf("adjacent prefixes were not coalesced: %v", s.items)
	}
	for p, want := range map[string]bool{
		"192.0.2.77/32": true, "192.0.0.0/16": true, "11.0.0.0/8": false, "192.0.3.0/24": false, "9.0.0.0/8": false,
	} {
		if _, got := s.overlap(intervalOf(netip.MustParsePrefix(p))); got != want {
			t.Errorf("overlap(%s) = %v, want %v", p, got, want)
		}
	}
}
