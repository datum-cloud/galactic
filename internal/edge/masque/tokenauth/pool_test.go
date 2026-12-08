// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestPoolNth(t *testing.T) {
	const a64 = "fd0d:1::/64"
	cases := []struct {
		name string
		base string
		i    uint64
		want string
	}{
		{"First", a64, 0, "fd0d:1::/96"},
		{"Second", a64, 1, "fd0d:1::1:0:0/96"},
		{"LastOfA64", a64, 1<<32 - 1, "fd0d:1::ffff:ffff:0:0/96"},
		{"IntoTheHighHalf", "fd00::/32", 1 << 32, "fd00:0:0:1::/96"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newPool(netip.MustParsePrefix(tc.base), time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.nth(tc.i); got != netip.MustParsePrefix(tc.want) {
				t.Fatalf("nth(%d) = %s, want %s", tc.i, got, tc.want)
			}
		})
	}
}

func TestPoolHandsOutEachPrefixOnce(t *testing.T) {
	p, err := newPool(netip.MustParsePrefix(testPool), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[netip.Prefix]bool{}
	for range 4 {
		got, err := p.take(testNow)
		if err != nil {
			t.Fatalf("take: %v", err)
		}
		if seen[got] {
			t.Fatalf("take handed out %s twice", got)
		}
		seen[got] = true
	}
	if _, err := p.take(testNow); !errors.Is(err, errPoolExhausted) {
		t.Fatalf("take from a full pool: %v, want %v", err, errPoolExhausted)
	}
	var first netip.Prefix
	for prefix := range seen {
		first = prefix
		break
	}
	p.release(first)
	if got, err := p.take(testNow); err != nil || got != first {
		t.Fatalf("take after a release = %s, %v; want %s at once", got, err, first)
	}
}

func TestNewPoolRefusesUnusablePrefixes(t *testing.T) {
	for _, base := range []string{"10.0.0.0/8", "fd0d::/97", "fd0d::1/64", "::ffff:10.0.0.0/120"} {
		t.Run(base, func(t *testing.T) {
			if _, err := newPool(netip.MustParsePrefix(base), time.Minute); err == nil {
				t.Fatalf("newPool accepted %s", base)
			}
		})
	}
}
