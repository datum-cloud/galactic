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

// TestPoolsStartAtRandom checks that two pools on one prefix, as two provider
// pods hold, start at different /96s.
func TestPoolsStartAtRandom(t *testing.T) {
	starts := []uint64{1, 3}
	defer func(saved func(uint64) uint64) { randomIndex = saved }(randomIndex)
	randomIndex = func(n uint64) uint64 {
		i := starts[0] % n
		starts = starts[1:]
		return i
	}
	base := netip.MustParsePrefix("fd0d:1:0:1::/94")
	first, second := mustPool(t, base), mustPool(t, base)
	a, errA := first.take(testNow)
	b, errB := second.take(testNow)
	if errA != nil || errB != nil {
		t.Fatalf("take: %v, %v", errA, errB)
	}
	if a == b {
		t.Fatalf("both pools started at %s", a)
	}
	if a != first.nth(1) || b != second.nth(3) {
		t.Fatalf("pools started at %s and %s, want the 1st and 3rd /96s", a, b)
	}
}

func mustPool(t *testing.T, base netip.Prefix) *pool {
	t.Helper()
	p, err := newPool(base, DefaultQuarantine)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
