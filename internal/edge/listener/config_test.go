// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"errors"
	"maps"
	"net/netip"
	"strings"
	"testing"
)

func TestParseIdentities(t *testing.T) {
	const p, q = "proxy", "relay"
	tests := []struct {
		name      string
		in        []string
		want      map[string]uint64
		wantError bool
	}{
		{"Empty", nil, map[string]uint64{}, false},
		{"One", []string{p + "=4000000001"}, map[string]uint64{p: 4000000001}, false},
		{"Several", []string{p + "=10", " " + q + " = 11 ", ""}, map[string]uint64{p: 10, q: 11}, false},
		{"NoEquals", []string{p}, nil, true},
		{"NoProvider", []string{"=10"}, nil, true},
		{"NotDecimal", []string{p + "=0x10"}, nil, true},
		{"Reserved", []string{p + "=0"}, nil, true},
		{"TooLarge", []string{p + "=281474976710656"}, nil, true},
		{"ProviderTwice", []string{p + "=10", p + "=11"}, nil, true},
		{"IdentityTwice", []string{p + "=10", q + "=10"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseIdentities(tt.in)
			if (err != nil) != tt.wantError {
				t.Fatalf("ParseIdentities(%q) error = %v, wantError = %v", tt.in, err, tt.wantError)
			}
			if !tt.wantError && !maps.Equal(got, tt.want) {
				t.Errorf("ParseIdentities(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseIngressPrefix(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		want      netip.Prefix
		wantError bool
	}{
		{"Empty", "", netip.Prefix{}, false},
		{"ULA48", "fd00:e1::/48", netip.MustParsePrefix("fd00:e1::/48"), false},
		{"ULA64", "fd00:e1:0:1::/64", netip.MustParsePrefix("fd00:e1:0:1::/64"), false},
		{"NotULA", "2001:db8::/48", netip.Prefix{}, true},
		{"IPv4", "192.0.2.0/24", netip.Prefix{}, true},
		{"Unmasked", "fd00:e1::1/48", netip.Prefix{}, true},
		{"LongerThan64", "fd00:e1::/80", netip.Prefix{}, true},
		{"WiderThanULA", "fc00::/6", netip.Prefix{}, true},
		{"Garbage", "fd00::/x", netip.Prefix{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseIngressPrefix(tt.in)
			if (err != nil) != tt.wantError {
				t.Fatalf("ParseIngressPrefix(%q) error = %v, wantError = %v", tt.in, err, tt.wantError)
			}
			if !tt.wantError && got != tt.want {
				t.Errorf("ParseIngressPrefix(%q) = %s, want %s", tt.in, got, tt.want)
			}
		})
	}
}

func TestIngressVPCNameError(t *testing.T) {
	limit := 253 - len(IngressVPCName(""))
	for _, tt := range []struct {
		name      string
		provider  string
		wantError bool
	}{
		{"Short", providerName, false},
		{"AtLimit", strings.Repeat("a", limit), false},
		{"OverLimit", strings.Repeat("a", limit+1), true},
		{"MaxProviderName", strings.Repeat("a", 253), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := ingressVPCNameError(tt.provider); (err != nil) != tt.wantError {
				t.Errorf("ingressVPCNameError(%d characters) = %v, wantError = %v", len(tt.provider), err, tt.wantError)
			}
		})
	}
}

func TestCarve(t *testing.T) {
	parent := netip.MustParsePrefix("fd00:e1::/48")
	none := func(netip.Prefix) bool { return false }

	first, err := carve(parent, providerName, none)
	if err != nil {
		t.Fatal(err)
	}
	if first.Bits() != 64 || !parent.Contains(first.Addr()) || first != first.Masked() {
		t.Fatalf("carve = %s, want a masked /64 of %s", first, parent)
	}
	if again, _ := carve(parent, providerName, none); again != first {
		t.Errorf("carve is not deterministic: %s then %s", first, again)
	}
	if other, _ := carve(parent, "iroh", none); other == first {
		t.Errorf("two providers hashed to the same /64 %s; pick other test names", first)
	}

	// A taken /64 moves the provider to the next free one.
	next, err := carve(parent, providerName, func(p netip.Prefix) bool { return p == first })
	if err != nil {
		t.Fatal(err)
	}
	if next == first || !parent.Contains(next.Addr()) || next.Bits() != 64 {
		t.Errorf("carve with %s taken = %s, want another /64 of %s", first, next, parent)
	}

	// A /64 parent has exactly one /64.
	single := netip.MustParsePrefix("fd00:e1:0:7::/64")
	if got, err := carve(single, providerName, none); err != nil || got != single {
		t.Errorf("carve(%s) = %s, %v, want %s", single, got, err, single)
	}
	all := func(netip.Prefix) bool { return true }
	if _, err := carve(single, providerName, all); !errors.Is(err, errPrefixExhausted) {
		t.Errorf("carve of a full prefix error = %v, want errPrefixExhausted", err)
	}

	// A /62 has four /64s, every one of which is tried before giving up.
	small := netip.MustParsePrefix("fd00:e1:0:4::/62")
	seen := map[netip.Prefix]bool{}
	_, err = carve(small, providerName, func(p netip.Prefix) bool { seen[p] = true; return true })
	if !errors.Is(err, errPrefixExhausted) || len(seen) != 4 {
		t.Errorf("carve of a full /62 tried %d /64s, error %v; want 4 and errPrefixExhausted", len(seen), err)
	}
}
