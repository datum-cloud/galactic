// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"testing"

	"github.com/cilium/ebpf"
)

// TestReadsStaleMap checks which programs count as running on a replaced Local
// map: one that uses an lt_* map no longer pinned, and no other.
func TestReadsStaleMap(t *testing.T) {
	current := map[ebpf.MapID]struct{}{10: {}, 11: {}}
	tests := []struct {
		name string
		maps []mapRef
		want bool
	}{
		{"no maps", nil, false},
		{"current Local maps", []mapRef{{"lt_link", 10}, {"lt_tap", 11}}, false},
		{"one replaced Local map", []mapRef{{"lt_link", 10}, {"lt_tap", 99}}, true},
		{"a uSID map galactic-cni owns", []mapRef{{"vrf_table", 99}, {"lt_link", 10}}, false},
		{"program data", []mapRef{{"local.rodata", 99}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := readsStaleMap(tt.maps, current); got != tt.want {
				t.Fatalf("readsStaleMap = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestHolding checks that Local holds the running programs only while a
// replaced map refills, and releases them once the Worker settles.
func TestHolding(t *testing.T) {
	k := &Kernel{}
	if k.holding() {
		t.Fatal("a Kernel that found nothing stale holds")
	}
	k.refill = true
	if !k.holding() {
		t.Fatal("a Kernel that found a stale program does not hold")
	}
	k.Settle()
	if k.holding() {
		t.Fatal("a Kernel still holds after Settle")
	}
	// A Worker that settles before the Kernel loads leaves nothing to hold.
	k = &Kernel{}
	k.Settle()
	k.refill = true
	if k.holding() {
		t.Fatal("a Kernel holds after it was settled")
	}
}

// TestHoldsFilter checks that no filter is held when Local is not holding,
// and that a device with no Local filter is never held.
func TestHoldsFilter(t *testing.T) {
	k := &Kernel{}
	if held, err := k.holdsFilter(1 << 30); err != nil || held {
		t.Fatalf("holdsFilter without a refill = %t, %v", held, err)
	}
	k.refill = true
	if held, err := k.holdsFilter(1 << 30); err != nil || held {
		t.Fatalf("holdsFilter of a device that is gone = %t, %v", held, err)
	}
}
