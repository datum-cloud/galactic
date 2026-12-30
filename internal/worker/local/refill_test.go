// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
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
		{"current Local maps", []mapRef{{"lt_pair", 10}, {"lt_guest", 11}}, false},
		{"a replaced Local map", []mapRef{{"lt_guard", 99}}, true},
		{"a uSID map galactic-cni owns", []mapRef{{"vrf_table", 99}}, false},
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
// replaced map refills: until the Worker settles a loaded Kernel or the hold
// runs out, and that a settle before the Kernel loaded changes nothing.
func TestHolding(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kernel := func() *Kernel {
		return &Kernel{objs: &localprog.Objects{}, now: func() time.Time { return now }}
	}

	k := kernel()
	if k.holding() {
		t.Fatal("a Kernel that found nothing stale holds")
	}

	k = kernel()
	k.refill, k.holdUntil = true, now.Add(refillHoldMax)
	if !k.holding() {
		t.Fatal("a Kernel that found a stale program does not hold")
	}
	k.Settle()
	if k.holding() {
		t.Fatal("a Kernel still holds after Settle")
	}

	k = kernel()
	k.refill, k.holdUntil = true, now.Add(refillHoldMax)
	now = now.Add(refillHoldMax)
	if k.holding() {
		t.Fatal("a Kernel still holds after the hold ran out")
	}

	// A Worker that settles before the Kernel loads has refilled nothing, so
	// the hold that starts at load is not cut short.
	now = time.Unix(1_700_000_000, 0)
	k = &Kernel{now: func() time.Time { return now }}
	k.Settle()
	k.objs = &localprog.Objects{}
	k.refill, k.holdUntil = true, now.Add(refillHoldMax)
	if !k.holding() {
		t.Fatal("a settle before the Kernel loaded ended the hold")
	}
}

// TestHoldsFilter checks that no filter is held when Local is not holding,
// and that a device with no Local filter is never held.
func TestHoldsFilter(t *testing.T) {
	k := &Kernel{}
	if held, err := k.holdsFilter(1 << 30); err != nil || held {
		t.Fatalf("holdsFilter without a refill = %t, %v", held, err)
	}
	k.refill, k.holdUntil = true, time.Now().Add(time.Hour)
	if held, err := k.holdsFilter(1 << 30); err != nil || held {
		t.Fatalf("holdsFilter of a device that is gone = %t, %v", held, err)
	}
}

// TestFilterServingGuards checks that filterServing reports no filter where
// none is attached, and that the hold alone never makes one serving.
func TestFilterServingGuards(t *testing.T) {
	k := &Kernel{progIDs: map[string]ebpf.ProgramID{filterPairRx: 7}}
	if ok, err := k.filterServing(1<<30, filterPairRx); err != nil || ok {
		t.Fatalf("filterServing of a device that is gone = %t, %v", ok, err)
	}
	k.refill, k.holdUntil = true, time.Now().Add(time.Hour)
	if ok, err := k.filterServing(1<<30, filterPairRx); err != nil || ok {
		t.Fatalf("filterServing of a device that is gone, holding = %t, %v", ok, err)
	}
}
