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

// TestFilterServing checks which attached filters count as serving: the
// current program always, another build's program only while Local holds, and
// never a filter with another name or no filter at all.
func TestFilterServing(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	attached := func(name string, id ebpf.ProgramID, ok bool) {
		old := localFilterFn
		localFilterFn = func(int) (string, ebpf.ProgramID, bool, error) { return name, id, ok, nil }
		t.Cleanup(func() { localFilterFn = old })
	}
	kernel := func(holding bool) *Kernel {
		k := &Kernel{progIDs: map[string]ebpf.ProgramID{filterPairRx: 7}, now: func() time.Time { return now }}
		k.refill, k.holdUntil = holding, now.Add(refillHoldMax)
		return k
	}
	tests := []struct {
		name    string
		holding bool
		got     string
		id      ebpf.ProgramID
		present bool
		want    bool
	}{
		{"current program", false, filterPairRx, 7, true, true},
		{"another build's program, not holding", false, filterPairRx, 6, true, false},
		{"another build's program, holding", true, filterPairRx, 6, true, true},
		{"another filter, holding", true, filterRx, 6, true, false},
		{"no filter, holding", true, "", 0, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attached(tt.got, tt.id, tt.present)
			if got, err := kernel(tt.holding).filterServing(1, filterPairRx); err != nil || got != tt.want {
				t.Fatalf("filterServing = %t, %v, want %t", got, err, tt.want)
			}
		})
	}
}
