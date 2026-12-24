// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A shard that resolved and then fails only at the neighbor keeps its last row
// for ShardNeighborGrace, as a shard in an ordinary group does, so one failed
// solicit does not move a workload. Past the grace the failure stands, and a
// good resolve starts a new grace.
func TestRouteGraceKeepsTheLastRowThroughANeighborFailureForTheGrace(t *testing.T) {
	sid := net.ParseIP("fd00:1::")
	good := DedicatedRow{SID: netip.MustParseAddr("fd00:1::"), LinkIndex: 3}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	var next error
	g := NewRouteGraceWith(func(net.IP) (DedicatedRow, error) {
		if next != nil {
			return DedicatedRow{}, next
		}
		return good, nil
	}, func() time.Time { return now })

	if row, err := g.Resolve(sid); err != nil || row != good {
		t.Fatalf("first resolve = %+v, %v", row, err)
	}
	next = fmt.Errorf("%w for fe80::1 on link 3", ErrNeighborUnresolved)
	if row, err := g.Resolve(sid); err != nil || row != good || !g.Holding() {
		t.Fatalf("one failure inside the grace = %+v, %v, holding %v, want the last row", row, err, g.Holding())
	}
	now = now.Add(ShardNeighborGrace - time.Second)
	if row, err := g.Resolve(sid); err != nil || row != good {
		t.Fatalf("1s before the grace ends = %+v, %v, want the last row", row, err)
	}
	now = now.Add(time.Second)
	if _, err := g.Resolve(sid); !errors.Is(err, ErrNeighborUnresolved) || g.Holding() {
		t.Fatalf("at the end of the grace err = %v, holding %v, want the failure", err, g.Holding())
	}

	// A good resolve clears it and the next failure gets a new grace.
	next = nil
	if _, err := g.Resolve(sid); err != nil {
		t.Fatal(err)
	}
	next = ErrNeighborUnresolved
	if row, err := g.Resolve(sid); err != nil || row != good {
		t.Fatalf("a new failure after a good resolve = %+v, %v, want a fresh grace", row, err)
	}
}

// Only the neighbor step is held: a withdrawn route is a failure at once, and a
// shard never resolved has no row to keep.
func TestRouteGraceHoldsOnlyANeighborFailure(t *testing.T) {
	sid := net.ParseIP("fd00:1::")
	now := time.Now()
	var next error
	g := NewRouteGraceWith(func(net.IP) (DedicatedRow, error) {
		if next != nil {
			return DedicatedRow{}, next
		}
		return DedicatedRow{SID: netip.MustParseAddr("fd00:1::"), LinkIndex: 3}, nil
	}, func() time.Time { return now })

	next = ErrNeighborUnresolved
	if _, err := g.Resolve(sid); err == nil {
		t.Fatal("a shard that never resolved was held")
	}
	next = nil
	if _, err := g.Resolve(sid); err != nil {
		t.Fatal(err)
	}
	next = errors.New("no route to fd00:1::")
	if _, err := g.Resolve(sid); err == nil {
		t.Fatal("a withdrawn route was held")
	}
	next = ErrNeighborUnresolved
	if _, err := g.Resolve(sid); err == nil {
		t.Fatal("the row of a shard whose route was withdrawn was kept")
	}
}
