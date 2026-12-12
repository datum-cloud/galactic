// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"fmt"
	"net"
	"testing"
	"time"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
)

// TestSweepHashed_NeighborGCKeepsTheOnlyShard checks that when the only
// shard's next hop loses its neighbor entry, a sweep keeps the shard in its
// group on the next hop already published, and schedules another sweep so the
// shard keeps being re-solicited and leaves once the grace runs out. A sweep
// with nothing stale schedules none.
func TestSweepHashed_NeighborGCKeepsTheOnlyShard(t *testing.T) {
	prevRetry := egressGroupStaleRetry
	egressGroupStaleRetry = 10 * time.Millisecond
	t.Cleanup(func() { egressGroupStaleRetry = prevRetry })

	f := newFixture(t, testHashed, nil, nil)
	f.g.shards = &fakeLister{shards: []bgpv1alpha1.EgressShard{dual("only", 0x10)}, synced: true}
	if err := f.sweep(t); err != nil {
		t.Fatal(err)
	}
	if s := status(t, f.groups, 0); s.Active != 1 {
		t.Fatalf("NAT66 group before the neighbor is collected = %+v, want one active shard", s)
	}
	drainKicks(f.g)
	time.Sleep(5 * egressGroupStaleRetry)
	if len(f.g.trigger) != 0 {
		t.Fatal("a sweep with no stale shard scheduled another")
	}

	restore := egressroutemap.OverrideResolverForTest(func(net.IP) (int, net.HardwareAddr, net.HardwareAddr, error) {
		return 7, nil, nil, fmt.Errorf("%w for fe80::1 on link 7 after soliciting it", egressroutemap.ErrNeighborUnresolved)
	})
	t.Cleanup(restore)
	if err := f.sweep(t); err != nil {
		t.Fatal(err)
	}
	if s := status(t, f.groups, 0); s.Active != 1 {
		t.Fatalf("NAT66 group after the neighbor was collected = %+v, want the shard still active", s)
	}
	select {
	case <-f.g.trigger:
	case <-time.After(time.Second):
		t.Fatal("a sweep that left a shard stale scheduled no retry")
	}
}

func drainKicks(g *egressGroup) {
	for {
		select {
		case <-g.trigger:
		default:
			return
		}
	}
}
