// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// ShardNeighborGrace is how long a shard group keeps a member alive on the
// next hop it last published while only the member's neighbor entry fails to
// resolve.
//
// Tenant traffic to a shard is forwarded in eBPF, so the kernel never sees its
// next hop in use. The entry goes stale, and the kernel's neighbor GC may
// delete it whenever the table holds more than gc_thresh1 entries. Re-resolving
// it can take seconds even while the next hop answers. Without a grace a
// healthy shard leaves its group each time, and when it is the only one,
// tenant egress stops until the entry returns.
//
// The grace applies to the neighbor step alone. A withdrawn route, or a SID
// that resolves only through a default route, removes the shard at once.
const ShardNeighborGrace = 10 * time.Second

// NeighborGrace remembers, across Apply calls and across reopening the shard
// group map, when each group member's neighbor entry stopped resolving. A
// caller that sweeps the groups repeatedly keeps one and hands it to every
// ShardGroupTable it opens; see ShardGroupTable.UseNeighborGrace.
type NeighborGrace struct {
	mu    sync.Mutex
	since [MaxShardGroups]map[netip.Addr]time.Time
	now   func() time.Time
}

// NewNeighborGrace returns an empty NeighborGrace.
func NewNeighborGrace() *NeighborGrace {
	return &NeighborGrace{now: time.Now}
}

// hold decides, for one Apply of groupID, which wanted shards whose neighbor
// entry did not resolve keep serving on the next hop previous published for
// them. It rewrites their entry in resolved to that next hop and returns the
// failure that was overridden for each. A shard qualifies when previous holds
// it in the same slot, alive, on the link its route still leaves through, and
// its neighbor has not resolved for less than ShardNeighborGrace. Every other
// shard's failure time is forgotten, so the grace restarts only after the
// neighbor resolves again.
func (n *NeighborGrace) hold(
	groupID uint32, previous [MaxShardsPerGroup]prog.UsidEgressShardMember,
	assignment map[netip.Addr]int, wanted []candidate, resolved map[netip.Addr]resolution,
) map[netip.Addr]error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	now := n.now()
	old := n.since[groupID]
	next := map[netip.Addr]time.Time{}
	stale := map[netip.Addr]error{}
	for _, c := range wanted {
		res, ok := resolved[c.sid]
		if !ok || res.err == nil || !errors.Is(res.err, ErrNeighborUnresolved) {
			continue
		}
		prev := previous[assignment[c.sid]]
		if !slotOccupied(prev) || netip.AddrFrom16(prev.Sid) != c.sid || prev.Generation == 0 ||
			prev.Flags&shardFlagAlive == 0 || prev.LinkIfindex != uint32(res.hop.link) { //nolint:gosec // a kernel ifindex
			continue
		}
		since, seen := old[c.sid]
		if !seen {
			since = now
		}
		if now.Sub(since) >= ShardNeighborGrace {
			continue
		}
		next[c.sid] = since
		stale[c.sid] = res.err
		resolved[c.sid] = resolution{hop: nextHop{
			link: res.hop.link,
			dmac: append([]byte(nil), prev.Dmac[:]...),
			smac: append([]byte(nil), prev.Smac[:]...),
		}}
	}
	n.since[groupID] = next
	return stale
}
