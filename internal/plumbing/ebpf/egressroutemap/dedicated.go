// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
)

// dedicatedKeyFixedBits is how many bits of egress_dedicated_key precede the
// source block: the table ID. It must match the datapath's own computation.
const dedicatedKeyFixedBits = 32

// DedicatedLocalLink is the LinkIndex of a row whose shard runs on this node.
// The datapath does not encapsulate such a packet: it hands it to the Local
// module, which sends it into the VPC's own path into the shard, as for a
// packet an egress group places on the node's own shard. It must match
// USID_EGRESS_DEDICATED_LOCAL in usid.c.
const DedicatedLocalLink uint32 = 0xFFFFFFFD

// DedicatedKey names one workload's row: its VRF table and its private block.
type DedicatedKey struct {
	TableID uint32
	// Block is the workload's private IPv6 block. A source address inside it
	// matches the row.
	Block netip.Prefix
}

// DedicatedRow is the shard a workload's flows go to: the shard's base SID and
// its next hop, resolved here because usid_egress cannot resolve them at
// packet time.
type DedicatedRow struct {
	SID       netip.Addr
	LinkIndex uint32
	DMAC      [6]byte
	SMAC      [6]byte
}

// ResolveShardRoute resolves sid's link and L2 addresses into a row, as
// Register does for an egress route. A default route over an uplink counts as
// no route, as for every egress shard. It solicits the next hop's neighbor, so
// it can wait a moment on a shard that has not answered.
func ResolveShardRoute(sid net.IP) (DedicatedRow, error) {
	raw, err := sidTo16(sid)
	if err != nil {
		return DedicatedRow{}, err
	}
	link, dmac, smac, err := resolveLinkAndL2Fn(sid, rejectDefault)
	if err != nil {
		return DedicatedRow{}, fmt.Errorf("resolve link and L2 for sid %s: %w", sid, err)
	}
	row := DedicatedRow{SID: netip.AddrFrom16(raw), LinkIndex: uint32(link)} //nolint:gosec // an ifindex
	copy(row.DMAC[:], dmac)
	copy(row.SMAC[:], smac)
	return row, nil
}

// RouteGrace gives ResolveShardRoute the grace ordinary shard groups give a
// lost neighbor entry; see ShardNeighborGrace. The kernel's neighbor GC can
// delete a shard's entry, since the datapath forwards to it without the kernel
// seeing it used, and re-resolving can take seconds while the next hop answers.
// A shard that resolved before and whose neighbor then fails to resolve keeps
// its last row for ShardNeighborGrace, so one failed solicit does not move a
// workload and the next good one move it back. A route that is withdrawn, or
// resolves only through a default route, is not held. It is safe for
// concurrent use.
type RouteGrace struct {
	resolve func(net.IP) (DedicatedRow, error)
	now     func() time.Time

	mu    sync.Mutex
	last  map[netip.Addr]DedicatedRow
	since map[netip.Addr]time.Time
}

// NewRouteGrace returns a RouteGrace over ResolveShardRoute and the wall clock.
func NewRouteGrace() *RouteGrace {
	return NewRouteGraceWith(ResolveShardRoute, time.Now)
}

// NewRouteGraceWith is NewRouteGrace over the given resolver and clock.
func NewRouteGraceWith(resolve func(net.IP) (DedicatedRow, error), now func() time.Time) *RouteGrace {
	return &RouteGrace{
		resolve: resolve, now: now,
		last: map[netip.Addr]DedicatedRow{}, since: map[netip.Addr]time.Time{},
	}
}

// Resolve resolves sid, keeping its last row through a neighbor failure for up
// to ShardNeighborGrace after the failure began.
func (g *RouteGrace) Resolve(sid net.IP) (DedicatedRow, error) {
	row, err := g.resolve(sid)
	addr, ok := netip.AddrFromSlice(sid)
	if !ok {
		return row, err
	}
	addr = addr.Unmap()
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil {
		g.last[addr] = row
		delete(g.since, addr)
		return row, nil
	}
	if !errors.Is(err, ErrNeighborUnresolved) {
		delete(g.last, addr)
		delete(g.since, addr)
		return row, err
	}
	prev, had := g.last[addr]
	if !had {
		return row, err
	}
	since, seen := g.since[addr]
	if !seen {
		since = g.now()
		g.since[addr] = since
	}
	if g.now().Sub(since) >= ShardNeighborGrace {
		return row, err
	}
	return prev, nil
}

// Holding reports whether any shard is being kept on its last row, so the
// caller knows to resolve again soon, as the grace ends with no event.
func (g *RouteGrace) Holding() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for _, since := range g.since {
		if now.Sub(since) < ShardNeighborGrace {
			return true
		}
	}
	return false
}

// DedicatedResult counts what one Sync changed.
type DedicatedResult struct {
	// Put counts rows written, new or changed.
	Put int
	// Deleted counts rows removed.
	Deleted int
	// Unchanged counts rows already as desired.
	Unchanged int
}

// DedicatedTable reads and writes egress_dedicated_place and
// egress_dedicated_locators. galactic-cni's dedicated placement loop is their
// only writer.
type DedicatedTable struct {
	place    usidmap.Table
	locators usidmap.Table
}

// NewDedicatedTable wraps the two maps. Production callers pass kernel tables;
// tests pass fakes.
func NewDedicatedTable(place, locators usidmap.Table) *DedicatedTable {
	return &DedicatedTable{place: place, locators: locators}
}

// OpenPinnedDedicatedTable opens both maps from their pins under pinDir. A
// datapath older than the maps has no such pins, and the error then matches
// os.ErrNotExist. See OpenPinnedEgressRouteTable for the close contract.
func OpenPinnedDedicatedTable(pinDir string) (*DedicatedTable, io.Closer, error) {
	place, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, prog.UsidMapEgressDedicatedPlace), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("egressroutemap: open pinned map %q under %q: %w",
			prog.UsidMapEgressDedicatedPlace, pinDir, err)
	}
	locators, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, prog.UsidMapEgressDedicatedLocators), nil)
	if err != nil {
		_ = place.Close()
		return nil, nil, fmt.Errorf("egressroutemap: open pinned map %q under %q: %w",
			prog.UsidMapEgressDedicatedLocators, pinDir, err)
	}
	return NewDedicatedTable(usidmap.KernelTable{Map: place}, usidmap.KernelTable{Map: locators}),
		closers{place, locators}, nil
}

// IsMissingDatapath reports whether err says the datapath has no dedicated
// placement maps.
func IsMissingDatapath(err error) bool { return errors.Is(err, os.ErrNotExist) }

func dedicatedKey(k DedicatedKey) (prog.UsidEgressDedicatedKey, error) {
	if !k.Block.IsValid() || !k.Block.Addr().Is6() || k.Block.Addr().Is4In6() {
		return prog.UsidEgressDedicatedKey{}, fmt.Errorf(
			"egressroutemap: egress_dedicated_place: block %s is not an IPv6 prefix", k.Block)
	}
	block := k.Block.Masked()
	return prog.UsidEgressDedicatedKey{
		Prefixlen: uint32(dedicatedKeyFixedBits + block.Bits()), //nolint:gosec // at most 128
		TableId:   k.TableID,
		Addr:      block.Addr().As16(),
	}, nil
}

func dedicatedKeyOf(k prog.UsidEgressDedicatedKey) (DedicatedKey, bool) {
	if k.Prefixlen < dedicatedKeyFixedBits || k.Prefixlen > dedicatedKeyFixedBits+128 {
		return DedicatedKey{}, false
	}
	return DedicatedKey{
		TableID: k.TableId,
		Block:   netip.PrefixFrom(netip.AddrFrom16(k.Addr), int(k.Prefixlen-dedicatedKeyFixedBits)),
	}, true
}

func (r DedicatedRow) value() (prog.UsidEgressDedicatedValue, error) {
	if !r.SID.Is6() || r.SID.Is4In6() || r.SID.IsUnspecified() {
		return prog.UsidEgressDedicatedValue{}, fmt.Errorf(
			"egressroutemap: egress_dedicated_place: %s is not a usable SRv6 SID", r.SID)
	}
	if r.LinkIndex == 0 {
		return prog.UsidEgressDedicatedValue{}, errors.New("egressroutemap: egress_dedicated_place: no link for the shard")
	}
	return prog.UsidEgressDedicatedValue{
		Sid: r.SID.As16(), LinkIfindex: r.LinkIndex, Dmac: r.DMAC, Smac: r.SMAC,
	}, nil
}

func dedicatedRowOf(v prog.UsidEgressDedicatedValue) DedicatedRow {
	return DedicatedRow{SID: netip.AddrFrom16(v.Sid), LinkIndex: v.LinkIfindex, DMAC: v.Dmac, SMAC: v.Smac}
}

// Entries returns every row.
func (t *DedicatedTable) Entries() (map[DedicatedKey]DedicatedRow, error) {
	out := map[DedicatedKey]DedicatedRow{}
	var (
		key   prog.UsidEgressDedicatedKey
		value prog.UsidEgressDedicatedValue
	)
	it := t.place.Iterate()
	for it.Next(&key, &value) {
		if k, ok := dedicatedKeyOf(key); ok {
			out[k] = dedicatedRowOf(value)
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("egressroutemap: egress_dedicated_place: iterate: %w", err)
	}
	return out, nil
}

// Locators returns the shard locators the table holds, as the top 64 bits of
// each in network order.
func (t *DedicatedTable) Locators() (map[uint64]struct{}, error) {
	out := map[uint64]struct{}{}
	var (
		key   uint64
		value uint8
	)
	it := t.locators.Iterate()
	for it.Next(&key, &value) {
		out[key] = struct{}{}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("egressroutemap: egress_dedicated_locators: iterate: %w", err)
	}
	return out, nil
}

// locatorKey is the top 64 bits of sid as the datapath reads them: the first
// eight bytes copied into a __u64, which on a little-endian host is the
// byte-swapped number. Reading the same bytes the same way keeps the key right
// on either endianness.
func locatorKey(sid netip.Addr) uint64 {
	b := sid.As16()
	return binary.NativeEndian.Uint64(b[:8])
}

// Sync makes the table hold desired and nothing else, and its locator set hold
// the top 64 bits of shardSIDs. Rows are written before stale ones are
// removed, so a workload whose block or shard changed is never without a row.
// A row that fails to write is reported and the rest are still tried. The
// locators are written before the rows and removed after them, so a row never
// names a shard whose locator is missing.
func (t *DedicatedTable) Sync(desired map[DedicatedKey]DedicatedRow, shardSIDs []netip.Addr) (DedicatedResult, error) {
	var (
		res  DedicatedResult
		errs []error
	)
	have, err := t.Entries()
	if err != nil {
		return res, err
	}
	haveLocators, err := t.Locators()
	if err != nil {
		return res, err
	}
	wantLocators := make(map[uint64]struct{}, len(shardSIDs))
	for _, sid := range shardSIDs {
		wantLocators[locatorKey(sid)] = struct{}{}
	}
	for l := range wantLocators {
		if _, ok := haveLocators[l]; ok {
			continue
		}
		if err := t.locators.Put(l, uint8(1)); err != nil {
			errs = append(errs, fmt.Errorf("egressroutemap: egress_dedicated_locators: put: %w", err))
		}
	}

	for k, row := range desired {
		if old, ok := have[k]; ok && old == row {
			res.Unchanged++
			continue
		}
		key, err := dedicatedKey(k)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		value, err := row.value()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := t.place.Put(key, value); err != nil {
			errs = append(errs, fmt.Errorf("egressroutemap: egress_dedicated_place: put table=%d block=%s: %w",
				k.TableID, k.Block, err))
			continue
		}
		res.Put++
	}
	for k := range have {
		if _, ok := desired[k]; ok {
			continue
		}
		key, err := dedicatedKey(k)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := t.place.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("egressroutemap: egress_dedicated_place: delete table=%d block=%s: %w",
				k.TableID, k.Block, err))
			continue
		}
		res.Deleted++
	}

	for l := range haveLocators {
		if _, ok := wantLocators[l]; ok {
			continue
		}
		if err := t.locators.Delete(l); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("egressroutemap: egress_dedicated_locators: delete: %w", err))
		}
	}
	return res, errors.Join(errs...)
}
