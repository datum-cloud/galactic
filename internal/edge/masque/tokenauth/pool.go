// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"time"

	"go.datum.net/galactic/internal/edge/masque"
)

const (
	// sessionBits is the length of each session's prefix.
	sessionBits = masque.SessionBits
	// maxScan bounds how many /112s one take examines, so a nearly full pool
	// fails fast instead of scanning every prefix.
	maxScan = 1 << 16
)

// errPoolExhausted is returned when every /112 in a pool is in use or in
// quarantine.
var errPoolExhausted = errors.New("the network's pool has no free /112")

// pool hands out the /112s of one prefix, one per session. A returned /112
// waits out a quarantine before it is handed out again, so traffic still in
// flight for an ended session never reaches its successor. Addresses carry
// no identity. The caller serializes access.
type pool struct {
	base       netip.Prefix
	size       uint64
	next       uint64
	quarantine time.Duration
	inUse      map[netip.Prefix]struct{}
	held       map[netip.Prefix]time.Time
}

func newPool(base netip.Prefix, quarantine time.Duration) (*pool, error) {
	if !base.IsValid() || !base.Addr().Is6() || base.Addr().Is4In6() || base != base.Masked() {
		return nil, fmt.Errorf("pool %s is not a masked IPv6 prefix", base)
	}
	if base.Bits() > sessionBits {
		return nil, fmt.Errorf("pool %s is longer than a /%d", base, sessionBits)
	}
	size := uint64(1) << 62
	if free := sessionBits - base.Bits(); free < 62 {
		size = uint64(1) << free
	}
	return &pool{
		base: base,
		size: size,
		// Each pool starts at a random /112, so provider pods taking from one
		// pool rarely pick the same /112s; core accepts one claim for each.
		next:       randomIndex(size),
		quarantine: quarantine,
		inUse:      make(map[netip.Prefix]struct{}),
		held:       make(map[netip.Prefix]time.Time),
	}, nil
}

// take returns a free /112.
func (p *pool) take(now time.Time) (netip.Prefix, error) {
	for range min(p.size, maxScan) {
		candidate := p.nth(p.next)
		p.next = (p.next + 1) % p.size
		if _, ok := p.inUse[candidate]; ok {
			continue
		}
		if until, ok := p.held[candidate]; ok {
			if now.Before(until) {
				continue
			}
			delete(p.held, candidate)
		}
		p.inUse[candidate] = struct{}{}
		return candidate, nil
	}
	return netip.Prefix{}, errPoolExhausted
}

// give returns a /112 that a session used, into quarantine. A /112 from an
// earlier pool of the network is dropped.
func (p *pool) give(prefix netip.Prefix, now time.Time) {
	delete(p.inUse, prefix)
	if p.base.Contains(prefix.Addr()) {
		p.held[prefix] = now.Add(p.quarantine)
	}
}

// prune forgets the /112s whose quarantine has ended by now, so the record
// holds only about one quarantine's worth of ended sessions.
func (p *pool) prune(now time.Time) {
	for prefix, until := range p.held {
		if !now.Before(until) {
			delete(p.held, prefix)
		}
	}
}

// adopt takes over the /112s of an earlier pool that fall in this one, still
// in use or in quarantine, so that none is handed out twice.
func (p *pool) adopt(earlier *pool) {
	for prefix := range earlier.inUse {
		if p.base.Contains(prefix.Addr()) {
			p.inUse[prefix] = struct{}{}
		}
	}
	for prefix, until := range earlier.held {
		if p.base.Contains(prefix.Addr()) {
			p.held[prefix] = until
		}
	}
}

// idle reports whether none of the pool's /112s is in use or still in
// quarantine at now, so that forgetting the pool hands out nothing twice.
func (p *pool) idle(now time.Time) bool {
	if len(p.inUse) > 0 {
		return false
	}
	for _, until := range p.held {
		if now.Before(until) {
			return false
		}
	}
	return true
}

// release returns a /112 that no session used, for immediate reuse.
func (p *pool) release(prefix netip.Prefix) {
	delete(p.inUse, prefix)
}

// nth returns the pool's i-th /112.
func (p *pool) nth(i uint64) netip.Prefix {
	a := p.base.Addr().As16()
	hi, lo := binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])
	// The offset is i << (128 - sessionBits), as 128 bits.
	addLo, addHi := i<<(128-sessionBits), i>>(sessionBits-64)
	sum := lo + addLo
	if sum < lo {
		hi++
	}
	binary.BigEndian.PutUint64(a[:8], hi+addHi)
	binary.BigEndian.PutUint64(a[8:], sum)
	return netip.PrefixFrom(netip.AddrFrom16(a), sessionBits)
}

// randomIndex returns a random index below n. Tests replace it.
var randomIndex = func(n uint64) uint64 { return rand.Uint64N(n) }
