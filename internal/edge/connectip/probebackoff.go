// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Bounds of the probe backoff. A credential whose HTTP/3 path failed the
// probe is refused HTTP/3 for probeBackoffMin, then twice as long after
// each further failure, up to probeBackoffMax. An entry idle for
// probeBackoffMax past its refusal is forgotten, and the next failure
// starts again at probeBackoffMin. Tests shorten them.
var (
	probeBackoffMin = 5 * time.Second
	probeBackoffMax = 5 * time.Minute
)

// probeBackoffEntries caps the credentials the backoff remembers.
const probeBackoffEntries = 4096

// probeBackoff remembers, by credential digest, the HTTP/3 requests whose
// path failed the probe, so the credential's next HTTP/3 requests are
// refused at once, without an Admit call or another probe, while its
// client stays on HTTP/2. It holds at most probeBackoffEntries entries.
type probeBackoff struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[[sha256.Size]byte]backoffEntry
}

// backoffEntry is one credential's refusal: until when, and the interval
// that set it.
type backoffEntry struct {
	until time.Time
	wait  time.Duration
}

func newProbeBackoff() *probeBackoff {
	return &probeBackoff{now: time.Now, entries: map[[sha256.Size]byte]backoffEntry{}}
}

// refused reports whether digest's HTTP/3 requests are refused now.
func (b *probeBackoff) refused(digest [sha256.Size]byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[digest]
	return ok && b.now().Before(e.until)
}

// record applies the result of digest's probe: nil forgets the credential,
// and a failure refuses it for the next interval. A failure while the
// credential is already refused, such as a second probe that ran at the
// same time, leaves the interval as it is.
func (b *probeBackoff) record(digest [sha256.Size]byte, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		delete(b.entries, digest)
		return
	}
	now := b.now()
	e, ok := b.entries[digest]
	if ok && now.Before(e.until) {
		return
	}
	switch {
	case !ok || b.stale(e, now):
		e.wait = probeBackoffMin
	default:
		e.wait = min(2*e.wait, probeBackoffMax)
	}
	e.until = now.Add(e.wait)
	if !ok {
		b.makeRoom(now)
	}
	b.entries[digest] = e
}

// stale reports whether e has been idle long enough to be forgotten.
func (b *probeBackoff) stale(e backoffEntry, now time.Time) bool {
	return !now.Before(e.until.Add(probeBackoffMax))
}

// makeRoom frees a slot for a new entry when the backoff is full: it drops
// stale entries, and then, if none was, the one whose refusal ends first.
func (b *probeBackoff) makeRoom(now time.Time) {
	if len(b.entries) < probeBackoffEntries {
		return
	}
	var (
		first      [sha256.Size]byte
		firstUntil time.Time
	)
	for d, e := range b.entries {
		if b.stale(e, now) {
			delete(b.entries, d)
			continue
		}
		if firstUntil.IsZero() || e.until.Before(firstUntil) {
			first, firstUntil = d, e.until
		}
	}
	if len(b.entries) >= probeBackoffEntries {
		delete(b.entries, first)
	}
}
