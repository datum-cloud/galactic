// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"container/heap"
	"sync"
	"time"
)

// DefaultMaxSpentTokenIDs is how many token IDs a SpentTokenIDs keeps when
// NewSpentTokenIDs is given no limit.
const DefaultMaxSpentTokenIDs = 100_000

// ErrReused is Spend's refusal of an ID it has recorded.
var ErrReused error = errReused

// SpentTokenIDs records the IDs of admitted tokens, so that a token is
// accepted once at a time. An ID is kept until its token's deadline plus
// Leeway, the last moment Verify would accept the token, or until the caller
// releases it. The record is in memory, so each process that checks tokens
// keeps its own.
type SpentTokenIDs struct {
	mu    sync.Mutex
	limit int
	until map[spentID]time.Time
	// byExpiry orders recorded IDs by when they lapse, so lapsed IDs are
	// dropped without scanning the record. A released or re-spent ID leaves a
	// stale entry, skipped when it is reached, and the heap is rebuilt from
	// until whenever stale entries make it twice the limit.
	byExpiry expiryHeap
}

type spentID struct {
	issuer, id string
}

// NewSpentTokenIDs returns an empty record that keeps at most limit IDs, or
// DefaultMaxSpentTokenIDs when limit is not positive.
func NewSpentTokenIDs(limit int) *SpentTokenIDs {
	if limit <= 0 {
		limit = DefaultMaxSpentTokenIDs
	}
	return &SpentTokenIDs{limit: limit, until: make(map[spentID]time.Time)}
}

// Spend records the token ID of an accepted token whose deadline is deadline.
// It refuses an ID recorded for the same issuer until that record lapses, with
// ErrReused. It
// first drops the IDs that have lapsed, and refuses the ID if the record is
// still full.
func (s *SpentTokenIDs) Spend(issuer, id string, deadline, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := spentID{issuer: issuer, id: id}
	if until, ok := s.until[key]; ok && !now.After(until) {
		return errReused
	}
	s.dropLapsed(now)
	if len(s.until) >= s.limit {
		return errTooManySpentIDs
	}
	until := deadline.Add(Leeway)
	s.until[key] = until
	heap.Push(&s.byExpiry, spentEntry{key: key, until: until})
	if len(s.byExpiry) > 2*s.limit {
		s.rebuild()
	}
	return nil
}

// Release forgets an ID that Spend recorded for an admission that did not
// complete, so the token can be presented again.
func (s *SpentTokenIDs) Release(issuer, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.until, spentID{issuer: issuer, id: id})
}

// dropLapsed drops the IDs whose record has lapsed by now. The caller holds
// s.mu.
func (s *SpentTokenIDs) dropLapsed(now time.Time) {
	for len(s.byExpiry) > 0 && now.After(s.byExpiry[0].until) {
		e := heap.Pop(&s.byExpiry).(spentEntry)
		if until, ok := s.until[e.key]; ok && until.Equal(e.until) {
			delete(s.until, e.key)
		}
	}
}

// rebuild drops the heap's stale entries by building it again from the
// record. The caller holds s.mu.
func (s *SpentTokenIDs) rebuild() {
	s.byExpiry = s.byExpiry[:0]
	for key, until := range s.until {
		s.byExpiry = append(s.byExpiry, spentEntry{key: key, until: until})
	}
	heap.Init(&s.byExpiry)
}

// spentEntry is one recorded ID and when its record lapses.
type spentEntry struct {
	key   spentID
	until time.Time
}

// expiryHeap is a min-heap of entries by when they lapse (container/heap).
type expiryHeap []spentEntry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *expiryHeap) Push(x any) { *h = append(*h, x.(spentEntry)) }

func (h *expiryHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}
