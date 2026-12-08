// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"sync"
	"time"
)

// DefaultMaxSpentTokenIDs is how many token IDs a SpentTokenIDs keeps when
// NewSpentTokenIDs is given no limit.
const DefaultMaxSpentTokenIDs = 100_000

// SpentTokenIDs records the IDs of admitted tokens, so that a token is
// accepted once at a time. An ID is kept until its token's deadline plus
// Leeway, the last moment Verify would accept the token, or until the caller
// releases it. The record is in memory, so each process that checks tokens
// keeps its own.
type SpentTokenIDs struct {
	mu    sync.Mutex
	limit int
	until map[spentID]time.Time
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
// It refuses an ID recorded for the same issuer until that record lapses. When
// the record is full, it first drops the lapsed IDs, and refuses the ID if it
// is still full.
func (s *SpentTokenIDs) Spend(issuer, id string, deadline, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := spentID{issuer: issuer, id: id}
	if until, ok := s.until[key]; ok && !now.After(until) {
		return errReused
	}
	if len(s.until) >= s.limit {
		for recorded, until := range s.until {
			if now.After(until) {
				delete(s.until, recorded)
			}
		}
		if len(s.until) >= s.limit {
			return errTooManySpentIDs
		}
	}
	s.until[key] = deadline.Add(Leeway)
	return nil
}

// Release forgets an ID that Spend recorded for an admission that did not
// complete, so the token can be presented again.
func (s *SpentTokenIDs) Release(issuer, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.until, spentID{issuer: issuer, id: id})
}
