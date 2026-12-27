// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"

	"go.datum.net/galactic/internal/edge/connectip"
)

const (
	maxSpentTokensPerKey = 1024
	spentPruneInterval   = time.Minute
)

type tokenDigest [sha256.Size]byte

type spentToken struct {
	call    string
	until   time.Time
	retryAt time.Time
}

type spentTokens struct {
	mu     sync.Mutex
	keys   map[string]map[tokenDigest]*spentToken
	pruned time.Time
}

var spentTokensMu sync.Mutex

func (a *Authority) spentTokens() *spentTokens {
	spentTokensMu.Lock()
	defer spentTokensMu.Unlock()
	if a.spent == nil {
		a.spent = &spentTokens{keys: map[string]map[tokenDigest]*spentToken{}}
	}
	return a.spent
}

func (s *spentTokens) spend(t *keyToken, call string, started, now time.Time) error {
	digest := sha256.Sum256(t.signed)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	tokens := s.keys[t.claims.Key]
	if used, ok := tokens[digest]; ok {
		if used.call == call {
			return nil
		}
		return tokenInUse("it already opened a session", used.retryAt.Sub(now))
	}
	if time.Unix(t.claims.IssuedAt, 0).Before(started) {
		return tokenInUse("it was issued before this authority started", 0)
	}
	if len(tokens) >= maxSpentTokensPerKey {
		return tokenInUse("its key has used too many tokens", 0)
	}
	if tokens == nil {
		tokens = map[tokenDigest]*spentToken{}
		s.keys[t.claims.Key] = tokens
	}
	tokens[digest] = &spentToken{call: call, until: time.Unix(t.claims.Expires, 0).Add(KeyTokenSkew)}
	return nil
}

func (s *spentTokens) delay(t *keyToken, retryAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if used, ok := s.keys[t.claims.Key][sha256.Sum256(t.signed)]; ok {
		used.retryAt = retryAt
	}
}

func (s *spentTokens) prune(now time.Time) {
	if now.Sub(s.pruned) < spentPruneInterval {
		return
	}
	s.pruned = now
	for key, tokens := range s.keys {
		for digest, used := range tokens {
			if !now.Before(used.until) {
				delete(tokens, digest)
			}
		}
		if len(tokens) == 0 {
			delete(s.keys, key)
		}
	}
}

func tokenInUse(why string, wait time.Duration) error {
	return &connectip.RetryAfterError{
		After: min(max(wait, minReleaseWait), maxReleaseWait),
		Err: unavailable(outcomeTokenInUse,
			fmt.Errorf("%w: key token refused, %s: %w", ErrUnavailable, why, connectip.ErrTokenInUse)),
	}
}
