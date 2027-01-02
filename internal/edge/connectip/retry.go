// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrReleasePending indicates that the connector's previous admission is
// still being released, so a new one cannot be granted yet. It is routine
// when a connector reconnects, not an authority failure, and the request
// can succeed once the release completes.
var ErrReleasePending = errors.New("previous admission still being released")

// ErrLimited indicates that Admission has no place for the request now,
// because a session limit is reached. It is not an authority failure, and the
// request can succeed once another session ends.
var ErrLimited = errors.New("session limit reached")

// ErrTokenInUse indicates that a live session holds the request's token, which
// admits one session at a time. It is routine when a client returns before its
// earlier session has ended, not an authority failure.
var ErrTokenInUse = errors.New("token already in use")

// RetryAfterError is an Admit error that says how long the client should
// wait before it tries again. The server answers it with a Retry-After
// header.
type RetryAfterError struct {
	// Err is the refusal, such as one wrapping ErrReleasePending.
	Err error
	// After is the suggested wait.
	After time.Duration
}

func (e *RetryAfterError) Error() string { return e.Err.Error() }

func (e *RetryAfterError) Unwrap() error { return e.Err }

// FormatRetryAfter is d as a Retry-After header value: whole seconds,
// rounded up and at least one, so a client never retries at once.
func FormatRetryAfter(d time.Duration) string {
	return strconv.FormatInt(max(1, int64((d+time.Second-1)/time.Second)), 10)
}

// ParseRetryAfter reads a Retry-After header value in seconds. It reports
// false for an empty, negative or HTTP-date value.
func ParseRetryAfter(v string) (time.Duration, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}
