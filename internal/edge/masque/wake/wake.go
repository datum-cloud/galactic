// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package wake runs the MASQUE cell components' loops on events. A loop does
// work when a watch reports a change, when its last pass failed and its
// error backoff elapsed, or when a deadline it knows of arrives. Nothing in
// it polls.
//
// A Set of watches also reports whether every watch is established. A
// component that serves from what a pass confirmed treats a watch that is
// down as a pass that did not happen, so a dead watch fails closed.
package wake

import (
	"context"
	"sync"
	"time"
)

// Trigger coalesces wakeups: any number of Fire calls before the next wait
// leave one pending wakeup.
type Trigger struct{ c chan struct{} }

// NewTrigger returns a Trigger with no wakeup pending.
func NewTrigger() *Trigger { return &Trigger{c: make(chan struct{}, 1)} }

// Fire leaves a wakeup pending. It never blocks.
func (t *Trigger) Fire() {
	select {
	case t.c <- struct{}{}:
	default:
	}
}

// C receives the pending wakeup.
func (t *Trigger) C() <-chan struct{} { return t.c }

// Broadcast wakes every goroutine waiting on it, unlike a Trigger, which
// wakes one. A waiter takes Next before it checks the state it waits on, so
// a change between the check and the wait is not lost.
type Broadcast struct {
	mu sync.Mutex
	ch chan struct{}
}

// Next returns a channel closed by the next Fire.
func (b *Broadcast) Next() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch == nil {
		b.ch = make(chan struct{})
	}
	return b.ch
}

// Fire wakes every waiter that took Next before it.
func (b *Broadcast) Fire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch != nil {
		close(b.ch)
		b.ch = nil
	}
}

// Backoff is the wait before a pass is retried after it failed: Min after
// the first failure, doubling per failure up to Max.
type Backoff struct{ Min, Max time.Duration }

// DefaultBackoff retries within a few seconds, so a dependency that a pass
// has no watch for is found again promptly, without a standing poll.
var DefaultBackoff = Backoff{Min: 250 * time.Millisecond, Max: 5 * time.Second}

func (b Backoff) after(failures int) time.Duration {
	d := b.Min
	for i := 1; i < failures && d < b.Max; i++ {
		d *= 2
	}
	return min(d, b.Max)
}

// Loop is a pass that runs when it is woken.
type Loop struct {
	// Trigger wakes the loop. Required.
	Trigger *Trigger
	// Backoff is the wait before a failed pass is retried. Zero means
	// DefaultBackoff.
	Backoff Backoff
	// Deadline, when set, returns the time of the next pass the loop knows
	// it must make without being woken, such as a lease or certificate
	// deadline, or the zero time for none. It is read after every pass and
	// wakeup.
	Deadline func() time.Time
	// Pass does the work. A non-nil error schedules a retry after the
	// backoff; a wakeup before then runs the pass at once.
	Pass func(context.Context) error
}

// Run passes once, then again for every wakeup, retry and deadline, until
// ctx ends.
func (l *Loop) Run(ctx context.Context) {
	backoff := l.Backoff
	if backoff == (Backoff{}) {
		backoff = DefaultBackoff
	}
	failures := 0
	for {
		if l.Pass(ctx) != nil {
			failures++
		} else {
			failures = 0
		}
		if ctx.Err() != nil {
			return
		}
		var retry, deadline <-chan time.Time
		var timers []*time.Timer
		if failures > 0 {
			t := time.NewTimer(backoff.after(failures))
			retry, timers = t.C, append(timers, t)
		}
		if l.Deadline != nil {
			if at := l.Deadline(); !at.IsZero() {
				t := time.NewTimer(time.Until(at))
				deadline, timers = t.C, append(timers, t)
			}
		}
		select {
		case <-ctx.Done():
		case <-l.Trigger.C():
		case <-retry:
		case <-deadline:
		}
		for _, t := range timers {
			t.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}
