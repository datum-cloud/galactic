// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"log/slog"
	"time"
)

// Pacing of the loop. Vars so tests can shrink them.
var (
	// Debounce folds the burst of events one workload start produces into one
	// pass. It is a timer, and the fifth the loop keeps (see the package
	// documentation): the events themselves say nothing about when a burst
	// ends.
	Debounce = 250 * time.Millisecond
	// RetryInitial and RetryMax bound the backoff after a failed pass. A
	// failure is the one thing no event reports clearing, so this timer is the
	// only one that retries.
	RetryInitial = time.Second
	RetryMax     = time.Minute
	// SweepInterval is how often expired dedicated sessions are removed. The
	// datapath removes an expired row only when its key comes back, and no
	// event reports a session expiring, so the sweep is a timer.
	SweepInterval = 30 * time.Second
)

// Kick asks for a pass. A pass already pending covers the request.
func (c *Controller) Kick() {
	if c == nil {
		return
	}
	select {
	case c.kickCh <- struct{}{}:
	default:
	}
}

// Run runs a pass after every Kick until ctx ends, and also when a grace or
// drain deadline falls due. A failed pass is retried with a doubling backoff.
func (c *Controller) Run(ctx context.Context) {
	backoff := RetryInitial
	var deadline, retryTimer *time.Timer
	var deadlineC <-chan time.Time
	sweep := time.NewTicker(SweepInterval)
	defer sweep.Stop()
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
		if retryTimer != nil {
			retryTimer.Stop()
		}
	}()
	var lastErr string

	c.Kick()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			if n, err := c.SweepSessions(); err != nil {
				slog.Warn("Sweeping expired dedicated sessions failed", "err", err)
			} else if n > 0 {
				slog.Debug("Swept expired dedicated sessions", "sessions", n)
			}
			continue
		case <-deadlineC:
			deadlineC = nil
		case <-c.kickCh:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(Debounce):
		}
		select {
		case <-c.kickCh:
		default:
		}

		res, err := c.Sync(ctx)
		if err != nil {
			if msg := err.Error(); msg != lastErr {
				slog.Warn("Exit rule pass failed; retrying", "err", err, "retryIn", backoff)
				lastErr = msg
			}
		} else {
			lastErr = ""
		}
		if err != nil || res.Retry {
			// One retry timer: a new failure replaces the pending one.
			if retryTimer != nil {
				retryTimer.Stop()
			}
			retryTimer = time.AfterFunc(backoff, c.Kick)
			backoff = min(backoff*2, RetryMax)
		} else {
			if retryTimer != nil {
				retryTimer.Stop()
				retryTimer = nil
			}
			backoff = RetryInitial
		}
		if deadline != nil {
			deadline.Stop()
			deadline, deadlineC = nil, nil
		}
		if !res.Next.IsZero() {
			deadline = time.NewTimer(max(time.Until(res.Next), 0) + 10*time.Millisecond)
			deadlineC = deadline.C
		}
	}
}
