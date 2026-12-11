// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"log/slog"
	"sync"
	"time"
)

// sessionEndTimeout bounds how long a SESSION_END may hold up a request's
// end, waiting for a write in progress included. A replacement waits at
// most 1 second for the request it replaces to close, so a client that
// stopped reading must not hold the end for long.
var sessionEndTimeout = 250 * time.Millisecond

// sessionEnder sends an accepted request's client a SESSION_END once its
// lease ends with a reason, before the tunnel closes. The lease may end
// before or after the tunnel is accepted.
type sessionEnder struct {
	lease Lease

	mu    sync.Mutex
	conn  tunnel
	log   *slog.Logger
	ended bool

	once sync.Once
}

// leaseEnded runs once the lease's Done is closed.
func (e *sessionEnder) leaseEnded() {
	e.mu.Lock()
	e.ended = true
	conn, log := e.conn, e.log
	e.mu.Unlock()
	if conn != nil {
		e.send(conn, log)
	}
}

// accepted runs once the request's tunnel is accepted, before anything
// closes it on the lease's end.
func (e *sessionEnder) accepted(conn tunnel, log *slog.Logger) {
	e.mu.Lock()
	e.conn, e.log = conn, log
	ended := e.ended
	e.mu.Unlock()
	if ended {
		e.send(conn, log)
	}
}

func (e *sessionEnder) send(conn tunnel, log *slog.Logger) {
	e.once.Do(func() {
		r, ok := e.lease.(EndReasoner)
		if !ok {
			return
		}
		reason := r.EndReason()
		if reason == EndReasonNone {
			return
		}
		// The send waits for any write in progress, which a client that
		// stopped reading can hold for seconds. The end goes ahead after
		// sessionEndTimeout; Close then makes a late send give up.
		sent := make(chan error, 1)
		go func() { sent <- conn.sendSessionEnd(reason) }()
		timer := time.NewTimer(sessionEndTimeout)
		defer timer.Stop()
		select {
		case err := <-sent:
			if err != nil {
				log.Debug("could not send SESSION_END", "endReason", uint64(reason), "error", err)
				return
			}
			log.Debug("sent SESSION_END", "endReason", uint64(reason))
		case <-timer.C:
			log.Debug("SESSION_END not sent in time", "endReason", uint64(reason), "timeout", sessionEndTimeout)
		}
	})
}
