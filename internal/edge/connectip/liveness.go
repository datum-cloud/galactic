// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"sync/atomic"
	"time"
)

// livenessTimers is how the server finds out that a client has gone without
// closing its connection. Over both transports it pings a client it has heard
// nothing from, and closes the connection of one that doesn't answer. A client
// that sends nothing on its own stays connected by answering.
type livenessTimers struct {
	// quicPing is how long an HTTP/3 client may be silent before the server
	// pings it, and quicIdle the connection's idle timeout. A dead client's
	// connection closes within their sum. Without the ping it could take twice
	// quicIdle: quic-go restarts its idle clock at the first packet it sends
	// after it last heard from the client, so traffic toward a dead client
	// keeps its connection.
	quicPing, quicIdle time.Duration
	// h2Ping is the same silence over HTTP/2, and h2PingWait how long the
	// server then waits for an answer.
	h2Ping, h2PingWait time.Duration
	// noRequest closes a connection with no open request, over either
	// transport. The pings alone would keep one open for as long as its client
	// answers.
	noRequest time.Duration
	// silent is how long a client may send nothing before it counts as silent
	// (WithSilence): long enough to have been pinged over either transport and
	// to have had 2 s to answer.
	silent time.Duration
}

// liveness is every server's timers. A session of a dead client must end
// before a workload refused for want of its place, and asked to retry in 30 s,
// comes back. Tests shorten them.
var liveness = livenessTimers{
	quicPing:   5 * time.Second,
	quicIdle:   20 * time.Second,
	h2Ping:     10 * time.Second,
	h2PingWait: 10 * time.Second,
	noRequest:  30 * time.Second,
	silent:     12 * time.Second,
}

// lastHeard is when a connection last received anything from its client,
// answers to pings included.
type lastHeard struct{ at atomic.Int64 }

// lastHeardKey is the request context key of its connection's lastHeard.
type lastHeardKey struct{}

// lastHeardEpoch is what lastHeard counts from, on the monotonic clock.
var lastHeardEpoch = time.Now()

func (h *lastHeard) mark() { h.at.Store(int64(time.Since(lastHeardEpoch))) }

func (h *lastHeard) silent() bool {
	return time.Since(lastHeardEpoch)-time.Duration(h.at.Load()) > liveness.silent
}
