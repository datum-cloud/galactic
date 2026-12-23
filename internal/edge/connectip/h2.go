// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

const (
	// h2IdleTimeout closes an HTTP/2 connection with no open request.
	h2IdleTimeout = 30 * time.Second
	// h2PingTimeout bounds a silent HTTP/2 connection: the server pings it
	// after this long without a frame and closes it if no answer comes in
	// the same time.
	h2PingTimeout = 15 * time.Second
	// h2CloseTimeout bounds how long Close waits for a write in progress
	// to finish before it resets the stream to unblock the write.
	h2CloseTimeout = 250 * time.Millisecond

	capsuleProtocolHeader = "Capsule-Protocol"
	protocolPseudoHeader  = ":protocol"
)

// ErrExtendedConnectDisabled is returned by ServeTLS when net/http's HTTP/2
// server does not offer Extended CONNECT.
var ErrExtendedConnectDisabled = errors.New(
	"HTTP/2 Extended CONNECT is disabled: start the process with GODEBUG containing http2xconnect=1")

// ExtendedConnectEnabled reports whether net/http's HTTP/2 server offers
// Extended CONNECT (RFC 8441). net/http reads GODEBUG once, when it
// initializes, and offers it only when GODEBUG contains http2xconnect=1
// (golang/go#71128). This repeats that check, so it is only accurate while
// GODEBUG is unchanged since the process started.
func ExtendedConnectEnabled() bool {
	return strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1")
}

// ServeTLS serves CONNECT-IP over HTTP/2 with TLS on ln until the server is
// closed. It returns ErrExtendedConnectDisabled at once when the process
// does not offer Extended CONNECT.
func (s *Server) ServeTLS(ln net.Listener) error {
	if !ExtendedConnectEnabled() {
		return ErrExtendedConnectDisabled
	}
	return s.h2.ServeTLS(&limitListener{Listener: ln, s: s}, "", "")
}

// limitListener applies Limits.MaxConnections, which QUIC and TCP
// connections share, and Limits.MaxConnectionsPerSource to accepted TCP
// connections. TCP's own handshake proves the source address, so a
// connection counts from the moment it is accepted.
type limitListener struct {
	net.Listener
	s *Server
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if counted, ok := l.s.countTCP(c); ok {
			return counted, nil
		}
	}
}

// countTCP counts c until it is closed. It closes c and returns false when c
// would exceed a connection cap.
func (s *Server) countTCP(c net.Conn) (net.Conn, bool) {
	src := sourceKey(c.RemoteAddr())
	n := s.conns.Add(1)
	open := openConnections.WithLabelValues(transportH2)
	open.Inc()
	s.countMu.Lock()
	s.sources[src]++
	fromSrc := s.sources[src]
	s.countMu.Unlock()
	counted := &countedConn{Conn: c, done: func() {
		s.conns.Add(-1)
		open.Dec()
		s.countMu.Lock()
		defer s.countMu.Unlock()
		if s.sources[src]--; s.sources[src] == 0 {
			delete(s.sources, src)
		}
	}}
	reason := ""
	switch {
	case n > int64(s.limits.MaxConnections):
		reason = connReasonTotal
	case fromSrc > s.limits.MaxConnectionsPerSource:
		reason = connReasonPerSource
	default:
		return counted, true
	}
	connsRejected.WithLabelValues(transportH2, reason).Inc()
	s.log.Info("TCP connection rejected", "reason", reason, "remote", c.RemoteAddr())
	_ = counted.Close()
	return nil, false
}

// countedConn runs done once, when it is first closed.
type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}

// serveH2 parses an Extended CONNECT request (RFC 8441) for connect-ip.
func (s *Server) serveH2(w http.ResponseWriter, r *http.Request) {
	// net/http exposes the :protocol pseudo-header as a request header.
	if r.Method != http.MethodConnect || r.Header.Get(protocolPseudoHeader) != connectIPProtocol {
		s.reject(w, r, http.StatusBadRequest, outcomeBadRequest, "invalid CONNECT-IP request",
			errors.New("not an Extended CONNECT for connect-ip"))
		return
	}
	if s.resolveEndpoint == nil && r.Host != s.authority {
		s.reject(w, r, http.StatusBadRequest, outcomeBadRequest, "invalid CONNECT-IP request",
			errors.New("unknown authority"))
		return
	}
	if r.URL.Path != TemplatePath {
		s.reject(w, r, http.StatusNotFound, outcomeBadRequest, "unknown path", nil)
		return
	}
	if !capsuleProtocolAllowed(r.Header) {
		s.reject(w, r, http.StatusBadRequest, outcomeBadRequest, "invalid CONNECT-IP request",
			errors.New("invalid Capsule-Protocol header"))
		return
	}
	s.serve(w, r, &h2Request{r: r})
}

// capsuleProtocolAllowed reports whether a Capsule-Protocol header is absent,
// which connect-ip implies, or is one structured-field boolean true (RFC
// 9297), with any parameters.
func capsuleProtocolAllowed(h http.Header) bool {
	values, ok := h[capsuleProtocolHeader]
	if !ok {
		return true
	}
	if len(values) != 1 {
		return false
	}
	item, _, _ := strings.Cut(values[0], ";")
	return strings.TrimSpace(item) == "?1"
}

// h2Request is a CONNECT-IP request over HTTP/2.
type h2Request struct {
	r *http.Request
}

// probe accepts every path: a TCP stream carries a capsule of any size, and
// the tunnel itself sends Packet Too Big above maxH2Packet.
func (*h2Request) probe(context.Context) error { return nil }

func (h *h2Request) accept(w http.ResponseWriter) (tunnel, error) {
	w.Header().Set(capsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return nil, err
	}
	return &h2Tunnel{
		body:     h.r.Body,
		w:        w,
		rc:       rc,
		cr:       newCapsuleReader(h.r.Body),
		addrReqs: make(chan []assignment, 1),
		closed:   make(chan struct{}),
		aborting: make(chan struct{}),
	}, nil
}

// h2Tunnel carries one request's capsules on its HTTP/2 stream. It applies
// the checks h3Tunnel applies to HTTP/3 datagrams that the session's
// packetPolicy does not: toward the client it drops a packet whose hop
// limit would reach zero and decrements the rest (RFC 9484, Section 4.3),
// and it answers a packet over maxH2Packet with Packet Too Big.
type h2Tunnel struct {
	body io.ReadCloser
	w    io.Writer
	rc   *http.ResponseController
	// cr is only read by ReadPacket.
	cr *capsuleReader

	// writeMu serializes capsule writes and guards out.
	writeMu sync.Mutex
	out     []byte

	// addrReqs passes ADDRESS_REQUEST entries from ReadPacket to
	// receiveAddressRequest, so a client that floods them stalls its own
	// stream.
	addrReqs  chan []assignment
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	aborting  chan struct{}
	abortOnce sync.Once

	// stateMu guards writing and writeDone, and orders a write's start
	// against closing closed. A write deadline that passes resets the
	// stream, so Close sets one only to unblock a write that does not
	// finish by itself.
	stateMu sync.Mutex
	// writing is set from a write's start until it returns.
	writing bool
	// writeDone is closed when the write in progress returns, for a Close
	// waiting on it.
	writeDone chan struct{}
	// reset is set once Close has reset the stream, so a write ending
	// after it leaves the past deadline in place.
	reset bool
}

// ReadPacket returns the next IP packet the client sends in context 0. It
// discards datagrams in other contexts and ones over maxH2Packet, and
// queues address requests. A malformed capsule ends the request.
func (t *h2Tunnel) ReadPacket(b []byte) (int, error) {
	for {
		c, err := t.cr.next()
		if err != nil {
			return 0, err
		}
		switch c.typ {
		case capsuleDatagram:
			if c.skipped {
				deny(toVPC, reasonTooLarge)
				continue
			}
			id, n, err := quicvarint.Parse(c.value)
			if err != nil {
				return 0, errors.New("DATAGRAM capsule has no context ID")
			}
			// Context 0, IP packets, is the only registered context.
			if id != 0 {
				continue
			}
			return copy(b, c.value[n:]), nil
		case capsuleAddressRequest:
			reqs, err := parseAddressRequest(c.value)
			if err != nil {
				return 0, err
			}
			select {
			case t.addrReqs <- reqs:
			case <-t.closed:
				return 0, net.ErrClosed
			}
		default:
			// The client's ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT do not
			// change what it may send, and unknown capsules are skipped.
		}
	}
}

// WritePacket sends one IPv6 packet to the client. It returns a Packet Too
// Big for the backend when the packet is over maxH2Packet.
func (t *h2Tunnel) WritePacket(b []byte) ([]byte, error) {
	if len(b) < ipv6HeaderLen || b[0]>>4 != 6 {
		deny(toClient, reasonMalformed)
		return nil, nil
	}
	if b[7] <= 1 {
		deny(toClient, reasonHopLimit)
		return nil, nil
	}
	if len(b) > maxH2Packet {
		ptb, err := packetTooBig(b, maxH2Packet)
		return ptb, err
	}
	b[7]--
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.out = appendDatagram(t.out[:0], b)
	return nil, t.writeLocked(t.out, 0)
}

// AssignAddresses sends an unsolicited ADDRESS_ASSIGN of prefixes.
func (t *h2Tunnel) AssignAddresses(prefixes []netip.Prefix) error {
	entries := make([]assignment, len(prefixes))
	for i, p := range prefixes {
		entries[i] = assignment{prefix: p}
	}
	return t.write(appendAddressAssign(nil, entries))
}

// AdvertiseRoute sends a ROUTE_ADVERTISEMENT of routes, which must be sorted
// and disjoint as routeRanges returns them.
func (t *h2Tunnel) AdvertiseRoute(routes []connectip.IPRoute) error {
	return t.write(appendRouteAdvertisement(nil, routes))
}

func (t *h2Tunnel) receiveAddressRequest(ctx context.Context) (addressRequest, error) {
	var reqs []assignment
	select {
	case reqs = <-t.addrReqs:
	case <-ctx.Done():
		return addressRequest{}, ctx.Err()
	case <-t.closed:
		return addressRequest{}, net.ErrClosed
	}
	return addressRequestOf(reqs, t.write), nil
}

// addressRequestOf returns the addressRequest for reqs, whose answer write
// sends as one ADDRESS_ASSIGN.
func addressRequestOf(reqs []assignment, write func([]byte) error) addressRequest {
	prefixes := make([]netip.Prefix, len(reqs))
	for i, r := range reqs {
		prefixes[i] = r.prefix
	}
	respond := func(assigned, additional []netip.Prefix) error {
		if len(assigned) != len(reqs) {
			return errors.New("address request needs one assignment per requested prefix")
		}
		entries := make([]assignment, 0, len(reqs)+len(additional))
		for i, p := range assigned {
			if p == (netip.Prefix{}) {
				p = rejectedPrefix(reqs[i].prefix)
			}
			entries = append(entries, assignment{requestID: reqs[i].requestID, prefix: p})
		}
		for _, p := range additional {
			entries = append(entries, assignment{prefix: p})
		}
		return write(appendAddressAssign(nil, entries))
	}
	return addressRequest{prefixes: prefixes, respond: respond}
}

// rejectedPrefix is the assignment that rejects a request for p: the
// unspecified address of p's family as a full-length prefix (RFC 9484,
// Section 4.7.1).
func rejectedPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4() {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 32)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 128)
}

func (t *h2Tunnel) write(b []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.writeLocked(b, deliveryTimeout)
}

// sendSessionEnd writes a SESSION_END within sessionEndTimeout, so a client
// that stopped reading cannot delay the request's end.
func (t *h2Tunnel) sendSessionEnd(reason EndReason) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.writeLocked(appendSessionEnd(nil, reason), sessionEndTimeout)
}

// writeLocked writes b within timeout, or untimed when timeout is 0. Packet
// writes are untimed because proxySession's watchdog bounds them. It
// returns net.ErrClosed once Close has started.
func (t *h2Tunnel) writeLocked(b []byte, timeout time.Duration) (err error) {
	if !t.startWrite(timeout) {
		return net.ErrClosed
	}
	defer func() { t.endWrite(timeout > 0 && err == nil) }()
	_, err = t.w.Write(b)
	if err == nil {
		err = t.rc.Flush()
	}
	return err
}

// startWrite marks a write in progress and, when timeout is set, gives it
// that write deadline. It returns false once Close has started. Every
// deadline change is made under stateMu, so Close's reset and a write's
// own deadline never overwrite each other.
func (t *h2Tunnel) startWrite(timeout time.Duration) bool {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	select {
	case <-t.closed:
		return false
	default:
	}
	t.writing = true
	if timeout > 0 {
		_ = t.rc.SetWriteDeadline(time.Now().Add(timeout))
	}
	return true
}

// endWrite marks the write in progress as returned, and wakes a Close
// waiting on it. clearDeadline clears a completed timed write's deadline,
// since HTTP/2 resets a stream whose write deadline passes even with no
// write pending, unless Close has already reset the stream.
func (t *h2Tunnel) endWrite(clearDeadline bool) {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if clearDeadline && !t.reset {
		_ = t.rc.SetWriteDeadline(time.Time{})
	}
	t.writing = false
	if t.writeDone != nil {
		close(t.writeDone)
		t.writeDone = nil
	}
}

// abort stops every read and write on the stream, and resets the stream at
// once when a write is in progress.
func (t *h2Tunnel) abort() {
	t.abortOnce.Do(func() { close(t.aborting) })
	_ = t.close(0)
}

// pathLost is nil: TCP carries a capsule of any size or fails visibly.
func (*h2Tunnel) pathLost() <-chan struct{} { return nil }

// Close stops every read and write on the stream. A write in progress has
// h2CloseTimeout to finish before Close resets the stream to unblock it.
// The handler's return then ends the stream, cleanly unless Close reset
// it.
func (t *h2Tunnel) Close() error { return t.close(h2CloseTimeout) }

// close closes closed, so no write starts after it, and closes the request
// body. A write in progress that does not return within wait, or at once
// when wait is 0, is unblocked by resetting the stream. It returns the
// body's close error.
func (t *h2Tunnel) close(wait time.Duration) error {
	t.closeOnce.Do(func() {
		t.stateMu.Lock()
		close(t.closed)
		var done chan struct{}
		if t.writing {
			done = make(chan struct{})
			t.writeDone = done
		}
		t.stateMu.Unlock()
		t.closeErr = t.body.Close()
		if done == nil {
			return
		}
		if wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-done:
				return
			case <-timer.C:
			case <-t.aborting:
			}
		}
		// The write may have returned since the wait ended; resetting the
		// stream then would discard what it wrote.
		t.stateMu.Lock()
		defer t.stateMu.Unlock()
		if t.writing {
			_ = t.rc.SetWriteDeadline(time.Now())
			t.reset = true
		}
	})
	return t.closeErr
}

// packetTooBig returns an ICMPv6 Packet Too Big for pkt, from pkt's
// destination to its source, quoting as much of pkt as fits in a 1280-byte
// packet.
func packetTooBig(pkt []byte, mtu int) ([]byte, error) {
	src, dst := pkt[24:40], pkt[8:24]
	const maxQuote = MinInnerMTU - ipv6HeaderLen - 8
	body, err := (&icmp.Message{
		Type: ipv6.ICMPTypePacketTooBig,
		Body: &icmp.PacketTooBig{MTU: mtu, Data: pkt[:min(len(pkt), maxQuote)]},
	}).Marshal(icmp.IPv6PseudoHeader(src, dst))
	if err != nil {
		return nil, err
	}
	out := make([]byte, ipv6HeaderLen, ipv6HeaderLen+len(body))
	out[0] = 6 << 4
	binary.BigEndian.PutUint16(out[4:6], uint16(len(body)))
	out[6] = protoICMPv6
	out[7] = 64
	copy(out[8:24], src)
	copy(out[24:40], dst)
	return append(out, body...), nil
}
