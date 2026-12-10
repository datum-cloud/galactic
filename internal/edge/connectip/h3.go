// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// accept answers the request with 200 and serves its stream itself, not
// through connect-ip-go, whose Conn cannot send a capsule type it does not
// know, such as SESSION_END.
func (h *h3Request) accept(w http.ResponseWriter) (tunnel, error) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		return nil, errors.New("response writer cannot take over its HTTP/3 stream")
	}
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	// HTTPStream flushes the response header.
	str := streamer.HTTPStream()
	ctx, cancel := context.WithCancel(context.Background())
	t := &h3Tunnel{
		str:      str,
		cr:       newCapsuleReader(str),
		ctx:      ctx,
		cancel:   cancel,
		addrReqs: make(chan []assignment, 1),
	}
	t.qconn, _ = h.r.Context().Value(quicConnKey{}).(*quic.Conn)
	if watch, ok := h.r.Context().Value(pathWatchKey{}).(*pathWatch); ok {
		watch.useStream(str.StreamID())
		t.lost = watch.pathLost()
	}
	go t.readCapsules()
	return t, nil
}

// h3Tunnel carries one request's packets in HTTP/3 datagrams and its
// capsules on the request stream. Like h2Tunnel, it applies the checks
// connect-ip-go applied that the session's packetPolicy does not: toward the
// client it drops a packet whose hop limit would reach zero and decrements
// the rest (RFC 9484, Section 4.3), and it answers a packet the QUIC
// connection cannot fit with a Packet Too Big of MinInnerMTU.
type h3Tunnel struct {
	str   *http3.Stream
	qconn *quic.Conn
	lost  <-chan struct{}
	// cr is only read by readCapsules.
	cr *capsuleReader

	// ctx is cancelled when the tunnel closes. It unblocks datagram reads
	// and refuses later capsule writes.
	ctx    context.Context
	cancel context.CancelFunc

	// writeMu serializes capsule writes and the stream's Close, which must
	// not run concurrently with a write.
	writeMu sync.Mutex

	// addrReqs passes ADDRESS_REQUEST entries from readCapsules to
	// receiveAddressRequest, so a client that floods them stalls its own
	// stream.
	addrReqs  chan []assignment
	closeOnce sync.Once
	closeErr  error
}

// readCapsules reads the client's capsules until the stream ends. A clean
// end closes the tunnel; a malformed capsule resets the stream.
func (t *h3Tunnel) readCapsules() {
	for {
		c, err := t.cr.next()
		if errors.Is(err, io.EOF) {
			_ = t.Close()
			return
		}
		if err != nil {
			t.reset()
			return
		}
		// The client's other capsules do not change what it may send, and
		// DATAGRAM capsules are not used over HTTP/3.
		if c.typ != capsuleAddressRequest {
			continue
		}
		reqs, err := parseAddressRequest(c.value)
		if err != nil {
			t.reset()
			return
		}
		select {
		case t.addrReqs <- reqs:
		case <-t.ctx.Done():
			return
		}
	}
}

// ReadPacket returns the next IP packet the client sends in context 0. It
// discards datagrams in other contexts. A datagram with no context ID ends
// the request.
func (t *h3Tunnel) ReadPacket(b []byte) (int, error) {
	for {
		data, err := t.str.ReceiveDatagram(t.ctx)
		if err != nil {
			return 0, err
		}
		id, n, err := quicvarint.Parse(data)
		if err != nil {
			return 0, errors.New("datagram has no context ID")
		}
		if id != 0 {
			continue
		}
		return copy(b, data[n:]), nil
	}
}

// WritePacket sends one IPv6 packet to the client in a datagram. It returns
// a Packet Too Big for the backend when the datagram does not fit.
func (t *h3Tunnel) WritePacket(b []byte) ([]byte, error) {
	if len(b) < ipv6HeaderLen || b[0]>>4 != 6 {
		deny(toClient, reasonMalformed)
		return nil, nil
	}
	if b[7] <= 1 {
		deny(toClient, reasonHopLimit)
		return nil, nil
	}
	if t.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	d := make([]byte, 1, 1+len(b))
	d = append(d, b...)
	d[1+7]--
	err := t.str.SendDatagram(d)
	if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return packetTooBig(b, MinInnerMTU)
	}
	return nil, err
}

// AssignAddresses sends an unsolicited ADDRESS_ASSIGN of prefixes.
func (t *h3Tunnel) AssignAddresses(prefixes []netip.Prefix) error {
	entries := make([]assignment, len(prefixes))
	for i, p := range prefixes {
		entries[i] = assignment{prefix: p}
	}
	return t.write(appendAddressAssign(nil, entries))
}

// AdvertiseRoute sends a ROUTE_ADVERTISEMENT of routes, which must be sorted
// and disjoint as routeRanges returns them.
func (t *h3Tunnel) AdvertiseRoute(routes []connectip.IPRoute) error {
	return t.write(appendRouteAdvertisement(nil, routes))
}

func (t *h3Tunnel) receiveAddressRequest(ctx context.Context) (addressRequest, error) {
	var reqs []assignment
	select {
	case reqs = <-t.addrReqs:
	case <-ctx.Done():
		return addressRequest{}, ctx.Err()
	case <-t.ctx.Done():
		return addressRequest{}, net.ErrClosed
	}
	return addressRequestOf(reqs, t.write), nil
}

// sendSessionEnd queues a SESSION_END only if the stream can take all of it
// at once, so a client that stopped reading cannot delay the request's end.
func (t *h3Tunnel) sendSessionEnd(reason EndReason) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.ctx.Err() != nil {
		return net.ErrClosed
	}
	return t.str.TryWriteAll(appendSessionEnd(nil, reason))
}

// write writes b within deliveryTimeout. It sets its deadline before
// checking for Close, so Close's own deadline wins over a write in progress.
func (t *h3Tunnel) write(b []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_ = t.str.SetWriteDeadline(time.Now().Add(deliveryTimeout))
	if t.ctx.Err() != nil {
		return net.ErrClosed
	}
	_, err := t.str.Write(b)
	return err
}

func (t *h3Tunnel) pathLost() <-chan struct{} { return t.lost }

func (t *h3Tunnel) abort() {
	_ = t.Close()
	if t.qconn != nil {
		_ = t.qconn.CloseWithError(errExcessiveLoad, "client stopped receiving")
	}
}

// Close ends the stream cleanly: whatever was written, a SESSION_END
// included, reaches the client before the stream's FIN.
func (t *h3Tunnel) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		_ = t.str.SetWriteDeadline(time.Now())
		t.writeMu.Lock()
		t.closeErr = t.str.Close()
		t.writeMu.Unlock()
		t.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	})
	return t.closeErr
}

// reset aborts the stream in both directions after a malformed capsule.
func (t *h3Tunnel) reset() {
	t.closeOnce.Do(func() {
		t.cancel()
		t.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeMessageError))
		t.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeMessageError))
	})
}
