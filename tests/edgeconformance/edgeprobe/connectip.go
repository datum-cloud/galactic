// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

// connectIP opens one CONNECT-IP request over HTTP/3, or over HTTP/2 with
// -transport h2, and sends ICMPv6 echo requests through it from an address
// in its assigned /96, one to each destination of -to on every tick. It
// prints the response status, the ALPN protocol the connection negotiated
// and the SHA-256 of the server's leaf certificate {"t","status","proto",
// "leaf"}, the assignment {"t","assigned"}, each echo reply
// {"t","seq","from","dst","len","reply":"echo"}, every other packet the
// tunnel delivers {"t","from","dst","len","reply":"other"}, the end of a
// tunnel the server closed {"t","end","error"} and the count {"t","sent"}.
// A refused request exits 0 after printing its status.
//
// With -token2, over HTTP/3 only, it opens a second request on the same QUIC
// connection with its own credential, VPC, destinations and echo
// identifier, runs both at once and marks every event of the second with
// "stream":2. A refused second request prints its status and the first
// runs on.
func connectIP(args []string) error {
	fs := flag.NewFlagSet("connectip", flag.ExitOnError)
	server := fs.String("server", "", "server [address]:port")
	authority := fs.String("authority", "", "host:port of the URI template; the host is the TLS server name")
	sni := fs.String("sni", "", "TLS server name, when it differs from the -authority host")
	caFile := fs.String("ca", "", "PEM file of the CA that signed the server's certificate")
	token := fs.String("token", "", "bearer credential")
	vpc := fs.String("vpc", "", "Galactic-VPC header value")
	transport := fs.String("transport", "h3", "h3 for HTTP/3 over QUIC, h2 for HTTP/2 over TLS")
	to := fs.String("to", "", "comma-separated echo destinations")
	srcFlag := fs.String("src", "", "comma-separated source addresses, each sent to every destination; "+
		"default the first address after the assigned prefix's")
	id := fs.Int("id", os.Getpid()&0xffff, "ICMPv6 echo identifier")
	token2 := fs.String("token2", "", "bearer credential of a second request on the same HTTP/3 connection")
	vpc2 := fs.String("vpc2", "", "Galactic-VPC header value of the second request")
	to2 := fs.String("to2", "", "comma-separated echo destinations of the second request")
	id2 := fs.Int("id2", 0, "ICMPv6 echo identifier of the second request")
	size := fs.Int("size", 64, "IPv6 packet size in bytes")
	interval := fs.Duration("interval", 50*time.Millisecond, "time between echo requests")
	duration := fs.Duration("duration", 5*time.Second, "how long to send")
	_ = fs.Parse(args)
	var dial dialFunc
	switch *transport {
	case "h3":
		dial = dialH3
	case "h2":
		dial = dialH2
		if *token2 != "" {
			return errors.New("-token2 needs -transport h3")
		}
	default:
		return fmt.Errorf("-transport %q: want h3 or h2", *transport)
	}
	dsts, err := parseAddrs("-to", *to)
	if err != nil {
		return err
	}
	var srcs []netip.Addr
	if *srcFlag != "" {
		if srcs, err = parseAddrs("-src", *srcFlag); err != nil {
			return err
		}
	}
	host, _, err := net.SplitHostPort(*authority)
	if err != nil {
		return fmt.Errorf("-authority: %w", err)
	}
	if *sni != "" {
		host = *sni
	}
	pemBytes, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return errors.New("-ca holds no certificate")
	}
	tmpl, err := uritemplate.New("https://" + *authority + "/.well-known/masque/ip/*/*/")
	if err != nil {
		return err
	}
	req := cipRequest{
		server:   *server,
		tls:      &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13},
		template: tmpl,
		header:   requestHeader(*token, *vpc),
	}
	run := streamRun{size: *size, interval: *interval, duration: *duration}

	ctx, cancel := context.WithTimeout(context.Background(), *duration+30*time.Second)
	defer cancel()
	if *token2 == "" {
		tun, rsp, err := dial(ctx, req)
		if rsp.Status != 0 {
			emit(cipEvent{T: boottime(), Status: rsp.Status, Proto: rsp.Proto, Leaf: rsp.Leaf})
		}
		if err != nil {
			if rsp.Status != 0 {
				return nil
			}
			return err
		}
		defer func() { _ = tun.Close() }()
		return run.run(ctx, tun, 0, srcs, dsts, *id)
	}

	dsts2, err := parseAddrs("-to2", *to2)
	if err != nil {
		return err
	}
	sess, rsp, err := dialH3Session(ctx, req)
	if err != nil {
		return err
	}
	defer sess.close()
	streams := []struct {
		header http.Header
		srcs   []netip.Addr
		dsts   []netip.Addr
		id     int
		stream int
	}{{req.header, srcs, dsts, *id, 0}, {requestHeader(*token2, *vpc2), nil, dsts2, *id2, 2}}
	tuns := make([]cipTunnel, len(streams))
	for i, s := range streams {
		r := req
		r.header = s.header
		tun, status, err := sess.open(ctx, r)
		if status != 0 {
			emit(cipEvent{T: boottime(), Stream: s.stream, Status: status, Proto: rsp.Proto, Leaf: rsp.Leaf})
		}
		if err != nil && status == 0 {
			return err
		}
		tuns[i] = tun
	}
	var wg sync.WaitGroup
	errs := make([]error, len(streams))
	for i, s := range streams {
		if tuns[i] == nil {
			continue
		}
		wg.Go(func() {
			defer func() { _ = tuns[i].Close() }()
			errs[i] = run.run(ctx, tuns[i], s.stream, s.srcs, s.dsts, s.id)
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func parseAddrs(name, list string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	for _, a := range strings.Split(list, ",") {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

func requestHeader(token, vpc string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	h.Set("Galactic-VPC", vpc)
	return h
}

// outMu serializes the events concurrent streams print.
var outMu sync.Mutex

func emit(ev cipEvent) {
	outMu.Lock()
	defer outMu.Unlock()
	_ = out.Encode(ev)
}

// streamRun is how every request of one probe sends: the packet size, the
// time between ticks and how long to send.
type streamRun struct {
	size     int
	interval time.Duration
	duration time.Duration
}

// run waits for tun's assignment, then sends from srcs, or the first address
// of the assigned prefix, to every destination of dsts on each tick, and
// prints every event marked with stream.
func (r streamRun) run(ctx context.Context, tun cipTunnel, stream int, srcs, dsts []netip.Addr, id int) error {
	assigned, err := tun.assigned(ctx)
	if err != nil {
		return err
	}
	if len(assigned) != 1 {
		return fmt.Errorf("assigned %v, want one prefix", assigned)
	}
	prefix := assigned[0]
	emit(cipEvent{T: boottime(), Stream: stream, Assigned: prefix.String()})
	if len(srcs) == 0 {
		srcs = []netip.Addr{prefix.Addr().Next()}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, err := tun.ReadPacket(buf)
			if err != nil {
				emit(cipEvent{T: boottime(), Stream: stream, End: true, Error: err.Error()})
				return
			}
			report(buf[:n], id, stream)
		}
	}()
	tick := time.NewTicker(r.interval)
	defer tick.Stop()
	deadline := time.Now().Add(r.duration)
	sent := 0
loop:
	for time.Now().Before(deadline) {
		for _, src := range srcs {
			for _, dst := range dsts {
				pkt, err := echoRequest(src, dst, id, sent, r.size)
				if err != nil {
					return err
				}
				if err := tun.WritePacket(pkt); err != nil {
					break loop
				}
				sent++
			}
		}
		select {
		case <-tick.C:
		case <-done:
			break loop
		}
	}
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
	}
	_ = tun.Close()
	<-done
	emit(cipEvent{T: boottime(), Stream: stream, Sent: sent})
	return nil
}

// cipRequest is what both transports send: the server to dial, the TLS
// settings without ALPN, the URI template and the request headers.
type cipRequest struct {
	server   string
	tls      *tls.Config
	template *uritemplate.Template
	header   http.Header
}

// cipResponse is what a transport learned before the tunnel opened: the ALPN
// protocol the connection negotiated, the hex SHA-256 of the server's leaf
// certificate and the response status, 0 when no response arrived.
type cipResponse struct {
	Proto  string
	Leaf   string
	Status int
}

// leafHash returns the hex SHA-256 of the leaf certificate of a verified
// connection.
func leafHash(state tls.ConnectionState) string {
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

// dialFunc opens one CONNECT-IP request. An error with a nonzero
// cipResponse.Status means the server answered and refused the request.
type dialFunc func(ctx context.Context, r cipRequest) (cipTunnel, cipResponse, error)

// cipTunnel is an accepted CONNECT-IP request on either transport. assigned
// is called once, before ReadPacket. ReadPacket returns an error once the
// tunnel ends and only the one reading goroutine calls it; WritePacket is
// called from one other goroutine.
type cipTunnel interface {
	assigned(ctx context.Context) ([]netip.Prefix, error)
	ReadPacket(b []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

// dialH3 opens the request on a QUIC connection of its own with
// connect-ip-go.
func dialH3(ctx context.Context, r cipRequest) (cipTunnel, cipResponse, error) {
	sess, rsp, err := dialH3Session(ctx, r)
	if err != nil {
		return nil, rsp, err
	}
	tun, status, err := sess.open(ctx, r)
	rsp.Status = status
	if err != nil {
		sess.close()
		return nil, rsp, err
	}
	tun.(*h3Tunnel).qconn = sess.qconn
	return tun, rsp, nil
}

// h3Session is a QUIC connection that carries any number of CONNECT-IP
// requests.
type h3Session struct {
	qconn *quic.Conn
	cc    *connectip.ClientConn
}

// dialH3Session opens a QUIC connection to r.server with r's TLS settings.
func dialH3Session(ctx context.Context, r cipRequest) (*h3Session, cipResponse, error) {
	cfg := r.tls.Clone()
	cfg.NextProtos = []string{http3.NextProtoH3}
	qconn, err := quic.DialAddr(ctx, r.server, cfg, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350})
	if err != nil {
		return nil, cipResponse{}, fmt.Errorf("dial %s: %w", r.server, err)
	}
	state := qconn.ConnectionState().TLS
	rsp := cipResponse{Proto: state.NegotiatedProtocol, Leaf: leafHash(state)}
	cc, err := (&connectip.Transport{}).NewClientConn(qconn)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, rsp, err
	}
	return &h3Session{qconn: qconn, cc: cc}, rsp, nil
}

// open sends one request with r's template and headers on the session. A
// nonzero status with an error means the server refused it.
func (s *h3Session) open(ctx context.Context, r cipRequest) (cipTunnel, int, error) {
	req, err := connectip.NewRequest(ctx, r.template)
	if err != nil {
		return nil, 0, err
	}
	for k, vs := range r.header {
		for _, v := range vs {
			req.Header().Add(k, v)
		}
	}
	conn, hrsp, err := s.cc.Dial(req)
	status := 0
	if hrsp != nil {
		status = hrsp.StatusCode
	}
	if err != nil {
		return nil, status, err
	}
	return &h3Tunnel{conn: conn}, status, nil
}

func (s *h3Session) close() { _ = s.qconn.CloseWithError(0, "") }

// h3Tunnel carries packets as HTTP/3 datagrams. qconn is set when the tunnel
// owns its QUIC connection.
type h3Tunnel struct {
	conn  *connectip.Conn
	qconn *quic.Conn
}

func (t *h3Tunnel) assigned(ctx context.Context) ([]netip.Prefix, error) {
	a, err := t.conn.ReceiveAddressAssignment(ctx)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, len(a))
	for i, p := range a {
		prefixes[i] = p.IPPrefix
	}
	return prefixes, nil
}

func (t *h3Tunnel) ReadPacket(b []byte) (int, error) { return t.conn.ReadPacket(b) }

// WritePacket ignores the Packet Too Big connect-ip-go returns for a packet
// over the path's datagram size: the probe only counts what it sent.
func (t *h3Tunnel) WritePacket(pkt []byte) error {
	_, err := t.conn.WritePacket(pkt)
	return err
}

func (t *h3Tunnel) Close() error {
	err := t.conn.Close()
	if t.qconn != nil {
		_ = t.qconn.CloseWithError(0, "")
	}
	return err
}

// report prints one packet the tunnel of stream delivered.
func report(p []byte, id, stream int) {
	t := boottime()
	if len(p) < ipv6.HeaderLen || p[0]>>4 != 6 {
		emit(cipEvent{T: t, Stream: stream, Len: len(p), Reply: replyOther})
		return
	}
	src, _ := netip.AddrFromSlice(p[8:24])
	dst, _ := netip.AddrFromSlice(p[24:40])
	ev := cipEvent{T: t, Stream: stream, From: src.String(), Dst: dst.String(), Len: len(p), Reply: replyOther}
	if p[6] == 58 {
		if m, err := icmp.ParseMessage(58, p[ipv6.HeaderLen:]); err == nil && m.Type == ipv6.ICMPTypeEchoReply {
			if e, ok := m.Body.(*icmp.Echo); ok && e.ID == id {
				ev.Reply, ev.Seq = replyEcho, &e.Seq
			}
		}
	}
	emit(ev)
}

// Values of cipEvent.Reply.
const (
	replyEcho  = "echo"
	replyOther = "other"
)

// cipEvent is one line connectIP prints. Stream is 2 for the second request
// of a -token2 run and omitted otherwise.
type cipEvent struct {
	T        int64  `json:"t"`
	Stream   int    `json:"stream,omitempty"`
	Status   int    `json:"status,omitempty"`
	Proto    string `json:"proto,omitempty"`
	Leaf     string `json:"leaf,omitempty"`
	Assigned string `json:"assigned,omitempty"`
	Seq      *int   `json:"seq,omitempty"`
	From     string `json:"from,omitempty"`
	Dst      string `json:"dst,omitempty"`
	Len      int    `json:"len,omitempty"`
	Reply    string `json:"reply,omitempty"`
	End      bool   `json:"end,omitempty"`
	Error    string `json:"error,omitempty"`
	Sent     int    `json:"sent,omitempty"`
}

// echoRequest builds an IPv6 ICMPv6 echo request of size bytes.
func echoRequest(src, dst netip.Addr, id, seq, size int) ([]byte, error) {
	data := make([]byte, max(size-ipv6.HeaderLen-8, 0))
	m := icmp.Message{Type: ipv6.ICMPTypeEchoRequest, Body: &icmp.Echo{ID: id, Seq: seq & 0xffff, Data: data}}
	body, err := m.Marshal(icmp.IPv6PseudoHeader(net.IP(src.AsSlice()), net.IP(dst.AsSlice())))
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, ipv6.HeaderLen, ipv6.HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6], pkt[7] = 58, 64
	s, d := src.As16(), dst.As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	return append(pkt, body...), nil
}
