// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cipclient "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"go.datum.net/galactic/internal/edge/connectip"
)

// The public listener's clients in these tests: one admitted credential and
// gVPC, the /96 admission assigns, the route it advertises, and the echo
// target inside that route.
const (
	ltHost      = "masque.example"
	ltAuthority = ltHost + ":443"
	ltToken     = "listener-token"
	ltVPC       = "ingress"
	ltTimeout   = 5 * time.Second
)

var (
	ltPrefix   = netip.MustParsePrefix("fd00:a::1:0:0/96")
	ltRoute    = netip.MustParsePrefix("fd00:a::/64")
	ltTarget   = netip.MustParseAddr("fd00:a::1")
	ltClient   = ltPrefix.Addr().Next()
	ltTemplate = uritemplate.MustNew("https://" + ltAuthority + connectip.TemplatePath)
)

// TestPublicListenerExchangesPackets serves the production CONNECT-IP server
// through the public listener, bound on IPv4 and IPv6 loopback in place of
// the attachment address, and checks that a client connects over HTTP/3 and
// HTTP/2 and exchanges 1280-byte packets in both directions.
func TestPublicListenerExchangesPackets(t *testing.T) {
	requireExtendedConnect(t)
	for _, address := range []string{loopback4, loopback6} {
		t.Run(address, func(t *testing.T) {
			lt := newListenerTransport(t, address)
			for _, transport := range []string{"h3", "h2"} {
				t.Run(transport, func(t *testing.T) {
					tun := lt.dial(t, transport, lt.udp, lt.tcp)
					defer func() { _ = tun.Close() }()
					lt.exchange(t, tun)
				})
			}
		})
	}
}

// TestPublicListenerHTTP2WithUDPBlocked checks that a client whose UDP to
// the listener is blocked still connects over HTTP/2 and exchanges
// 1280-byte packets, and that the listener keeps serving without a rebind.
// An HTTP/3 request through the same path succeeds before the block and
// fails after it, which shows the block took effect.
func TestPublicListenerHTTP2WithUDPBlocked(t *testing.T) {
	requireExtendedConnect(t)
	for _, address := range []string{loopback4, loopback6} {
		t.Run(address, func(t *testing.T) {
			lt := newListenerTransport(t, address)
			relay := newUDPRelay(t, lt.udp)
			tun := lt.dial(t, "h3", relay.addr(), lt.tcp)
			lt.exchange(t, tun)
			_ = tun.Close()

			relay.block()
			if tun, err := lt.tryDial(t, "h3", relay.addr(), lt.tcp); err == nil {
				_ = tun.Close()
				t.Fatal("HTTP/3 connected with UDP blocked")
			}
			tun = lt.dial(t, "h2", relay.addr(), lt.tcp)
			defer func() { _ = tun.Close() }()
			lt.exchange(t, tun)
			if !lt.lh.l.Serving() {
				t.Fatal("the listener stopped serving while the client's UDP was blocked")
			}
			if n := len(lt.lh.binds()); n != 1 {
				t.Fatalf("bound %d times, want 1", n)
			}
		})
	}
}

// requireExtendedConnect fails rather than skips: TestMain enables HTTP/2
// Extended CONNECT, and these tests must run in CI.
func requireExtendedConnect(t *testing.T) {
	t.Helper()
	if !connectip.ExtendedConnectEnabled() {
		t.Fatal("HTTP/2 Extended CONNECT is off; TestMain should have enabled it")
	}
}

// listenerTransport is a public listener serving the CONNECT-IP server on
// one loopback family.
type listenerTransport struct {
	lh      *listenerHarness
	roots   *x509.CertPool
	backend *echoPacketBackend
	// udp and tcp are the listener's HTTP/3 and HTTP/2 addresses.
	udp, tcp string
}

func newListenerTransport(t *testing.T, address string) *listenerTransport {
	t.Helper()
	cert, roots := listenerCertificate(t)
	backend := &echoPacketBackend{}
	server, err := connectip.NewServer(connectip.Config{
		Authority: ltAuthority,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Admission: &echoAdmission{},
		Backend:   backend,
		Logger:    slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	lh := newListenerHarnessOn(t, server, address)
	lh.settle("Serving")
	b := lh.binds()
	if len(b) != 1 {
		t.Fatalf("bound %d times, want 1", len(b))
	}
	return &listenerTransport{lh: lh, roots: roots, backend: backend,
		udp: b[0].pc.LocalAddr().String(), tcp: b[0].ln.Addr().String()}
}

// listenerCertificate returns a self-signed certificate for ltHost and a
// pool that trusts it.
func listenerCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{ltHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// packetTunnel is an accepted CONNECT-IP request on either transport.
type packetTunnel interface {
	ReadPacket(b []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

func (lt *listenerTransport) dial(t *testing.T, transport, udp, tcp string) packetTunnel {
	t.Helper()
	tun, err := lt.tryDial(t, transport, udp, tcp)
	if err != nil {
		t.Fatalf("%s: %v", transport, err)
	}
	return tun
}

// tryDial opens one CONNECT-IP request over transport, to udp for HTTP/3
// or tcp for HTTP/2, and waits for its address assignment.
func (lt *listenerTransport) tryDial(t *testing.T, transport, udp, tcp string) (packetTunnel, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ltTimeout)
	defer cancel()
	cfg := &tls.Config{ServerName: ltHost, RootCAs: lt.roots, MinVersion: tls.VersionTLS13}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+ltToken)
	header.Set("Galactic-VPC", ltVPC)
	if transport == "h3" {
		return dialListenerH3(ctx, udp, cfg, header)
	}
	return dialListenerH2(ctx, tcp, cfg, header)
}

// dialListenerH3 opens the request on a QUIC connection of its own with
// connect-ip-go.
func dialListenerH3(ctx context.Context, server string, cfg *tls.Config, header http.Header) (packetTunnel, error) {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{http3.NextProtoH3}
	qconn, err := quic.DialAddr(ctx, server, cfg, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350,
		HandshakeIdleTimeout: time.Second})
	if err != nil {
		return nil, err
	}
	cc, err := (&cipclient.Transport{}).NewClientConn(qconn)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, err
	}
	req, err := cipclient.NewRequest(ctx, ltTemplate)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, err
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header().Add(k, v)
		}
	}
	conn, rsp, err := cc.Dial(req)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, err
	}
	if rsp.StatusCode != http.StatusOK {
		_ = conn.Close()
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("status %d", rsp.StatusCode)
	}
	assigned, err := conn.ReceiveAddressAssignment(ctx)
	if err == nil && (len(assigned) != 1 || assigned[0].IPPrefix != ltPrefix) {
		err = fmt.Errorf("assigned %+v, want %s", assigned, ltPrefix)
	}
	if err != nil {
		_ = conn.Close()
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("address assignment: %w", err)
	}
	return &h3PacketTunnel{conn: conn, qconn: qconn}, nil
}

type h3PacketTunnel struct {
	conn  *cipclient.Conn
	qconn *quic.Conn
}

func (t *h3PacketTunnel) ReadPacket(b []byte) (int, error) { return t.conn.ReadPacket(b) }

func (t *h3PacketTunnel) WritePacket(pkt []byte) error {
	_, err := t.conn.WritePacket(pkt)
	return err
}

func (t *h3PacketTunnel) Close() error {
	err := t.conn.Close()
	_ = t.qconn.CloseWithError(0, "")
	return err
}

// Capsule types from RFC 9297 and RFC 9484. The client frames them itself,
// so it stays independent of the server's codec.
const (
	capsuleTypeDatagram      = 0x00
	capsuleTypeAddressAssign = 0x01
	maxCapsuleValue          = 65535 + 8
)

// dialListenerH2 opens the request as an HTTP/2 Extended CONNECT (RFC 8441)
// on a TLS connection that negotiated h2. Packets travel as DATAGRAM
// capsules on the request stream.
func dialListenerH2(ctx context.Context, server string, cfg *tls.Config, header http.Header) (packetTunnel, error) {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{http2.NextProtoTLS}
	nc, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	// net/http's ClientConn refuses the :protocol pseudo-header Extended
	// CONNECT needs, so the deprecated x/net client stays.
	cc, err := (&http2.Transport{}).NewClientConn(nc) //nolint:staticcheck // see above
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	target, err := ltTemplate.Expand(nil)
	if err != nil {
		_ = cc.Close()
		return nil, err
	}
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodConnect, target, pr)
	if err != nil {
		_ = cc.Close()
		return nil, err
	}
	req.Header = header.Clone()
	// x/net/http2 sends this header as the :protocol pseudo-header.
	req.Header.Set(":protocol", "connect-ip")
	req.Header.Set("Capsule-Protocol", "?1")
	rsp, err := cc.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		_ = cc.Close()
		return nil, err
	}
	tun := &h2PacketTunnel{cc: cc, body: rsp.Body, pw: pw, r: bufio.NewReader(rsp.Body)}
	if rsp.StatusCode != http.StatusOK {
		_ = tun.Close()
		return nil, fmt.Errorf("status %d", rsp.StatusCode)
	}
	stop := context.AfterFunc(ctx, func() { _ = rsp.Body.Close() })
	defer stop()
	for {
		typ, _, err := tun.next()
		if err != nil {
			_ = tun.Close()
			return nil, fmt.Errorf("waiting for ADDRESS_ASSIGN: %w", err)
		}
		if typ == capsuleTypeAddressAssign {
			return tun, nil
		}
	}
}

// h2PacketTunnel carries packets as capsules on one HTTP/2 stream.
type h2PacketTunnel struct {
	cc   *http2.ClientConn //nolint:staticcheck // dialListenerH2 explains why
	body io.ReadCloser
	pw   *io.PipeWriter
	r    *bufio.Reader
}

// next returns the next capsule's type and value.
func (t *h2PacketTunnel) next() (uint64, []byte, error) {
	typ, err := quicvarint.Read(t.r)
	if err != nil {
		return 0, nil, err
	}
	n, err := quicvarint.Read(t.r)
	if err != nil {
		return 0, nil, err
	}
	if n > maxCapsuleValue {
		return 0, nil, fmt.Errorf("capsule of %d bytes", n)
	}
	v := make([]byte, n)
	if _, err := io.ReadFull(t.r, v); err != nil {
		return 0, nil, err
	}
	return typ, v, nil
}

// ReadPacket returns the next packet in context 0 and skips other capsules.
func (t *h2PacketTunnel) ReadPacket(b []byte) (int, error) {
	for {
		typ, v, err := t.next()
		if err != nil {
			return 0, err
		}
		if typ != capsuleTypeDatagram {
			continue
		}
		id, n, err := quicvarint.Parse(v)
		if err != nil {
			return 0, errors.New("DATAGRAM capsule has no context ID")
		}
		if id == 0 {
			return copy(b, v[n:]), nil
		}
	}
}

func (t *h2PacketTunnel) WritePacket(pkt []byte) error {
	b := quicvarint.Append(nil, capsuleTypeDatagram)
	b = quicvarint.Append(b, uint64(1+len(pkt)))
	b = quicvarint.Append(b, 0)
	_, err := t.pw.Write(append(b, pkt...))
	return err
}

func (t *h2PacketTunnel) Close() error {
	_ = t.pw.Close()
	_ = t.body.Close()
	return t.cc.Close()
}

// exchange sends 1280-byte echo requests from the assigned address to
// ltTarget until a 1280-byte echo reply returns, and checks the backend
// received only 1280-byte packets.
func (lt *listenerTransport) exchange(t *testing.T, tun packetTunnel) {
	t.Helper()
	replies := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := tun.ReadPacket(buf)
			if err != nil {
				return
			}
			select {
			case replies <- append([]byte(nil), buf[:n]...):
			default:
			}
		}
	}()
	request := echoPacket(t, ltClient, ltTarget, connectip.MinInnerMTU)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(ltTimeout)
	var reply []byte
	for reply == nil {
		if err := tun.WritePacket(request); err != nil {
			t.Fatalf("write packet: %v", err)
		}
		select {
		case reply = <-replies:
		case <-ticker.C:
		case <-deadline:
			t.Fatal("no echo reply")
		}
	}
	if len(reply) != connectip.MinInnerMTU {
		t.Fatalf("reply has %d bytes, want %d", len(reply), connectip.MinInnerMTU)
	}
	if int(reply[6]) != ipv6.ICMPType(0).Protocol() ||
		netip.AddrFrom16([16]byte(reply[8:24])) != ltTarget || netip.AddrFrom16([16]byte(reply[24:40])) != ltClient {
		t.Fatalf("reply is not ICMPv6 from %s to %s", ltTarget, ltClient)
	}
	m, err := icmp.ParseMessage(ipv6.ICMPType(0).Protocol(), reply[ipv6.HeaderLen:])
	if err != nil || m.Type != ipv6.ICMPTypeEchoReply {
		t.Fatalf("reply is %v, %v; want an echo reply", m, err)
	}
	sizes := lt.backend.sizes()
	if len(sizes) == 0 {
		t.Fatal("the backend received no packet")
	}
	for _, n := range sizes {
		if n != connectip.MinInnerMTU {
			t.Fatalf("the backend received a %d-byte packet, want %d", n, connectip.MinInnerMTU)
		}
	}
}

// echoPacket returns an IPv6 ICMPv6 echo request of size bytes.
func echoPacket(t *testing.T, src, dst netip.Addr, size int) []byte {
	t.Helper()
	body := &icmp.Echo{ID: 7, Seq: 1, Data: make([]byte, size-ipv6.HeaderLen-8)}
	pkt, err := icmpv6Packet(src, dst, &icmp.Message{Type: ipv6.ICMPTypeEchoRequest, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// icmpv6Packet returns an IPv6 packet with hop limit 64 carrying msg.
func icmpv6Packet(src, dst netip.Addr, msg *icmp.Message) ([]byte, error) {
	s, d := src.As16(), dst.As16()
	body, err := msg.Marshal(icmp.IPv6PseudoHeader(s[:], d[:]))
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, ipv6.HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6] = byte(ipv6.ICMPType(0).Protocol())
	pkt[7] = 64
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	copy(pkt[ipv6.HeaderLen:], body)
	return pkt, nil
}

// echoAdmission admits ltToken to ltVPC with ltPrefix.
type echoAdmission struct{ next atomic.Uint64 }

func (a *echoAdmission) Admit(_ context.Context, token, vpc string) (connectip.Lease, error) {
	if token != ltToken {
		return nil, connectip.ErrUnauthenticated
	}
	if vpc != ltVPC {
		return nil, connectip.ErrForbidden
	}
	id := a.next.Add(1)
	return &echoLease{done: make(chan struct{}), info: connectip.SessionInfo{
		ID: id, Principal: "client", VPC: vpc, Prefix: ltPrefix, Connector: "connector",
		Attachment: "attachment", Claim: fmt.Sprintf("claim-%d", id), Epoch: 1,
	}}, nil
}

type echoLease struct {
	info connectip.SessionInfo
	done chan struct{}
	once sync.Once
}

func (l *echoLease) Info() connectip.SessionInfo { return l.info }
func (*echoLease) Routes() []netip.Prefix        { return []netip.Prefix{ltRoute} }
func (l *echoLease) Done() <-chan struct{}       { return l.done }
func (l *echoLease) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// echoPacketBackend answers each ICMPv6 echo request with an echo reply of
// the same size, and records the size of every packet it receives.
type echoPacketBackend struct {
	mu       sync.Mutex
	received []int
}

func (b *echoPacketBackend) Open(context.Context, connectip.SessionInfo) (connectip.BackendSession, error) {
	return &echoPacketSession{b: b, toClient: make(chan []byte, 64), closed: make(chan struct{})}, nil
}

func (b *echoPacketBackend) sizes() []int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]int(nil), b.received...)
}

type echoPacketSession struct {
	b         *echoPacketBackend
	toClient  chan []byte
	closeOnce sync.Once
	closed    chan struct{}
}

func (s *echoPacketSession) WritePacket(pkt []byte) error {
	s.b.mu.Lock()
	s.b.received = append(s.b.received, len(pkt))
	s.b.mu.Unlock()
	proto := ipv6.ICMPType(0).Protocol()
	if len(pkt) < ipv6.HeaderLen || int(pkt[6]) != proto {
		return nil
	}
	m, err := icmp.ParseMessage(proto, pkt[ipv6.HeaderLen:])
	if err != nil || m.Type != ipv6.ICMPTypeEchoRequest {
		return nil
	}
	src, dst := netip.AddrFrom16([16]byte(pkt[24:40])), netip.AddrFrom16([16]byte(pkt[8:24]))
	reply, err := icmpv6Packet(src, dst, &icmp.Message{Type: ipv6.ICMPTypeEchoReply, Body: m.Body})
	if err != nil {
		return err
	}
	select {
	case s.toClient <- reply:
	default:
	}
	return nil
}

func (s *echoPacketSession) ReadPacket(ctx context.Context, buf []byte) (int, error) {
	select {
	case pkt := <-s.toClient:
		return copy(buf, pkt), nil
	case <-s.closed:
		return 0, net.ErrClosed
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (s *echoPacketSession) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

// udpRelay forwards one client's UDP to target and back, until block
// drops every datagram in both directions, as a firewall blocking the
// client's UDP/443 does.
type udpRelay struct {
	front   net.PacketConn
	back    net.Conn
	blocked atomic.Bool
	client  atomic.Pointer[net.Addr]
}

func newUDPRelay(t *testing.T, target string) *udpRelay {
	t.Helper()
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	front, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	back, err := (&net.Dialer{}).DialContext(t.Context(), "udp", target)
	if err != nil {
		_ = front.Close()
		t.Fatal(err)
	}
	r := &udpRelay{front: front, back: back}
	t.Cleanup(func() { _ = front.Close(); _ = back.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			r.client.Store(&from)
			if !r.blocked.Load() {
				_, _ = back.Write(buf[:n])
			}
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if to := r.client.Load(); to != nil && !r.blocked.Load() {
				_, _ = front.WriteTo(buf[:n], *to)
			}
		}
	}()
	return r
}

func (r *udpRelay) addr() string { return r.front.LocalAddr().String() }

func (r *udpRelay) block() { r.blocked.Store(true) }
