// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectipgo "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"

	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/concealed"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

// The transports a device's request takes.
const (
	overH3 = "HTTP/3"
	overH2 = "HTTP/2"
)

// requestTimeout bounds each dial and request to the test server.
const requestTimeout = 5 * time.Second

// TestADeviceProvesItsKeyThroughTheServer sends a device's credential and
// its RFC 9729 proof through the CONNECT-IP server to the Authorizer, with
// concealed.Frontend as the server's request step, as masque-provider runs
// them with --workload-identity. A proof made on the device's connection
// admits it. The same proof sent on another connection is refused as
// invalid, while a proof made on that connection admits.
func TestADeviceProvesItsKeyThroughTheServer(t *testing.T) {
	for _, transport := range []string{overH3, overH2} {
		t.Run(transport, func(t *testing.T) {
			f := newFixture(t)
			f.allowDevices()
			d := newTestDevice(t)
			credential := f.credential(d)
			srv := startDeviceServer(t, f.a)

			first := srv.dial(t, transport)
			madeOnFirst := first.prove(t, d)
			if status := first.send(t, credential, madeOnFirst); status != http.StatusOK {
				t.Fatalf("a proof made on its connection: status %d, want 200; refused: %v", status,
					srv.admission.takeRefusals())
			}

			second := srv.dial(t, transport)
			if status := second.send(t, credential, madeOnFirst); status != http.StatusUnauthorized {
				t.Fatalf("a proof made on another connection: status %d, want 401", status)
			}
			// The response carries no reason, so check the one admission saw.
			var refusal workloadidentity.RefusalError
			refused := srv.admission.takeRefusals()
			if len(refused) != 1 || !errors.As(refused[0], &refusal) || refusal.Reason != reasonProofInvalid {
				t.Fatalf("refusals %v, want one %s", refused, reasonProofInvalid)
			}

			if status := second.send(t, credential, second.prove(t, d)); status != http.StatusOK {
				t.Fatalf("a proof made on the second connection: status %d, want 200; refused: %v", status,
					srv.admission.takeRefusals())
			}
		})
	}
}

// deviceServer is a CONNECT-IP server on loopback that admits through an
// Authorizer. Its requests name testHost, the host of the test audience.
type deviceServer struct {
	admission *recordingAdmission
	// authority is what requests send as :authority, and what a device's
	// proof is bound to.
	authority string
	// h3 and h2 are the UDP and TCP addresses the server listens on.
	h3, h2 string
	roots  *x509.CertPool
}

// startDeviceServer starts one, whose configuration configure may adjust.
func startDeviceServer(t *testing.T, a masque.Authorizer, configure ...func(*connectip.Config)) *deviceServer {
	t.Helper()
	var lc net.ListenConfig
	udp, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	tcp, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TCP: %v", err)
	}
	cert, roots := testCertificate(t)
	s := &deviceServer{
		admission: &recordingAdmission{a: a},
		authority: net.JoinHostPort(testHost, strconv.Itoa(udp.LocalAddr().(*net.UDPAddr).Port)),
		h3:        udp.LocalAddr().String(),
		h2:        tcp.Addr().String(),
		roots:     roots,
	}
	cfg := connectip.Config{
		Authority:      s.authority,
		TLSConfig:      &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Admission:      s.admission,
		Backend:        idleBackend{},
		Logger:         slog.New(slog.DiscardHandler),
		RequestContext: concealed.Frontend,
	}
	for _, change := range configure {
		change(&cfg)
	}
	srv, err := connectip.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	served := make(chan struct{}, 2)
	go func() {
		defer func() { served <- struct{}{} }()
		_ = srv.Serve(udp)
	}()
	go func() {
		defer func() { served <- struct{}{} }()
		_ = srv.ServeTLS(tcp)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-served
		<-served
		_ = udp.Close()
		_ = tcp.Close()
	})
	return s
}

// testCertificate returns a self-signed certificate for testHost, and a pool
// that trusts it.
func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: testHost},
		DNSNames:     []string{testHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}

// deviceConn is one connection a device opened to the server.
type deviceConn struct {
	srv   *deviceServer
	state tls.ConnectionState
	// request sends one CONNECT-IP request with header on the connection,
	// and returns its status.
	request func(t *testing.T, header http.Header) int
}

// dial opens a connection to s over transport.
func (s *deviceServer) dial(t *testing.T, transport string) *deviceConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	cfg := &tls.Config{ServerName: testHost, RootCAs: s.roots, MinVersion: tls.VersionTLS13}
	if transport == overH3 {
		cfg.NextProtos = []string{http3.NextProtoH3}
		qconn, err := quic.DialAddr(ctx, s.h3, cfg,
			&quic.Config{EnableDatagrams: true, InitialPacketSize: connectip.DefaultInitialPacketSize})
		if err != nil {
			t.Fatalf("dial QUIC: %v", err)
		}
		t.Cleanup(func() { _ = qconn.CloseWithError(0, "") })
		cc, err := (&connectipgo.Transport{}).NewClientConn(qconn)
		if err != nil {
			t.Fatalf("NewClientConn: %v", err)
		}
		return &deviceConn{srv: s, state: qconn.ConnectionState().TLS,
			request: func(t *testing.T, header http.Header) int { return s.requestH3(t, cc, header) }}
	}
	cfg.NextProtos = []string{http2.NextProtoTLS}
	raw, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", s.h2)
	if err != nil {
		t.Fatalf("dial TLS: %v", err)
	}
	conn := raw.(*tls.Conn)
	t.Cleanup(func() { _ = conn.Close() })
	// net/http's client refuses the :protocol pseudo-header that Extended
	// CONNECT needs, so the x/net client stays, as in edgeprobe.
	cc, err := (&http2.Transport{}).NewClientConn(conn) //nolint:staticcheck // see above
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	return &deviceConn{srv: s, state: conn.ConnectionState(),
		request: func(t *testing.T, header http.Header) int { return s.requestH2(t, cc.RoundTrip, header) }}
}

// requestH3 sends a CONNECT-IP request with header over HTTP/3, as
// connect-ip-go does, and returns its status. An admitted request is closed
// at once.
func (s *deviceServer) requestH3(t *testing.T, cc *connectipgo.ClientConn, header http.Header) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	req, err := connectipgo.NewRequest(ctx, uritemplate.MustNew("https://"+s.authority+connectip.TemplatePath))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	for name, values := range header {
		for _, v := range values {
			req.Header().Add(name, v)
		}
	}
	conn, rsp, err := cc.Dial(req)
	if err == nil {
		_ = conn.Close()
	} else if rsp == nil {
		t.Fatalf("request over HTTP/3: %v", err)
	}
	return rsp.StatusCode
}

// requestH2 sends a CONNECT-IP request with header over HTTP/2, an Extended
// CONNECT, through an x/net client connection's roundTrip, and returns its
// status. An admitted request is closed at once.
func (s *deviceServer) requestH2(t *testing.T, roundTrip func(*http.Request) (*http.Response, error),
	header http.Header) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	body, sent := io.Pipe()
	defer func() { _ = sent.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+s.authority+connectip.TemplatePath, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header = header.Clone()
	// x/net/http2 sends this header as the :protocol pseudo-header.
	req.Header.Set(":protocol", "connect-ip")
	req.Header.Set("Capsule-Protocol", "?1")
	rsp, err := roundTrip(req)
	if err != nil {
		t.Fatalf("request over HTTP/2: %v", err)
	}
	_ = rsp.Body.Close()
	return rsp.StatusCode
}

// prove returns the Proxy-Authorization value of d's proof made on c.
func (c *deviceConn) prove(t *testing.T, d testDevice) string {
	t.Helper()
	credential, err := concealed.Present(&c.state, d.key, d.thumbprint, c.srv.authority)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	return credential.Header()
}

// send makes a CONNECT-IP request to testVPC on c with a device's
// credential and the Proxy-Authorization value proofHeader, and returns its
// status.
func (c *deviceConn) send(t *testing.T, credential, proofHeader string) int {
	t.Helper()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+credential)
	header.Set(concealed.ProxyAuthorization, proofHeader)
	header.Set(connectip.VPCHeader, testVPC)
	return c.request(t, header)
}

// recordingAdmission admits a request with the Authorizer's grant, as the
// MASQUE adapter does once it has authorized it, with a lease that stands in
// for the attachment and route claim. It keeps each refusal, since the
// response carries no reason.
type recordingAdmission struct {
	a masque.Authorizer

	mu      sync.Mutex
	refused []error
	next    uint64
}

func (s *recordingAdmission) Admit(ctx context.Context, credential, vpc string) (connectip.Lease, error) {
	g, err := s.a.Authorize(ctx, credential, vpc)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.refused = append(s.refused, err)
		return nil, err
	}
	s.next++
	return &grantLease{a: s.a, g: g, id: s.next, done: make(chan struct{})}, nil
}

// takeRefusals returns the refusals since it was last called.
func (s *recordingAdmission) takeRefusals() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	refused := s.refused
	s.refused = nil
	return refused
}

// grantLease holds a grant while its request lasts, and retires it when the
// request ends.
type grantLease struct {
	a    masque.Authorizer
	g    masque.Grant
	id   uint64
	done chan struct{}
}

func (l *grantLease) Info() connectip.SessionInfo {
	return connectip.SessionInfo{ID: l.id, Principal: l.g.Principal, VPC: l.g.VPC, Prefix: l.g.Prefix,
		Connector: l.g.Connector, Attachment: "test-attachment", Claim: "test-claim", Epoch: 1}
}

func (l *grantLease) Routes() []netip.Prefix { return l.g.Routes }

func (l *grantLease) Done() <-chan struct{} { return l.done }

func (l *grantLease) Close() error { return l.a.Retire(context.Background(), l.g) }

// idleBackend opens sessions that carry no packets.
type idleBackend struct{}

func (idleBackend) Open(context.Context, connectip.SessionInfo) (connectip.BackendSession, error) {
	return &idleSession{closed: make(chan struct{})}, nil
}

type idleSession struct {
	once   sync.Once
	closed chan struct{}
}

func (*idleSession) WritePacket([]byte) error { return nil }

func (s *idleSession) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.closed:
		return 0, net.ErrClosed
	}
}

func (s *idleSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// connectorGrants stands in for the grant authority: it admits any credential
// as one connector, each time with a new grant.
type connectorGrants struct{ masque.Authorizer }

func (connectorGrants) Authorize(_ context.Context, _, vpc string) (masque.Grant, error) {
	return masque.Grant{Connector: "connector-1", Principal: "connector-1", VPC: vpc, Authorization: "grant-1",
		Prefix: netip.MustParsePrefix("fd0d:1:0:9::/96"), Routes: []netip.Prefix{netip.MustParsePrefix(testRoute)}}, nil
}

func (connectorGrants) Retire(context.Context, masque.Grant) error { return nil }

// open joins testVPC over HTTP/3 with credential on a connection of its own,
// keeps the session until the test ends, and returns the response's status.
func (s *deviceServer) open(t *testing.T, credential string) int {
	t.Helper()
	status, _ := s.openMortal(t, credential)
	return status
}

// mortalConn is a client's UDP socket that goes silent both ways once dead, as
// when the client loses its network or is killed.
type mortalConn struct {
	net.PacketConn
	dead atomic.Bool
}

func (c *mortalConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || !c.dead.Load() {
			return n, addr, err
		}
	}
}

func (c *mortalConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.dead.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

// openMortal is open, also returning what kills the client without closing its
// connection.
func (s *deviceServer) openMortal(t *testing.T, credential string) (int, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	udp, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	sock := &mortalConn{PacketConn: udp}
	transport := &quic.Transport{Conn: sock}
	t.Cleanup(func() { _ = transport.Close(); _ = udp.Close() })
	server, err := net.ResolveUDPAddr("udp4", s.h3)
	if err != nil {
		t.Fatal(err)
	}
	qconn, err := transport.Dial(ctx, server, &tls.Config{ServerName: testHost, RootCAs: s.roots,
		MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true, InitialPacketSize: connectip.DefaultInitialPacketSize})
	if err != nil {
		t.Fatalf("dial QUIC: %v", err)
	}
	t.Cleanup(func() { _ = qconn.CloseWithError(0, "") })
	cc, err := (&connectipgo.Transport{}).NewClientConn(qconn)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	req, err := connectipgo.NewRequest(ctx, uritemplate.MustNew("https://"+s.authority+connectip.TemplatePath))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header().Set("Authorization", "Bearer "+credential)
	req.Header().Set(connectip.VPCHeader, testVPC)
	_, rsp, err := cc.Dial(req)
	if rsp == nil {
		t.Fatalf("request: %v", err)
	}
	return rsp.StatusCode, func() { sock.dead.Store(true) }
}

// A workload that is killed and comes back with the same token, as a pod that
// restarts does, is kept out while its earlier session lasts, however silent
// that is: only the session's end frees the token, so a copy never gets in
// beside its owner. The session ends once its client leaves pings unanswered,
// and the token joins again.
func TestADeadWorkloadsTokenJoinsOnceItsSessionEnds(t *testing.T) {
	const ping, idle = 250 * time.Millisecond, time.Second
	f := newFixture(t)
	srv := startDeviceServer(t, f.a, func(c *connectip.Config) {
		c.QUICConfig = &quic.Config{KeepAlivePeriod: ping, MaxIdleTimeout: idle}
	})
	token := f.token("1")
	status, kill := srv.openMortal(t, token)
	if status != http.StatusOK {
		t.Fatalf("the workload: status %d", status)
	}
	refused := func(when string) {
		t.Helper()
		if status := srv.open(t, token); status != http.StatusServiceUnavailable {
			t.Fatalf("its token %s: status %d, want 503", when, status)
		}
		var refusal workloadidentity.RefusalError
		if got := srv.admission.takeRefusals(); len(got) != 1 || !errors.As(got[0], &refusal) ||
			refusal.Reason != reasonReused {
			t.Fatalf("its token %s: refused %v, want %s", when, got, reasonReused)
		}
	}
	// Longer than a client that answers no ping would last.
	time.Sleep(2 * (ping + idle))
	refused("while it answers pings")
	kill()
	died := time.Now()
	time.Sleep(idle / 2)
	refused("while its session is silent")
	for srv.open(t, token) != http.StatusOK {
		if time.Since(died) > ping+idle+2*time.Second {
			t.Fatalf("its token is still refused %v after the workload died", time.Since(died))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// While workloads hold every place they may, a connector still joins, and
// reconnects beside its earlier session, on a server with room for no more
// than that. One more workload is refused by its own limit, not the server's.
func TestConnectorsReconnectWhileWorkloadsAreAtTheirLimit(t *testing.T) {
	f := newFixture(t)
	f.limit(2, 2)
	srv := startDeviceServer(t, Router{Tokens: f.a, Grants: connectorGrants{}},
		func(c *connectip.Config) { c.Limits = connectip.Limits{MaxSessions: 4} })
	for _, id := range []string{"1", "2"} {
		if status := srv.open(t, f.token(id)); status != http.StatusOK {
			t.Fatalf("workload %s: status %d", id, status)
		}
	}
	if status := srv.open(t, f.token("3")); status != http.StatusServiceUnavailable {
		t.Fatalf("a workload over the limit: status %d, want 503", status)
	}
	refused := srv.admission.takeRefusals()
	if len(refused) != 1 {
		t.Fatalf("refusals %v, want one", refused)
	}
	noPlace(t, "a workload over the limit", refused[0], refusedTenantFull)
	for _, when := range []string{"joining", "reconnecting beside its earlier session"} {
		if status := srv.open(t, "connector-credential"); status != http.StatusOK {
			t.Fatalf("a connector %s: status %d", when, status)
		}
	}
}
