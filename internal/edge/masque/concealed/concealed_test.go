// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package concealed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

const (
	testHost    = "gateway.example"
	transportH3 = "HTTP/3"
	transportH2 = "HTTP/2"
)

// testBinding is a proof's binding with a P-256 key: its 65-byte public key
// needs a two-byte length.
func testBinding() Binding {
	return Binding{
		SignatureScheme: 0x0403, // ecdsa_secp256r1_sha256, s=1027
		KeyID:           bytes.Repeat([]byte{0xab}, 32),
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x01}, 64)...),
		Scheme:          "https",
		Host:            testHost,
		Port:            443,
	}
}

func TestContextIsRFC9729sLayout(t *testing.T) {
	short := Binding{SignatureScheme: 0x0403, KeyID: []byte("k"), PublicKey: []byte("pk"), Scheme: "https",
		Host: "h", Port: 443}
	want := []byte{0x04, 0x03, 1, 'k', 2, 'p', 'k', 5, 'h', 't', 't', 'p', 's', 1, 'h', 0x01, 0xbb, 0}
	if got := short.Context(); !bytes.Equal(got, want) {
		t.Fatalf("context %x, want %x", got, want)
	}
	// 65 bytes takes a two-byte variable-length integer: 0x40 0x41.
	long := testBinding().Context()
	if at := 2 + 1 + 32; !bytes.Equal(long[at:at+2], []byte{0x40, 0x41}) {
		t.Fatalf("public key length %x, want 4041", long[at:at+2])
	}
}

// TestTheExporterMatchesOverHTTP3AndHTTP2 is the spike for devices: a server
// computes a request's exporter output from the request's TLS state, as the
// CONNECT-IP server's request step does, and gets what the client computed on
// its own connection before sending the request. Another connection gets
// another output.
func TestTheExporterMatchesOverHTTP3AndHTTP2(t *testing.T) {
	servers := startServers(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := Export(r.TLS, testBinding())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, hex.EncodeToString(out))
	}))
	for _, transport := range []string{transportH3, transportH2} {
		t.Run(transport, func(t *testing.T) {
			connect := func() (client, server []byte) {
				c := servers.dial(t, transport)
				defer c.close()
				out, body := mustExport(t, &c.state), c.get(t, http.Header{})
				server, err := hex.DecodeString(body)
				if err != nil {
					t.Fatal(err)
				}
				return out, server
			}
			client, server := connect()
			if len(client) != ExporterLength || !bytes.Equal(client, server) {
				t.Fatalf("client %x, server %x: want the same %d bytes", client, server, ExporterLength)
			}
			if again, _ := connect(); bytes.Equal(again, client) {
				t.Fatal("another connection gave the same exporter output")
			}
		})
	}
}

// TestSignedContentIsRFC9729sFigure3 pins what a proof signs to the RFC's
// example, for a signature input of 32 bytes of 01. Figure 3 as published
// spells "HTTP Signature Authentication"; Errata ID 8807 (verified
// 2026-03-10) corrects it to section 3.3's "HTTP Concealed Authentication".
func TestSignedContentIsRFC9729sFigure3(t *testing.T) {
	want, err := hex.DecodeString(strings.Repeat("20", 64) +
		"4854545020436F6E6365616C65642041757468656E7469636174696F6E" + "00" + strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	out := append(bytes.Repeat([]byte{0x01}, 32), make([]byte, verificationLength)...)
	if got := signedContent(out); !bytes.Equal(got, want) {
		t.Fatalf("signed content %x, want %x", got, want)
	}
}

func TestExportRefusesBeforeTLS13(t *testing.T) {
	if _, err := Export(&tls.ConnectionState{Version: tls.VersionTLS12}, testBinding()); err == nil {
		t.Fatal("Export accepted TLS 1.2")
	}
	if _, err := Export(nil, testBinding()); err == nil {
		t.Fatal("Export accepted no TLS state")
	}
}

func mustExport(t *testing.T, state *tls.ConnectionState) []byte {
	t.Helper()
	out, err := Export(state, testBinding())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// testServers serves one handler over HTTP/3 and HTTP/2 with TLS 1.3.
type testServers struct {
	h3, h2 string
	roots  *x509.CertPool
}

func startServers(t *testing.T, handler http.Handler) *testServers {
	t.Helper()
	serverTLS, roots := testCertificate(t)
	udp, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h3 := &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(serverTLS)}
	go func() { _ = h3.Serve(udp) }()
	t.Cleanup(func() { _ = h3.Close() })

	h2TLS := serverTLS.Clone()
	h2TLS.NextProtos = []string{"h2"}
	tcp, err := tls.Listen("tcp", "127.0.0.1:0", h2TLS)
	if err != nil {
		t.Fatal(err)
	}
	h2 := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = h2.Serve(tcp) }()
	t.Cleanup(func() { _ = h2.Close() })
	return &testServers{h3: udp.LocalAddr().String(), h2: tcp.Addr().String(), roots: roots}
}

// testConn is one client connection: its TLS state, and how to send a
// request on it.
type testConn struct {
	state tls.ConnectionState
	rt    http.RoundTripper
	close func()
}

func (s *testServers) dial(t *testing.T, transport string) *testConn {
	t.Helper()
	cfg := &tls.Config{RootCAs: s.roots, ServerName: testHost, MinVersion: tls.VersionTLS13}
	if transport == transportH3 {
		cfg.NextProtos = []string{http3.NextProtoH3}
		conn, err := quic.DialAddr(context.Background(), s.h3, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		return &testConn{state: conn.ConnectionState().TLS, rt: (&http3.Transport{}).NewClientConn(conn),
			close: func() { _ = conn.CloseWithError(0, "") }}
	}
	cfg.NextProtos = []string{"h2"}
	raw, err := (&tls.Dialer{Config: cfg}).DialContext(context.Background(), "tcp", s.h2)
	if err != nil {
		t.Fatal(err)
	}
	conn := raw.(*tls.Conn)
	cc, err := (&http2.Transport{}).NewClientConn(conn) //nolint:staticcheck // as edgeprobe does
	if err != nil {
		t.Fatal(err)
	}
	return &testConn{state: conn.ConnectionState(), rt: cc, close: func() { _ = conn.Close() }}
}

// get sends one request to testHost with header on c, and returns the
// response's body, or fails unless it is 200.
func (c *testConn) get(t *testing.T, header http.Header) string {
	t.Helper()
	status, body := c.do(t, header)
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	return body
}

func (c *testConn) do(t *testing.T, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+testHost+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// testCertificate returns a server TLS config for testHost, and the pool
// that trusts it.
func testCertificate(t *testing.T) (*tls.Config, *x509.CertPool) {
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
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	}, roots
}
