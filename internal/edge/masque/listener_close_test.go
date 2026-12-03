// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// h3Server is a ListenerServer that serves HTTP/3 with quic-go, as
// connectip.Server does, and holds every request open until its connection
// ends. Its HTTP/2 side is the fakeServer's.
type h3Server struct {
	fakeServer
	h3 *http3.Server
}

func newH3Server(t *testing.T, idle time.Duration) *h3Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"listener.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &h3Server{h3: &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}),
		QUICConfig: &quic.Config{MaxIdleTimeout: idle},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}),
	}}
}

func (s *h3Server) Serve(pc net.PacketConn) error { return s.h3.Serve(pc) }
func (s *h3Server) Close() error                  { return s.h3.Close() }

// TestListenerStopClosesClients holds an HTTP/3 request open on the public
// listener and stops the listener, as shutdown does. The client must learn
// that its connection ended from the server's CONNECTION_CLOSE, well before
// its idle timeout. Stop used to close the UDP socket before the server, so
// the close was never sent and the client waited out the idle timeout.
func TestListenerStopClosesClients(t *testing.T) {
	const idle = 10 * time.Second
	srv := newH3Server(t, idle)
	lh := newListenerHarnessServing(t, srv)
	lh.settle("Serving")
	binds := lh.binds()
	server := binds[len(binds)-1].pc.LocalAddr()

	cpc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: cpc}
	t.Cleanup(func() { _ = tr.Close() })
	dctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(dctx, server, &tls.Config{InsecureSkipVerify: true, //nolint:gosec // test peer
		NextProtos: []string{http3.NextProtoH3}}, &quic.Config{MaxIdleTimeout: idle})
	if err != nil {
		t.Fatal(err)
	}
	cc := (&http3.Transport{}).NewClientConn(conn)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://listener.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()

	start := time.Now()
	lh.l.Stop(t.Context())
	select {
	case <-conn.Context().Done():
	case <-time.After(idle / 2):
		t.Fatalf("the client's connection was still open %v after Stop; the server sent no close", idle/2)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the client learned its connection ended %v after Stop, want within 2s", d)
	}
	var appErr *quic.ApplicationError
	if cause := context.Cause(conn.Context()); !errors.As(cause, &appErr) || !appErr.Remote {
		t.Fatalf("the client's connection ended with %v, want the server's close", cause)
	}
}
