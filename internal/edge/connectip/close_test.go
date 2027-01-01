// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestServerCloseTwice checks that a second Close returns at once. The
// MASQUE listener closes the server when it stops, and the service closes it
// again afterwards.
func TestServerCloseTwice(t *testing.T) {
	env := startServer(t, nil)
	conn := env.dialQUIC(t)
	for i := range 2 {
		done := make(chan error, 1)
		go func() { done <- env.server.Close() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("Close call %d did not return", i+1)
		}
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		// The close reaches the client as a QUIC frame, which a loaded runner
		// can delay past a second.
		t.Fatal("the client's connection is still open after Close")
	}
}

// TestDrainAcceptQueueClosesQueuedConnections checks that a client whose
// handshake finished before the server accepted its connection is told when
// the listener closes. The HTTP/3 server stops accepting as soon as it closes,
// so a connection still in the accept queue was never closed and the client
// waited for its own idle timeout.
func TestDrainAcceptQueueClosesQueuedConnections(t *testing.T) {
	pconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = pconn.Close() })
	cert, roots := selfSignedCert(t)
	ln, err := quic.ListenEarly(pconn,
		http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}),
		&quic.Config{})
	if err != nil {
		t.Fatalf("listen QUIC: %v", err)
	}

	// Nothing calls Accept, so the connection sits in the queue once the
	// handshake is done.
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, pconn.LocalAddr().String(), &tls.Config{
		ServerName: testServerName,
		RootCAs:    roots,
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}, &quic.Config{})
	if err != nil {
		t.Fatalf("dial QUIC: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })

	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	select {
	case <-conn.Context().Done():
		t.Fatal("closing the listener alone closed the queued connection, so the drain is not needed")
	case <-time.After(200 * time.Millisecond):
	}

	drainCtx, drainCancel := context.WithTimeout(t.Context(), testTimeout)
	defer drainCancel()
	drainAcceptQueue(drainCtx, ln)
	select {
	case <-conn.Context().Done():
	case <-time.After(testTimeout):
		t.Fatal("the queued connection is still open after the drain")
	}
}
