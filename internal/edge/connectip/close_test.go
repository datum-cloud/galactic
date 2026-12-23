// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"testing"
	"time"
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
