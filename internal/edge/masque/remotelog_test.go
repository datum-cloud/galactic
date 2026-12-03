// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"

	"go.datum.net/galactic/internal/edge/connectip"
)

// lockedBuffer is a bytes.Buffer safe for the adapter's goroutines to log
// into while a test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// lines returns every JSON log line with message msg.
func (b *lockedBuffer) lines(t *testing.T, msg string) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(b.buf.Bytes()))
	for sc.Scan() {
		var line map[string]any
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatalf("log line %q: %v", sc.Text(), err)
		}
		if line["msg"] == msg {
			out = append(out, line)
		}
	}
	return out
}

// TestAdmissionRefusedLogsRemote checks that both admission refused lines,
// the Debug one for a client's bad credential and the Info one for an
// unavailable connector, name the client's address (issue #1591).
func TestAdmissionRefusedLogsRemote(t *testing.T) {
	const remote = "192.0.2.10:40000"
	for _, tc := range []struct {
		name       string
		credential string
		noLease    bool
		level      string
	}{
		{name: "bad credential", credential: "unknown", level: "DEBUG"},
		{name: "unavailable", credential: credA1, noLease: true, level: "INFO"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs lockedBuffer
			h := newHarness(t)
			h.beforeStart = func(a *Adapter) {
				a.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			}
			h.start()
			if tc.noLease {
				h.a.setLease(nil)
			}
			ctx := connectip.WithRemote(context.Background(), remote)
			if _, err := h.a.Admit(ctx, tc.credential, testVPCName); err == nil {
				t.Fatal("Admit succeeded, want a refusal")
			}
			lines := logs.lines(t, "admission refused")
			if len(lines) != 1 {
				t.Fatalf("got %d admission refused lines, want 1", len(lines))
			}
			if got := lines[0]["remote"]; got != remote {
				t.Errorf("remote = %v, want %q", got, remote)
			}
			if got := lines[0]["level"]; got != tc.level {
				t.Errorf("level = %v, want %s", got, tc.level)
			}
		})
	}
}
