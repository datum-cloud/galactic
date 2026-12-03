// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"

	"github.com/quic-go/quic-go"
)

// logCapture is a slog.Handler that keeps every record's message and
// attributes, including those added with With, for tests to inspect.
type logCapture struct {
	mu    *sync.Mutex
	lines *[]map[string]string
	attrs []slog.Attr
}

func newLogCapture() *logCapture {
	return &logCapture{mu: &sync.Mutex{}, lines: &[]map[string]string{}}
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	line := map[string]string{"msg": r.Message}
	for _, a := range c.attrs {
		line[a.Key] = a.Value.String()
	}
	r.Attrs(func(a slog.Attr) bool {
		line[a.Key] = a.Value.String()
		return true
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	*c.lines = append(*c.lines, line)
	return nil
}

func (c *logCapture) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &logCapture{mu: c.mu, lines: c.lines, attrs: append(append([]slog.Attr{}, c.attrs...), attrs...)}
}

func (c *logCapture) WithGroup(string) slog.Handler { return c }

// find returns the first line with message msg, if any.
func (c *logCapture) find(msg string) (map[string]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range *c.lines {
		if l["msg"] == msg {
			return l, true
		}
	}
	return nil, false
}

// wantRemote waits for a line with message msg and fails the test unless
// its remote field is remote.
func (c *logCapture) wantRemote(t *testing.T, msg, remote string) {
	t.Helper()
	var line map[string]string
	eventually(t, "a "+msg+" line", func() bool {
		var ok bool
		line, ok = c.find(msg)
		return ok
	})
	if got := line["remote"]; got != remote {
		t.Errorf("%s: remote = %q, want %q", msg, got, remote)
	}
}

// remoteAdmission wraps an Admission and records the remote address each
// refused Admit call's context carries, which the MASQUE adapter reads for
// its admission refused line.
type remoteAdmission struct {
	inner   Admission
	mu      sync.Mutex
	refused []string
}

func (a *remoteAdmission) Admit(ctx context.Context, token, vpc string) (Lease, error) {
	l, err := a.inner.Admit(ctx, token, vpc)
	if err != nil {
		a.mu.Lock()
		a.refused = append(a.refused, RemoteFromContext(ctx))
		a.mu.Unlock()
	}
	return l, err
}

func (a *remoteAdmission) wantRefused(t *testing.T, remote string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.refused) != 1 || a.refused[0] != remote {
		t.Errorf("refused admissions saw remotes %q, want [%q]", a.refused, remote)
	}
}

// quicRemote is the address the server sees for qconn: the QUIC client
// listens on the wildcard address, so only its port is its own.
func quicRemote(qconn *quic.Conn) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(qconn.LocalAddr().(*net.UDPAddr).Port))
}

// TestRequestLogsCarryRemoteH3 checks that every per-request line of an
// HTTP/3 request names the client's address (issue #1591).
func TestRequestLogsCarryRemoteH3(t *testing.T) {
	logs := newLogCapture()
	adm := &remoteAdmission{inner: newTestAdmission()}
	env := startServer(t, func(c *Config) { c.Logger, c.Admission = slog.New(logs), adm })

	refusedConn := env.dialQUIC(t)
	conn, _, err := newClientConn(t, refusedConn).Dial(env.newRequest(t, authHeaders(tokenBob, vpcBlue)))
	if err == nil {
		_ = conn.Close()
		t.Fatal("forbidden request was accepted")
	}
	logs.wantRemote(t, "CONNECT-IP request rejected", quicRemote(refusedConn))
	adm.wantRefused(t, quicRemote(refusedConn))

	qconn := env.dialQUIC(t)
	s := open(t, newClientConn(t, qconn), env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
	remote := quicRemote(qconn)
	logs.wantRemote(t, "CONNECT-IP request accepted", remote)
	if err := s.conn.Close(); err != nil {
		t.Fatal(err)
	}
	logs.wantRemote(t, "CONNECT-IP request ended", remote)
}

// TestRequestLogsCarryRemoteH2 checks that every per-request line of an
// HTTP/2 request names the client's address (issue #1591).
func TestRequestLogsCarryRemoteH2(t *testing.T) {
	logs := newLogCapture()
	adm := &remoteAdmission{inner: newTestAdmission()}
	env := startServer(t, func(c *Config) { c.Logger, c.Admission = slog.New(logs), adm })

	refused := env.dialH2(t)
	if _, status := refused.request(t, env.addr, authHeaders(tokenBob, vpcBlue)); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	logs.wantRemote(t, "CONNECT-IP request rejected", refused.conn.LocalAddr().String())
	adm.wantRefused(t, refused.conn.LocalAddr().String())

	c := env.dialH2(t)
	env.openH2(t, c, tokenAlice, vpcBlue)
	remote := c.conn.LocalAddr().String()
	logs.wantRemote(t, "CONNECT-IP request accepted", remote)
	if err := c.conn.Close(); err != nil {
		t.Fatal(err)
	}
	logs.wantRemote(t, "CONNECT-IP request ended", remote)
}
