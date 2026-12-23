// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// livenessSlack is how much later than its bound a test accepts an end, on a
// loaded machine.
const livenessSlack = 700 * time.Millisecond

// shortenLiveness divides the server's liveness timers by n.
func shortenLiveness(t *testing.T, n time.Duration) {
	t.Helper()
	old := liveness
	liveness = livenessTimers{quicPing: old.quicPing / n, quicIdle: old.quicIdle / n, h2Ping: old.h2Ping / n,
		h2PingWait: old.h2PingWait / n, noRequest: old.noRequest / n, silent: old.silent / n}
	t.Cleanup(func() { liveness = old })
}

// mortalConn is a client's UDP socket that goes silent both ways once it is
// stalled, as when a device loses its network.
type mortalConn struct{ stallConn }

func (c *mortalConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.stalled.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

// dialMortal opens a QUIC connection whose client can die. The client sends no
// keepalive.
func dialMortal(t *testing.T, env *testEnv) (*mortalConn, *quic.Conn) {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sock := &mortalConn{stallConn{PacketConn: udp}}
	tr := &quic.Transport{Conn: sock}
	t.Cleanup(func() { _ = tr.Close(); _ = udp.Close() })
	raddr, err := net.ResolveUDPAddr("udp4", env.addr)
	if err != nil {
		t.Fatal(err)
	}
	qconn, err := tr.Dial(t.Context(), raddr, env.clientTLS(),
		&quic.Config{EnableDatagrams: true, InitialPacketSize: DefaultInitialPacketSize})
	if err != nil {
		t.Fatalf("dial QUIC: %v", err)
	}
	return sock, qconn
}

// settle is how long a test waits for the last acknowledgements before it
// kills a client. A packet the client never acknowledged would start quic-go's
// idle clock, as a ping does, and so hide a missing ping.
const settle = 200 * time.Millisecond

// TestADeadClientsSessionEnds kills a client without closing its connection.
// Its session ends within the transport's bound, even when the gVPC side sends
// it a packet late in its silence, which restarts quic-go's idle clock when no
// ping went out before it.
func TestADeadClientsSessionEnds(t *testing.T) {
	run := func(t *testing.T, sess *memorySession, bound time.Duration, kill func()) {
		t.Helper()
		time.Sleep(settle)
		start := time.Now()
		kill()
		late := time.AfterFunc(bound*6/10, func() {
			sess.inject(echoRequest(t, testTarget, sess.info.Prefix.Addr().Next(), 1, 200))
		})
		defer late.Stop()
		sess.waitClosed(t)
		took := time.Since(start)
		t.Logf("ended after %v, bound %v", took, bound)
		if took > bound+livenessSlack {
			t.Fatalf("a dead client's session ended after %v, want at most %v", took, bound)
		}
	}
	t.Run("HTTP/3", func(t *testing.T) {
		shortenLiveness(t, 10)
		env := startServer(t, nil)
		sock, qconn := dialMortal(t, env)
		open(t, newClientConn(t, qconn), env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
		run(t, env.backend.nextOpened(t), liveness.quicPing+liveness.quicIdle,
			func() { sock.stalled.Store(true) })
	})
	t.Run("HTTP/2", func(t *testing.T) {
		shortenLiveness(t, 10)
		env := startServer(t, nil)
		c := env.dialH2(t)
		env.openH2(t, c, tokenAlice, vpcBlue)
		run(t, env.backend.nextOpened(t), liveness.h2Ping+liveness.h2PingWait, func() { c.dead.Store(true) })
	})
}

// TestAQuietClientStaysUp leaves a session idle for longer than every
// liveness timer. Its client sends nothing on its own, no keepalive either,
// and stays up because it answers the server's pings.
func TestAQuietClientStaysUp(t *testing.T) {
	quiet := func() time.Duration {
		return 2 * max(liveness.quicPing+liveness.quicIdle, liveness.h2Ping+liveness.h2PingWait, liveness.noRequest)
	}
	t.Run("HTTP/3", func(t *testing.T) {
		shortenLiveness(t, 20)
		env := startServer(t, nil)
		_, qconn := dialMortal(t, env)
		s := open(t, newClientConn(t, qconn), env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
		time.Sleep(quiet())
		ping(t, s, 1, 200)
	})
	t.Run("HTTP/2", func(t *testing.T) {
		shortenLiveness(t, 20)
		env := startServer(t, nil)
		s, _ := env.openH2(t, env.dialH2(t), tokenAlice, vpcBlue)
		time.Sleep(quiet())
		s.sendDatagram(t, echoRequest(t, firstClient, testTarget, 1, 200))
		if id := echoID(t, parseICMPv6(t, s.readDatagram(t))); id != 1 {
			t.Fatalf("reply id %d, want 1", id)
		}
	})
}

// silenceAdmission keeps the silence function of the last request.
type silenceAdmission struct {
	*testAdmission
	silent chan func() bool
}

func (a silenceAdmission) Admit(ctx context.Context, token, vpc string) (Lease, error) {
	a.silent <- SilenceFromContext(ctx)
	return a.testAdmission.Admit(ctx, token, vpc)
}

// TestAClientCountsAsSilentOnceItLeavesAPingUnanswered checks what an
// Admission learns about a session's client: one that answers pings never
// counts as silent, however little it sends, and one that died does, before
// its session ends.
func TestAClientCountsAsSilentOnceItLeavesAPingUnanswered(t *testing.T) {
	run := func(t *testing.T, silent func() bool, sess *memorySession, kill func()) {
		t.Helper()
		for start := time.Now(); time.Since(start) < 2*liveness.silent; time.Sleep(10 * time.Millisecond) {
			if silent() {
				t.Fatal("a client that answers pings counts as silent")
			}
		}
		kill()
		start := time.Now()
		pollUntil(t, "the dead client to count as silent", silent)
		if took := time.Since(start); took < liveness.silent-max(liveness.quicPing, liveness.h2Ping) {
			t.Fatalf("silent %v after its client died", took)
		}
		if sess.isClosed() {
			t.Fatal("the session ended before its client counted as silent")
		}
	}
	serve := func(t *testing.T) (*testEnv, silenceAdmission) {
		shortenLiveness(t, 10)
		adm := silenceAdmission{testAdmission: newTestAdmission(), silent: make(chan func() bool, 1)}
		return startServer(t, func(c *Config) { c.Admission = adm }), adm
	}
	t.Run("HTTP/3", func(t *testing.T) {
		env, adm := serve(t)
		sock, qconn := dialMortal(t, env)
		open(t, newClientConn(t, qconn), env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
		run(t, <-adm.silent, env.backend.nextOpened(t), func() { sock.stalled.Store(true) })
	})
	t.Run("HTTP/2", func(t *testing.T) {
		env, adm := serve(t)
		c := env.dialH2(t)
		env.openH2(t, c, tokenAlice, vpcBlue)
		run(t, <-adm.silent, env.backend.nextOpened(t), func() { c.dead.Store(true) })
	})
}

// TestAConnectionWithNoRequestCloses refuses a client that then leaves its
// connection open and answers every ping. The server closes the connection, so
// a client that was let in nowhere can't hold one of its connections.
func TestAConnectionWithNoRequestCloses(t *testing.T) {
	within := func(t *testing.T, start time.Time, done <-chan struct{}, bound time.Duration) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(bound + testTimeout):
			t.Fatal("the connection stayed open")
		}
		if took := time.Since(start); took < liveness.noRequest-50*time.Millisecond || took > bound+livenessSlack {
			t.Fatalf("closed after %v, want %v to %v", took, liveness.noRequest, bound)
		}
	}
	t.Run("HTTP/3", func(t *testing.T) {
		shortenLiveness(t, 20)
		env := startServer(t, nil)
		_, qconn := dialMortal(t, env)
		_, rsp, err := newClientConn(t, qconn).Dial(env.newRequest(t, authHeaders("unknown", vpcBlue)))
		start := time.Now()
		if rsp == nil || rsp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("an unknown credential: %v, %v", rsp, err)
		}
		within(t, start, qconn.Context().Done(), liveness.noRequest)
		closed, ok := errors.AsType[*quic.ApplicationError](context.Cause(qconn.Context()))
		if !ok || !closed.Remote || closed.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) {
			t.Fatalf("closed with %v, want the server's H3_NO_ERROR", context.Cause(qconn.Context()))
		}
	})
	t.Run("HTTP/2", func(t *testing.T) {
		shortenLiveness(t, 20)
		env := startServer(t, nil)
		c := env.dialH2(t)
		_, status := c.request(t, env.addr, authHeaders("unknown", vpcBlue))
		start := time.Now()
		if status != http.StatusUnauthorized {
			t.Fatalf("an unknown credential: status %d", status)
		}
		// net/http says goodbye with a GOAWAY, then closes a second later.
		within(t, start, c.done, liveness.noRequest+time.Second)
	})
}

// TestLivenessBounds checks the timers a server runs with. A dead client's
// session must end before a workload it keeps out, asked to retry in 30 s,
// comes back. A QUIC config keeps the timers it sets.
func TestLivenessBounds(t *testing.T) {
	const retry = 30 * time.Second
	if d := liveness.quicPing + liveness.quicIdle; d != 25*time.Second || d >= retry {
		t.Errorf("an HTTP/3 client can be dead for %v", d)
	}
	if d := liveness.h2Ping + liveness.h2PingWait; d != 20*time.Second || d >= retry {
		t.Errorf("an HTTP/2 client can be dead for %v", d)
	}
	if d := liveness.silent - max(liveness.quicPing, liveness.h2Ping); d < 2*time.Second {
		t.Errorf("a client counts as silent %v after a ping it may still answer", d)
	}
	for _, tc := range []struct {
		name       string
		cfg        *quic.Config
		ping, idle time.Duration
	}{
		{"none", nil, liveness.quicPing, liveness.quicIdle},
		{"without timers", &quic.Config{}, liveness.quicPing, liveness.quicIdle},
		{"with timers", &quic.Config{KeepAlivePeriod: time.Second, MaxIdleTimeout: time.Minute}, time.Second, time.Minute},
	} {
		env := startServer(t, func(c *Config) { c.QUICConfig = tc.cfg })
		got := env.server.h3.QUICConfig
		if got.KeepAlivePeriod != tc.ping || got.MaxIdleTimeout != tc.idle {
			t.Errorf("QUIC config %s: ping %v, idle %v, want %v and %v", tc.name, got.KeepAlivePeriod,
				got.MaxIdleTimeout, tc.ping, tc.idle)
		}
	}
}
