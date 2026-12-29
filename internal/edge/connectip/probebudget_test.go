// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// advance moves the backoff's clock d ahead.
func (b *probeBackoff) advance(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev := b.now
	b.now = func() time.Time { return prev().Add(d) }
}

// enteringAdmission admits through testAdmission and runs ProbePath, as an
// Admission that replaces a connector's open request does. It counts its
// calls and reports each credential on probing just before the probe.
type enteringAdmission struct {
	*testAdmission
	calls   *atomic.Int64
	probing chan string
}

func newEnteringAdmission() enteringAdmission {
	return enteringAdmission{testAdmission: newTestAdmission(), calls: &atomic.Int64{}, probing: make(chan string, 8)}
}

func (a enteringAdmission) Admit(ctx context.Context, token, vpc string) (Lease, error) {
	a.calls.Add(1)
	lease, err := a.testAdmission.Admit(ctx, token, vpc)
	if err != nil {
		return nil, err
	}
	a.probing <- token
	if err := ProbePath(ctx); err != nil {
		_ = lease.Close()
		return nil, err
	}
	return lease, nil
}

// blackholed is a request of token whose path drops every MinInnerMTU
// packet toward the client, so its probe runs until it fails.
type blackholed struct {
	rsp  chan *http.Response
	path *shrinkingPath
}

// startBlackholed sends token's request over a path that cannot carry
// MinInnerMTU and waits until its Admission starts the probe.
func startBlackholed(t *testing.T, env *testEnv, a enteringAdmission, token, vpc string) blackholed {
	t.Helper()
	path := newShrinkingPath(t, env.addr)
	cc := newClientConn(t, env.dialThrough(t, path))
	// A MinInnerMTU packet travels in a UDP payload of more than 1300 bytes.
	path.shrink(1300)
	b := blackholed{rsp: make(chan *http.Response, 1), path: path}
	req := env.newRequest(t, authHeaders(token, vpc))
	go func() {
		conn, rsp, err := cc.Dial(req)
		if err == nil {
			_ = conn.Close()
		}
		b.rsp <- rsp
	}()
	select {
	case got := <-a.probing:
		if got != token {
			t.Fatalf("probing %q, want %q", got, token)
		}
	case <-time.After(testTimeout):
		t.Fatal("the blackholed request never reached its probe")
	}
	// The Admission reports before ProbePath takes the probe slot, so wait
	// until the server holds it; a request sent earlier could take it.
	digest := sha256.Sum256([]byte(token))
	pollUntil(t, "the server holds the blackholed request's probe slot", func() bool {
		env.server.countMu.Lock()
		defer env.server.countMu.Unlock()
		return env.server.probes[digest] > 0
	})
	return b
}

// refused waits for the blackholed request's answer and requires a 503.
func (b blackholed) refused(t *testing.T) *http.Response {
	t.Helper()
	select {
	case rsp := <-b.rsp:
		if rsp == nil || rsp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("blackholed request: response %v, want 503", rsp)
		}
		return rsp
	case <-time.After(3 * testTimeout):
		t.Fatal("the blackholed request was never answered")
		return nil
	}
}

// TestProbeLeavesAdmissionSlots fills every admission slot with a request
// whose probe never succeeds. Each leaves its admission slot when its probe
// starts, so a healthy connector is still admitted and forwards while the
// probe runs.
func TestProbeLeavesAdmissionSlots(t *testing.T) {
	a := newEnteringAdmission()
	env := startServer(t, func(c *Config) {
		c.Admission = a
		c.Limits.MaxAdmissions = 1
		c.Limits.MaxAdmissionsPerCredential = 1
	})
	stuck := startBlackholed(t, env, a, tokenAlice, vpcBlue)

	healthy := open(t, newClientConn(t, env.dialQUIC(t)), env.newRequest(t, authHeaders(tokenBob, vpcGreen)))
	if got := <-a.probing; got != tokenBob {
		t.Fatalf("probing %q, want %q", got, tokenBob)
	}
	sess := env.backend.nextOpened(t)
	sess.inject(echoRequest(t, testTarget, healthy.address, 1, MinInnerMTU))
	if got := len(readPacket(t, healthy.conn)); got != MinInnerMTU {
		t.Fatalf("delivered %d bytes, want %d", got, MinInnerMTU)
	}
	select {
	case rsp := <-stuck.rsp:
		t.Fatalf("the blackholed request was answered %v before the healthy one forwarded", rsp)
	default:
	}
	stuck.refused(t)
}

// TestProbeBudget fills the server's probe budget with a probe that never
// succeeds. Another HTTP/3 request is refused at its probe with 503,
// connection_limit_reached and Retry-After, and never reaches the backend;
// once the budget frees, the same client is accepted.
func TestProbeBudget(t *testing.T) {
	a := newEnteringAdmission()
	env := startServer(t, func(c *Config) {
		c.Admission = a
		c.Limits.MaxProbes = 1
	})
	stuck := startBlackholed(t, env, a, tokenAlice, vpcBlue)

	limitedBefore, caps := requests(transportH3, outcomeLimited), atCaps()
	cc := newClientConn(t, env.dialQUIC(t))
	conn, rsp, err := cc.Dial(env.newRequest(t, authHeaders(tokenBob, vpcGreen)))
	if err == nil {
		_ = conn.Close()
	}
	<-a.probing
	if rsp == nil || rsp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("request over the probe budget: response %v, error %v; want 503", rsp, err)
	}
	if got := rsp.Header.Get("Proxy-Status"); !strings.Contains(got, "error="+ProxyErrorLimit) {
		t.Errorf("Proxy-Status = %q, want error=%s", got, ProxyErrorLimit)
	}
	if got := rsp.Header.Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}
	if got := requests(transportH3, outcomeLimited) - limitedBefore; got != 1 {
		t.Fatalf("%s/%s requests = %v, want 1", transportH3, outcomeLimited, got)
	}
	wantCap(t, caps, capProbes)
	select {
	case opened := <-env.backend.opened:
		t.Fatalf("the refused request opened backend session %+v", opened)
	default:
	}

	stuck.refused(t)
	open(t, cc, env.newRequest(t, authHeaders(tokenBob, vpcGreen)))
	<-a.probing
}

// TestCredentialProbeLimit refuses a credential a probe beyond its own cap
// while the server has slots left, which isn't the server being full.
func TestCredentialProbeLimit(t *testing.T) {
	env := startServer(t, func(c *Config) { c.Limits.MaxProbesPerCredential = 1 })
	digest := sha256.Sum256([]byte(tokenAlice))
	caps := atCaps()
	done, err := env.server.acquireProbe(digest)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if _, err := env.server.acquireProbe(digest); !errors.Is(err, ErrProbeLimited) {
		t.Fatalf("a second probe for the credential: %v, want ErrProbeLimited", err)
	}
	wantCap(t, caps, "")
}

// TestProbeBackoff fails a credential's probe, then sends its next HTTP/3
// request over a healthy path: it is refused at once with
// galactic_path_mtu, without Retry-After or an Admit call, while the same
// credential is still served over HTTP/2. Once the backoff lapses, HTTP/3
// is accepted again and the success clears the backoff.
func TestProbeBackoff(t *testing.T) {
	a := newEnteringAdmission()
	env := startServer(t, func(c *Config) { c.Admission = a })
	startBlackholed(t, env, a, tokenAlice, vpcBlue).refused(t)

	digest := sha256.Sum256([]byte(tokenAlice))
	if !env.server.backoff.refused(digest) {
		t.Fatal("a failed probe did not start the credential's backoff")
	}
	calls := a.calls.Load()
	backoffBefore := requests(transportH3, outcomeMTUBackoff)
	cc := newClientConn(t, env.dialQUIC(t))
	start := time.Now()
	conn, rsp, err := cc.Dial(env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
	if err == nil {
		_ = conn.Close()
	}
	if rsp == nil || rsp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("request in backoff: response %v, error %v; want 503", rsp, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("request in backoff answered after %v, want at once", d)
	}
	if got := rsp.Header.Get("Proxy-Status"); !strings.Contains(got, "error="+ProxyErrorPathMTU) {
		t.Errorf("Proxy-Status = %q, want error=%s", got, ProxyErrorPathMTU)
	}
	if got := rsp.Header.Get("Retry-After"); got != "" {
		t.Errorf("Retry-After = %q, want none", got)
	}
	if got := requests(transportH3, outcomeMTUBackoff) - backoffBefore; got != 1 {
		t.Fatalf("%s/%s requests = %v, want 1", transportH3, outcomeMTUBackoff, got)
	}
	if got := a.calls.Load() - calls; got != 0 {
		t.Fatalf("the request in backoff called Admit %d times, want 0", got)
	}

	h2 := env.dialH2(t)
	env.openH2(t, h2, tokenAlice, vpcBlue)
	<-a.probing
	env.backend.nextOpened(t)
	if !env.server.backoff.refused(digest) {
		t.Fatal("an HTTP/2 request cleared the HTTP/3 backoff")
	}

	env.server.backoff.advance(probeBackoffMin)
	open(t, cc, env.newRequest(t, authHeaders(tokenAlice, vpcGreen)))
	<-a.probing
	env.server.backoff.mu.Lock()
	n := len(env.server.backoff.entries)
	env.server.backoff.mu.Unlock()
	if n != 0 {
		t.Fatalf("backoff holds %d entries after a passed probe, want 0", n)
	}
}

// TestProbeBackoffGrows checks the intervals: probeBackoffMin after the
// first failure, doubling to probeBackoffMax, forgotten after an idle
// probeBackoffMax, cleared by a success, and bounded in size.
func TestProbeBackoffGrows(t *testing.T) {
	b := newProbeBackoff()
	now := time.Unix(0, 0)
	b.now = func() time.Time { return now }
	d := sha256.Sum256([]byte("credential"))
	fail := errors.New("no acknowledgement")

	want := probeBackoffMin
	for range 10 {
		b.record(d, fail)
		if !b.refused(d) {
			t.Fatal("refused = false right after a failure")
		}
		now = now.Add(want - time.Nanosecond)
		if !b.refused(d) {
			t.Fatalf("refused = false before the %v interval ended", want)
		}
		now = now.Add(time.Nanosecond)
		if b.refused(d) {
			t.Fatalf("refused = true after the %v interval ended", want)
		}
		want = min(2*want, probeBackoffMax)
	}

	now = now.Add(probeBackoffMax)
	b.record(d, fail)
	now = now.Add(probeBackoffMin)
	if b.refused(d) {
		t.Fatal("an entry idle for probeBackoffMax kept its long interval")
	}

	b.record(d, fail)
	until := b.entries[d].until
	b.record(d, fail)
	if got := b.entries[d].until; !got.Equal(until) {
		t.Fatalf("a failure while refused moved the interval end from %v to %v", until, got)
	}
	b.record(d, nil)
	if b.refused(d) {
		t.Fatal("a passed probe did not clear the backoff")
	}

	for i := range probeBackoffEntries + 10 {
		b.record(sha256.Sum256([]byte{byte(i), byte(i >> 8)}), fail)
	}
	if n := len(b.entries); n > probeBackoffEntries {
		t.Fatalf("backoff holds %d entries, want at most %d", n, probeBackoffEntries)
	}
}
