// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// probingAdmission admits through testAdmission, then runs ProbePath the way
// an Admission that replaces a connector's open request does, and reports
// each probe result on probed.
type probingAdmission struct {
	*testAdmission
	probed chan error
}

func (a probingAdmission) Admit(ctx context.Context, token, vpc string) (Lease, error) {
	lease, err := a.testAdmission.Admit(ctx, token, vpc)
	if err != nil {
		return nil, err
	}
	err = ProbePath(ctx)
	a.probed <- err
	if err != nil {
		_ = lease.Close()
		return nil, err
	}
	return lease, nil
}

// TestAdmissionRunsPathProbe has the Admission run the path probe. Over a
// path that carries MinInnerMTU, the request is accepted on the Admission's
// probe result. Over a path that no longer does, the Admission sees
// ErrPathMTU, and the server answers 503 under the mtu outcome without
// opening a backend session.
func TestAdmissionRunsPathProbe(t *testing.T) {
	admission := probingAdmission{testAdmission: newTestAdmission(), probed: make(chan error, 2)}
	env := startServer(t, func(c *Config) { c.Admission = admission })
	path := newShrinkingPath(t, env.addr)
	cc := newClientConn(t, env.dialThrough(t, path))

	s := open(t, cc, env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
	if err := <-admission.probed; err != nil {
		t.Fatalf("the Admission's probe over a healthy path = %v, want nil", err)
	}
	sess := env.backend.nextOpened(t)
	sess.inject(echoRequest(t, testTarget, s.address, 1, MinInnerMTU))
	if got := len(readPacket(t, s.conn)); got != MinInnerMTU {
		t.Fatalf("delivered %d bytes, want %d", got, MinInnerMTU)
	}

	refusedBefore := requests(transportH3, outcomeMTU)
	// A MinInnerMTU packet travels in a UDP payload of more than 1300 bytes.
	path.shrink(1300)
	conn, rsp, err := cc.Dial(env.newRequest(t, authHeaders(tokenAlice, vpcGreen)))
	if err == nil {
		_ = conn.Close()
	}
	if rsp == nil || rsp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("request over the shrunk path: response %v, error %v; want 503", rsp, err)
	}
	if got := rsp.Header.Get("Proxy-Status"); !strings.Contains(got, "error="+ProxyErrorPathMTU) {
		t.Errorf("Proxy-Status = %q, want error=%s", got, ProxyErrorPathMTU)
	}
	if got := rsp.Header.Get("Retry-After"); got != "" {
		t.Errorf("Retry-After = %q, want none", got)
	}
	if err := <-admission.probed; !errors.Is(err, ErrPathMTU) {
		t.Fatalf("the Admission's probe over the shrunk path = %v, want %v", err, ErrPathMTU)
	}
	if got := requests(transportH3, outcomeMTU) - refusedBefore; got != 1 {
		t.Fatalf("%s/%s requests = %v, want 1", transportH3, outcomeMTU, got)
	}
	select {
	case opened := <-env.backend.opened:
		t.Fatalf("the refused request opened backend session %+v", opened)
	default:
	}
}

// TestProbePathWithoutProbe returns nil for a context that carries no
// probe, and runs an installed probe once.
func TestProbePathWithoutProbe(t *testing.T) {
	if err := ProbePath(t.Context()); err != nil {
		t.Fatalf("ProbePath without a probe = %v, want nil", err)
	}
	calls := 0
	failure := errors.New("no acknowledgement")
	ctx := WithPathProbe(t.Context(), func(context.Context) error {
		calls++
		return failure
	})
	for range 2 {
		if err := ProbePath(ctx); !errors.Is(err, ErrPathMTU) || !errors.Is(err, failure) {
			t.Fatalf("ProbePath = %v, want %v wrapping %v", err, ErrPathMTU, failure)
		}
	}
	if calls != 1 {
		t.Fatalf("the probe ran %d times, want 1", calls)
	}

	// A probe the client's departure cut short says nothing about the path.
	cctx, cancel := context.WithCancel(t.Context())
	cctx = WithPathProbe(cctx, func(ctx context.Context) error {
		cancel()
		return ctx.Err()
	})
	if err := ProbePath(cctx); err == nil || errors.Is(err, ErrPathMTU) || !errors.Is(err, context.Canceled) {
		t.Fatalf("ProbePath cut short = %v, want %v without %v", err, context.Canceled, ErrPathMTU)
	}
}
