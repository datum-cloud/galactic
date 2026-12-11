// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// reasonLease is a Lease that ends with reason.
type reasonLease struct {
	Lease
	reason EndReason
}

func (l reasonLease) EndReason() EndReason { return l.reason }

// reasonAdmission admits through a testAdmission and hands each lease, which
// ends with reason, to leases.
func reasonAdmission(reason EndReason, leases chan<- Lease) Admission {
	inner := newTestAdmission()
	return admissionFunc(func(ctx context.Context, token, vpc string) (Lease, error) {
		l, err := inner.Admit(ctx, token, vpc)
		if err != nil {
			return nil, err
		}
		leases <- l
		return reasonLease{Lease: l, reason: reason}, nil
	})
}

func TestAppendSessionEnd(t *testing.T) {
	// The contract's example: type, a length of 1, and reason 1.
	want := []byte{0xc0, 0x00, 0x00, 0x00, 0x67, 0x61, 0x6c, 0x02, 0x01, 0x01}
	if got := appendSessionEnd(nil, EndReasonReplaced); string(got) != string(want) {
		t.Fatalf("SESSION_END = % x, want % x", got, want)
	}
}

// TestSessionEndCapsule ends an accepted request's lease and checks what
// the client reads before the stream ends: a SESSION_END with the lease's
// reason, or nothing when it gives none. The stream must then end cleanly,
// since a reset may discard the capsule.
func TestSessionEndCapsule(t *testing.T) {
	for _, transport := range []string{transportH3, transportH2} {
		for _, reason := range []EndReason{EndReasonReplaced, EndReasonRevoked, EndReasonNone} {
			t.Run(fmtTransportReason(transport, reason), func(t *testing.T) {
				leases := make(chan Lease, 1)
				env := startServer(t, func(c *Config) { c.Admission = reasonAdmission(reason, leases) })
				var next func() (capsule, error)
				if transport == transportH3 {
					next = env.openRawH3(t)
				} else {
					s, _ := env.openH2(t, env.dialH2(t), tokenAlice, vpcBlue)
					next = func() (capsule, error) { return s.tryNextCapsule(testTimeout) }
				}
				lease := <-leases
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
				var got []EndReason
				for {
					c, err := next()
					if err != nil {
						if !errors.Is(err, io.EOF) {
							t.Fatalf("stream ended with %v, want a clean end", err)
						}
						break
					}
					if c.typ != capsuleSessionEnd {
						continue
					}
					v, _, err := quicvarint.Parse(c.value)
					if err != nil || len(c.value) != quicvarint.Len(v) {
						t.Fatalf("SESSION_END value % x is not one reason", c.value)
					}
					got = append(got, EndReason(v))
				}
				switch {
				case reason == EndReasonNone && len(got) != 0:
					t.Fatalf("SESSION_END %v sent for a lease that gives no reason", got)
				case reason != EndReasonNone && (len(got) != 1 || got[0] != reason):
					t.Fatalf("SESSION_END reasons %v, want [%d]", got, reason)
				}
			})
		}
	}
}

func fmtTransportReason(transport string, reason EndReason) string {
	return transport + "/" + map[EndReason]string{
		EndReasonNone: "none", EndReasonReplaced: "replaced", EndReasonRevoked: "revoked",
	}[reason]
}

// openRawH3 sends an accepted request over a raw HTTP/3 request stream, so
// the test sees every capsule, and returns a reader of the server's
// capsules after ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT.
func (e *testEnv) openRawH3(t *testing.T) func() (capsule, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(e.dialQUIC(t))
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("no HTTP/3 settings from server")
	}
	rstr, err := cc.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatalf("OpenRequestStream: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, e.template.Raw(), nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Proto = connectIPProtocol
	req.Host = req.URL.Host
	req.Header = authHeaders(tokenAlice, vpcBlue)
	if err := rstr.SendRequestHeader(req); err != nil {
		t.Fatalf("SendRequestHeader: %v", err)
	}
	rsp, err := rstr.ReadResponse()
	if err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("response = %v, %v; want 200", rsp, err)
	}
	cr := newCapsuleReader(rstr)
	cr.readAll = true
	next := func() (capsule, error) {
		ch := make(chan capsuleResult, 1)
		go func() {
			c, err := cr.next()
			c.value = append([]byte(nil), c.value...)
			ch <- capsuleResult{c, err}
		}()
		select {
		case r := <-ch:
			return r.c, r.err
		case <-time.After(testTimeout):
			return capsule{}, errors.New("timed out waiting for a capsule")
		}
	}
	for _, want := range []uint64{capsuleAddressAssign, capsuleRouteAdvertisement} {
		c, err := next()
		if err != nil || c.typ != want {
			t.Fatalf("capsule %#x, %v; want %#x", c.typ, err, want)
		}
	}
	return next
}

// stuckTunnel's SESSION_END waits until the tunnel closes, as one behind a
// write to a client that stopped reading does.
type stuckTunnel struct{ *narrowTunnel }

func (t stuckTunnel) sendSessionEnd(EndReason) error {
	<-t.closed
	return net.ErrClosed
}

// TestSessionEndDoesNotWait ends a lease whose SESSION_END cannot be sent
// and checks that the end goes ahead after sessionEndTimeout.
func TestSessionEndDoesNotWait(t *testing.T) {
	tun := stuckTunnel{newNarrowTunnel(MinInnerMTU)}
	defer func() { _ = tun.Close() }()
	e := &sessionEnder{lease: reasonLease{reason: EndReasonReplaced}}
	e.accepted(tun, slog.New(slog.NewTextHandler(io.Discard, nil)))
	start := time.Now()
	e.leaseEnded()
	// A replacement waits 1 s for the request it replaces to close.
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the lease's end waited %v for SESSION_END, want about %v", took, sessionEndTimeout)
	}
}

func TestRequestClientID(t *testing.T) {
	const valid = "AAECAwQFBgcICQoLDA0ODw"
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"valid", []string{valid}, valid},
		{"missing", nil, ""},
		{"two values", []string{valid, valid}, ""},
		{"too short", []string{valid[:21]}, ""},
		{"padded", []string{valid + "=="}, ""},
		{"standard base64", []string{"AAECAwQFBgcICQoLDA0OD+"}, ""},
		{"unused bits set", []string{"AAECAwQFBgcICQoLDA0ODx"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			for _, v := range tc.values {
				r.Header.Add(ClientIDHeader, v)
			}
			if got := requestClientID(r); got != tc.want {
				t.Fatalf("requestClientID = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestClientIDReachesAdmission checks that both transports hand the
// request's client ID to the Admission.
func TestClientIDReachesAdmission(t *testing.T) {
	const id = "AAECAwQFBgcICQoLDA0ODw"
	for _, transport := range []string{transportH3, transportH2} {
		t.Run(transport, func(t *testing.T) {
			got := make(chan string, 1)
			inner := newTestAdmission()
			env := startServer(t, func(c *Config) {
				c.Admission = admissionFunc(func(ctx context.Context, token, vpc string) (Lease, error) {
					got <- ClientIDFromContext(ctx)
					return inner.Admit(ctx, token, vpc)
				})
			})
			headers := authHeaders(tokenAlice, vpcBlue)
			headers.Set(ClientIDHeader, id)
			if transport == transportH3 {
				open(t, newClientConn(t, env.dialQUIC(t)), env.newRequest(t, headers))
			} else if _, status := env.dialH2(t).request(t, env.addr, headers); status != http.StatusOK {
				t.Fatalf("status = %d, want 200", status)
			}
			if g := <-got; g != id {
				t.Fatalf("Admission saw client ID %q, want %q", g, id)
			}
		})
	}
}
