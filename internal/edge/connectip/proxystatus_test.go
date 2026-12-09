// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// TestAdmissionRefusalNamesCause answers every Admission refusal with a
// Proxy-Status naming its cause, and a Retry-After when the cause is
// temporary. A refusal without a cause still gets a Proxy-Status.
func TestAdmissionRefusalNamesCause(t *testing.T) {
	for _, tt := range []struct {
		name        string
		err         error
		status      int
		proxyStatus string
		retryAfter  string
	}{
		{"Preparing", WithCause(errors.New("timed out"), "edge path still being prepared", time.Second),
			http.StatusServiceUnavailable,
			`galactic-connectip; error=destination_unavailable; details="edge path still being prepared"`, "1"},
		{"Busy", WithCause(errors.New("busy"), "another session is being prepared", 2*time.Second),
			http.StatusServiceUnavailable,
			`galactic-connectip; error=destination_unavailable; details="another session is being prepared"`, "2"},
		{"Refused", WithCause(errors.New("refused"), "edge attachment refused", 0),
			http.StatusServiceUnavailable,
			`galactic-connectip; error=destination_unavailable; details="edge attachment refused"`, ""},
		{"AuthorityReasonForbidden", WithCause(fmt.Errorf("authority: %w", ErrForbidden), "authority: forbidden", 0),
			http.StatusForbidden, `galactic-connectip; error=http_request_denied; details="authority: forbidden"`, ""},
		{"NoCause", errors.New("authority answered 503 Service Unavailable"), http.StatusServiceUnavailable,
			`galactic-connectip; error=destination_unavailable; details="admission rejected"`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := startServer(t, func(c *Config) {
				c.Admission = admissionFunc(func(context.Context, string, string) (Lease, error) {
					return nil, tt.err
				})
			})
			conn, rsp, err := newClientConn(t, env.dialQUIC(t)).Dial(env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
			if err == nil {
				_ = conn.Close()
				t.Fatal("request was accepted")
			}
			if rsp == nil || rsp.StatusCode != tt.status {
				t.Fatalf("response = %v, %v", rsp, err)
			}
			if got := rsp.Header.Get("Proxy-Status"); got != tt.proxyStatus {
				t.Errorf("Proxy-Status = %q, want %q", got, tt.proxyStatus)
			}
			if got := rsp.Header.Get("Retry-After"); got != tt.retryAfter {
				t.Errorf("Retry-After = %q, want %q", got, tt.retryAfter)
			}
		})
	}
}

func TestProxyStatusFormat(t *testing.T) {
	for _, tt := range []struct{ errorType, details, want string }{
		{"", "", "galactic-connectip"},
		{ProxyErrorLimit, "too many sessions",
			`galactic-connectip; error=connection_limit_reached; details="too many sessions"`},
		{"", `a "quoted" \ value`, `galactic-connectip; details="a \"quoted\" \\ value"`},
		{"", "tab\there é", `galactic-connectip; details="tab?here ?"`},
	} {
		if got := proxyStatus(tt.errorType, tt.details); got != tt.want {
			t.Errorf("proxyStatus(%q, %q) = %q, want %q", tt.errorType, tt.details, got, tt.want)
		}
	}
}

// TestWithCauseKeepsInnerCause keeps a cause and wait named further down,
// such as the authority's, and adds only what is missing.
func TestWithCauseKeepsInnerCause(t *testing.T) {
	inner := WithCause(ErrReleasePending, "authority: pending_release", 7*time.Second)
	err := WithCause(fmt.Errorf("admit: %w", inner), "outer", time.Second)
	if c, _ := errors.AsType[*CauseError](err); c == nil || c.Details != "authority: pending_release" {
		t.Errorf("cause = %v, want the inner one", c)
	}
	if r, _ := errors.AsType[*RetryAfterError](err); r == nil || r.After != 7*time.Second {
		t.Errorf("Retry-After = %v, want the inner 7s", r)
	}
	if !errors.Is(err, ErrReleasePending) {
		t.Error("the cause hides ErrReleasePending")
	}
	err = WithCause(fmt.Errorf("admit: %w", &CauseError{Err: errors.New("x"), Details: "inner"}), "outer", time.Second)
	if r, _ := errors.AsType[*RetryAfterError](err); r == nil || r.After != time.Second {
		t.Errorf("Retry-After = %v, want the added 1s", r)
	}
	if WithCause(nil, "x", time.Second) != nil {
		t.Error("WithCause(nil) is not nil")
	}
}
