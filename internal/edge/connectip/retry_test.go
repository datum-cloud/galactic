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

// TestAdmissionRetryLater answers an Admission refusing with
// ErrReleasePending, ErrLimited or ErrTokenInUse as 503 under an outcome of its
// own, with Retry-After, and another refusal as 503 unavailable without it.
func TestAdmissionRetryLater(t *testing.T) {
	for _, tt := range []struct {
		name       string
		err        error
		outcome    string
		retryAfter string
	}{
		{"ReleasePending", &RetryAfterError{Err: fmt.Errorf("authority: %w", ErrReleasePending),
			After: 2500 * time.Millisecond}, outcomeReleasePending, "3"},
		{"Limited", &RetryAfterError{Err: fmt.Errorf("authorizer: %w", ErrLimited), After: 30 * time.Second},
			outcomeLimited, "30"},
		{"TokenInUse", &RetryAfterError{Err: fmt.Errorf("authorizer: %w", ErrTokenInUse), After: 5 * time.Second},
			outcomeTokenInUse, "5"},
		{"Unavailable", errors.New("authority answered 503 Service Unavailable"), outcomeUnavailable, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := startServer(t, func(c *Config) {
				c.Admission = admissionFunc(func(context.Context, string, string) (Lease, error) {
					return nil, tt.err
				})
			})
			before := requests(transportH3, tt.outcome)
			conn, rsp, err := newClientConn(t, env.dialQUIC(t)).Dial(env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
			if err == nil {
				_ = conn.Close()
				t.Fatal("request was accepted")
			}
			if rsp == nil || rsp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("response = %v, %v", rsp, err)
			}
			if got := rsp.Header.Get("Retry-After"); got != tt.retryAfter {
				t.Errorf("Retry-After = %q, want %q", got, tt.retryAfter)
			}
			if got := requests(transportH3, tt.outcome) - before; got != 1 {
				t.Errorf("%s requests rose by %v, want 1", tt.outcome, got)
			}
		})
	}
}

func TestRetryAfterFormat(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second:            "1",
		0:                       "1",
		time.Millisecond:        "1",
		time.Second:             "1",
		time.Second + 1:         "2",
		10 * time.Second:        "10",
		29*time.Second + 999999: "30",
	} {
		if got := FormatRetryAfter(d); got != want {
			t.Errorf("FormatRetryAfter(%v) = %q, want %q", d, got, want)
		}
	}
	for v, want := range map[string]time.Duration{"0": 0, "7": 7 * time.Second, " 30 ": 30 * time.Second} {
		if got, ok := ParseRetryAfter(v); !ok || got != want {
			t.Errorf("ParseRetryAfter(%q) = %v, %v, want %v", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "-1", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT"} {
		if got, ok := ParseRetryAfter(v); ok {
			t.Errorf("ParseRetryAfter(%q) = %v, want no value", v, got)
		}
	}
}
