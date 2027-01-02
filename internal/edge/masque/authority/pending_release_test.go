// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
)

// TestPendingReleaseResponse refuses a connector's second pod while the
// first pod's authorization is released, with reason pending_release and a
// Retry-After for the rest of its retry window. Another 503 names its own
// outcome as the reason, without Retry-After.
func TestPendingReleaseResponse(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	if code, _ := f.authorize(testPodA); code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	rec := f.record(testPodB)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("second pod's Authorize = %d, want 503", rec.Code)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Reason != ReasonPendingRelease {
		t.Errorf("reason = %q, want %q", body.Reason, ReasonPendingRelease)
	}
	// The first authorization was retired just now, so RetryWindow is
	// nearly all left.
	after, ok := connectip.ParseRetryAfter(rec.Header().Get("Retry-After"))
	if !ok || after < RetryWindow-time.Second || after > RetryWindow {
		t.Errorf("Retry-After = %q, want about %v", rec.Header().Get("Retry-After"), RetryWindow)
	}

	g := newMetricFixture(t, "")
	rec = g.record(testPodA)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("Authorize without fabric ID = %d, want 503", rec.Code)
	}
	if v := rec.Header().Get("Retry-After"); v != "" {
		t.Errorf("Retry-After = %q, want none", v)
	}
	var other errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &other); err != nil {
		t.Fatal(err)
	}
	if other.Reason != outcomeVPCNoFabricID {
		t.Errorf("reason = %q, want %q", other.Reason, outcomeVPCNoFabricID)
	}
}

// TestReapFailureIsNotPendingRelease answers a delete the API server fails
// as write_failed, without Retry-After, so the provider and its alert count
// it as an authority failure rather than a routine release.
func TestReapFailureIsNotPendingRelease(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	if code, _ := f.authorize(testPodA); code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	f.auth.Client = interceptor.NewClient(f.auth.Client.(client.WithWatch), interceptor.Funcs{
		Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
			return errors.New("delete refused")
		},
	})
	// Past the retry window, so reap tries to delete the first pod's
	// authorization once it is retired.
	f.auth.Now = func() time.Time { return time.Now().Add(time.Minute) }
	before := decisions(callAuthorize, outcomeWriteFailed)
	rec := f.record(testPodB)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("second pod's Authorize = %d, want 503", rec.Code)
	}
	if v := rec.Header().Get("Retry-After"); v != "" {
		t.Errorf("Retry-After = %q, want none", v)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Reason != outcomeWriteFailed {
		t.Errorf("reason = %q, want %q", body.Reason, outcomeWriteFailed)
	}
	assertDelta(t, "authorize/write_failed", before, decisions(callAuthorize, outcomeWriteFailed), 1)
}

// record sends an Authorize call of the fixture's credential from pod and
// returns the whole response.
func (f *metricFixture) record(pod string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := authorizeRequest(f.t, pod, AuthorizeRequest{Credential: f.issued.Credential, VPC: f.vpc,
		Nonce: rand.Text(), Issued: f.auth.now()})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func authorizeRequest(t *testing.T, token string, body AuthorizeRequest) *http.Request {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathAuthorize, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestReleaseWait(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := &Authority{Now: func() time.Time { return t0 }}
	retiredAt := func(d time.Duration, allocations int) *galacticv1alpha1.EdgeService {
		s := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
			AnnotationRetiredAt: t0.Add(d).Format(time.RFC3339Nano),
		}}}
		s.Status.Allocations = make([]galacticv1alpha1.EdgeAllocation, allocations)
		return s
	}
	for name, tc := range map[string]struct {
		s    *galacticv1alpha1.EdgeService
		want time.Duration
	}{
		"retired now":                       {retiredAt(0, 0), RetryWindow},
		"retired 4s ago":                    {retiredAt(-4*time.Second, 0), RetryWindow - 4*time.Second},
		"retry window passed":               {retiredAt(-time.Minute, 0), -time.Minute + RetryWindow},
		"window passed, core holds address": {retiredAt(-time.Minute, 1), allocationReleaseWait},
		"core holds address, window longer": {retiredAt(0, 1), RetryWindow},
	} {
		t.Run(name, func(t *testing.T) {
			if got := a.releaseWait(tc.s); got != tc.want {
				t.Fatalf("releaseWait = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestClientPendingRelease has the provider's Client read the authority's
// pending-release refusal as connectip.ErrReleasePending carrying its
// Retry-After.
func TestClientPendingRelease(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	if code, _ := f.authorize(testPodA); code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	c := tlsClient(t, f.handler, testPodB)
	_, err := c.Authorize(t.Context(), f.issued.Credential, f.vpc)
	if !errors.Is(err, connectip.ErrReleasePending) {
		t.Fatalf("Authorize = %v, want ErrReleasePending", err)
	}
	retry, ok := errors.AsType[*connectip.RetryAfterError](err)
	if !ok || retry.After < RetryWindow-time.Second || retry.After > RetryWindow {
		t.Fatalf("Authorize = %#v, want a RetryAfterError of about %v", err, RetryWindow)
	}
}

func TestClientTokenInUse(t *testing.T) {
	c := tlsClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Service Unavailable","reason":"token_in_use"}`))
	}), testPodA)
	_, err := c.Authorize(t.Context(), "credential", "vpc")
	if !errors.Is(err, connectip.ErrTokenInUse) {
		t.Fatalf("Authorize = %v, want ErrTokenInUse", err)
	}
	if retry, ok := errors.AsType[*connectip.RetryAfterError](err); !ok || retry.After != 7*time.Second {
		t.Fatalf("Authorize = %#v, want a RetryAfterError of 7s", err)
	}
}

// TestClientOtherUnavailable keeps every other 503, including one from an
// authority that sends no reason, a generic error, and waits minReleaseWait
// for a pending release without Retry-After. Every 503 passes the
// authority's reason and Retry-After on to the client.
func TestClientOtherUnavailable(t *testing.T) {
	const (
		pending        = `{"reason":"pending_release"}`
		answered503    = "authority answered 503"
		pendingDetails = "authority: pending_release"
	)
	for name, tc := range map[string]struct {
		body, retryAfter string
		pending          bool
		after            time.Duration
		details          string
	}{
		"no reason": {body: `{"error":"Service Unavailable"}`, retryAfter: "7", after: 7 * time.Second,
			details: answered503},
		"other reason": {body: `{"error":"Service Unavailable","reason":"vpc_read_failed"}`,
			details: "authority: vpc_read_failed"},
		"unsafe reason": {body: `{"reason":"VPC tenant/prod"}`, details: answered503},
		"no body":       {details: answered503},
		"pending, Retry-After": {body: pending, retryAfter: "7", pending: true, after: 7 * time.Second,
			details: pendingDetails},
		"pending, no Retry-After": {body: pending, pending: true, after: minReleaseWait,
			details: pendingDetails},
		"pending, HTTP-date retry": {body: pending, retryAfter: "Wed, 21 Oct 2026 07:28:00 GMT",
			pending: true, after: minReleaseWait, details: pendingDetails},
		"pending, Retry-After too long": {body: pending, retryAfter: "86400", pending: true, after: maxReleaseWait,
			details: pendingDetails},
		"pending, Retry-After zero": {body: pending, retryAfter: "0", pending: true, after: minReleaseWait,
			details: pendingDetails},
	} {
		t.Run(name, func(t *testing.T) {
			c := tlsClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(tc.body))
			}), testPodA)
			_, err := c.Authorize(t.Context(), "credential", "vpc")
			if err == nil {
				t.Fatal("Authorize succeeded")
			}
			if got := errors.Is(err, connectip.ErrReleasePending); got != tc.pending {
				t.Fatalf("Authorize = %v, pending release %v, want %v", err, got, tc.pending)
			}
			if c, ok := errors.AsType[*connectip.CauseError](err); !ok || c.Details != tc.details {
				t.Errorf("Authorize = %v, want cause %q", err, tc.details)
			}
			var after time.Duration
			if retry, ok := errors.AsType[*connectip.RetryAfterError](err); ok {
				after = retry.After
			}
			if after != tc.after {
				t.Fatalf("Authorize = %#v, Retry-After %v, want %v", err, after, tc.after)
			}
		})
	}
}

// pemCertificate is the PEM block type of a certificate.
const pemCertificate = "CERTIFICATE"

// tlsClient serves h over TLS 1.3 and returns a Client that calls it with
// token.
func tlsClient(t *testing.T, h http.Handler, token string) *Client {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	ca := pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Client{URL: ts.URL, TokenFile: tokenFile, CAFile: caFile, Timeout: 5 * time.Second}
}

// TestClientRefusalReason passes the authority's reason for a 401 or 403 on
// to the client while keeping the error the provider maps to the status.
func TestClientRefusalReason(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		body    string
		want    error
		details string
	}{
		"unauthenticated": {http.StatusUnauthorized, `{"error":"Unauthorized","reason":"unauthenticated"}`,
			connectip.ErrUnauthenticated, "authority: unauthenticated"},
		"forbidden": {http.StatusForbidden, `{"error":"Forbidden","reason":"forbidden"}`,
			connectip.ErrForbidden, "authority: forbidden"},
		"forbidden, no reason": {http.StatusForbidden, ``, connectip.ErrForbidden, "authority answered 403"},
	} {
		t.Run(name, func(t *testing.T) {
			c := tlsClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}), testPodA)
			_, err := c.Authorize(t.Context(), "credential", "vpc")
			if !errors.Is(err, tc.want) {
				t.Fatalf("Authorize = %v, want %v", err, tc.want)
			}
			if c, ok := errors.AsType[*connectip.CauseError](err); !ok || c.Details != tc.details {
				t.Errorf("Authorize = %v, want cause %q", err, tc.details)
			}
			if _, ok := errors.AsType[*connectip.RetryAfterError](err); ok {
				t.Errorf("Authorize = %v carries a Retry-After", err)
			}
		})
	}
}
