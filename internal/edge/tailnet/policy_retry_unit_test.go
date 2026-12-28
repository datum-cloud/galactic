// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	retryURL     = "http://api.invalid/x"
	retryPayload = "payload"
)

type fakeRoundTripper struct {
	statuses []int
	bodies   []string
	calls    int
	sent     []string
}

func (f *fakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		f.sent = append(f.sent, string(b))
	}
	i := min(f.calls, len(f.statuses)-1)
	f.calls++
	return &http.Response{
		StatusCode: f.statuses[i], Body: io.NopCloser(strings.NewReader(f.bodies[i])), Request: req,
	}, nil
}

func send(t *testing.T, rt http.RoundTripper) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, retryURL, strings.NewReader(retryPayload))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

const unsyncedBody = `{"kind":"Status","code":403,"message":"denied request: paramKind kind X ` + policyNotSynced + `"}`

// TestUnsyncedRetrierWaitsForSync checks a request refused while the policy
// has not synced is sent again, body included, until the server accepts it.
func TestUnsyncedRetrierWaitsForSync(t *testing.T) {
	f := &fakeRoundTripper{statuses: []int{403, 403, 201}, bodies: []string{unsyncedBody, unsyncedBody, "{}"}}
	resp := send(t, unsyncedRetrier{next: f, wait: time.Millisecond, attempts: 10})
	if resp.StatusCode != 201 || f.calls != 3 {
		t.Errorf("status %d after %d calls, want 201 after 3", resp.StatusCode, f.calls)
	}
	for i, s := range f.sent {
		if s != retryPayload {
			t.Errorf("attempt %d sent body %q, want it replayed", i+1, s)
		}
	}
}

// TestUnsyncedRetrierGivesUp checks the wait is bounded and that running out
// is an error, not a Forbidden response, so a check that expects a refusal
// cannot take a policy that never synced for one.
func TestUnsyncedRetrierGivesUp(t *testing.T) {
	f := &fakeRoundTripper{statuses: []int{403}, bodies: []string{unsyncedBody}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, retryURL, strings.NewReader(retryPayload))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := unsyncedRetrier{next: f, wait: time.Millisecond, attempts: 4}.RoundTrip(req)
	if resp != nil || err == nil || !strings.Contains(err.Error(), policyNotSynced) || f.calls != 4 {
		t.Errorf("response %v, error %v after %d calls, want an error naming the sync after 4", resp, err, f.calls)
	}
}

// TestUnsyncedRetrierStopsWhenCancelled checks a cancelled request is not
// held for the wait.
func TestUnsyncedRetrierStopsWhenCancelled(t *testing.T) {
	f := &fakeRoundTripper{statuses: []int{403}, bodies: []string{unsyncedBody}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, retryURL, strings.NewReader(retryPayload))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r := unsyncedRetrier{next: f, wait: time.Hour, attempts: 10}
	_, err = r.RoundTrip(req)
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Minute {
		t.Errorf("error %v after %v, want context.Canceled at once", err, time.Since(start))
	}
}

// TestUnsyncedRetrierPassesOtherResponses checks a real denial, and any other
// status, is returned at once.
func TestUnsyncedRetrierPassesOtherResponses(t *testing.T) {
	denied := `{"kind":"Status","code":403,"message":"denied by policy"}`
	for name, f := range map[string]*fakeRoundTripper{
		"denial": {statuses: []int{403}, bodies: []string{denied}},
		"ok":     {statuses: []int{200}, bodies: []string{"{}"}},
		"error":  {statuses: []int{500}, bodies: []string{unsyncedBody}},
	} {
		resp := send(t, unsyncedRetrier{next: f, wait: time.Millisecond, attempts: 10})
		if f.calls != 1 {
			t.Errorf("%s: %d calls, want 1", name, f.calls)
		}
		if body, _ := io.ReadAll(resp.Body); len(body) == 0 {
			t.Errorf("%s: response body lost", name)
		}
	}
}
