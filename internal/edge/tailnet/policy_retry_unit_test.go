// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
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
	req, err := http.NewRequest(http.MethodPost, "http://api.invalid/x", strings.NewReader("payload"))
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
		if s != "payload" {
			t.Errorf("attempt %d sent body %q, want it replayed", i+1, s)
		}
	}
}

// TestUnsyncedRetrierGivesUp checks the wait is bounded and the last refusal
// is returned whole.
func TestUnsyncedRetrierGivesUp(t *testing.T) {
	f := &fakeRoundTripper{statuses: []int{403}, bodies: []string{unsyncedBody}}
	resp := send(t, unsyncedRetrier{next: f, wait: time.Millisecond, attempts: 4})
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || f.calls != 4 || string(body) != unsyncedBody {
		t.Errorf("status %d after %d calls with body %q, want the refusal after 4", resp.StatusCode, f.calls, body)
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
