// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The API server refuses a write that a new policy binding guards until it
// has synced the policy's parameter kind, and says so in a 403. The fixtures
// apply policies and write at once, so every client they build waits that
// refusal out. The wait is a transport concern, not a call-site one, so no
// write, check or dry run sees the refusal, and a policy that never syncs
// fails by timeout instead of passing as a denial.
const (
	policyNotSynced    = "not yet synced to use for admission"
	policySyncInterval = 200 * time.Millisecond
	// The server itself waits up to a second for a sync on each attempt, so
	// the bound is longer in real time than the count suggests.
	policySyncAttempts = 30
)

// retryUnsyncedPolicy wraps next so a request refused with the policy-not-yet-
// synced 403 is sent again, at most policySyncAttempts times. Any other
// response is returned as it is.
func retryUnsyncedPolicy(next http.RoundTripper) http.RoundTripper {
	return unsyncedRetrier{next: next, wait: policySyncInterval, attempts: policySyncAttempts}
}

type unsyncedRetrier struct {
	next     http.RoundTripper
	wait     time.Duration
	attempts int
}

func (r unsyncedRetrier) RoundTrip(req *http.Request) (*http.Response, error) {
	for i := 1; ; i++ {
		attempt := req
		if i > 1 && req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			attempt = req.Clone(req.Context())
			attempt.Body = body
		}
		resp, err := r.next.RoundTrip(attempt)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			return resp, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		replayable := req.Body == nil || req.GetBody != nil
		if !strings.Contains(string(body), policyNotSynced) || !replayable {
			return resp, nil
		}
		if i >= r.attempts {
			// Not a Forbidden: a check that expects a refusal must not take
			// a policy that never synced for one.
			return nil, fmt.Errorf("policy still not synced after %d attempts: %s", i, body)
		}
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(r.wait):
		}
	}
}
