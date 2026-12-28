// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"errors"
	"testing"
	"time"
)

var errNotSynced = errors.New("forbidden: denied request: paramKind kind X not yet synced to use for admission")

// TestRetryPolicyUnsyncedWaitsForSync checks a write refused while the policy
// has not synced is retried until it succeeds.
func TestRetryPolicyUnsyncedWaitsForSync(t *testing.T) {
	calls := 0
	err := retryPolicyUnsynced(func() error {
		calls++
		if calls < 3 {
			return errNotSynced
		}
		return nil
	}, time.Millisecond, 10)
	if err != nil || calls != 3 {
		t.Errorf("err %v after %d calls, want nil after 3", err, calls)
	}
}

// TestRetryPolicyUnsyncedGivesUp checks the wait is bounded.
func TestRetryPolicyUnsyncedGivesUp(t *testing.T) {
	calls := 0
	err := retryPolicyUnsynced(func() error { calls++; return errNotSynced }, time.Millisecond, 4)
	if !errors.Is(err, errNotSynced) || calls != 4 {
		t.Errorf("err %v after %d calls, want the refusal after 4", err, calls)
	}
}

// TestRetryPolicyUnsyncedFailsAtOnceOnOtherErrors checks any other refusal is
// returned without a retry, so a real denial still fails the test.
func TestRetryPolicyUnsyncedFailsAtOnceOnOtherErrors(t *testing.T) {
	calls := 0
	denied := errors.New("forbidden: denied by policy")
	err := retryPolicyUnsynced(func() error { calls++; return denied }, time.Millisecond, 10)
	if !errors.Is(err, denied) || calls != 1 {
		t.Errorf("err %v after %d calls, want the denial after 1", err, calls)
	}
}
