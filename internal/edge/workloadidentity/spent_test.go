// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestSpentTokenIDsAcceptEachIDOnce(t *testing.T) {
	spent := NewSpentTokenIDs(0)
	now, deadline := at(testNow), at(testNow+290)
	if err := spent.Spend(testIssuer, "a", deadline, now); err != nil {
		t.Fatalf("first Spend: %v", err)
	}
	if err := spent.Spend(testIssuer, "a", deadline, now); !errors.Is(err, errReused) {
		t.Fatalf("second Spend = %v, want %v", err, errReused)
	}
	if err := spent.Spend("https://other.example", "a", deadline, now); err != nil {
		t.Fatalf("Spend of the same ID from another issuer: %v", err)
	}
	spent.Release(testIssuer, "a")
	if err := spent.Spend(testIssuer, "a", deadline, now); err != nil {
		t.Fatalf("Spend after Release: %v", err)
	}
}

func TestSpentTokenIDsKeepEachIDThroughTheLeeway(t *testing.T) {
	spent := NewSpentTokenIDs(1)
	deadline := at(testNow)
	if err := spent.Spend(testIssuer, "a", deadline, deadline); err != nil {
		t.Fatalf("Spend: %v", err)
	}
	if err := spent.Spend(testIssuer, "b", deadline, deadline.Add(Leeway)); !errors.Is(err, errTooManySpentIDs) {
		t.Fatalf("Spend at the end of the leeway = %v, want %v", err, errTooManySpentIDs)
	}
	if err := spent.Spend(testIssuer, "b", deadline, deadline.Add(Leeway+time.Second)); err != nil {
		t.Fatalf("Spend after the leeway: %v", err)
	}
}

func TestSpentTokenIDsRefuseWhenFull(t *testing.T) {
	spent := NewSpentTokenIDs(2)
	now := at(testNow)
	for _, id := range []string{"a", "b"} {
		if err := spent.Spend(testIssuer, id, now.Add(time.Minute), now); err != nil {
			t.Fatalf("Spend %s: %v", id, err)
		}
	}
	if err := spent.Spend(testIssuer, "c", now.Add(time.Minute), now); !errors.Is(err, errTooManySpentIDs) {
		t.Fatalf("Spend when full = %v, want %v", err, errTooManySpentIDs)
	}
	spent.Release(testIssuer, "a")
	if err := spent.Spend(testIssuer, "c", now.Add(time.Minute), now); err != nil {
		t.Fatalf("Spend after a Release: %v", err)
	}
}

func TestSpentTokenIDsFreeALapsedID(t *testing.T) {
	spent := NewSpentTokenIDs(0)
	deadline := at(testNow)
	if err := spent.Spend(testIssuer, "a", deadline, deadline); err != nil {
		t.Fatalf("Spend: %v", err)
	}
	if err := spent.Spend(testIssuer, "a", deadline, deadline.Add(Leeway)); !errors.Is(err, errReused) {
		t.Fatalf("Spend at the end of the leeway = %v, want %v", err, errReused)
	}
	later := deadline.Add(Leeway + time.Second)
	if err := spent.Spend(testIssuer, "a", later.Add(time.Minute), later); err != nil {
		t.Fatalf("Spend of a lapsed ID: %v", err)
	}
}

// TestAReusedTokenIDIsUnavailable checks that a token ID held by a live
// session is refused as unavailable, not as a bad credential: the token is
// valid, and is accepted again once the session ends.
func TestAReusedTokenIDIsUnavailable(t *testing.T) {
	spent := NewSpentTokenIDs(0)
	now, deadline := at(testNow), at(testNow+290)
	if err := spent.Spend(testIssuer, "a", deadline, now); err != nil {
		t.Fatalf("first Spend: %v", err)
	}
	var refusal RefusalError
	err := spent.Spend(testIssuer, "a", deadline, now)
	if !errors.As(err, &refusal) || refusal.Status != http.StatusServiceUnavailable || refusal.Reason != "reused" {
		t.Fatalf("second Spend = %v, want 503 reused", err)
	}
}
