// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"testing"
)

// With --ready-without-api off, a sidecar that started without the Kubernetes
// API still waits for its routes: one failed probe at boot must not let a
// rebooted proxy report ready before they are applied.
func TestDatapathCheckHoldsWhenTheBypassIsOff(t *testing.T) {
	errPending := errors.New("2 of 2 routes are not applied yet")
	check := newDatapathCheck(func() error { return errPending }, func() bool { return false })
	if err := check(nil); !errors.Is(err, errPending) {
		t.Fatalf("check = %v, want %v", err, errPending)
	}
}

// With the bypass on, the check passes without the Store, and keeps passing
// once the API is back and the Store has not seeded yet.
func TestDatapathCheckBypassesAndStaysPassed(t *testing.T) {
	bypass := true
	check := newDatapathCheck(func() error { return errors.New("not seeded") }, func() bool { return bypass })
	if err := check(nil); err != nil {
		t.Fatalf("check with the bypass on = %v, want nil", err)
	}
	bypass = false
	if err := check(nil); err != nil {
		t.Fatalf("check after the bypass ended = %v, want nil", err)
	}
}

// Without the bypass the check follows the Store, and latches once it passes.
func TestDatapathCheckFollowsTheStoreThenLatches(t *testing.T) {
	var err error = errors.New("pending")
	check := newDatapathCheck(func() error { return err }, func() bool { return false })
	if check(nil) == nil {
		t.Fatal("check = nil while the Store is not ready")
	}
	err = nil
	if got := check(nil); got != nil {
		t.Fatalf("check once the Store is ready = %v, want nil", got)
	}
	err = errors.New("later failure")
	if got := check(nil); got != nil {
		t.Fatalf("check after a later Store failure = %v, want nil", got)
	}
}
