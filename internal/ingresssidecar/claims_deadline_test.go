// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"testing"
	"time"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
)

// deadlineClock is a clock a test moves by hand, so that a deadline is crossed
// without waiting for it.
type deadlineClock struct{ now time.Time }

func (d *deadlineClock) read() time.Time { return d.now }

// pass advances the clock by after, runs one pass over the claims and checks
// whether the manager is ready. A refused claim makes Sync return an error, so
// wantSyncErr says whether this pass has one.
func (d *deadlineClock) pass(t *testing.T, c *Claims, after time.Duration, wantSyncErr, wantReady bool) {
	t.Helper()
	d.now = d.now.Add(after)
	if err := c.Sync(t.Context()); (err != nil) != wantSyncErr {
		t.Fatalf("Sync after %s = %v, want an error %t", after, err, wantSyncErr)
	}
	if err := c.Ready(); (err == nil) != wantReady {
		t.Fatalf("Ready after %s = %v, want ready %t", after, err, wantReady)
	}
}

// TestClaimsSettleDeadline: a claim that is neither configured nor refused holds
// a new pod back for 30 seconds, counted from the first pass that could decide
// readiness, and not a second longer.
func TestClaimsSettleDeadline(t *testing.T) {
	_, _, l, c := claimFixture()
	l.missing[testVPCA] = true
	clock := &deadlineClock{now: time.Unix(1_700_000_000, 0)}
	c.now = clock.read

	clock.pass(t, c, 0, false, false)
	clock.pass(t, c, 29*time.Second, false, false)
	clock.pass(t, c, time.Second, false, true)
}

// TestClaimsSettleTimeoutOverride: SetSettleTimeout moves the same deadline.
func TestClaimsSettleTimeoutOverride(t *testing.T) {
	_, _, l, c := claimFixture()
	l.missing[testVPCA] = true
	c.SetSettleTimeout(2 * time.Second)
	clock := &deadlineClock{now: time.Unix(1_700_000_000, 0)}
	c.now = clock.read

	clock.pass(t, c, 0, false, false)
	clock.pass(t, c, time.Second, false, false)
	clock.pass(t, c, time.Second, false, true)
}

// TestClaimsResyncHoldOutlastsSettleDeadline: a Worker that refuses the only
// claim with Resyncing holds a new pod past the 30 seconds that bound an unsettled
// claim, and lets it through after 5 minutes.
func TestClaimsResyncHoldOutlastsSettleDeadline(t *testing.T) {
	w, in, _, c := claimFixture()
	in.atts = in.atts[:1]
	w.refuseRequest, w.requestReason = testVPCA, workerv1alpha1.ReasonResyncing
	clock := &deadlineClock{now: time.Unix(1_700_000_000, 0)}
	c.now = clock.read

	clock.pass(t, c, 0, true, false)
	clock.pass(t, c, 35*time.Second, true, false)
	clock.pass(t, c, 4*time.Minute+24*time.Second, true, false)
	clock.pass(t, c, time.Second, true, true)
}

// TestClaimsResyncLimitOverride: SetResyncLimit moves the resync deadline.
func TestClaimsResyncLimitOverride(t *testing.T) {
	w, in, _, c := claimFixture()
	in.atts = in.atts[:1]
	w.refuseRequest, w.requestReason = testVPCA, workerv1alpha1.ReasonResyncing
	c.SetResyncLimit(6 * time.Second)
	clock := &deadlineClock{now: time.Unix(1_700_000_000, 0)}
	c.now = clock.read

	clock.pass(t, c, 0, true, false)
	clock.pass(t, c, 5*time.Second, true, false)
	clock.pass(t, c, time.Second, true, true)
}

// TestClaimsDefaultDeadlines pins the deadlines a new manager runs with. A claim
// call, with its retries, is cut off after 5 seconds, an unsettled claim holds a
// new pod for 30 seconds, and a resyncing Worker holds it for 5 minutes.
func TestClaimsDefaultDeadlines(t *testing.T) {
	_, _, _, c := claimFixture()
	for _, tt := range []struct {
		name      string
		got, want time.Duration
	}{
		{"claim call", c.callLimit, 5 * time.Second},
		{"unsettled claim", c.settleLimit, 30 * time.Second},
		{"resyncing Worker", c.resyncLimit, 5 * time.Minute},
	} {
		if tt.got != tt.want {
			t.Errorf("%s deadline = %s, want %s", tt.name, tt.got, tt.want)
		}
	}
}
