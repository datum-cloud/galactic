// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
)

// preparations is the number of preparations recorded under outcome.
func preparations(t *testing.T, outcome string) uint64 {
	t.Helper()
	var m dto.Metric
	if err := preparationSeconds.WithLabelValues(outcome).(prometheus.Histogram).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetHistogram().GetSampleCount()
}

// cause returns the details and Retry-After an Admit error carries, with
// zero for no Retry-After.
func cause(t *testing.T, err error) (string, time.Duration) {
	t.Helper()
	c, ok := errors.AsType[*connectip.CauseError](err)
	if !ok {
		t.Fatalf("Admit error %v names no cause", err)
	}
	var after time.Duration
	if r, ok := errors.AsType[*connectip.RetryAfterError](err); ok {
		after = r.After
	}
	return c.Details, after
}

// TestAdmitNamesCause has every refusal name its cause for the client, with
// a Retry-After when it is temporary, and keeps a cause and wait the
// authority named. A preparation that runs out of time is told apart from a
// refusal, and its duration is recorded.
func TestAdmitNamesCause(t *testing.T) {
	refuseAttachment := func(att *galacticv1alpha1.EdgeAttachment) {
		meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
			Type: galacticv1alpha1.EdgeAttachmentAdmitted, Status: metav1.ConditionFalse,
			Reason: "CapabilityNotGranted", Message: "refused"})
	}
	for _, tc := range []struct {
		name, credential string
		setup            func(h *harness)
		details          string
		after            time.Duration
		prep             string
	}{
		{name: "unauthenticated", credential: "unknown-credential", details: "credential not accepted"},
		{name: "authorizer failed", credential: credA1, details: "authority unavailable", after: retrySoon,
			setup: func(h *harness) {
				h.authorize = func(context.Context) error { return errors.New("authority unreachable") }
			}},
		{name: "authority cause kept", credential: credA1, details: "authority: vpc_no_fabric_id",
			after: 4 * time.Second, setup: func(h *harness) {
				h.authorize = func(context.Context) error {
					return connectip.WithCause(errors.New("authority answered 503"),
						"authority: vpc_no_fabric_id", 4*time.Second)
				}
			}},
		{name: "release pending", credential: credA1, details: "previous session still being released",
			after: 7 * time.Second, setup: func(h *harness) {
				h.authorize = func(context.Context) error {
					return &connectip.RetryAfterError{Err: connectip.ErrReleasePending, After: 7 * time.Second}
				}
			}},
		{name: "no instance lease", credential: credA1, details: "provider instance not ready", after: retrySoon,
			setup: func(h *harness) { h.a.setLease(nil) }},
		{name: "attachment refused", credential: credA1, details: "edge attachment refused", prep: prepFailed,
			setup: func(h *harness) { h.setCore(refuseAttachment, h.accepted) }},
		{name: "attachment not programmed in time", credential: credA1, details: "edge path still being prepared",
			after: retrySoon, prep: prepTimedOut, setup: func(h *harness) { h.setCore(nil, h.accepted) }},
		{name: "route not accepted in time", credential: credA1, details: "edge path still being prepared",
			after: retrySoon, prep: prepTimedOut, setup: func(h *harness) { h.setCore(h.programmed, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			h.a.cfg.Prepare = 200 * time.Millisecond
			if tc.setup != nil {
				tc.setup(h)
			}
			var before uint64
			if tc.prep != "" {
				before = preparations(t, tc.prep)
			}
			l, err := h.a.Admit(context.Background(), tc.credential, testVPCName)
			if l != nil {
				_ = l.Close()
				t.Fatal("request was admitted")
			}
			details, after := cause(t, err)
			if details != tc.details || after != tc.after {
				t.Errorf("cause = %q, Retry-After %v; want %q, %v (err %v)", details, after, tc.details, tc.after, err)
			}
			if tc.prep != "" {
				if got := preparations(t, tc.prep) - before; got != 1 {
					t.Errorf("%s preparations rose by %d, want 1", tc.prep, got)
				}
			}
		})
	}
}

// TestAdmitRecordsReadyPreparation records an admitted request's
// preparation as ready.
func TestAdmitRecordsReadyPreparation(t *testing.T) {
	h := newHarness(t)
	h.start()
	before := preparations(t, prepReady)
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
	if got := preparations(t, prepReady) - before; got != 1 {
		t.Fatalf("ready preparations rose by %d, want 1", got)
	}
}

// TestWithCauseBusyAndShutdown covers the refusals the harness cannot reach
// one at a time: a connector already being admitted waits retryBusy, and a
// preparation Shutdown stopped is reported as the shutdown, not a refusal.
func TestWithCauseBusyAndShutdown(t *testing.T) {
	a := &Adapter{}
	a.stop, a.cancelStop = context.WithCancel(context.Background())
	unavailable := fmt.Errorf("%w: test", ErrUnavailable)
	details, after := cause(t, a.withCause(admitBusy, unavailable))
	if details != "another session of this connector is being prepared" || after != retryBusy {
		t.Errorf("busy cause = %q, %v", details, after)
	}
	// A sub-call's own deadline is not the preparation running out.
	details, _ = cause(t, a.withCause(admitAttachmentFailed, fmt.Errorf("%w: %w", unavailable, context.DeadlineExceeded)))
	if details != "edge attachment refused" {
		t.Errorf("sub-call deadline cause = %q", details)
	}
	a.cancelStop()
	details, after = cause(t, a.withCause(admitAttachmentFailed, fmt.Errorf("%w: %w", unavailable, context.Canceled)))
	if details != "provider shutting down" || after != retrySoon {
		t.Errorf("shutdown cause = %q, %v", details, after)
	}
	if !errors.Is(a.withCause(admitBusy, unavailable), ErrUnavailable) {
		t.Error("the cause hides ErrUnavailable")
	}
}

// TestPreparationFailed tells a client that went away, including one whose
// own deadline passed, from a preparation that ran out of time, and leaves
// any other error alone, so the cause and the metric agree.
func TestPreparationFailed(t *testing.T) {
	live := context.Background()
	gone, cancel := context.WithCancel(live)
	cancel()
	late, cancelLate := context.WithDeadline(live, time.Now().Add(-time.Second))
	defer cancelLate()
	failed := errors.New("failed")
	for _, tc := range []struct {
		name         string
		caller, prep context.Context
		want         error
		prepOutcome  string
	}{
		{"client cancelled", gone, gone, errClientGone, prepCancelled},
		{"client deadline", late, late, errClientGone, prepCancelled},
		{"preparation timed out", live, late, errPreparationTimedOut, prepTimedOut},
		{"other", live, live, nil, prepFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := preparationFailed(tc.caller, tc.prep, failed)
			if !errors.Is(err, failed) {
				t.Fatalf("preparationFailed = %v, lost the error", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("preparationFailed = %v, want %v", err, tc.want)
			}
			if tc.want == nil && err.Error() != failed.Error() {
				t.Fatalf("preparationFailed = %v, want it unchanged", err)
			}
			before := preparations(t, tc.prepOutcome)
			observePreparation(time.Now(), err)
			if got := preparations(t, tc.prepOutcome) - before; got != 1 {
				t.Errorf("%s preparations rose by %d, want 1", tc.prepOutcome, got)
			}
		})
	}
}
