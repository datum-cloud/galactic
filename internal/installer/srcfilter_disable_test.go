// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	"go.datum.net/galactic/internal/plumbing/ebpf/srcfiltermap"
	"go.datum.net/galactic/internal/srcfilter"
)

// failingStateTarget fails SetState while failures is not zero, counting
// each attempt. A negative failures fails every attempt.
type failingStateTarget struct {
	srcfilter.Target

	mu       sync.Mutex
	failures int
	attempts int
}

func (t *failingStateTarget) SetState(s srcfilter.State) error {
	t.mu.Lock()
	t.attempts++
	fail := t.failures != 0
	if t.failures > 0 {
		t.failures--
	}
	t.mu.Unlock()
	if fail {
		return errors.New("map update failed")
	}
	return t.Target.SetState(s)
}

func (t *failingStateTarget) attemptCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.attempts
}

// recordingReporter records every SetDisableFailing call.
type recordingReporter struct {
	mu    sync.Mutex
	calls []bool
}

func (r *recordingReporter) SetDisableFailing(failing bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, failing)
}

func (r *recordingReporter) snapshot() []bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// enforcedTarget returns a target holding the populated enforce mode a
// previous run would leave pinned, failing SetState failures times.
func enforcedTarget(t *testing.T, failures int) *failingStateTarget {
	t.Helper()
	filter, _ := srcfiltermap.NewFake()
	base := srcfilter.USIDTarget{Filter: filter}
	if err := base.SetState(srcfilter.State{Mode: srcfilter.ModeEnforce, Populated: true, Generation: 7}); err != nil {
		t.Fatal(err)
	}
	return &failingStateTarget{Target: base, failures: failures}
}

func fastDisableRetry(t *testing.T) {
	t.Helper()
	initial, maxDelay := srcFilterDisableRetryInitial, srcFilterDisableRetryMax
	srcFilterDisableRetryInitial, srcFilterDisableRetryMax = time.Millisecond, 4*time.Millisecond
	t.Cleanup(func() { srcFilterDisableRetryInitial, srcFilterDisableRetryMax = initial, maxDelay })
}

func waitForSrcFilter(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDisableSourceFilterRetriesFailedOff(t *testing.T) {
	fastDisableRetry(t)
	target := enforcedTarget(t, 3)
	h := health.NewServer()
	rep := &recordingReporter{}

	disableSourceFilter(t.Context(), target, h, rep, true)

	if got := rep.snapshot(); len(got) == 0 || !got[0] {
		t.Fatalf("reporter calls = %v; want the failure reported first", got)
	}
	waitForSrcFilter(t, "the failure to clear", func() bool {
		got := rep.snapshot()
		return len(got) == 2 && !got[1]
	})
	if n := target.attemptCount(); n != 4 {
		t.Errorf("SetState attempts = %d, want 4 (3 failures, then success)", n)
	}
	st, err := target.State()
	if err != nil || st.Mode != srcfilter.ModeOff || st.Populated {
		t.Errorf("state after retry = %+v, %v; want mode off, not populated", st, err)
	}
	if got := srcFilterStatus(t, h); got != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Errorf("health after a retried off succeeded = %v, want SERVING", got)
	}
}

func TestDisableSourceFilterReportsNotServingWhileFailing(t *testing.T) {
	fastDisableRetry(t)
	target := enforcedTarget(t, -1)
	h := health.NewServer()
	rep := &recordingReporter{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	disableSourceFilter(ctx, target, h, rep, true)

	waitForSrcFilter(t, "several retries", func() bool { return target.attemptCount() >= 3 })
	if got := srcFilterStatus(t, h); got != grpc_health_v1.HealthCheckResponse_NOT_SERVING {
		t.Errorf("health while off keeps failing = %v, want NOT_SERVING", got)
	}
	if got := rep.snapshot(); !slices.Equal(got, []bool{true}) {
		t.Errorf("reporter calls = %v, want [true]", got)
	}
	if st, _ := target.State(); st.Mode != srcfilter.ModeEnforce {
		t.Errorf("mode = %v; the fake should still hold enforce", st.Mode)
	}

	cancel()
	time.Sleep(20 * time.Millisecond)
	n := target.attemptCount()
	time.Sleep(20 * time.Millisecond)
	if after := target.attemptCount(); after != n {
		t.Errorf("SetState attempts grew from %d to %d after cancel", n, after)
	}
}

func TestDisableSourceFilterInvalidConfigStaysNotServing(t *testing.T) {
	fastDisableRetry(t)
	target := enforcedTarget(t, 1)
	h := health.NewServer()
	h.SetServingStatus(srcFilterHealthServiceName, grpc_health_v1.HealthCheckResponse_NOT_SERVING)
	rep := &recordingReporter{}

	disableSourceFilter(t.Context(), target, h, rep, false)

	waitForSrcFilter(t, "the failure to clear", func() bool {
		got := rep.snapshot()
		return len(got) == 2 && !got[1]
	})
	if got := srcFilterStatus(t, h); got != grpc_health_v1.HealthCheckResponse_NOT_SERVING {
		t.Errorf("health after an invalid configuration's off succeeded = %v, want NOT_SERVING", got)
	}
}

func TestDisableSourceFilterSucceedsFirstTime(t *testing.T) {
	target := enforcedTarget(t, 0)
	h := health.NewServer()
	rep := &recordingReporter{}

	disableSourceFilter(t.Context(), target, h, rep, true)

	if got := rep.snapshot(); !slices.Equal(got, []bool{false}) {
		t.Errorf("reporter calls = %v, want [false]", got)
	}
	if _, err := h.Check(context.Background(),
		&grpc_health_v1.HealthCheckRequest{Service: srcFilterHealthServiceName}); err == nil {
		t.Error("health service registered by an off that succeeded")
	}
}
