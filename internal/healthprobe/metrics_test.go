// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package healthprobe

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestObserveCountsProbesAndTransitions: every result increments
// probesTotal under its own label, and only a change of state increments
// transitionsTotal.
func TestObserveCountsProbesAndTransitions(t *testing.T) {
	p := NewProber(context.Background(), nil, func(string) {})
	loop := &probeLoop{
		tracker: NewTracker(Config{UnhealthyThreshold: 2, HealthyThreshold: 1}, nil, time.Time{}),
		owners:  map[string]bool{},
	}
	probes := func(result string) float64 { return testutil.ToFloat64(probesTotal.WithLabelValues(result)) }
	transitions := func(from, to State) float64 {
		return testutil.ToFloat64(transitionsTotal.WithLabelValues(string(from), string(to)))
	}
	success, failure, unavailable := probes(resultSuccess), probes(resultFailure), probes(resultUnavailable)
	toHealthy, toUnhealthy := transitions(StateUnknown, StateHealthy), transitions(StateHealthy, StateUnhealthy)

	for _, err := range []error{nil, nil, errRefused, errRefused, errNoIface} {
		p.observe(loop, err)
	}

	for _, tc := range []struct {
		name      string
		got, want float64
	}{
		{"success probes", probes(resultSuccess) - success, 2},
		{"failure probes", probes(resultFailure) - failure, 2},
		{"unavailable probes", probes(resultUnavailable) - unavailable, 1},
		{"Unknown to Healthy", transitions(StateUnknown, StateHealthy) - toHealthy, 1},
		{"Healthy to Unhealthy", transitions(StateHealthy, StateUnhealthy) - toUnhealthy, 1},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: counted %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}
