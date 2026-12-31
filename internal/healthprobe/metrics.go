// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package healthprobe

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"
)

// Probe results a probe counter records.
const (
	resultSuccess     = "success"
	resultFailure     = "failure"
	resultUnavailable = "unavailable"
)

// probesTotal and transitionsTotal carry no backend, service or node label, so
// their cardinality stays fixed however many backends a node probes.
var (
	probesTotal = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_healthprobe_probes_total",
		Help: "Backend health probes finished, by result: success, failure (the backend did not answer), or " +
			"unavailable (the probe could not run on this node).",
	}, []string{"result"})

	transitionsTotal = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_healthprobe_transitions_total",
		Help: "Backend health decisions that changed state, by the state they left and the state they entered.",
	}, []string{"from", "to"})
)

// resultLabel names a probe's result for probesTotal.
func resultLabel(err error) string {
	switch {
	case err == nil:
		return resultSuccess
	case errors.Is(err, ErrUnavailable):
		return resultUnavailable
	default:
		return resultFailure
	}
}
