// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/labels"
	"go.miloapis.com/instrumentation/metrics"
)

// Registration kinds, the registration label of registrationsTotal.
const (
	labelRegistration = "registration"

	registrationDevice   = "device"
	registrationProvider = "provider"
	// registrationResume is a registered node presenting no auth key, as a
	// client does after it restarts.
	registrationResume = "resume"
	registrationLogout = "logout"
)

// Registration outcomes, the outcome label of registrationsTotal. refused
// is a request the client may not make, such as a bad key or an old client;
// failed is an API error, after which the client retries.
const (
	outcomeOK      = "ok"
	outcomeRefused = "refused"
	outcomeFailed  = "failed"
)

// Every label is an enum, never a tailnet, device or pod, so the series
// count does not grow with the tailnets served. Those go to the log lines.
var (
	registrationsTotal = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_tailnet_control_registrations_total",
		Help: "Tailnet control server registrations, by registration (device, provider, resume, logout) and outcome.",
	}, []string{labelRegistration, labels.Outcome})
	mapStreams = metrics.NewGauge(prometheus.GaugeOpts{
		Name: "galactic_tailnet_control_map_streams",
		Help: "Map long-polls the tailnet control server holds open.",
	})
)

// countRegistration records one registration's outcome.
func countRegistration(kind string, err error) {
	outcome := outcomeOK
	switch {
	case errors.Is(err, errRefused):
		outcome = outcomeRefused
	case err != nil:
		outcome = outcomeFailed
	}
	registrationsTotal.WithLabelValues(kind, outcome).Inc()
}
