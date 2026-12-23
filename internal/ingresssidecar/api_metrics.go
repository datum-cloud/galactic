// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"
)

// APIMetrics report the sidecar's connection to the Kubernetes API.
type APIMetrics struct {
	connected   prometheus.Gauge
	lastSuccess prometheus.Gauge
	synced      prometheus.Gauge
}

// NewAPIMetrics creates the API connection metrics on the instrumentation
// library's registry.
func NewAPIMetrics() *APIMetrics {
	gauge := func(name, help string) prometheus.Gauge {
		v := metrics.NewGaugeVec(prometheus.GaugeOpts{Namespace: metricsNamespace, Name: name, Help: help}, nil)
		v.Reset()
		return v.WithLabelValues()
	}
	return &APIMetrics{
		connected: gauge("api_connected",
			"1 while the sidecar can read what it watches from the Kubernetes API, else 0. While 0, the "+
				"installed VRFs and routes stay as they are and backend changes are not seen."),
		lastSuccess: gauge("api_last_success_timestamp_seconds",
			"Unix time of the last successful read of the Kubernetes API; 0 before the first."),
		synced: gauge("api_synced",
			"1 once the sidecar has loaded the Kubernetes API's state since it started, else 0. While 0, it "+
				"programs no new VRF or route."),
	}
}

func (m *APIMetrics) probed(err error, now time.Time) {
	if m == nil {
		return
	}
	if err != nil {
		m.connected.Set(0)
		return
	}
	m.connected.Set(1)
	m.lastSuccess.Set(float64(now.Unix()))
}

func (m *APIMetrics) setSynced() {
	if m != nil {
		m.synced.Set(1)
	}
}
