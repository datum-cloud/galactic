// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.miloapis.com/instrumentation/instrumenttest"
	"go.miloapis.com/instrumentation/metrics"

	// The authority's counters register when its package loads.
	_ "go.datum.net/galactic/internal/edge/masque/authority"
)

// TestMetricsScrape scrapes the instrumentation library's registry, which
// --metrics-listen serves at /metrics, and lints it.
func TestMetricsScrape(t *testing.T) {
	instrumenttest.AssertScrapes(t, metrics.Handler())
	instrumenttest.Lint(t)
}

// TestMetricsServer checks the metrics server's routes: the authority's
// metrics at GET /metrics and nothing else.
func TestMetricsServer(t *testing.T) {
	h := newMetricsServer("").Handler
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return rec
	}
	if rec := get("/metrics"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "# TYPE ") {
		t.Fatalf("GET /metrics = %d, want 200 with a scrape", rec.Code)
	}
	if rec := get("/v1/authorize"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /v1/authorize on the metrics port = %d, want 404", rec.Code)
	}
}
