// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.miloapis.com/instrumentation/instrumenttest"
	"go.miloapis.com/instrumentation/metrics"

	// The control server's metrics register when its package loads.
	_ "go.datum.net/galactic/internal/edge/tailnet/control"
)

// TestMetricsScrape scrapes the instrumentation library's registry, which
// --metrics-listen serves at /metrics, and lints it.
func TestMetricsScrape(t *testing.T) {
	instrumenttest.AssertScrapes(t, metrics.Handler())
	instrumenttest.Lint(t)
}

// TestMetricsServer checks the metrics server's routes: metrics at GET
// /metrics and nothing else, so the control protocol is never on that port.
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
	if rec := get("/key?v=142"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /key on the metrics port = %d, want 404", rec.Code)
	}
}

// TestControlKey checks that a key generate-key prints is what
// --control-key-file reads, and that anything else is refused.
func TestControlKey(t *testing.T) {
	cmd := newGenerateKeyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "control.key")
	if err := os.WriteFile(good, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := readControlKey(good)
	if err != nil {
		t.Fatalf("read generated key: %v", err)
	}
	text, _ := k.MarshalText()
	if string(text) != strings.TrimSpace(out.String()) {
		t.Fatal("read key differs from the generated one")
	}

	bad := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(bad, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readControlKey(bad); err == nil {
		t.Fatal("a file without a key was accepted")
	}
	if _, err := readControlKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing key file was accepted")
	}
}

// TestServeFlags checks that serve refuses to start without the provider
// settings it needs.
func TestServeFlags(t *testing.T) {
	const sa = "p/sa"
	for name, o := range map[string]*serveOptions{
		"no provider":         {providerNamespace: "p", providerSA: sa},
		"no provider ns":      {provider: "p", providerSA: sa},
		"bad service account": {provider: "p", providerNamespace: "p", providerSA: "sa"},
		"no lease namespace":  {provider: "p", providerNamespace: "p", providerSA: sa, leaderElect: true},
		"half a TLS key pair": {provider: "p", providerNamespace: "p", providerSA: sa, certFile: "c"},
		"missing control key": {provider: "p", providerNamespace: "p", providerSA: sa, controlKeyFile: "/nonexistent"},
	} {
		if err := serve(t.Context(), o); err == nil {
			t.Errorf("%s: serve started", name)
		}
	}
}
