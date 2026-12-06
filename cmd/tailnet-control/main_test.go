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
		"external provider without its namespace": {provider: "p", providerNamespace: "p", providerSA: sa,
			externalProvider: "x"},
		"external namespace without its provider": {provider: "p", providerNamespace: "p", providerSA: sa,
			externalProviderNamespace: "x"},
	} {
		if err := serve(t.Context(), o); err == nil {
			t.Errorf("%s: serve started", name)
		}
	}
}

func TestSlotFlags(t *testing.T) {
	ok := slotOptions{count: 3, addresses: []string{"2001:db8::64", "192.0.2.64"}, basePort: 41641,
		healthPort: 9191, namespace: "galactic-system", ingressPolicy: "in"}
	c, err := ok.config("tailnet")
	if err != nil {
		t.Fatal(err)
	}
	if c.Slots != 3 || len(c.Addresses) != 2 || c.Port(2) != 41643 || c.TrafficPolicy == nil ||
		c.TrafficPolicy.IngressPolicyRef.Name != "in" || c.TrafficPolicy.EgressPolicyRef != nil {
		t.Errorf("config = %+v", c)
	}
	if c, err := (&slotOptions{namespace: "galactic-system"}).config("tailnet"); err != nil || c.Enabled() {
		t.Errorf("zero slots: %+v, %v", c, err)
	}
	for name, mutate := range map[string]func(*slotOptions){
		"bad address":    func(o *slotOptions) { o.addresses = []string{"nope"} },
		"no addresses":   func(o *slotOptions) { o.addresses = nil },
		"port overflow":  func(o *slotOptions) { o.basePort = 65535 },
		"no health port": func(o *slotOptions) { o.healthPort = 0 },
		"negative slots": func(o *slotOptions) { o.count = -1 },
	} {
		o := ok
		mutate(&o)
		if _, err := o.config("tailnet"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
