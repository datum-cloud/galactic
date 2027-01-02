// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"go.miloapis.com/instrumentation/instrumenttest"
	"go.miloapis.com/instrumentation/metrics"

	// The authority's counters register when its package loads.
	"go.datum.net/galactic/internal/edge/masque/authority"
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

// TestNetworkPoolOption checks where the network pool comes from: the
// environment, unless the flag is given, which an empty value turns off.
func TestNetworkPoolOption(t *testing.T) {
	const pool, other = "3fff::/20", "2001:db8::/32"
	for name, tc := range map[string]struct {
		env  string
		args []string
		want string
	}{
		"neither":                 {},
		"the environment":         {env: pool, want: pool},
		"the flag":                {args: []string{"--network-pool=" + pool}, want: pool},
		"the flag before the env": {env: other, args: []string{"--network-pool=" + pool}, want: pool},
		"the env turned off":      {env: pool, args: []string{"--network-pool="}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("MASQUE_AUTHORITY_NETWORK_POOL", tc.env)
			namespace := testNamespace
			cmd := newServeCommand(&namespace)
			if err := cmd.ParseFlags(tc.args); err != nil {
				t.Fatal(err)
			}
			if got, err := cmd.Flags().GetString("network-pool"); err != nil || got != tc.want {
				t.Fatalf("network pool %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

// TestServeRefusesBadNetworkPool checks that a pool no network can come from
// stops the authority at its start, naming both places it can be set.
func TestServeRefusesBadNetworkPool(t *testing.T) {
	const bad = "3fff::/64"
	for name, tc := range map[string]struct {
		env  string
		args []string
	}{
		"the environment": {env: bad},
		"the flag":        {args: []string{"--network-pool=" + bad}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("MASQUE_AUTHORITY_NETWORK_POOL", tc.env)
			namespace := testNamespace
			cmd := newServeCommand(&namespace)
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetArgs(append([]string{"--provider=p", "--cell=" + testCell,
				"--provider-service-account=" + testNamespace + "/p"}, tc.args...))
			err := cmd.ExecuteContext(t.Context())
			if err == nil || !strings.Contains(err.Error(), "--network-pool or MASQUE_AUTHORITY_NETWORK_POOL") {
				t.Fatalf("serve = %v, want an error naming the option", err)
			}
		})
	}
}

const (
	testCell      = "cell-1"
	testNamespace = "masque-system"
	testVPC       = "tenant/vpc"
)

// TestPrintLedger checks ledger show's table: a summary line, then one row
// per entry naming its record and keys, a disabled key marked.
func TestPrintLedger(t *testing.T) {
	created := time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC)
	r := &authority.LedgerReport{
		Name: "masque-ledger-u-" + testCell, Cell: testCell, Limit: authority.MaxEntries,
		VPC:        authority.VPCRef{Namespace: "tenant", Name: "vpc", UID: "u"},
		Connectors: netip.MustParsePrefix("fd20::/80"), Pools: netip.MustParsePrefix("fd20:0:0:0:1::/80"),
		Entries: []authority.EntryReport{
			{Connector: "a", Prefix: netip.MustParsePrefix("fd20::1:0:0/96"),
				Pool: netip.MustParsePrefix("fd20::1:0:100/120"), Created: created, Record: true,
				Keys: []authority.KeyReport{{Name: "k1", Enabled: true}, {Name: "k2"}}},
			{Connector: "b", Prefix: netip.MustParsePrefix("fd20::2:0:0/96"),
				Pool: netip.MustParsePrefix("fd20::1:0:200/120"), Created: created, Retired: true},
		},
	}
	var out bytes.Buffer
	if err := printLedger(&out, r); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("printed %d lines, want 4:\n%s", len(lines), out.String())
	}
	want := "masque-ledger-u-cell-1: VPC tenant/vpc (u) in cell cell-1, 2 of 1024 entries, 1 retired"
	if lines[0] != want {
		t.Errorf("summary %q, want %q", lines[0], want)
	}
	for i, want := range [][]string{
		{"CONNECTOR", "PREFIX", "POOL", "CREATED", "RETIRED", "RECORD", "KEYS"},
		{"a", "fd20::1:0:0/96", "fd20::1:0:100/120", "2026-12-13T01:02:03Z", "false", "true", "k1,k2", "(disabled)"},
		{"b", "fd20::2:0:0/96", "fd20::1:0:200/120", "2026-12-13T01:02:03Z", "true", "false", "-"},
	} {
		if got := strings.Fields(lines[i+1]); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("row %d = %q, want %q", i, got, want)
		}
	}
}

// TestLedgerShowFlags checks that ledger show refuses bad flags before it
// reaches the API server.
func TestLedgerShowFlags(t *testing.T) {
	valid := []string{"--vpc", testVPC, "--cell", testCell}
	for name, tc := range map[string]struct {
		namespace string
		args      []string
	}{
		"no namespace": {"", valid},
		"no VPC":       {testNamespace, valid[2:]},
		"no cell":      {testNamespace, valid[:2]},
		"bad output":   {testNamespace, append(slices.Clone(valid), "-o", "yaml")},
	} {
		cmd := newLedgerShowCommand(&tc.namespace)
		cmd.SetArgs(tc.args)
		cmd.SetOut(new(bytes.Buffer))
		cmd.SetErr(new(bytes.Buffer))
		if err := cmd.Execute(); err == nil {
			t.Errorf("%s: ledger show succeeded, want an error", name)
		}
	}
}
