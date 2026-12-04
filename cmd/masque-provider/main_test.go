// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"strings"
	"testing"

	"go.miloapis.com/instrumentation/instrumenttest"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/edge/masque/service"
)

// TestMetricsScrape scrapes what --health-listen serves at /metrics, the
// instrumentation library's registry, and lints it.
func TestMetricsScrape(t *testing.T) {
	_ = service.HealthHandler(func() bool { return true })
	instrumenttest.AssertScrapes(t, metrics.Handler())
	instrumenttest.Lint(t)
}

const testProviderName = "masque"

func TestFlagsRequireGrantAuthority(t *testing.T) {
	// No spare capacity, so each case's append copies base.
	base := []string{"--provider", testProviderName, "--authority", "masque.example.test"}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"NoAuthorityURL", base, "--grant-authority-url"},
		{"PlainHTTP", append(base, "--grant-authority-url", "http://authority.example.test"), "https://"},
		{"NoProvider", []string{"--authority", "masque.example.test"}, "--provider"},
		{"NoExtendedConnect", append(base, "--grant-authority-url", "https://authority.example.test"), "http2xconnect=1"},
	}
	t.Setenv("GODEBUG", "")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newRootCommand()
			cmd.SetArgs(tt.args)
			cmd.SetOut(&strings.Builder{})
			cmd.SetErr(&strings.Builder{})
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Execute = %v, want an error naming %s", err, tt.want)
			}
		})
	}
}

func TestManagedFlagsDoNotRequirePlacement(t *testing.T) {
	options := &options{managedEndpoints: true, provider: testProviderName,
		authorityURL: "https://authority.example.test", authorityCA: "ca", tokenFile: "token",
		certFile: "unused", keyFile: "unused"}
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	if newRootCommand().Flags().Lookup("cell") != nil {
		t.Fatal("provider exposes redundant placement flag")
	}
}

func TestLegacyCoexistenceRequiresExplicitAuthority(t *testing.T) {
	options := &options{legacyCoexistence: true, provider: testProviderName,
		authorityURL: "https://authority.example.test", authorityCA: "ca", tokenFile: "token",
		certFile: "cert", keyFile: "key"}
	if err := options.validate(); err == nil {
		t.Fatal("coexistence without managed mode allowed")
	}
	options.managedEndpoints = true
	if err := options.validate(); err == nil {
		t.Fatal("coexistence without legacy authority allowed")
	}
	options.authority = "legacy.example.test"
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	options.authority, options.legacyServerName = "192.0.2.10", "legacy.example.test"
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	options.legacyCoexistence = false
	if err := options.validate(); err == nil {
		t.Fatal("legacy server name without coexistence allowed")
	}
}
