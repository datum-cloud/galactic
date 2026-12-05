// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"go.miloapis.com/instrumentation/instrumenttest"
	"go.miloapis.com/instrumentation/metrics"
	"k8s.io/apimachinery/pkg/types"

	"go.datum.net/galactic/internal/edge/masque/service"
	_ "go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/edgeprovider"
)

// TestMetricsScrape scrapes what --health-listen serves at /metrics, the
// instrumentation library's registry, and lints it.
func TestMetricsScrape(t *testing.T) {
	_ = service.HealthHandler(func() bool { return true })
	instrumenttest.AssertScrapes(t, metrics.Handler())
	instrumenttest.Lint(t)
}

func TestValidate(t *testing.T) {
	valid := func() *options {
		return &options{provider: "tailnet", controlURL: "https://control.example.test", tokenFile: "/token",
			stateDir: "/state", slot: -1, slots: 2, mtu: 1280, deviceLease: 1}
	}
	if err := valid().validate(); err != nil {
		t.Fatalf("valid options: %v", err)
	}
	for name, mutate := range map[string]func(*options){
		"no provider":      func(o *options) { o.provider = "" },
		"no control URL":   func(o *options) { o.controlURL = "" },
		"control URL":      func(o *options) { o.controlURL = "control.example.test" },
		"slot past slots":  func(o *options) { o.slot = 2 },
		"no slots":         func(o *options) { o.slots = 0 },
		"small MTU":        func(o *options) { o.mtu = 1000 },
		"no device lease":  func(o *options) { o.deviceLease = 0 },
		"no token file":    func(o *options) { o.tokenFile = "" },
		"negative slot -2": func(o *options) { o.slot = -2 },
		"slot health port": func(o *options) { o.slotNamespace, o.slotHealthPort = "galactic-system", 0 },
	} {
		o := valid()
		mutate(o)
		if o.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSlotFromPodName(t *testing.T) {
	for name, want := range map[string]int{"tailnet-provider-0": 0, "tailnet-provider-12": 12} {
		got, err := slotFromPodName(name)
		if err != nil || got != want {
			t.Errorf("%s: %d, %v; want %d", name, got, err, want)
		}
	}
	for _, name := range []string{"tailnet-provider", "tailnet-provider-x", "7"} {
		if _, err := slotFromPodName(name); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAuthKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("abc.def\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	params := edgeprovider.EngineParams{Tailnet: types.NamespacedName{Namespace: "tenant", Name: "devices"}}
	got, err := authKey(file, params)
	if err != nil {
		t.Fatal(err)
	}
	if want := "provider:tenant/devices:abc.def"; got != want {
		t.Errorf("auth key %q, want %q", got, want)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := authKey(file, edgeprovider.EngineParams{}); err == nil {
		t.Error("an empty token was accepted")
	}
}
