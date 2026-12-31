// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNATConfigSRv6SourceFilter(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		set       bool
		want      string
		wantError bool
	}{
		{"DefaultOff", "", false, NATSRv6SourceFilterOff, false},
		{"Audit", "audit", true, NATSRv6SourceFilterAudit, false},
		{"EnforceNormalised", " Enforce ", true, NATSRv6SourceFilterEnforce, false},
		{"Unknown", "strict", true, "strict", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvNATNodeName, testNATNodeName)
			t.Setenv(EnvNATUplinkInterfaces, testNATIface)
			if tt.set {
				t.Setenv(EnvNATSRv6SourceFilter, tt.value)
			}

			cfg := NewNATConfig()
			if cfg.SRv6SourceFilter != tt.want {
				t.Errorf("SRv6SourceFilter = %q, want %q", cfg.SRv6SourceFilter, tt.want)
			}
			if err := cfg.Validate(); (err != nil) != tt.wantError {
				t.Errorf("Validate() error = %v, wantError = %v", err, tt.wantError)
			}
		})
	}
}

func TestNATConfigExitPlacementDrain(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		want      time.Duration
		wantError bool
	}{
		{"Default", "", DefaultNATExitPlacementDrain, false},
		{"Set", "90s", 90 * time.Second, false},
		{"Zero", "0s", 0, true},
		{"AboveMax", "2h", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvNATNodeName, testNATNodeName)
			t.Setenv(EnvNATUplinkInterfaces, testNATIface)
			if tt.raw != "" {
				t.Setenv(EnvNATExitPlacementDrain, tt.raw)
			}
			cfg := NewNATConfig()
			if err := cfg.Validate(); (err != nil) != tt.wantError {
				t.Fatalf("Validate() error = %v, wantError = %v", err, tt.wantError)
			}
			if !tt.wantError && cfg.ExitPlacementDrain != tt.want {
				t.Errorf("ExitPlacementDrain = %s, want %s", cfg.ExitPlacementDrain, tt.want)
			}
		})
	}
}

func TestNATConfigExitSettings(t *testing.T) {
	tests := []struct {
		name      string
		budget    string
		drain     string
		wantError bool
	}{
		{"Defaults", "", "", false},
		{"Set", "100", "30s", false},
		{"BudgetZero", "0", "", true},
		{"BudgetAboveMax", "32769", "", true},
		{"DrainZero", "", "0s", true},
		{"DrainAboveMax", "", "2h", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvNATNodeName, testNATNodeName)
			t.Setenv(EnvNATUplinkInterfaces, testNATIface)
			if tt.budget != "" {
				t.Setenv(EnvNATExitSessionBudget, tt.budget)
			}
			if tt.drain != "" {
				t.Setenv(EnvNATExitDrainLimit, tt.drain)
			}
			cfg := NewNATConfig()
			if tt.name == "Defaults" && (cfg.ExitSessionBudget != DefaultNATExitSessionBudget ||
				cfg.ExitDrainLimit != DefaultNATExitDrainLimit) {
				t.Errorf("defaults = %d, %s", cfg.ExitSessionBudget, cfg.ExitDrainLimit)
			}
			if err := cfg.Validate(); (err != nil) != tt.wantError {
				t.Errorf("Validate() error = %v, wantError = %v", err, tt.wantError)
			}
		})
	}
}

func TestNATConfigNodeEgressMode(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		want      EgressMode
		wantError bool
	}{
		{"Default", "", EgressModeOrdered, false},
		{"Hashed", string(EgressModeHashed), EgressModeHashed, false},
		{"Normalised", " Hashed ", EgressModeHashed, false},
		{"Unknown", "ring", "ring", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvNATNodeName, testNATNodeName)
			t.Setenv(EnvNATUplinkInterfaces, testNATIface)
			if tt.raw != "" {
				t.Setenv(EnvNATNodeEgressMode, tt.raw)
			}
			cfg := NewNATConfig()
			if cfg.NodeEgressMode != tt.want {
				t.Errorf("NodeEgressMode = %q, want %q", cfg.NodeEgressMode, tt.want)
			}
			if err := cfg.Validate(); (err != nil) != tt.wantError {
				t.Errorf("Validate() error = %v, wantError = %v", err, tt.wantError)
			}
		})
	}
}

func TestNATConfigOriginateExitPrefixes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{"DefaultOff", "", false},
		{"On", testBoolTrue, true},
		{"Off", testBoolFalse, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvNATNodeName, testNATNodeName)
			t.Setenv(EnvNATUplinkInterfaces, testNATIface)
			if tt.raw != "" {
				t.Setenv(EnvNATOriginateExitPrefixes, tt.raw)
			}
			if got := NewNATConfig().OriginateExitPrefixes; got != tt.want {
				t.Errorf("OriginateExitPrefixes = %v, want %v", got, tt.want)
			}
		})
	}
}

// The dedicated egress guide names the setting, so a rename here fails until
// the guide follows.
func TestDedicatedEgressGuideNamesTheOriginateSetting(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "nat", "dedicated-egress.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), EnvNATOriginateExitPrefixes) {
		t.Errorf("docs/nat/dedicated-egress.md does not mention %s", EnvNATOriginateExitPrefixes)
	}
}
