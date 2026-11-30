// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// xdpModeResolver builds one component's resolver for the XDP mode tests,
// with the flag bound when flag is non-empty, and returns its validated
// setting.
type xdpModeResolver struct {
	name    string
	setEnv  func(t *testing.T)
	resolve func(flag string) (xdpmode.Setting, string, error)
}

func xdpModeResolvers() []xdpModeResolver {
	return []xdpModeResolver{
		{
			name: "galactic-gateway",
			setEnv: func(t *testing.T) {
				t.Setenv(EnvGatewayNodeName, testEnvNode)
				t.Setenv(EnvGatewayPublicInterface, testGatewayIface)
				t.Setenv(EnvGatewaySRv6Address, testGatewaySRv6)
			},
			resolve: func(flag string) (xdpmode.Setting, string, error) {
				cfg := NewGatewayConfig()
				cfg.BindFlags(xdpModeFlags(flag))
				err := cfg.Validate()
				return cfg.XDPModeSetting, cfg.XDPMode, err
			},
		},
		{
			name:   "galactic-nat",
			setEnv: func(t *testing.T) { t.Setenv(EnvNATNodeName, testNATNodeName) },
			resolve: func(flag string) (xdpmode.Setting, string, error) {
				cfg := NewNATConfig()
				cfg.BindFlags(xdpModeFlags(flag))
				err := cfg.Validate()
				return cfg.XDPModeSetting, cfg.XDPMode, err
			},
		},
	}
}

// xdpModeFlags returns a flag set holding --xdp-mode, set to value when value
// is non-empty.
func xdpModeFlags(value string) *pflag.FlagSet {
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String(FlagXDPMode, xdpmode.SettingAutoValue, "")
	if value != "" {
		_ = flags.Set(FlagXDPMode, value)
	}
	return flags
}

// TestXDPMode covers the shared setting in every component that reads it:
// auto unless set, the one unprefixed variable forcing either mode, the flag
// winning over it, and anything else refused at startup.
func TestXDPMode(t *testing.T) {
	tests := []struct {
		name    string
		env     string
		flag    string
		want    xdpmode.Setting
		wantErr bool
	}{
		{name: "unset", want: xdpmode.SettingAuto},
		{name: "env auto", env: "auto", want: xdpmode.SettingAuto},
		{name: "env generic", env: "generic", want: xdpmode.SettingGeneric},
		{name: "env native", env: "native", want: xdpmode.SettingNative},
		{name: "flag wins over env", env: "native", flag: "generic", want: xdpmode.SettingGeneric},
		{name: "invalid env", env: "skb", wantErr: true},
		{name: "invalid flag", flag: "driver", wantErr: true},
	}
	for _, r := range xdpModeResolvers() {
		for _, tt := range tests {
			t.Run(r.name+"/"+tt.name, func(t *testing.T) {
				r.setEnv(t)
				if tt.env != "" {
					t.Setenv(EnvXDPMode, tt.env)
				}
				got, raw, err := r.resolve(tt.flag)
				if tt.wantErr {
					if err == nil || !strings.Contains(err.Error(), EnvXDPMode) {
						t.Fatalf("Validate() = %v, want an error naming %s", err, EnvXDPMode)
					}
					return
				}
				if err != nil {
					t.Fatalf("Validate(): %v", err)
				}
				if got != tt.want {
					t.Errorf("XDPModeSetting = %s (from %q), want %s", got, raw, tt.want)
				}
			})
		}
	}
}

// TestXDPModeIgnoresPrefixedNames shows the setting is one host-wide name: a
// component-prefixed spelling is not read.
func TestXDPModeIgnoresPrefixedNames(t *testing.T) {
	t.Setenv("GALACTIC_GATEWAY_XDP_MODE", "generic")
	t.Setenv("GALACTIC_NAT_XDP_MODE", "generic")
	for _, r := range xdpModeResolvers() {
		t.Run(r.name, func(t *testing.T) {
			r.setEnv(t)
			got, _, err := r.resolve("")
			if err != nil {
				t.Fatalf("Validate(): %v", err)
			}
			if got != xdpmode.SettingAuto {
				t.Errorf("XDPModeSetting = %s, want auto", got)
			}
		})
	}
}
