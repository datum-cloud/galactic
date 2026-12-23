// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

const (
	testGatewayNodeName = "test-gateway-node"
)

func TestGatewayConfigDefaults(t *testing.T) {
	cfg := NewGatewayConfig()

	if cfg.MetricsPort != DefaultGatewayMetricsPort {
		t.Errorf("MetricsPort = %d, want %d", cfg.MetricsPort, DefaultGatewayMetricsPort)
	}
	if cfg.GRPCHealthPort != DefaultGatewayGRPCHealthPort {
		t.Errorf("GRPCHealthPort = %d, want %d", cfg.GRPCHealthPort, DefaultGatewayGRPCHealthPort)
	}
	if cfg.NodeName != "" {
		t.Errorf("NodeName = %q, want empty", cfg.NodeName)
	}
	if cfg.PublicInterface != "" {
		t.Errorf("PublicInterface = %q, want empty", cfg.PublicInterface)
	}
	if cfg.SRv6Address != "" {
		t.Errorf("SRv6Address = %q, want empty", cfg.SRv6Address)
	}
}

func TestGatewayConfigEnvOverride(t *testing.T) {
	t.Setenv(EnvGatewayNodeName, testEnvNode)
	t.Setenv(EnvGatewayMetricsPort, "9090")
	t.Setenv(EnvGatewayGRPCHealthPort, "9091")
	t.Setenv(EnvGatewayPublicInterface, testGatewayIface)
	t.Setenv(EnvGatewaySRv6Address, testGatewaySRv6)

	cfg := NewGatewayConfig()

	if cfg.NodeName != testEnvNode {
		t.Errorf("NodeName = %q, want %q", cfg.NodeName, testEnvNode)
	}
	if cfg.MetricsPort != 9090 {
		t.Errorf("MetricsPort = %d, want 9090", cfg.MetricsPort)
	}
	if cfg.GRPCHealthPort != 9091 {
		t.Errorf("GRPCHealthPort = %d, want 9091", cfg.GRPCHealthPort)
	}
	if cfg.PublicInterface != testGatewayIface {
		t.Errorf("PublicInterface = %q, want %q", cfg.PublicInterface, testGatewayIface)
	}
	if cfg.SRv6Address != testGatewaySRv6 {
		t.Errorf("SRv6Address = %q, want %q", cfg.SRv6Address, testGatewaySRv6)
	}
}

// testWorkerSocket is a galactic-worker socket path.
const testWorkerSocket = "/run/galactic-worker/worker.sock"

func TestGatewayConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		envVars map[string]string
		wantErr string
	}{
		{
			name:    testCaseMissingNodeName,
			envVars: map[string]string{EnvGatewayPublicInterface: testGatewayIface, EnvGatewaySRv6Address: testGatewaySRv6},
			wantErr: testErrNodeNameRequired,
		},
		{
			// The Local handoff takes its packets from a dispatcher slot's
			// metadata (#1438).
			name: "worker socket needs the dispatcher",
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewayWorkerSocket:    testWorkerSocket,
				EnvGatewayXDPAttach:       GatewayXDPAttachDirect,
			},
			wantErr: EnvGatewayWorkerSocket + " needs",
		},
		{
			name: "worker socket with the dispatcher",
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewayWorkerSocket:    testWorkerSocket,
			},
		},
		{
			name:    "missing public interface",
			envVars: map[string]string{EnvGatewayNodeName: testGatewayNodeName, EnvGatewaySRv6Address: testGatewaySRv6},
			wantErr: "public interface is required",
		},
		{
			// #707: left unset, the address is derived from this node's
			// BGPRouter at startup, so Validate has nothing to reject.
			name:    "missing srv6 address is derived",
			envVars: map[string]string{EnvGatewayNodeName: testGatewayNodeName, EnvGatewayPublicInterface: testGatewayIface},
			wantErr: "",
		},
		{
			name: "unparseable srv6 address",
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewaySRv6Address:     "not-an-ip-address",
			},
			wantErr: "is not a valid IP address",
		},
		{
			// Regression test for #360: an IPv4 address used to pass this
			// Validate() call and only fail later, deeper in, at
			// internal/gateway/kerneldatapath.go's identical Is6()/Is4In6()
			// check -- reject it here instead, at startup.
			name: "ipv4 srv6 address is wrong family",
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewaySRv6Address:     testIPv4Addr,
			},
			wantErr: testErrMustBeNativeIPv6,
		},
		{
			name: testCaseInvalidMetricsPort,
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewaySRv6Address:     testGatewaySRv6,
				EnvGatewayMetricsPort:     "0",
			},
			wantErr: testErrMetricsPortRange,
		},
		{
			name: testCaseInvalidGRPCHealthPort,
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewaySRv6Address:     testGatewaySRv6,
				EnvGatewayGRPCHealthPort:  "0",
			},
			wantErr: testErrGRPCHealthPortRange,
		},
		{
			name: testCaseValidConfig,
			envVars: map[string]string{
				EnvGatewayNodeName:        testGatewayNodeName,
				EnvGatewayPublicInterface: testGatewayIface,
				EnvGatewaySRv6Address:     testGatewaySRv6,
			},
			wantErr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.envVars {
				t.Setenv(k, v)
			}
			cfg := NewGatewayConfig()
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Errorf("Validate() = nil, want error containing %q", tc.wantErr)
				return
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Validate() = %q, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestGatewayConfigXDPAttach covers the attach mode: dispatch unless set,
// direct when asked for, and anything else refused at startup.
func TestGatewayConfigXDPAttach(t *testing.T) {
	tests := []struct {
		value   string
		want    string
		wantErr bool
	}{
		{want: GatewayXDPAttachDispatch},
		{value: GatewayXDPAttachDirect, want: GatewayXDPAttachDirect},
		{value: "chain", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv(EnvGatewayNodeName, testEnvNode)
			t.Setenv(EnvGatewayPublicInterface, testGatewayIface)
			t.Setenv(EnvGatewaySRv6Address, testGatewaySRv6)
			if tt.value != "" {
				t.Setenv(EnvGatewayXDPAttach, tt.value)
			}
			cfg := NewGatewayConfig()
			err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && cfg.XDPAttach != tt.want {
				t.Errorf("XDPAttach = %q, want %q", cfg.XDPAttach, tt.want)
			}
		})
	}
}

// TestGatewayConfigDisabledNeedsNoInterface: a node with its datapath off has
// nothing to attach, so it starts without a public interface or SRv6 address.
func TestGatewayConfigDisabledNeedsNoInterface(t *testing.T) {
	t.Setenv(EnvGatewayNodeName, testEnvNode)
	t.Setenv(EnvGatewayDatapathEnabled, "false")
	cfg := NewGatewayConfig()
	if cfg.DatapathEnabled {
		t.Fatal("DatapathEnabled = true with the env set to false")
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v for a disabled datapath with no interface", err)
	}

	t.Setenv(EnvGatewayDatapathEnabled, "true")
	if err := NewGatewayConfig().Validate(); err == nil {
		t.Error("Validate() = nil for an enabled datapath with no public interface")
	}
}

func TestGatewayConfigProcSysPath(t *testing.T) {
	if got := NewGatewayConfig().ProcSysPath; got != DefaultProcSysPath {
		t.Errorf("default ProcSysPath = %q, want %q", got, DefaultProcSysPath)
	}
	t.Setenv(EnvGatewayProcSysPath, testHostProcSys)
	if got := NewGatewayConfig().ProcSysPath; got != testHostProcSys {
		t.Errorf("ProcSysPath = %q with %s set, want %s", got, EnvGatewayProcSysPath, testHostProcSys)
	}
}

// TestGatewayConfigIPv4VIPs covers the IPv4 VIP switch: off by default, on
// from the environment, and on from the flag over the environment.
func TestGatewayConfigIPv4VIPs(t *testing.T) {
	if NewGatewayConfig().IPv4VIPs {
		t.Error("IPv4VIPs = true by default, want false")
	}
	t.Setenv(EnvGatewayIPv4VIPs, "true")
	if !NewGatewayConfig().IPv4VIPs {
		t.Error("IPv4VIPs = false with the env set to true")
	}

	t.Setenv(EnvGatewayIPv4VIPs, "false")
	cfg := NewGatewayConfig()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.Bool("gateway-ipv4-vips", false, "")
	if err := flags.Parse([]string{"--gateway-ipv4-vips=true"}); err != nil {
		t.Fatal(err)
	}
	cfg.BindFlags(flags)
	if !cfg.IPv4VIPs {
		t.Error("IPv4VIPs = false with the flag set to true over the env")
	}
}

// TestGatewayConfigBackendHealth covers the backend health switch: off by
// default, on from the environment, and on from the flag over the
// environment.
func TestGatewayConfigBackendHealth(t *testing.T) {
	if NewGatewayConfig().BackendHealth {
		t.Error("BackendHealth = true by default, want false")
	}
	t.Setenv(EnvGatewayBackendHealth, "true")
	if !NewGatewayConfig().BackendHealth {
		t.Error("BackendHealth = false with the env set to true")
	}

	t.Setenv(EnvGatewayBackendHealth, "false")
	cfg := NewGatewayConfig()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.Bool("gateway-backend-health", false, "")
	if err := flags.Parse([]string{"--gateway-backend-health=true"}); err != nil {
		t.Fatal(err)
	}
	cfg.BindFlags(flags)
	if !cfg.BackendHealth {
		t.Error("BackendHealth = false with the flag set to true over the env")
	}
}

// TestGatewayConfigLocalDelivery covers the local delivery switch: off by
// default, on from the environment, and on from the flag over the
// environment.
func TestGatewayConfigLocalDelivery(t *testing.T) {
	if NewGatewayConfig().LocalDelivery {
		t.Error("LocalDelivery = true by default, want false")
	}
	t.Setenv(EnvGatewayLocalDelivery, "true")
	if !NewGatewayConfig().LocalDelivery {
		t.Error("LocalDelivery = false with the env set to true")
	}

	t.Setenv(EnvGatewayLocalDelivery, "false")
	cfg := NewGatewayConfig()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.Bool("gateway-local-delivery", false, "")
	if err := flags.Parse([]string{"--gateway-local-delivery=true"}); err != nil {
		t.Fatal(err)
	}
	cfg.BindFlags(flags)
	if !cfg.LocalDelivery {
		t.Error("LocalDelivery = false with the flag set to true over the env")
	}
}

func TestGatewayConfigProjectServices(t *testing.T) {
	t.Setenv(EnvGatewayNodeName, testGatewayNodeName)
	t.Setenv(EnvGatewayDatapathEnabled, "false")
	cfg := NewGatewayConfig()
	if cfg.ProjectServices {
		t.Error("ProjectServices = true by default, want false")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate with project services off: %v", err)
	}

	tests := []struct {
		name      string
		namespace string
		prefixes  string
		wantErr   string
	}{
		{name: "no namespace", prefixes: "2001:db8:5::/64", wantErr: EnvGatewayNamespace},
		{name: "no prefixes", namespace: DefaultNamespace, wantErr: EnvGatewayProjectVIPPrefixes},
		{name: "bad prefix", namespace: DefaultNamespace, prefixes: "2001:db8:5::", wantErr: "not a valid prefix"},
		{name: "every address", namespace: DefaultNamespace, prefixes: "::/0", wantErr: "covers every address"},
		{name: "valid", namespace: DefaultNamespace, prefixes: "2001:db8:5::1/64, 192.0.2.0/24"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvGatewayProjectServices, "true")
			t.Setenv(EnvGatewayNamespace, tt.namespace)
			t.Setenv(EnvGatewayProjectVIPPrefixes, tt.prefixes)
			cfg := NewGatewayConfig()
			err := cfg.Validate()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Validate = %v, want an error naming %s", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			want := []string{"2001:db8:5::/64", "192.0.2.0/24"}
			if len(cfg.ProjectVIPPrefixes) != len(want) {
				t.Fatalf("ProjectVIPPrefixes = %v, want %v", cfg.ProjectVIPPrefixes, want)
			}
			for i, p := range cfg.ProjectVIPPrefixes {
				if p.String() != want[i] {
					t.Errorf("ProjectVIPPrefixes[%d] = %s, want %s", i, p, want[i])
				}
			}
		})
	}
}

// TestGatewayConfigProjectVIPPrefixesLimit: the pool fits the
// NetworkGateway status field it is published in.
func TestGatewayConfigProjectVIPPrefixesLimit(t *testing.T) {
	t.Setenv(EnvGatewayNodeName, testGatewayNodeName)
	t.Setenv(EnvGatewayDatapathEnabled, "false")
	t.Setenv(EnvGatewayProjectServices, "true")
	t.Setenv(EnvGatewayNamespace, DefaultNamespace)
	prefixes := func(n int) string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("2001:db8:%x::/48", i+1)
		}
		return strings.Join(out, ",")
	}

	t.Setenv(EnvGatewayProjectVIPPrefixes, prefixes(MaxGatewayProjectVIPPrefixes))
	if err := NewGatewayConfig().Validate(); err != nil {
		t.Fatalf("Validate with %d prefixes: %v", MaxGatewayProjectVIPPrefixes, err)
	}
	t.Setenv(EnvGatewayProjectVIPPrefixes, prefixes(MaxGatewayProjectVIPPrefixes+1))
	if err := NewGatewayConfig().Validate(); err == nil || !strings.Contains(err.Error(), "more than the 16") {
		t.Fatalf("Validate with %d prefixes = %v, want an error naming the limit", MaxGatewayProjectVIPPrefixes+1, err)
	}
}

// Interface names and an error fragment for the public interface tests.
const (
	testPublicA   = "up0"
	testPublicB   = "up1"
	errEmptyEntry = "empty entry"
)

// TestGatewayConfigPublicInterfaces covers the list setting, its one-entry
// alias, and the forms Validate rejects.
func TestGatewayConfigPublicInterfaces(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		want    []string
		wantErr string
	}{
		{
			name: "list", env: map[string]string{EnvGatewayPublicInterfaces: "up0, up1"},
			want: []string{testPublicA, testPublicB},
		},
		{
			name: "one-entry list", env: map[string]string{EnvGatewayPublicInterfaces: testPublicA},
			want: []string{testPublicA},
		},
		{name: "singular alias", env: map[string]string{EnvGatewayPublicInterface: testPublicA}, want: []string{testPublicA}},
		{
			name:    "both set",
			env:     map[string]string{EnvGatewayPublicInterface: testPublicA, EnvGatewayPublicInterfaces: "up0,up1"},
			wantErr: "not both",
		},
		{name: errEmptyEntry, env: map[string]string{EnvGatewayPublicInterfaces: "up0,,up1"}, wantErr: errEmptyEntry},
		{name: "trailing comma", env: map[string]string{EnvGatewayPublicInterfaces: "up0,"}, wantErr: errEmptyEntry},
		{
			name:    "duplicate entry",
			env:     map[string]string{EnvGatewayPublicInterfaces: "up0,up1, up0"},
			wantErr: "more than once",
		},
		{name: "neither set", env: map[string]string{}, wantErr: "public interface is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvGatewayNodeName, testGatewayNodeName)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg := NewGatewayConfig()
			err := cfg.Validate()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Validate() = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() = %v", err)
			}
			if !slices.Equal(cfg.PublicInterfaces, tt.want) {
				t.Errorf("PublicInterfaces = %v, want %v", cfg.PublicInterfaces, tt.want)
			}
		})
	}
}

// TestGatewayConfigPublicInterfacesFlag: the list flag sets PublicInterfaces.
func TestGatewayConfigPublicInterfacesFlag(t *testing.T) {
	t.Setenv(EnvGatewayNodeName, testGatewayNodeName)
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("gateway-public-interfaces", "", "")
	if err := flags.Set("gateway-public-interfaces", "up0,up1"); err != nil {
		t.Fatal(err)
	}
	cfg := NewGatewayConfig()
	cfg.BindFlags(flags)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	if want := []string{testPublicA, testPublicB}; !slices.Equal(cfg.PublicInterfaces, want) {
		t.Errorf("PublicInterfaces = %v, want %v", cfg.PublicInterfaces, want)
	}
}
