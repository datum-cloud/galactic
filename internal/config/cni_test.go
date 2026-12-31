// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/dan"
)

const (
	testConflistNode = "conflist-node"
	testConflistKube = "/conflist/kubeconfig"
	testConflistNS   = "conflist-ns"
	testConflistLog  = "/conflist/log.txt"
	testEnvLog       = "/env/log.txt"
	testEnvKube      = "/env/kubeconfig"
	testEnvNS        = "env-ns"
	testEnvNode      = "env-node"
	testConflistDAN  = "/run/other/dans"
)

func TestCNIConfigDefaults(t *testing.T) {
	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{})

	if cfg.Kubeconfig != DefaultKubeconfig {
		t.Errorf("Kubeconfig = %q, want %q", cfg.Kubeconfig, DefaultKubeconfig)
	}
	if cfg.Namespace != DefaultNamespace {
		t.Errorf("Namespace = %q, want %q", cfg.Namespace, DefaultNamespace)
	}
	if cfg.LogFile != DefaultLogFile {
		t.Errorf("LogFile = %q, want %q", cfg.LogFile, DefaultLogFile)
	}
	if cfg.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, DefaultLogLevel)
	}
}

func TestCNIConfigConflistValues(t *testing.T) {
	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{
		NodeName:   testConflistNode,
		Kubeconfig: testConflistKube,
		Namespace:  testConflistNS,
		LogFile:    testConflistLog,
		LogLevel:   LogLevelDebug,
	})

	if cfg.NodeName != testConflistNode {
		t.Errorf("NodeName = %q, want %q", cfg.NodeName, testConflistNode)
	}
	if cfg.Kubeconfig != testConflistKube {
		t.Errorf("Kubeconfig = %q, want %q", cfg.Kubeconfig, testConflistKube)
	}
	if cfg.Namespace != testConflistNS {
		t.Errorf("Namespace = %q, want %q", cfg.Namespace, testConflistNS)
	}
	if cfg.LogFile != testConflistLog {
		t.Errorf("LogFile = %q, want %q", cfg.LogFile, testConflistLog)
	}
	if cfg.LogLevel != LogLevelDebug {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, LogLevelDebug)
	}
}

func TestCNIConfigEnvOverride(t *testing.T) {
	t.Setenv(EnvLogLevel, LogLevelDebug)
	t.Setenv(EnvLogFile, testEnvLog)
	t.Setenv(EnvCNIKubeconfig, testEnvKube)
	t.Setenv(EnvNamespace, testEnvNS)
	t.Setenv(EnvCNINodeName, testEnvNode)

	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{
		NodeName:   testConflistNode,
		Kubeconfig: testConflistKube,
		Namespace:  testConflistNS,
		LogFile:    testConflistLog,
		LogLevel:   DefaultLogLevel,
	})

	// Env var takes precedence over conflist value
	if cfg.LogLevel != LogLevelDebug {
		t.Errorf("LogLevel = %q, want %q (env override)", cfg.LogLevel, LogLevelDebug)
	}
	if cfg.LogFile != testEnvLog {
		t.Errorf("LogFile = %q, want %q (env override)", cfg.LogFile, testEnvLog)
	}
	if cfg.Kubeconfig != testEnvKube {
		t.Errorf("Kubeconfig = %q, want %q (env override)", cfg.Kubeconfig, testEnvKube)
	}
	if cfg.Namespace != testEnvNS {
		t.Errorf("Namespace = %q, want %q (env override)", cfg.Namespace, testEnvNS)
	}
	if cfg.NodeName != testEnvNode {
		t.Errorf("NodeName = %q, want %q (env override)", cfg.NodeName, testEnvNode)
	}
}

func TestCNIConfigEgressShardSIDs(t *testing.T) {
	const (
		conflistSIDs = "2001:db8:ff01:1:e001::"
		envSIDs      = "2001:db8:ff01:1:e001::,2001:db8:ff03:1:e001::"
	)

	// Default: empty, not an error -- "no shard configured yet" is normal.
	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{})
	if cfg.EgressShardSIDs != "" {
		t.Errorf("EgressShardSIDs = %q, want empty by default", cfg.EgressShardSIDs)
	}

	// Conflist value flows through.
	cfg = NewCNIConfig()
	cfg.Resolve(&ConflistValues{EgressShardSIDs: conflistSIDs})
	if cfg.EgressShardSIDs != conflistSIDs {
		t.Errorf("EgressShardSIDs = %q, want %q (conflist)", cfg.EgressShardSIDs, conflistSIDs)
	}

	// Env var overrides the conflist value.
	t.Setenv(EnvCNIEgressShardSIDs, envSIDs)
	cfg = NewCNIConfig()
	cfg.Resolve(&ConflistValues{EgressShardSIDs: conflistSIDs})
	if cfg.EgressShardSIDs != envSIDs {
		t.Errorf("EgressShardSIDs = %q, want %q (env override)", cfg.EgressShardSIDs, envSIDs)
	}
}

func TestCNIConfigEBPFInterfaces(t *testing.T) {
	const (
		conflistIfaces = "eth1"
		envIfaces      = "eth1,eth2"
	)

	// Default: empty, not an error -- "fall back to
	// attach.ResolveInterfaces' own auto-detection" is the pre-existing
	// behavior, same stance as EgressShardSIDs' own default above.
	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{})
	if cfg.EBPFInterfaces != "" {
		t.Errorf("EBPFInterfaces = %q, want empty by default", cfg.EBPFInterfaces)
	}

	// Conflist value flows through -- internal/installer.Bootstrap's own
	// resolveEBPFInterfaces writes this, since a CNI plugin's own exec
	// environment never carries GALACTIC_CNI_EBPF_INTERFACES (see
	// hostconf.HostConf.EBPFInterfaces' own doc comment).
	cfg = NewCNIConfig()
	cfg.Resolve(&ConflistValues{EBPFInterfaces: conflistIfaces})
	if cfg.EBPFInterfaces != conflistIfaces {
		t.Errorf("EBPFInterfaces = %q, want %q (conflist)", cfg.EBPFInterfaces, conflistIfaces)
	}

	// Env var overrides the conflist value -- an operator setting
	// GALACTIC_CNI_EBPF_INTERFACES directly on this exec environment
	// (unlike a DaemonSet container's own env, which a CNI plugin never
	// inherits) must still win.
	t.Setenv(EnvCNIEBPFInterfaces, envIfaces)
	cfg = NewCNIConfig()
	cfg.Resolve(&ConflistValues{EBPFInterfaces: conflistIfaces})
	if cfg.EBPFInterfaces != envIfaces {
		t.Errorf("EBPFInterfaces = %q, want %q (env override)", cfg.EBPFInterfaces, envIfaces)
	}
}

func TestCNIConfigNodeNameLegacyFallback(t *testing.T) {
	t.Setenv(EnvNodeNameLegacy, "legacy-node")

	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{})

	if cfg.NodeName != "legacy-node" {
		t.Errorf("NodeName = %q, want %q", cfg.NodeName, "legacy-node")
	}
}

func TestCNIConfigDANDir(t *testing.T) {
	// Default: the runtime-rs directory. Whether anything is written there is
	// decided per attachment, not here.
	cfg := NewCNIConfig()
	cfg.Resolve(&ConflistValues{})
	if cfg.DANDir != dan.DefaultDir {
		t.Errorf("DANDir = %q, want %q", cfg.DANDir, dan.DefaultDir)
	}

	// Conflist value flows through.
	cfg = NewCNIConfig()
	cfg.Resolve(&ConflistValues{DANDir: testConflistDAN})
	if cfg.DANDir != testConflistDAN {
		t.Errorf("DANDir = %q, want the conflist value", cfg.DANDir)
	}

	// Env var overrides the conflist value.
	t.Setenv(EnvCNIDANDir, "/run/env/dans")
	cfg = NewCNIConfig()
	cfg.Resolve(&ConflistValues{DANDir: testConflistDAN})
	if cfg.DANDir != "/run/env/dans" {
		t.Errorf("DANDir = %q, want the env value", cfg.DANDir)
	}
}

func TestParseEgressShardSIDs_Empty(t *testing.T) {
	sids, err := ParseEgressShardSIDs("")
	if err != nil {
		t.Fatalf("ParseEgressShardSIDs(\"\") error = %v, want nil", err)
	}
	if len(sids) != 0 {
		t.Errorf("ParseEgressShardSIDs(\"\") = %v, want empty", sids)
	}
}

func TestParseEgressShardSIDs_TrimsWhitespaceAndSkipsBlankEntries(t *testing.T) {
	sids, err := ParseEgressShardSIDs(" 2001:db8:ff01:1:e001:: , 2001:db8:ff03:1:e001::, ,")
	if err != nil {
		t.Fatalf("ParseEgressShardSIDs() error = %v, want nil", err)
	}
	want := []string{"2001:db8:ff01:1:e001::", "2001:db8:ff03:1:e001::"}
	if len(sids) != len(want) {
		t.Fatalf("ParseEgressShardSIDs() = %v, want %v", sids, want)
	}
	for i, w := range want {
		if sids[i].String() != w {
			t.Errorf("ParseEgressShardSIDs()[%d] = %v, want %s", i, sids[i], w)
		}
	}
}

func TestParseEgressShardSIDs_InvalidEntryFailsLoudly(t *testing.T) {
	if _, err := ParseEgressShardSIDs("2001:db8:ff01:1:e001::,not-an-ip"); err == nil {
		t.Error("ParseEgressShardSIDs() error = nil, want an error for the invalid entry")
	}
}

const (
	testNSP = "2001:db8:64::/96"
	testWKP = "64:ff9b::/96"
)

func TestParseNAT64Prefixes(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    []string
		wantErr bool
	}{
		{name: "empty", raw: "", want: nil},
		{name: "blank entries only", raw: " , ,", want: nil},
		{name: "single", raw: testNSP, want: []string{testNSP}},
		{name: "multiple", raw: testNSP + "," + testWKP, want: []string{testNSP, testWKP}},
		{
			name: "whitespace and trailing comma",
			raw:  " " + testNSP + " ,\t" + testWKP + " , ",
			want: []string{testNSP, testWKP},
		},
		{name: "host bits masked", raw: "64:ff9b::1/96", want: []string{testWKP}},
		{name: "unparseable", raw: "2001:db8:64::/96,not-a-prefix", wantErr: true},
		{name: "bare address", raw: "64:ff9b::", wantErr: true},
		{name: "not /96", raw: "64:ff9b::/64", wantErr: true},
		{name: "IPv4", raw: "192.0.2.0/24", wantErr: true},
		{name: "IPv4-mapped", raw: "::ffff:0.0.0.0/96", wantErr: true},
		{name: "duplicate", raw: "64:ff9b::/96, 64:ff9b::/96", wantErr: true},
		{name: "duplicate after masking", raw: "64:ff9b::/96,64:ff9b::1/96", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseNAT64Prefixes(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseNAT64Prefixes(%q) = %v, want an error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseNAT64Prefixes(%q) error = %v, want nil", tt.raw, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("ParseNAT64Prefixes(%q) = %v, want %v", tt.raw, got, tt.want)
			}
			for i, w := range tt.want {
				if got[i].String() != w {
					t.Errorf("ParseNAT64Prefixes(%q)[%d] = %s, want %s", tt.raw, i, got[i], w)
				}
			}
		})
	}
}

func TestParseEgressGroupConfig(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		want    EgressGroupConfig
		wantErr bool
	}{
		{
			name: "DefaultsToOrderedSourceWithPins",
			want: EgressGroupConfig{
				Mode: EgressModeOrdered, Hash: EgressHashSource, PinIdle: DefaultEgressPinIdle, MinActive: 1,
			},
		},
		{
			name: "HashedFlowWithoutPins",
			env: map[string]string{
				EnvCNIEgressMode: "hashed", EnvCNIEgressHash: "flow", EnvCNIEgressPinIdle: "0",
				EnvCNIEgressPoolMinActive: "3",
			},
			want: EgressGroupConfig{Mode: EgressModeHashed, Hash: EgressHashFlow, PinIdle: 0, MinActive: 3},
		},
		{
			name: "CustomPinIdle",
			env:  map[string]string{EnvCNIEgressPinIdle: "45m"},
			want: EgressGroupConfig{Mode: EgressModeOrdered, Hash: EgressHashSource, PinIdle: 45 * time.Minute, MinActive: 1},
		},
		{
			name: "ZeroSecondsPinIdleTurnsPinsOff",
			env:  map[string]string{EnvCNIEgressPinIdle: "0s"},
			want: EgressGroupConfig{Mode: EgressModeOrdered, Hash: EgressHashSource, PinIdle: 0, MinActive: 1},
		},
		{
			name: "ZeroMinutesPinIdleTurnsPinsOff",
			env:  map[string]string{EnvCNIEgressPinIdle: "0m"},
			want: EgressGroupConfig{Mode: EgressModeOrdered, Hash: EgressHashSource, PinIdle: 0, MinActive: 1},
		},
		{
			name: "PreferLocalOn",
			env:  map[string]string{EnvCNIEgressMode: "hashed", EnvCNIEgressPreferLocal: "true"},
			want: EgressGroupConfig{
				Mode: EgressModeHashed, Hash: EgressHashSource, PinIdle: DefaultEgressPinIdle, PreferLocal: true, MinActive: 1,
			},
		},
		{
			name: "PreferLocalOff",
			env:  map[string]string{EnvCNIEgressPreferLocal: testBoolFalse},
			want: EgressGroupConfig{
				Mode: EgressModeOrdered, Hash: EgressHashSource, PinIdle: DefaultEgressPinIdle, MinActive: 1,
			},
		},
		{name: "BadPreferLocalFails", env: map[string]string{EnvCNIEgressPreferLocal: "local"}, wantErr: true},
		{name: "UnknownModeFails", env: map[string]string{EnvCNIEgressMode: "anycast"}, wantErr: true},
		{name: "UnknownHashFails", env: map[string]string{EnvCNIEgressHash: "5tuple"}, wantErr: true},
		{name: "BadPinIdleFails", env: map[string]string{EnvCNIEgressPinIdle: "forever"}, wantErr: true},
		{name: "SubSecondPinIdleFails", env: map[string]string{EnvCNIEgressPinIdle: "10ms"}, wantErr: true},
		{name: "NegativePinIdleFails", env: map[string]string{EnvCNIEgressPinIdle: "-5s"}, wantErr: true},
		{name: "NegativeMinActiveFails", env: map[string]string{EnvCNIEgressPoolMinActive: "-1"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseEgressGroupConfig(func(k string) string { return tt.env[k] })
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseEgressGroupConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("ParseEgressGroupConfig() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

const (
	testNodeA = "node-a"
	testNodeB = "node-b"
)

func TestParseEgressShardSIDsByNode(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    map[string]string
		wantErr string
	}{
		{
			name: "semicolons, newlines and blank entries",
			raw:  " node-a = 2001:db8:a::, 2001:db8:b:: ;\nnode-b=2001:db8:b::,2001:db8:a::\n\n",
			want: map[string]string{
				testNodeA: "2001:db8:a::,2001:db8:b::",
				testNodeB: "2001:db8:b::,2001:db8:a::",
			},
		},
		{name: "empty", raw: "", want: map[string]string{}},
		{name: "no equals", raw: testNodeA, wantErr: "is not node=sid"},
		{name: "empty node", raw: "=2001:db8:a::", wantErr: "is not node=sid"},
		{name: "node twice", raw: "node-a=2001:db8:a::;node-a=2001:db8:b::", wantErr: `lists node "node-a" twice`},
		{name: "no SIDs", raw: "node-a= , ", wantErr: `node "node-a" names no shard SIDs`},
		{name: "invalid SID", raw: "node-a=2001:db8:a::,not-an-ip", wantErr: `invalid egress shard SID "not-an-ip"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseEgressShardSIDsByNode(tc.raw)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ParseEgressShardSIDsByNode(%q) error = %v, want one containing %q", tc.raw, err, tc.wantErr)
				}
				if !strings.Contains(err.Error(), EnvCNIEgressShardSIDsByNode) {
					t.Errorf("error %q does not name %s", err, EnvCNIEgressShardSIDsByNode)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseEgressShardSIDsByNode(%q) error = %v", tc.raw, err)
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("ParseEgressShardSIDsByNode(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestResolveEgressShardSIDs(t *testing.T) {
	const shared = "2001:db8:a::,2001:db8:b::"
	tests := []struct {
		name    string
		env     map[string]string
		node    string
		want    string
		wantOwn bool
		wantErr bool
	}{
		{name: "nothing set", node: testNodeA},
		{name: "shared only", env: map[string]string{EnvCNIEgressShardSIDs: shared}, node: testNodeA, want: shared},
		{
			name: "node entry replaces the shared list",
			env: map[string]string{
				EnvCNIEgressShardSIDs:       shared,
				EnvCNIEgressShardSIDsByNode: "node-b=2001:db8:b::,2001:db8:a::",
			},
			node: testNodeB, want: "2001:db8:b::,2001:db8:a::", wantOwn: true,
		},
		{
			name: "node without an entry keeps the shared list",
			env: map[string]string{
				EnvCNIEgressShardSIDs:       shared,
				EnvCNIEgressShardSIDsByNode: "node-b=2001:db8:b::,2001:db8:a::",
			},
			node: testNodeA, want: shared,
		},
		{
			name: "node entry without a shared list",
			env:  map[string]string{EnvCNIEgressShardSIDsByNode: "node-a=2001:db8:a::"},
			node: testNodeA, want: "2001:db8:a::", wantOwn: true,
		},
		{
			name:    "malformed entry fails even for another node",
			env:     map[string]string{EnvCNIEgressShardSIDs: shared, EnvCNIEgressShardSIDsByNode: "node-b=bogus"},
			node:    testNodeA,
			wantErr: true,
		},
		{
			name:    "unknown node name",
			env:     map[string]string{EnvCNIEgressShardSIDsByNode: "node-a=2001:db8:a::"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, own, err := ResolveEgressShardSIDs(func(k string) string { return tc.env[k] }, tc.node)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveEgressShardSIDs() = %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveEgressShardSIDs() error = %v", err)
			}
			if got != tc.want || own != tc.wantOwn {
				t.Errorf("ResolveEgressShardSIDs() = %q, own %v; want %q, own %v", got, own, tc.want, tc.wantOwn)
			}
		})
	}
}

// NAT64 prefixes of two sites, for the per-node list tests.
const (
	natSiteA = "2001:db8:a:4000::/96"
	natSiteB = "2001:db8:b:4000::/96"
)

func TestParseNAT64PrefixesByNode(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    map[string]string
		wantErr string
	}{
		{name: "one node", raw: "node-a=" + natSiteA, want: map[string]string{testNodeA: natSiteA}},
		{
			name: "two nodes and a list, newline separated with blanks",
			raw:  "node-a=" + natSiteA + ",64:ff9b::/96;\n\nnode-b = " + natSiteB + "\n",
			want: map[string]string{
				testNodeA: natSiteA + ",64:ff9b::/96",
				testNodeB: natSiteB,
			},
		},
		{
			name: "host bits masked", raw: "node-a=2001:db8:a:4000::1/96",
			want: map[string]string{testNodeA: natSiteA},
		},
		{name: "no equals", raw: testNodeA, wantErr: "is not node=prefix"},
		{name: "empty node", raw: "=" + natSiteA, wantErr: "is not node=prefix"},
		{name: "node twice", raw: "node-a=" + natSiteA + ";node-a=" + natSiteB, wantErr: "twice"},
		{name: "no prefixes", raw: "node-a=", wantErr: "names no prefixes"},
		{name: "not a /96", raw: "node-a=2001:db8::/64", wantErr: "must be a /96"},
		{name: "not an address", raw: "node-a=bogus", wantErr: `node "node-a"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNAT64PrefixesByNode(tc.raw)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ParseNAT64PrefixesByNode(%q) error = %v, want one containing %q", tc.raw, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseNAT64PrefixesByNode(%q) error = %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParseNAT64PrefixesByNode(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

// A node with an entry builds its classes from it; a node without one keeps the
// cell-wide list.
func TestResolveNAT64Prefix(t *testing.T) {
	const cell = natSiteA
	byNode := "node-b=" + natSiteB
	tests := []struct {
		name    string
		env     map[string]string
		node    string
		want    string
		wantOwn bool
		wantErr bool
	}{
		{name: "nothing set", node: testNodeA},
		{name: "cell value only", env: map[string]string{EnvCNINAT64Prefix: cell}, node: testNodeA, want: cell},
		{
			name: "node entry replaces the cell value",
			env:  map[string]string{EnvCNINAT64Prefix: cell, EnvCNINAT64PrefixByNode: byNode},
			node: testNodeB, want: natSiteB, wantOwn: true,
		},
		{
			name: "node without an entry keeps the cell value",
			env:  map[string]string{EnvCNINAT64Prefix: cell, EnvCNINAT64PrefixByNode: byNode},
			node: testNodeA, want: cell,
		},
		{
			name: "node entry without a cell value",
			env:  map[string]string{EnvCNINAT64PrefixByNode: byNode},
			node: testNodeB, want: natSiteB, wantOwn: true,
		},
		{
			name:    "malformed entry fails even for another node",
			env:     map[string]string{EnvCNINAT64Prefix: cell, EnvCNINAT64PrefixByNode: "node-b=bogus"},
			node:    testNodeA,
			wantErr: true,
		},
		{name: "unknown node name", env: map[string]string{EnvCNINAT64PrefixByNode: byNode}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, own, err := ResolveNAT64Prefix(func(k string) string { return tc.env[k] }, tc.node)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveNAT64Prefix() = %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveNAT64Prefix() error = %v", err)
			}
			if got != tc.want || own != tc.wantOwn {
				t.Errorf("ResolveNAT64Prefix() = %q, own %v; want %q, own %v", got, own, tc.want, tc.wantOwn)
			}
		})
	}
}
