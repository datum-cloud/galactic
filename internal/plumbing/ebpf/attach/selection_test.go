// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"os"
	"reflect"
	"testing"

	"go.datum.net/galactic/internal/config"
)

// Synthetic interface names.
const (
	taggedIface = "bond0.101"
	otherIface  = "bond1"
)

func TestParseInterfacesByNode(t *testing.T) {
	got, err := ParseInterfacesByNode("edge-a=bond0.101, bond1 ;compute-b=bond0\n\n  compute-c = eth1;")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"edge-a":    {taggedIface, otherIface},
		"compute-b": {"bond0"},
		"compute-c": {"eth1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	for _, bad := range []string{"edge-a", "=bond0", "edge-a=", "edge-a= , ", "edge-a=x;edge-a=y"} {
		if _, err := ParseInterfacesByNode(bad); err == nil {
			t.Errorf("ParseInterfacesByNode(%q) succeeded, want an error", bad)
		}
	}
}

func TestApplyNodeOverride(t *testing.T) {
	const byNode = "edge-a=bond0.101,bond1;compute-b=bond0"

	t.Run("listed node replaces the cluster-wide list", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfacesByNode, byNode)
		t.Setenv(config.EnvCNIEBPFInterfaces, "bond0")
		got, err := ApplyNodeOverride("edge-a")
		if err != nil || !reflect.DeepEqual(got, []string{taggedIface, otherIface}) {
			t.Fatalf("got %v, %v", got, err)
		}
		if v := os.Getenv(config.EnvCNIEBPFInterfaces); v != "bond0.101,bond1" {
			t.Fatalf("%s = %q", config.EnvCNIEBPFInterfaces, v)
		}
		names, err := SelectedInterfaces()
		if err != nil || !reflect.DeepEqual(names, []string{taggedIface, otherIface}) {
			t.Fatalf("SelectedInterfaces = %v, %v", names, err)
		}
	})

	t.Run("node name from the environment", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfacesByNode, byNode)
		t.Setenv(config.EnvCNIEBPFInterfaces, "")
		t.Setenv(config.EnvCNINodeName, "")
		t.Setenv(config.EnvNodeNameLegacy, "compute-b")
		if got, err := ApplyNodeOverride(""); err != nil || !reflect.DeepEqual(got, []string{"bond0"}) {
			t.Fatalf("got %v, %v", got, err)
		}
	})

	t.Run("unlisted node keeps the cluster-wide list", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfacesByNode, byNode)
		t.Setenv(config.EnvCNIEBPFInterfaces, "eth0")
		if got, err := ApplyNodeOverride("other"); err != nil || got != nil {
			t.Fatalf("got %v, %v", got, err)
		}
		if v := os.Getenv(config.EnvCNIEBPFInterfaces); v != "eth0" {
			t.Fatalf("%s = %q, want it untouched", config.EnvCNIEBPFInterfaces, v)
		}
	})

	t.Run("unset changes nothing", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfacesByNode, "")
		t.Setenv(config.EnvCNIEBPFInterfaces, "eth0")
		if got, err := ApplyNodeOverride("edge-a"); err != nil || got != nil {
			t.Fatalf("got %v, %v", got, err)
		}
	})

	t.Run("unknown node name is an error", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfacesByNode, byNode)
		t.Setenv(config.EnvCNINodeName, "")
		t.Setenv(config.EnvNodeNameLegacy, "")
		if _, err := ApplyNodeOverride(""); err == nil {
			t.Fatal("want an error without a node name")
		}
	})

	t.Run("malformed value is an error", func(t *testing.T) {
		t.Setenv(config.EnvCNIEBPFInterfacesByNode, "edge-a")
		if _, err := ApplyNodeOverride("edge-a"); err == nil {
			t.Fatal("want an error for a malformed value")
		}
	})
}

func TestSelectedInterfacesRejectsEmptyOverride(t *testing.T) {
	t.Setenv(config.EnvCNIEBPFInterfaces, " , ")
	if _, err := SelectedInterfaces(); err == nil {
		t.Fatal("want an error for an override with no names")
	}
}
