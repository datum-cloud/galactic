// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"os"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/bond"
)

// Synthetic interface names.
const (
	taggedIface = "bond0.101"
	otherIface  = "bond1"
	edgeNode    = "edge-a"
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

func TestParsePublicInterface(t *testing.T) {
	bare, byNode, err := ParsePublicInterface("bond1;" + edgeNode + "=bond0.101\n edge-b = bond0.202 ;\n")
	if err != nil {
		t.Fatal(err)
	}
	if bare != otherIface {
		t.Errorf("bare = %q, want %q", bare, otherIface)
	}
	want := map[string]string{edgeNode: taggedIface, "edge-b": "bond0.202"}
	if !reflect.DeepEqual(byNode, want) {
		t.Errorf("byNode = %v, want %v", byNode, want)
	}

	for _, bad := range []string{
		";", "=bond0", edgeNode + "=", "bond0;bond1", "n=x;n=y", "n=bond0,bond1", "bond0 bond1",
	} {
		if _, _, err := ParsePublicInterface(bad); err == nil {
			t.Errorf("ParsePublicInterface(%q) succeeded, want an error", bad)
		}
	}
}

func TestPublicInterface(t *testing.T) {
	for _, tt := range []struct {
		name, value, node, want string
		wantErr                 bool
	}{
		{name: "unset", value: "", node: edgeNode, want: ""},
		{name: "bare applies to every node", value: taggedIface, node: "", want: taggedIface},
		{name: "node entry", value: edgeNode + "=" + taggedIface, node: edgeNode, want: taggedIface},
		{name: "other node", value: edgeNode + "=" + taggedIface, node: "compute-b", want: ""},
		{name: "node entry overrides bare", value: otherIface + ";edge-a=" + taggedIface, node: edgeNode, want: taggedIface},
		{name: "bare where no node entry", value: otherIface + ";edge-a=" + taggedIface, node: "edge-b", want: otherIface},
		{name: "node entries with no node name", value: edgeNode + "=" + taggedIface, node: "", wantErr: true},
		{name: "malformed", value: edgeNode + "=", node: edgeNode, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(config.EnvCNIEBPFPublicInterface, tt.value)
			t.Setenv(config.EnvCNINodeName, "")
			t.Setenv(config.EnvNodeNameLegacy, "")
			got, err := PublicInterface(tt.node)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("PublicInterface(%q) = %q, %v; want %q, error %v", tt.node, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestApplyPublicInterface(t *testing.T) {
	t.Setenv(config.EnvCNIEBPFPublicInterface, otherIface+";edge-a="+taggedIface)
	got, err := ApplyPublicInterface(edgeNode)
	if err != nil || got != taggedIface {
		t.Fatalf("ApplyPublicInterface = %q, %v", got, err)
	}
	if v := os.Getenv(config.EnvCNIEBPFPublicInterface); v != taggedIface {
		t.Fatalf("environment = %q, want the bare name %q", v, taggedIface)
	}

	t.Setenv(config.EnvCNIEBPFPublicInterface, edgeNode+"="+taggedIface)
	if got, err := ApplyPublicInterface("compute-b"); err != nil || got != "" {
		t.Fatalf("ApplyPublicInterface on an unlisted node = %q, %v", got, err)
	}
	if _, set := os.LookupEnv(config.EnvCNIEBPFPublicInterface); set {
		t.Fatal("environment still set for a node with no public side")
	}
}

// TestLogicalSelection: the conflist's list is the attached set, with bond
// members after their bond. They are dropped before the sides are resolved,
// so an untagged public bond does not overlap its own members.
func TestLogicalSelection(t *testing.T) {
	const fab = "fab0"
	origLinkByNameFn, origLinkListFn := linkByNameFn, linkListFn
	t.Cleanup(func() { linkByNameFn, linkListFn = origLinkByNameFn, origLinkListFn })

	links := map[string]netlink.Link{
		fab:          &fakeLink{attrs: netlink.LinkAttrs{Name: fab, Index: 2}},
		attachedBond: &fakeLink{attrs: netlink.LinkAttrs{Name: attachedBond, Index: 10}, linkType: bond.LinkType},
		"m0":         &fakeLink{attrs: netlink.LinkAttrs{Name: "m0", Index: 11, MasterIndex: 10}},
		"m1":         &fakeLink{attrs: netlink.LinkAttrs{Name: "m1", Index: 12, MasterIndex: 10}},
	}
	linkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, errFixtureNotFound
	}
	linkListFn = func() ([]netlink.Link, error) {
		return []netlink.Link{links[fab], links[attachedBond], links["m0"], links["m1"]}, nil
	}

	got := logicalSelection([]string{fab, attachedBond, "m0", "m1"}, attachedBond)
	if want := []string{fab, attachedBond}; !reflect.DeepEqual(got, want) {
		t.Errorf("logicalSelection = %v, want %v", got, want)
	}
	// A member named as the public side is kept, so it is checked, and
	// rejected, as overlapping its bond rather than reported as unselected.
	got = logicalSelection([]string{attachedBond, "m0", "m1"}, "m0")
	if want := []string{attachedBond, "m0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("logicalSelection with a member as public = %v, want %v", got, want)
	}
}
