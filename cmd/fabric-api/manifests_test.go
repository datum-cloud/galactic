// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

const fabricAPIConfig = "../../config/fabric-api"

type manifestHeader struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
}

// renderedObjects returns the kind and name of every object in the files a
// kustomization lists as resources, reading the files directly.
func renderedObjects(t *testing.T, dir string) []manifestHeader {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "kustomization.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var k struct {
		Resources []string `json:"resources"`
	}
	if err := yaml.Unmarshal(raw, &k); err != nil {
		t.Fatal(err)
	}
	var out []manifestHeader
	for _, r := range k.Resources {
		path := filepath.Join(dir, r)
		if strings.HasSuffix(r, ".yaml") {
			out = append(out, readObjects(t, path)...)
			continue
		}
		out = append(out, renderedObjects(t, path)...)
	}
	return out
}

func readObjects(t *testing.T, path string) []manifestHeader {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []manifestHeader
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		var h manifestHeader
		if err := yaml.Unmarshal([]byte(doc), &h); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if h.Kind != "" {
			out = append(out, h)
		}
	}
	return out
}

// The cell's garbage collection runs in the gateway, so neither the shipped
// manifests nor the lab overlay carry a janitor workload or its RBAC.
func TestFabricAPIManifestsHaveNoJanitor(t *testing.T) {
	var all []manifestHeader
	all = append(all, renderedObjects(t, fabricAPIConfig)...)
	all = append(all, renderedObjects(t, filepath.Join(fabricAPIConfig, "base"))...)
	if len(all) == 0 {
		t.Fatal("no objects found")
	}
	for _, o := range all {
		if o.Kind == "CronJob" || strings.Contains(o.Metadata.Name, "janitor") {
			t.Errorf("unexpected %s %q", o.Kind, o.Metadata.Name)
		}
	}
	lab, err := os.ReadFile("../../deploy/containerlab/resources/fabric-api/gateway/base/kustomization.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lab), "janitor") {
		t.Error("lab overlay still patches a janitor")
	}
}

// The gateway may delete FabricQuery, and nothing broader than the verbs it
// needs to watch, execute and expire them.
func TestGatewayClusterRoleGrantsFabricQueryDelete(t *testing.T) {
	var role *rbacv1.ClusterRole
	raw, err := os.ReadFile(filepath.Join(fabricAPIConfig, "rbac.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		var h manifestHeader
		if err := yaml.Unmarshal([]byte(doc), &h); err != nil {
			t.Fatal(err)
		}
		if h.Kind == "ClusterRole" && h.Metadata.Name == "fabric-api-gateway" {
			role = &rbacv1.ClusterRole{}
			if err := yaml.Unmarshal([]byte(doc), role); err != nil {
				t.Fatal(err)
			}
		}
	}
	if role == nil {
		t.Fatal("no fabric-api-gateway ClusterRole")
	}
	want := map[string][]string{
		"fabricqueries":        {"delete", "get", "list", "watch"},
		"fabricqueries/status": {"get", "patch", "update"},
		"nodes":                {"get"},
	}
	got := map[string][]string{}
	for _, r := range role.Rules {
		for _, res := range r.Resources {
			got[res] = append(got[res], r.Verbs...)
		}
	}
	for res := range got {
		slices.Sort(got[res])
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("gateway grants %v, want %v", got, want)
	}
}
