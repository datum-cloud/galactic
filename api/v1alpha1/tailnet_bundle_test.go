// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	jsonpatch "github.com/evanphx/json-patch/v5"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// tailnetGatewayNS is the gateway namespace the slot objects live in.
const tailnetGatewayNS = "galactic-system"

// tailnetBundles are the kustomizations config/tailnet ships, and the
// render fixture that composes both workloads with the slot listeners.
// Only approval may hold an EdgeProviderApproval.
var tailnetBundles = []struct {
	dir      string
	approval bool
}{
	{dir: "config/tailnet"},
	{dir: "config/tailnet/approval", approval: true},
	{dir: "config/tailnet/control"},
	{dir: "config/tailnet/provider"},
	{dir: "tests/manifests/tailnet/slot-listeners"},
}

// TestTailnetBundles renders each tailnet base, has the API server admit
// every object it holds, and checks that the provider bundles never
// approve the provider and that no workload pod reaches into its node.
func TestTailnetBundles(t *testing.T) {
	c, _ := startAPIServer(t)
	ctx := context.Background()
	repo := filepath.Join("..", "..")
	for _, ns := range []string{"tailnet-system", tailnetGatewayNS} {
		obj := &unstructured.Unstructured{}
		obj.SetAPIVersion("v1")
		obj.SetKind("Namespace")
		obj.SetName(ns)
		if err := c.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	var providerAccounts []string
	var providerPods int
	for _, b := range tailnetBundles {
		objs := renderKustomization(t, filepath.Join(repo, b.dir), nil)
		if len(objs) == 0 {
			t.Fatalf("%s renders nothing", b.dir)
		}
		for _, obj := range objs {
			id := b.dir + ": " + obj.GetKind() + " " + obj.GetName()
			isApproval := obj.GetKind() == "EdgeProviderApproval"
			switch {
			case isApproval && !b.approval:
				t.Errorf("%s: only config/tailnet/approval may approve the provider", id)
			case !isApproval && b.approval:
				t.Errorf("%s: the approval bundle holds only the approval", id)
			}
			if obj.GetKind() == "Namespace" {
				// Created above; a dry run of it would be refused.
				continue
			}
			if err := c.Create(ctx, obj.DeepCopy(), client.DryRunAll); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Errorf("%s is not admitted: %v", id, err)
			}
			switch obj.GetKind() {
			case "Deployment":
				var d appsv1.Deployment
				fromUnstructured(t, obj, &d)
				checkIsolatedPod(t, id, d.Spec.Template.Spec)
			case "StatefulSet":
				var s appsv1.StatefulSet
				fromUnstructured(t, obj, &s)
				checkIsolatedPod(t, id, s.Spec.Template.Spec)
				if s.Name == "tailnet-provider" {
					providerPods++
					checkProviderPod(t, id, s.Spec.Template.Spec)
				}
			case "EdgeProvider":
				sas, _, _ := unstructured.NestedSlice(obj.Object, "spec", "serviceAccounts")
				for _, sa := range sas {
					m, _ := sa.(map[string]any)
					providerAccounts = append(providerAccounts, m["namespace"].(string)+"/"+m["name"].(string))
				}
			}
		}
	}
	if providerPods != 2 {
		t.Errorf("tailnet-provider StatefulSet rendered %d times, want 2 (provider and slot-listeners)", providerPods)
	}
	// The provider pods run as the account the registration names, so the
	// approval binds the provider role, and the provider policies, to them.
	if want := []string{"tailnet-system/tailnet-provider"}; !slices.Equal(providerAccounts, want) {
		t.Errorf("EdgeProvider serviceAccounts = %v, want %v", providerAccounts, want)
	}
}

// checkIsolatedPod fails when the pod shares a host namespace, mounts a
// host path, binds a host port, or a container can gain a capability or
// privilege.
func checkIsolatedPod(t *testing.T, id string, spec corev1.PodSpec) {
	t.Helper()
	if spec.HostNetwork || spec.HostPID || spec.HostIPC || spec.HostUsers != nil && *spec.HostUsers {
		t.Errorf("%s: pod shares a host namespace", id)
	}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			t.Errorf("%s: volume %s mounts host path %s", id, v.Name, v.HostPath.Path)
		}
	}
	if sc := spec.SecurityContext; sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot {
		t.Errorf("%s: pod does not require a non-root user", id)
	}
	for _, ctr := range slices.Concat(spec.InitContainers, spec.Containers) {
		for _, p := range ctr.Ports {
			if p.HostPort != 0 {
				t.Errorf("%s: container %s binds host port %d", id, ctr.Name, p.HostPort)
			}
		}
		sc := ctr.SecurityContext
		switch {
		case sc == nil:
			t.Errorf("%s: container %s has no security context", id, ctr.Name)
			continue
		case sc.Privileged != nil && *sc.Privileged:
			t.Errorf("%s: container %s is privileged", id, ctr.Name)
		case sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation:
			t.Errorf("%s: container %s allows privilege escalation", id, ctr.Name)
		}
		// NET_ADMIN, BPF and every other capability: none is added, and
		// the runtime's defaults are dropped.
		if sc.Capabilities == nil || len(sc.Capabilities.Add) > 0 ||
			!slices.Contains(sc.Capabilities.Drop, corev1.Capability("ALL")) {
			t.Errorf("%s: container %s does not drop every capability and add none", id, ctr.Name)
		}
	}
}

// checkProviderPod checks what the provider pod needs from the cell
// instead of its node: /dev/net/tun from the device plugin, and a token for
// tailnet-control's audience.
func checkProviderPod(t *testing.T, id string, spec corev1.PodSpec) {
	t.Helper()
	if spec.ServiceAccountName != "tailnet-provider" {
		t.Errorf("%s: runs as %q, want tailnet-provider", id, spec.ServiceAccountName)
	}
	if _, ok := spec.Containers[0].Resources.Limits["devic.es/tun"]; !ok {
		t.Errorf("%s: does not request the TUN device plugin's resource", id)
	}
	var audience string
	for _, v := range spec.Volumes {
		if v.Projected == nil {
			continue
		}
		for _, s := range v.Projected.Sources {
			if s.ServiceAccountToken != nil {
				audience = s.ServiceAccountToken.Audience
			}
		}
	}
	if audience != "tailnet-control" {
		t.Errorf("%s: projected token audience %q, want tailnet-control", id, audience)
	}
}

func fromUnstructured(t *testing.T, obj *unstructured.Unstructured, into any) {
	t.Helper()
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(obj.Object, into, true); err != nil {
		t.Fatalf("%s %s: %v", obj.GetKind(), obj.GetName(), err)
	}
}

// kustomization is the part of a kustomization.yaml the tailnet bundles
// use: resource files and directories, components, and inline JSON patches
// selected by kind and name.
type kustomization struct {
	Resources  []string `json:"resources"`
	Components []string `json:"components"`
	Patches    []struct {
		Target struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"target"`
		Patch string `json:"patch"`
	} `json:"patches"`
}

// renderKustomization renders dir onto objs, as kustomize build does for
// what the tailnet bundles use: its resources are added, each component is
// rendered onto the result, then its patches are applied. A patch must
// match an object, so a renamed target fails rather than doing nothing.
func renderKustomization(t *testing.T, dir string, objs []*unstructured.Unstructured) []*unstructured.Unstructured {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "kustomization.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var k kustomization
	if err := yaml.Unmarshal(b, &k); err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	for _, r := range k.Resources {
		p := filepath.Join(dir, r)
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			objs = append(objs, renderKustomization(t, p, nil)...)
			continue
		}
		objs = append(objs, readManifest(t, p)...)
	}
	for _, c := range k.Components {
		objs = renderKustomization(t, filepath.Join(dir, c), objs)
	}
	for _, p := range k.Patches {
		ops, err := yaml.YAMLToJSON([]byte(p.Patch))
		if err != nil {
			t.Fatalf("%s: patch of %s %s: %v", dir, p.Target.Kind, p.Target.Name, err)
		}
		patch, err := jsonpatch.DecodePatch(ops)
		if err != nil {
			t.Fatalf("%s: patch of %s %s: %v", dir, p.Target.Kind, p.Target.Name, err)
		}
		matched := false
		for _, obj := range objs {
			if obj.GetKind() != p.Target.Kind || obj.GetName() != p.Target.Name {
				continue
			}
			matched = true
			doc, err := json.Marshal(obj.Object)
			if err != nil {
				t.Fatal(err)
			}
			if doc, err = patch.Apply(doc); err != nil {
				t.Fatalf("%s: patch of %s %s: %v", dir, p.Target.Kind, p.Target.Name, err)
			}
			obj.Object = map[string]any{}
			if err := json.Unmarshal(doc, &obj.Object); err != nil {
				t.Fatal(err)
			}
		}
		if !matched {
			t.Fatalf("%s: patch target %s %s matches nothing", dir, p.Target.Kind, p.Target.Name)
		}
	}
	return objs
}

// readManifest returns the objects in a multi-document YAML file.
func readManifest(t *testing.T, path string) []*unstructured.Unstructured {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var objs []*unstructured.Unstructured
	for doc := range strings.SplitSeq(string(b), "\n---\n") {
		obj := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(obj.Object) == 0 {
			continue
		}
		objs = append(objs, obj)
	}
	return objs
}
