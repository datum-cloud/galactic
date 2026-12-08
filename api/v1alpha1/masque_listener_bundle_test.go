// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestMASQUEPublicListenerBundle creates the EdgeService and EdgeListener
// that config/masque/provider/components/public-listener ships, so the
// bundle's placeholders stay valid against the CRDs an overlay patches.
func TestMASQUEPublicListenerBundle(t *testing.T) {
	c, dyn := startAPIServer(t)
	ctx := context.Background()
	dir := filepath.Join("..", "..", "config", "masque", "provider", "components", "public-listener")

	ns := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "galactic-system"},
	}}
	if _, err := dyn.Resource(schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}).
		Create(ctx, ns, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		file string
		obj  func() client.Object
	}{
		{"trafficpolicy.yaml", func() client.Object { return &galacticv1alpha1.TrafficPolicy{} }},
		{"edgeservice.yaml", func() client.Object { return &galacticv1alpha1.EdgeService{} }},
		{"edgelistener.yaml", func() client.Object { return &galacticv1alpha1.EdgeListener{} }},
	} {
		b, err := os.ReadFile(filepath.Join(dir, f.file))
		if err != nil {
			t.Fatal(err)
		}
		for i, doc := range strings.Split(string(b), "\n---\n") {
			obj := f.obj()
			if err := yaml.UnmarshalStrict([]byte(doc), obj); err != nil {
				t.Fatalf("%s document %d: %v", f.file, i, err)
			}
			if err := c.Create(ctx, obj); err != nil {
				t.Fatalf("%s document %d is not admitted: %v", f.file, i, err)
			}
		}
	}
}

// TestMASQUEPublicListenerProviderUnprivileged renders config/masque/provider
// with components/public-listener, as a cell overlay does, and checks that
// the provider pods ask the node for nothing: no host namespace, hostPath
// volume, host port, privileged container or added capability. It also
// checks that the component starts the provider on the listener, and that
// the render ships no Service for clients to reach instead.
func TestMASQUEPublicListenerProviderUnprivileged(t *testing.T) {
	dir := filepath.Join("..", "..", "config", "masque", "provider")
	objs := renderKustomization(t, filepath.Join(dir, "components", "public-listener"),
		renderKustomization(t, dir, nil))
	var deployment *appsv1.Deployment
	for _, obj := range objs {
		switch {
		case obj.GetKind() == "Service":
			t.Errorf("the bundle ships Service %s/%s", obj.GetNamespace(), obj.GetName())
		case obj.GetKind() == "Deployment" && obj.GetName() == "masque-provider":
			deployment = &appsv1.Deployment{}
			fromUnstructured(t, obj, deployment)
		}
	}
	if deployment == nil {
		t.Fatal("the bundle has no masque-provider Deployment")
	}
	spec := deployment.Spec.Template.Spec
	if spec.HostNetwork || spec.HostPID || spec.HostIPC {
		t.Errorf("the pod shares a host namespace: hostNetwork=%v hostPID=%v hostIPC=%v",
			spec.HostNetwork, spec.HostPID, spec.HostIPC)
	}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			t.Errorf("volume %s mounts host path %s", v.Name, v.HostPath.Path)
		}
	}
	for _, c := range slices.Concat(spec.InitContainers, spec.Containers) {
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				t.Errorf("container %s binds host port %d", c.Name, p.HostPort)
			}
		}
		sc := c.SecurityContext
		if sc == nil {
			continue
		}
		if sc.Privileged != nil && *sc.Privileged {
			t.Errorf("container %s is privileged", c.Name)
		}
		if sc.Capabilities != nil && len(sc.Capabilities.Add) > 0 {
			t.Errorf("container %s adds capabilities %v", c.Name, sc.Capabilities.Add)
		}
	}
	if !slices.ContainsFunc(spec.Containers, func(c corev1.Container) bool {
		return slices.Contains(c.Args, "--listener-service=galactic-system/masque-ingress")
	}) {
		t.Error("no container starts the provider with --listener-service=galactic-system/masque-ingress")
	}
}
