// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
