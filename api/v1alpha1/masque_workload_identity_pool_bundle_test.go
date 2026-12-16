// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestMASQUEWorkloadIdentityPoolBundle creates the EdgeService that
// config/masque/workload-identity-pool ships, so the bundle's placeholders
// stay valid against the CRD an overlay patches.
func TestMASQUEWorkloadIdentityPoolBundle(t *testing.T) {
	c, dyn := startAPIServer(t)
	ctx := context.Background()
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "masque", "workload-identity-pool", "edgeservice.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	svc := &galacticv1alpha1.EdgeService{}
	if err := yaml.UnmarshalStrict(b, svc); err != nil {
		t.Fatal(err)
	}
	ns := &unstructured.Unstructured{}
	ns.SetAPIVersion("v1")
	ns.SetKind("Namespace")
	ns.SetName(svc.Namespace)
	if _, err := dyn.Resource(schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}).
		Create(ctx, ns, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, svc); err != nil {
		t.Fatalf("the pool's EdgeService is not admitted: %v", err)
	}
}
