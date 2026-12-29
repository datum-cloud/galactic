// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

const (
	dedicatedEgressGuide = "dedicated-egress.md"
	yamlFence            = "```yaml"
	closeFence           = "```"
	strictFields         = "Strict"
)

// guideManifests returns the body of every yaml fenced block of the guide, in
// document order.
func guideManifests(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "nat", dedicatedEgressGuide))
	if err != nil {
		t.Fatal(err)
	}
	var blocks []string
	var cur bytes.Buffer
	in := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case !in && strings.TrimSpace(line) == yamlFence:
			in = true
			cur.Reset()
		case in && strings.TrimSpace(line) == closeFence:
			in = false
			blocks = append(blocks, cur.String())
		case in:
			cur.WriteString(line + "\n")
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return blocks
}

// guideClient starts an API server that serves the generated EgressExitRule
// and EgressShard CRDs, and the BGPStaticRoute and BGPAdvertisement CRDs the
// guide uses to reach exit prefixes from the border.
func guideClient(t *testing.T) client.Client {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS for isolated API admission tests")
	}
	names := []string{"egressexitrules", "egressshards", "bgpstaticroutes", "bgpadvertisements"}
	crds := make([]*apiextensionsv1.CustomResourceDefinition, 0, len(names))
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "crd", "galactic.datumapis.com_"+name+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		crd := &apiextensionsv1.CustomResourceDefinition{}
		if err := yaml.Unmarshal(data, crd); err != nil {
			t.Fatal(err)
		}
		crds = append(crds, crd)
	}
	environment := &envtest.Environment{CRDs: crds}
	cfg, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Errorf("stop API: %v", err)
		}
	})
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestDedicatedEgressGuideManifestsPassAPIValidation applies every manifest of
// the operator guide, in document order, to an API server that serves the
// generated CRDs. A manifest whose name was already applied is an update, so
// the guide's edit examples also pass the immutability rules.
func TestDedicatedEgressGuideManifestsPassAPIValidation(t *testing.T) {
	blocks := guideManifests(t)
	if len(blocks) == 0 {
		t.Fatal("the guide has no yaml manifests")
	}
	c := guideClient(t)
	ctx := context.Background()
	kinds := map[string]bool{"EgressExitRule": true, "EgressShard": true, "BGPStaticRoute": true, "BGPAdvertisement": true}
	for i, block := range blocks {
		obj := &unstructured.Unstructured{}
		if err := yaml.UnmarshalStrict([]byte(block), &obj.Object); err != nil {
			t.Fatalf("manifest %d does not decode: %v\n%s", i+1, err, block)
		}
		if !kinds[obj.GetKind()] {
			t.Fatalf("manifest %d is a %q, want a kind the guide test serves", i+1, obj.GetKind())
		}
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: obj.GetNamespace()}}
		if err := c.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		current := &unstructured.Unstructured{}
		current.SetGroupVersionKind(obj.GroupVersionKind())
		err := c.Get(ctx, types.NamespacedName{Namespace: obj.GetNamespace(), Name: obj.GetName()}, current)
		switch {
		case apierrors.IsNotFound(err):
			err = c.Create(ctx, obj, client.FieldValidation(strictFields))
		case err == nil:
			obj.SetResourceVersion(current.GetResourceVersion())
			err = c.Update(ctx, obj, client.FieldValidation(strictFields))
		}
		if err != nil {
			t.Errorf("manifest %d (%s) is refused: %v\n%s", i+1, obj.GetName(), err, block)
		}
	}
}
