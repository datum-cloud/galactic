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
	"strconv"
	"strings"
	"testing"

	jsonpatch "github.com/evanphx/json-patch/v5"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// Namespaces the tailnet bundles write to: the gateway namespace the slot
// objects live in, and each provider's own.
const (
	tailnetGatewayNS  = "galactic-system"
	tailnetHostedNS   = "tailnet-system"
	tailnetExternalNS = "tailnet-external"
	// tailnetProviderSA is the ServiceAccount both providers run as.
	tailnetProviderSA = "tailnet-provider"
	tailnetControlSA  = "tailnet-control"
)

// tailnetBundles are the kustomizations config/tailnet ships, and the
// render fixtures that compose the workloads: both hosted workloads with
// the slot listeners, and the control server running the ExternalTailnet
// reconciler beside the external provider. Only the approval bundles may
// hold an EdgeProviderApproval, each for its own provider.
var tailnetBundles = []struct {
	dir string
	// approves is the provider the bundle approves, if any.
	approves string
	// external is set when tailnet-control must run the ExternalTailnet
	// reconciler.
	external bool
}{
	{dir: "config/tailnet"},
	{dir: "config/tailnet/approval", approves: tailnetName},
	{dir: "config/tailnet/control"},
	{dir: "config/tailnet/provider"},
	{dir: "config/tailnet/external"},
	{dir: "config/tailnet/external/approval", approves: "tailnet-external"},
	{dir: "tests/manifests/tailnet/slot-listeners"},
	{dir: "tests/manifests/tailnet/external", external: true},
}

// TestTailnetBundles renders each tailnet base, has the API server admit
// every object it holds, and checks that the provider bundles never
// approve a provider, that no workload pod reaches into its node, and that
// the external provider reads Secrets only in its own namespace.
func TestTailnetBundles(t *testing.T) {
	c, _ := startAPIServer(t)
	ctx := context.Background()
	repo := filepath.Join("..", "..")
	for _, ns := range []string{tailnetHostedNS, tailnetExternalNS, tailnetGatewayNS} {
		obj := &unstructured.Unstructured{}
		obj.SetAPIVersion("v1")
		obj.SetKind("Namespace")
		obj.SetName(ns)
		if err := c.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	tally := &bundleTally{providerAccounts: map[string][]string{}}
	for _, b := range tailnetBundles {
		objs := renderKustomization(t, filepath.Join(repo, b.dir), nil)
		if len(objs) == 0 {
			t.Fatalf("%s renders nothing", b.dir)
		}
		checkSecretsScope(t, b.dir, objs, tailnetExternalNS, tailnetProviderSA)
		checkSecretsScope(t, b.dir, objs, tailnetHostedNS, tailnetControlSA)
		for _, obj := range objs {
			id := b.dir + ": " + obj.GetKind() + " " + obj.GetName()
			checkApproval(t, id, obj, b.approves)
			if obj.GetKind() == "Namespace" {
				// Created above; a dry run of it would be refused.
				continue
			}
			if err := c.Create(ctx, obj.DeepCopy(), client.DryRunAll); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Errorf("%s is not admitted: %v", id, err)
			}
			tally.check(t, id, obj, b.external)
		}
	}
	if tally.hostedPods != 2 {
		t.Errorf("hosted tailnet-provider StatefulSet rendered %d times, want 2 (provider and slot-listeners)",
			tally.hostedPods)
	}
	if tally.externalPods != 2 {
		t.Errorf("external tailnet-provider StatefulSet rendered %d times, want 2 (external and its fixture)",
			tally.externalPods)
	}
	if tally.externalControls != 1 {
		t.Errorf("tailnet-control rendered %d times with the external reconciler, want 1", tally.externalControls)
	}
	// config/tailnet holds the hosted policy, and the external fixture the
	// policy components/external-control widens.
	if tally.controlPolicies != 2 {
		t.Errorf("tailnet-control-writes rendered %d times, want 2 (config/tailnet and the external fixture)",
			tally.controlPolicies)
	}
	// The provider pods run as the account the registration names, so the
	// approval binds the provider role, and the provider policies, to them.
	for provider, want := range map[string][]string{
		tailnetName:        {tailnetHostedNS + "/tailnet-provider"},
		"tailnet-external": {tailnetExternalNS + "/tailnet-provider"},
	} {
		if got := tally.providerAccounts[provider]; !slices.Equal(got, want) {
			t.Errorf("EdgeProvider %s serviceAccounts = %v, want %v", provider, got, want)
		}
	}
}

// checkApproval fails when obj approves a provider outside an approval
// bundle, approves another provider than approves names, or is anything
// but the approval inside an approval bundle.
func checkApproval(t *testing.T, id string, obj *unstructured.Unstructured, approves string) {
	t.Helper()
	isApproval := obj.GetKind() == "EdgeProviderApproval"
	switch {
	case isApproval && approves == "":
		t.Errorf("%s: only an approval bundle may approve a provider", id)
	case isApproval && obj.GetName() != approves:
		t.Errorf("%s: the bundle approves %s, not %s", id, approves, obj.GetName())
	case !isApproval && approves != "":
		t.Errorf("%s: the approval bundle holds only the approval", id)
	}
}

// bundleTally counts what TestTailnetBundles must find across the
// bundles, and checks each workload, policy and registration as it is
// seen.
type bundleTally struct {
	hostedPods, externalPods, externalControls, controlPolicies int
	// providerAccounts maps each EdgeProvider to its serviceAccounts.
	providerAccounts map[string][]string
}

// check checks obj by kind. external is set for a bundle in which
// tailnet-control must run the ExternalTailnet reconciler.
func (b *bundleTally) check(t *testing.T, id string, obj *unstructured.Unstructured, external bool) {
	t.Helper()
	switch obj.GetKind() {
	case "Deployment":
		var d appsv1.Deployment
		fromUnstructured(t, obj, &d)
		checkIsolatedPod(t, id, d.Spec.Template.Spec)
		if d.Name == "tailnet-control" && external {
			b.externalControls++
			checkArgs(t, id, d.Spec.Template.Spec.Containers[0].Args,
				[]string{"--external-provider=tailnet-external", "--external-provider-namespace=" + tailnetExternalNS},
				nil)
		}
	case "StatefulSet":
		var s appsv1.StatefulSet
		fromUnstructured(t, obj, &s)
		checkIsolatedPod(t, id, s.Spec.Template.Spec)
		switch {
		case s.Name != tailnetProviderSA:
		case s.Namespace == tailnetExternalNS:
			b.externalPods++
			checkExternalProviderPod(t, id, &s)
		default:
			b.hostedPods++
			checkProviderPod(t, id, s.Spec.Template.Spec)
		}
	case "ValidatingAdmissionPolicy":
		if obj.GetName() == "tailnet-control-writes" {
			b.controlPolicies++
			checkControlWritesPolicy(t, id, obj, external)
		}
	case "EdgeProvider":
		sas, _, _ := unstructured.NestedSlice(obj.Object, "spec", "serviceAccounts")
		accounts := make([]string, 0, len(sas))
		for _, sa := range sas {
			m, _ := sa.(map[string]any)
			accounts = append(accounts, m["namespace"].(string)+"/"+m["name"].(string))
		}
		b.providerAccounts[obj.GetName()] = accounts
	}
}

// checkControlWritesPolicy checks that tailnet-control-writes admits the
// external provider in every validation when external is set, and in none
// otherwise: the hosted base must keep tailnet-control to the tailnet
// provider, since its RBAC alone lets it write any EdgeService.
func checkControlWritesPolicy(t *testing.T, id string, obj *unstructured.Unstructured, external bool) {
	t.Helper()
	validations, _, _ := unstructured.NestedSlice(obj.Object, "spec", "validations")
	if len(validations) != 2 {
		t.Fatalf("%s: %d validations, want 2", id, len(validations))
	}
	for i, v := range validations {
		m, _ := v.(map[string]any)
		expr, _ := m["expression"].(string)
		if admits := strings.Contains(expr, "'"+tailnetExternalNS+"'"); admits != external {
			t.Errorf("%s: validation %d admits the external provider = %t, want %t", id, i, admits, external)
		}
	}
}

// checkArgs fails when args lack any of want or hold an argument starting
// with any of refused.
func checkArgs(t *testing.T, id string, args, want, refused []string) {
	t.Helper()
	for _, w := range want {
		if !slices.Contains(args, w) {
			t.Errorf("%s: args %v lack %s", id, args, w)
		}
	}
	for _, a := range args {
		for _, r := range refused {
			if strings.HasPrefix(a, r) {
				t.Errorf("%s: args hold %s", id, a)
			}
		}
	}
}

// checkExternalProviderPod checks the external provider pod: it runs
// external mode as EdgeProvider/tailnet-external, with --slots equal to
// replicas, gets /dev/net/tun from the device plugin, and holds no
// tailnet-control token or Secret volume, since its auth keys are copies it
// reads through the API in its own namespace.
func checkExternalProviderPod(t *testing.T, id string, s *appsv1.StatefulSet) {
	t.Helper()
	spec := s.Spec.Template.Spec
	if spec.ServiceAccountName != tailnetProviderSA {
		t.Errorf("%s: runs as %q, want tailnet-provider", id, spec.ServiceAccountName)
	}
	replicas := int32(1)
	if s.Spec.Replicas != nil {
		replicas = *s.Spec.Replicas
	}
	checkArgs(t, id, spec.Containers[0].Args,
		[]string{"--mode=external", "--provider=tailnet-external", "--slots=" + strconv.Itoa(int(replicas))},
		[]string{"--control-url", "--control-token", "--slot-namespace"})
	if _, ok := spec.Containers[0].Resources.Limits["devic.es/tun"]; !ok {
		t.Errorf("%s: does not request the TUN device plugin's resource", id)
	}
	for _, v := range spec.Volumes {
		if v.Secret != nil {
			t.Errorf("%s: volume %s mounts Secret %s", id, v.Name, v.Secret.SecretName)
		}
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if src.ServiceAccountToken != nil || src.Secret != nil {
				t.Errorf("%s: volume %s projects a token or Secret", id, v.Name)
			}
		}
	}
}

// checkSecretsScope fails when objs bind the ServiceAccount namespace/name
// a role granting any access to Secrets outside namespace: a ClusterRole
// bound cluster-wide, or a Role in another namespace.
func checkSecretsScope(t *testing.T, dir string, objs []*unstructured.Unstructured, namespace, name string) {
	t.Helper()
	type roleKey struct{ kind, namespace, name string }
	grantsSecrets := map[roleKey]bool{}
	for _, obj := range objs {
		if obj.GetKind() != "Role" && obj.GetKind() != "ClusterRole" {
			continue
		}
		var role rbacv1.ClusterRole
		fromUnstructured(t, obj, &role)
		for _, r := range role.Rules {
			if (slices.Contains(r.APIGroups, "") || slices.Contains(r.APIGroups, "*")) &&
				(slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "*")) {
				grantsSecrets[roleKey{obj.GetKind(), obj.GetNamespace(), obj.GetName()}] = true
			}
		}
	}
	for _, obj := range objs {
		kind := obj.GetKind()
		if kind != "RoleBinding" && kind != "ClusterRoleBinding" {
			continue
		}
		var b rbacv1.RoleBinding
		fromUnstructured(t, obj, &b)
		if !slices.ContainsFunc(b.Subjects, func(s rbacv1.Subject) bool {
			return s.Kind == rbacv1.ServiceAccountKind && s.Namespace == namespace && s.Name == name
		}) {
			continue
		}
		roleNS := ""
		if b.RoleRef.Kind == "Role" {
			roleNS = obj.GetNamespace()
		}
		if !grantsSecrets[roleKey{b.RoleRef.Kind, roleNS, b.RoleRef.Name}] {
			continue
		}
		if kind == "ClusterRoleBinding" || obj.GetNamespace() != tailnetExternalNS {
			t.Errorf("%s: %s %s gives %s/%s Secrets outside %s", dir, kind, obj.GetName(), namespace, name,
				tailnetExternalNS)
		}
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
	if spec.ServiceAccountName != tailnetProviderSA {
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
