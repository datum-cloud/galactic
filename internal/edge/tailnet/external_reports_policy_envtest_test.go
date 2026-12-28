// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet/edgeprovider"
)

const (
	externalNS = "tailnet-external"
	podUIDKey  = "authentication.kubernetes.io/pod-uid"
	// Synthetic pod and service UIDs.
	podA       = "11111111-1111-1111-1111-111111111111"
	podB       = "22222222-2222-2222-2222-222222222222"
	serviceUID = "33333333-3333-3333-3333-333333333333"
)

// startReportPolicyAPI starts an API server with the CRDs and
// config/tailnet/components/external-reports applied. It returns an admin
// client and pod, which makes a client acting as the provider's
// ServiceAccount with a token issued for the pod uid.
func startReportPolicyAPI(t *testing.T) (client.Client, func(uid string) client.Client) {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KUBEBUILDER_ASSETS not set in CI")
		}
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	te := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join(repoRoot, "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := te.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = te.Stop() })
	cfg.Wrap(retryUnsyncedPolicy)
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	pod := func(uid string) client.Client {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{
			UserName: "system:serviceaccount:" + externalNS + ":" + providerSA,
			Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + externalNS, "system:authenticated"},
			Extra:    map[string][]string{podUIDKey: {uid}},
		}
		cl, err := client.New(c, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		return cl
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, ns := range []string{externalNS, tenantNS} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(repoRoot, "config", "tailnet", "components", "external-reports")
	for _, f := range []string{"rbac.yaml", "policies.yaml"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		for doc := range strings.SplitSeq(string(b), "\n---\n") {
			obj := &unstructured.Unstructured{}
			if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if len(obj.Object) == 0 {
				continue
			}
			if err := admin.Create(ctx, obj); err != nil {
				t.Fatalf("apply %s %s: %v", f, obj.GetName(), err)
			}
		}
	}
	return admin, pod
}

// TestExternalReportPolicy: with config/tailnet/components/external-reports
// applied, a provider pod writes and deletes only the reports naming it,
// creates one only under the name derived from its pod and service, and
// reads the key copies in its namespace but no other namespace's Secrets.
func TestExternalReportPolicy(t *testing.T) {
	admin, pod := startReportPolicyAPI(t)
	ctx := context.Background()
	report := func(name, podUID string) *galacticv1alpha1.ExternalTailnetReport {
		return &galacticv1alpha1.ExternalTailnetReport{
			ObjectMeta: metav1.ObjectMeta{Namespace: externalNS, Name: name},
			Spec: galacticv1alpha1.ExternalTailnetReportSpec{
				PodUID:      podUID,
				InstanceRef: galacticv1alpha1.EdgeInstanceReference{Name: "ei-" + podUID},
				ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: tenantNS, Name: "et-corp",
					UID: serviceUID},
			},
		}
	}
	nameA, nameB := edgeprovider.ReportName(podA, serviceUID), edgeprovider.ReportName(podB, serviceUID)
	a, b := pod(podA), pod(podB)

	// The policy takes effect a moment after it is created: wait until it
	// refuses pod A a report naming pod B.
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := a.Create(ctx, report(nameB, podB))
		// RBAC grants the create, so a refusal is the policy's.
		if apierrors.IsInvalid(err) {
			break
		}
		if err == nil {
			_ = admin.Delete(ctx, report(nameB, podB))
		}
		if time.Now().After(deadline) {
			t.Fatalf("pod A created pod B's report: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	if err := a.Create(ctx, report(nameA, podA)); err != nil {
		t.Fatalf("pod A could not create its own report: %v", err)
	}
	if err := a.Create(ctx, report("etr-"+podA+"-other", podA)); err == nil {
		t.Error("pod A created a report under a name not derived from its pod and service")
	}
	if err := b.Create(ctx, report(nameB, podB)); err != nil {
		t.Fatalf("pod B could not create its own report: %v", err)
	}

	var mine galacticv1alpha1.ExternalTailnetReport
	if err := a.Get(ctx, client.ObjectKey{Namespace: externalNS, Name: nameA}, &mine); err != nil {
		t.Fatal(err)
	}
	mine.Spec.Registered = true
	if err := a.Update(ctx, &mine); err != nil {
		t.Errorf("pod A could not update its own report: %v", err)
	}
	var theirs galacticv1alpha1.ExternalTailnetReport
	if err := a.Get(ctx, client.ObjectKey{Namespace: externalNS, Name: nameB}, &theirs); err != nil {
		t.Fatal(err)
	}
	theirs.Spec.Registered = true
	if err := a.Update(ctx, &theirs); err == nil {
		t.Error("pod A updated pod B's report")
	}
	if err := a.Delete(ctx, &theirs); err == nil {
		t.Error("pod A deleted pod B's report")
	}
	if err := a.Delete(ctx, &mine); err != nil {
		t.Errorf("pod A could not delete its own report: %v", err)
	}

	// The key copies in its namespace are readable; Secrets elsewhere are
	// not.
	for _, ns := range []string{externalNS, tenantNS} {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "etk-" + serviceUID},
			Data: map[string][]byte{"authkey": []byte("tskey-auth-kTEST")}}
		if err := admin.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	var s corev1.Secret
	if err := a.Get(ctx, client.ObjectKey{Namespace: externalNS, Name: "etk-" + serviceUID}, &s); err != nil {
		t.Errorf("the provider cannot read a key copy in its namespace: %v", err)
	}
	err := a.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: "etk-" + serviceUID}, &s)
	if !apierrors.IsForbidden(err) {
		t.Errorf("reading a Secret in another namespace: %v, want forbidden", err)
	}
}
