// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/external"
	"go.datum.net/galactic/internal/rbaccheck"
)

const (
	// externalProviderID is the EdgeProvider config/tailnet/external
	// registers.
	externalProviderID = "tailnet-external"
	// authKeyField is the key of the auth key in its source Secret.
	authKeyField = "authkey"
)

// externalControlDir is the component that opts a cell into the
// ExternalTailnet reconciler.
var externalControlDir = filepath.Join(repoRoot, "config", "tailnet", "components", "external-control")

// startExternalControlFixture is startPolicyFixture with the external
// provider's namespace and components/external-control applied, as a cell
// running the ExternalTailnet reconciler has them: its RBAC, and its patch
// of the tailnet-control-writes policy.
func startExternalControlFixture(t *testing.T) *policyFixture {
	t.Helper()
	f := startPolicyFixture(t)
	for _, path := range []string{
		filepath.Join(repoRoot, "config", "tailnet", "external", "namespace.yaml"),
		filepath.Join(repoRoot, "config", "tailnet", "external", "edgeprovider.yaml"),
		filepath.Join(externalControlDir, "rbac.yaml"),
	} {
		f.apply(path)
	}
	f.patchFromComponent(externalControlDir, "ValidatingAdmissionPolicy", "tailnet-control-writes")
	return f
}

// patchFromComponent applies the JSON patches the component in dir makes
// to the cluster-scoped object kind/name, as kustomize renders them onto
// config/tailnet. It fails unless the component patches that object.
func (f *policyFixture) patchFromComponent(dir, kind, name string) {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "kustomization.yaml"))
	if err != nil {
		f.t.Fatal(err)
	}
	var k struct {
		Patches []struct {
			Target struct{ Kind, Name string } `json:"target"`
			Patch  string                      `json:"patch"`
		} `json:"patches"`
	}
	if err := yaml.Unmarshal(b, &k); err != nil {
		f.t.Fatal(err)
	}
	ctx := context.Background()
	matched := false
	for _, p := range k.Patches {
		if p.Target.Kind != kind || p.Target.Name != name {
			continue
		}
		matched = true
		ops, err := yaml.YAMLToJSON([]byte(p.Patch))
		if err != nil {
			f.t.Fatal(err)
		}
		patch, err := jsonpatch.DecodePatch(ops)
		if err != nil {
			f.t.Fatal(err)
		}
		obj := &unstructured.Unstructured{}
		obj.SetAPIVersion("admissionregistration.k8s.io/v1")
		obj.SetKind(kind)
		if err := f.admin.Get(ctx, client.ObjectKey{Name: name}, obj); err != nil {
			f.t.Fatal(err)
		}
		doc, err := json.Marshal(obj.Object)
		if err != nil {
			f.t.Fatal(err)
		}
		if doc, err = patch.Apply(doc); err != nil {
			f.t.Fatalf("patch %s %s: %v", kind, name, err)
		}
		if err := json.Unmarshal(doc, &obj.Object); err != nil {
			f.t.Fatal(err)
		}
		if err := f.admin.Update(ctx, obj); err != nil {
			f.t.Fatalf("update %s %s: %v", kind, name, err)
		}
	}
	if !matched {
		f.t.Fatalf("%s patches no %s %s", dir, kind, name)
	}
}

// externalService is an EdgeService of the external provider in the
// tenant namespace, as the ExternalTailnet reconciler issues it.
func (f *policyFixture) externalService() *galacticv1alpha1.EdgeService {
	f.t.Helper()
	svc := f.tenantService()
	svc.Name = "et-office"
	svc.Spec.ProviderRef.Name = externalProviderID
	return svc
}

// TestHostedPolicyRefusesExternalServices shows that a cell without
// components/external-control keeps tailnet-control to the tailnet
// provider: its RBAC lets it write any EdgeService, and the hosted policy
// refuses the external provider's.
func TestHostedPolicyRefusesExternalServices(t *testing.T) {
	f := startPolicyFixture(t)
	refused(t, "external provider EdgeService without external-control",
		createAs(f.control, f.externalService()))
	existing := f.externalService()
	f.create(existing)
	refused(t, "update an external provider EdgeService without external-control", updateAs(f.control, existing))
	refused(t, "delete an external provider EdgeService without external-control", deleteAs(f.control, existing))
}

// TestExternalControlAdmitsExternalServices shows that with
// components/external-control applied, tailnet-control writes the
// external provider's EdgeServices outside galactic-system.
func TestExternalControlAdmitsExternalServices(t *testing.T) {
	f := startExternalControlFixture(t)
	ctx := context.Background()
	svc := f.externalService()
	// The patched policy takes effect a moment after the update.
	deadline := time.Now().Add(15 * time.Second)
	for {
		err := f.control.Create(ctx, svc.DeepCopy(), client.DryRunAll)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("create an external provider EdgeService with external-control: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	allowed(t, "create an external provider EdgeService", f.control.Create(ctx, svc))
	svc.Annotations = map[string]string{"example.com/touched": "true"}
	allowed(t, "update an external provider EdgeService", f.control.Update(ctx, svc))
	allowed(t, "delete an external provider EdgeService", f.control.Delete(ctx, svc))
}

// TestControlRunsExternalReconciler runs the ExternalTailnet reconciler as
// tailnet-control, holding exactly the shipped RBAC and admission
// policies, through an ExternalTailnet's whole life: it issues the
// EdgeService and key copy and writes the status, then withdraws both and
// releases the finalizer on deletion.
func TestControlRunsExternalReconciler(t *testing.T) {
	f := startExternalControlFixture(t)
	ctx := context.Background()

	key := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "corp-key"},
		Data:       map[string][]byte{authKeyField: []byte("tskey-auth-synthetic")},
	}
	f.create(key)
	et := &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "office"},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             f.tailnet.Spec.VPCRef,
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: key.Name, Key: authKeyField},
			Tags:               []string{"tag:datum-test"},
			AdvertisedPrefixes: []string{"2001:db8:7:1::/64"},
		},
	}
	f.create(et)

	r := &external.Reconciler{Client: f.control, Reader: f.control, Provider: externalProviderID,
		ProviderNamespace: externalNS}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(et)}
	// RBAC and admission policies take effect a moment after they are
	// created, so the first pass is retried for a while.
	reconcile := func(what string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			_, err := r.Reconcile(ctx, req)
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s as tailnet-control: %v", what, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	reconcile("reconcile")

	var live galacticv1alpha1.ExternalTailnet
	allowed(t, "read the ExternalTailnet", f.admin.Get(ctx, req.NamespacedName, &live))
	var svc galacticv1alpha1.EdgeService
	allowed(t, "read the issued EdgeService", f.admin.Get(ctx,
		types.NamespacedName{Namespace: tenantNS, Name: external.ServiceName(et.Name)}, &svc))
	if svc.Spec.ProviderRef.Name != externalProviderID {
		t.Errorf("EdgeService grants %q, want %q", svc.Spec.ProviderRef.Name, externalProviderID)
	}
	var cp corev1.Secret
	allowed(t, "read the key copy", f.admin.Get(ctx,
		types.NamespacedName{Namespace: externalNS, Name: external.KeyCopyName(live.UID)}, &cp))
	if len(live.Status.Conditions) == 0 {
		t.Error("the reconciler wrote no status")
	}

	allowed(t, "delete the ExternalTailnet", f.admin.Delete(ctx, &live))
	reconcile("finalize")
	if err := f.admin.Get(ctx, req.NamespacedName, &live); err == nil {
		t.Errorf("ExternalTailnet still exists with finalizers %v", live.Finalizers)
	}
	for _, obj := range []client.Object{&svc, &cp} {
		if err := f.admin.Get(ctx, client.ObjectKeyFromObject(obj), obj); err == nil {
			t.Errorf("%T %s survived the ExternalTailnet", obj, obj.GetName())
		}
	}
}

// TestControlExternalAccess checks the reads the reconciler's informers
// make in every namespace, that tailnet-control writes Secrets only in the
// external provider's namespace, and that the policy refuses it the
// external provider's objects in the gateway namespace.
func TestControlExternalAccess(t *testing.T) {
	f := startExternalControlFixture(t)
	user, groups := rbaccheck.ServiceAccount(tailnetNS, controlSA)
	const group = "galactic.datumapis.com"
	allowedCalls := append(
		rbaccheck.Each(rbaccheck.Read, group, "", "externaltailnets", "externaltailnetreports",
			"externaltailnetpeers", "edgeattachments", "edgeroutes", "edgeinstances", "edgeservices", "vpcs", "vpcattachments"),
		rbaccheck.Each(rbaccheck.Read, "", "", "secrets")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Patch, rbaccheck.Update}, group, tenantNS, "externaltailnets")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Update}, group, tenantNS, "externaltailnets/status",
			"externaltailnets/finalizers")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, "", externalNS, "secrets")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Patch, rbaccheck.Update}, group, externalNS,
			"externaltailnetpeers/status")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{"deletecollection"}, group, externalNS, "externaltailnetpeers")...)
	denied := rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, "", tenantNS,
		"secrets")
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, group,
		tenantNS, "externaltailnetreports")...)
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, group,
		externalNS, "externaltailnetpeers")...)
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Update}, group, tenantNS,
		"externaltailnetpeers/status")...)
	rbaccheck.Check(t, f.admin, user, groups, allowedCalls, denied)

	gatewayService := f.slotService(0)
	gatewayService.Spec.ProviderRef.Name = externalProviderID
	refused(t, "external provider EdgeService in galactic-system", createAs(f.control, gatewayService))
	listener := tailnet.DesiredSlotListener(f.slots, 0)
	listener.Spec.ProviderRef.Name = externalProviderID
	refused(t, "external provider EdgeListener", createAs(f.control, listener))
}
