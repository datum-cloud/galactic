// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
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
	authKeyField  = "authkey"
	authKeySecret = "corp-key"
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
		filepath.Join(externalControlDir, "policies.yaml"),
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
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: authKeySecret},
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
			res, err := r.Reconcile(ctx, req)
			if err == nil && res.RequeueAfter != time.Second {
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
	f.dropClusterSecretRule()
	user, groups := rbaccheck.ServiceAccount(tailnetNS, controlSA)
	const group = "galactic.datumapis.com"
	allowedCalls := append(
		rbaccheck.Each(rbaccheck.Read, group, "", "externaltailnets", "externaltailnetreports",
			"externaltailnetpeers", "edgeattachments", "edgeroutes", "edgeinstances", "edgeservices", "vpcs", "vpcattachments"),
		rbaccheck.Each([]string{rbaccheck.Get}, "", externalNS, "secrets")...)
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
		rbaccheck.Each([]string{rbaccheck.Delete, "deletecollection"}, group, externalNS, "externaltailnetpeers")...)
	denied := rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, "", tenantNS,
		"secrets")
	for _, ns := range []string{"", tenantNS, gatewayNS, tailnetNS} {
		denied = append(denied, rbaccheck.Each(rbaccheck.Read, "", ns, "secrets")...)
	}
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.List, rbaccheck.Watch}, "", externalNS, "secrets")...)
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Create}, group, "", "externaltailnets")...)
	denied = append(denied, rbaccheck.Each(rbaccheck.Read, "rbac.authorization.k8s.io", "", "rolebindings")...)
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Update, rbaccheck.Patch}, "rbac.authorization.k8s.io",
		"", "rolebindings")...)
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, group,
		tenantNS, "externaltailnetreports")...)
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update}, group,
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

func (f *policyFixture) dropClusterSecretRule() {
	f.t.Helper()
	ctx := context.Background()
	var role rbacv1.ClusterRole
	if err := f.admin.Get(ctx, types.NamespacedName{Name: "tailnet-control-external"}, &role); err != nil {
		f.t.Fatal(err)
	}
	before := len(role.Rules)
	role.Rules = slices.DeleteFunc(role.Rules, func(r rbacv1.PolicyRule) bool {
		return slices.Contains(r.Resources, "secrets")
	})
	if len(role.Rules) != before-1 {
		f.t.Fatalf("tailnet-control-external holds %d Secret rules, want 1", before-len(role.Rules))
	}
	if err := f.admin.Update(ctx, &role); err != nil {
		f.t.Fatal(err)
	}
	f.eventually("the cluster-wide Secret grant to end", func() bool {
		return apierrors.IsForbidden(f.control.List(ctx, &corev1.SecretList{}))
	})
}

func (f *policyFixture) startExternalReconciler(interval time.Duration) {
	f.t.Helper()
	mgr, err := ctrl.NewManager(actingAs(f.cfg, controlSA), ctrl.Options{
		Scheme:                 f.control.Scheme(),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Controller:             config.Controller{SkipNameValidation: new(true)},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	r := &external.Reconciler{Client: f.control, Reader: mgr.GetClient(), Provider: externalProviderID,
		ProviderNamespace: externalNS, KeyInterval: interval, SweepInterval: interval}
	if err := r.SetupWithManager(mgr); err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	f.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			f.t.Errorf("manager: %v", err)
		}
	})
}

func (f *policyFixture) eventually(what string, cond func() bool) {
	f.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			f.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (f *policyFixture) exists(namespace, name string, obj client.Object) bool {
	f.t.Helper()
	err := f.admin.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, obj)
	if client.IgnoreNotFound(err) != nil {
		f.t.Fatal(err)
	}
	return err == nil
}

func (f *policyFixture) externalTailnet(vpc *cloudv1alpha1.VPC, name, prefix string) *galacticv1alpha1.ExternalTailnet {
	return &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: vpc.Namespace, Name: name},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: vpc.Name, UID: string(vpc.UID)},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: authKeySecret, Key: authKeyField},
			Tags:               []string{"tag:datum-test"},
			AdvertisedPrefixes: []string{prefix},
		},
	}
}

func TestControlReadsAuthKeysOnlyBesideExternalTailnets(t *testing.T) {
	f := startExternalControlFixture(t)
	ctx := context.Background()
	const branchNS = "branch"
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: branchNS}})
	vpc := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: branchNS, Name: "prod"},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"2001:db8:9::/48"}},
	}
	f.create(vpc)
	src := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: branchNS, Name: authKeySecret},
		Data:       map[string][]byte{authKeyField: []byte("tskey-auth-1")},
	}
	f.create(src)
	other := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: authKeySecret}}
	f.create(other)

	f.startExternalReconciler(500 * time.Millisecond)
	first := f.externalTailnet(vpc, "first", "2001:db8:9:1::/64")
	f.create(first)
	copied := func(et *galacticv1alpha1.ExternalTailnet, want string) func() bool {
		return func() bool {
			var cp corev1.Secret
			return f.exists(externalNS, external.KeyCopyName(et.UID), &cp) &&
				string(cp.Data[external.KeyCopyDataKey]) == want
		}
	}
	f.eventually("the first key copy", copied(first, "tskey-auth-1"))
	f.eventually("the RoleBinding made beside the cluster-wide grant", func() bool {
		return f.exists(branchNS, external.KeyReaderName, &rbacv1.RoleBinding{})
	})
	f.dropClusterSecretRule()

	src.Data[authKeyField] = []byte("tskey-auth-2")
	allowed(t, "rotate the auth key", f.admin.Update(ctx, src))
	f.eventually("the rotated key copy", copied(first, "tskey-auth-2"))

	refused(t, "bind the reader in a namespace without an ExternalTailnet",
		createAs(f.control, external.DesiredKeyReaderBinding(tenantNS)), "no params found")
	if err := f.control.Get(ctx, client.ObjectKeyFromObject(other), &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Errorf("read a Secret in a namespace without an ExternalTailnet: want forbidden, got %v", err)
	}
	for what, change := range map[string]func(*rbacv1.RoleBinding){
		"under another name": func(b *rbacv1.RoleBinding) { b.Name = "other" },
		"to another role":    func(b *rbacv1.RoleBinding) { b.RoleRef.Name = controlSA },
		"for another account": func(b *rbacv1.RoleBinding) {
			b.Subjects[0].Name = providerSA
		},
		"for a second account": func(b *rbacv1.RoleBinding) {
			b.Subjects = append(b.Subjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind,
				Namespace: tailnetNS, Name: providerSA})
		},
	} {
		b := external.DesiredKeyReaderBinding(branchNS)
		change(b)
		refused(t, "bind "+what, createAs(f.control, b), "tailnet-control binds only")
	}

	second := f.externalTailnet(vpc, "second", "2001:db8:9:2::/64")
	f.create(second)
	f.eventually("the second key copy", copied(second, "tskey-auth-2"))
	gone := func(et *galacticv1alpha1.ExternalTailnet) func() bool {
		return func() bool {
			return !f.exists(branchNS, et.Name, &galacticv1alpha1.ExternalTailnet{}) &&
				!f.exists(externalNS, external.KeyCopyName(et.UID), &corev1.Secret{})
		}
	}
	allowed(t, "delete the first ExternalTailnet", f.admin.Delete(ctx, first))
	f.eventually("the first ExternalTailnet released", gone(first))
	if !f.exists(branchNS, external.KeyReaderName, &rbacv1.RoleBinding{}) {
		t.Error("the RoleBinding went while an ExternalTailnet still needs it")
	}
	allowed(t, "delete the second ExternalTailnet", f.admin.Delete(ctx, second))
	f.eventually("the second ExternalTailnet released", gone(second))
	if f.exists(branchNS, external.KeyReaderName, &rbacv1.RoleBinding{}) {
		t.Error("the RoleBinding outlived the namespace's last ExternalTailnet")
	}
}

func TestControlBindsKeyReaderOnlyUnderItsPolicy(t *testing.T) {
	f := startExternalControlFixture(t)
	ctx := context.Background()
	f.dropClusterSecretRule()
	f.create(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: authKeySecret},
		Data:       map[string][]byte{authKeyField: []byte("tskey-auth-1")},
	})
	var vpc cloudv1alpha1.VPC
	allowed(t, "read the VPC", f.admin.Get(ctx,
		types.NamespacedName{Namespace: tenantNS, Name: f.tailnet.Spec.VPCRef.Name}, &vpc))
	et := f.externalTailnet(&vpc, "office", "2001:db8:7:1::/64")
	f.create(et)
	r := &external.Reconciler{Client: f.control, Reader: f.control, Provider: externalProviderID,
		ProviderNamespace: externalNS}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(et)}

	for _, name := range []string{external.KeyReaderName, external.RoleBindingPolicyName} {
		var binding admissionv1.ValidatingAdmissionPolicyBinding
		allowed(t, "read the policy binding", f.admin.Get(ctx, types.NamespacedName{Name: name}, &binding))
		allowed(t, "delete the policy binding", f.admin.Delete(ctx, &binding))
		f.eventually("a refusal without the policy binding "+name, func() bool {
			_, err := r.Reconcile(ctx, req)
			return errors.Is(err, external.ErrKeyReaderUnbounded)
		})
		if f.exists(tenantNS, external.KeyReaderName, &rbacv1.RoleBinding{}) {
			t.Fatalf("bound the reader without policy binding %s", name)
		}
		binding.ResourceVersion, binding.UID = "", ""
		f.create(&binding)
	}
	f.eventually("the key copy once both policies are bound", func() bool {
		_, _ = r.Reconcile(ctx, req)
		return f.exists(externalNS, external.KeyCopyName(et.UID), &corev1.Secret{})
	})
}

func TestControlSweepsUnusedKeyReaders(t *testing.T) {
	f := startExternalControlFixture(t)
	ctx := context.Background()
	f.dropClusterSecretRule()
	// The shipped policy refuses the RoleBinding in a namespace with no
	// ExternalTailnet, which is the state a sweep cleans up after. Remove its
	// binding so the fixture can leave one behind, and retry the create until
	// the removal has taken effect.
	var policyBinding admissionv1.ValidatingAdmissionPolicyBinding
	allowed(t, "read the policy binding", f.admin.Get(ctx,
		types.NamespacedName{Name: external.KeyReaderName}, &policyBinding))
	allowed(t, "delete the policy binding", f.admin.Delete(ctx, &policyBinding))
	f.eventually("the unused RoleBinding created without its policy binding", func() bool {
		return f.admin.Create(ctx, external.DesiredKeyReaderBinding(tenantNS)) == nil
	})
	unrelated := external.DesiredKeyReaderBinding(tenantNS)
	unrelated.Name = "unrelated"
	f.create(unrelated)
	f.startExternalReconciler(500 * time.Millisecond)
	f.eventually("the unused RoleBinding swept", func() bool {
		return !f.exists(tenantNS, external.KeyReaderName, &rbacv1.RoleBinding{})
	})
	if !f.exists(tenantNS, unrelated.Name, &rbacv1.RoleBinding{}) {
		t.Error("swept a RoleBinding of another name")
	}
}

// TestKeyReaderPolicyLeavesOtherWritersAlone shows that the policy bounding
// tailnet-control's RoleBindings refuses no one else's, in a namespace with
// an ExternalTailnet or without.
func TestKeyReaderPolicyLeavesOtherWritersAlone(t *testing.T) {
	f := startExternalControlFixture(t)
	ctx := context.Background()

	refused(t, "tailnet-control binds the reader where no ExternalTailnet is",
		createAs(f.control, external.DesiredKeyReaderBinding(tenantNS)), "no params found")
	other := external.DesiredKeyReaderBinding(tenantNS)
	other.Name, other.RoleRef.Name = "other", "view"
	allowed(t, "another writer creates a RoleBinding", f.admin.Create(ctx, other))
	other.Labels = map[string]string{"changed": "true"}
	allowed(t, "another writer updates a RoleBinding", f.admin.Update(ctx, other))

	renamed := external.DesiredKeyReaderBinding(tenantNS)
	renamed.Name = "renamed"
	refused(t, "tailnet-control binds the reader under another name",
		createAs(f.control, renamed), external.RoleBindingPolicyName)
}
