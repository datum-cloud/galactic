// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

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

// startExternalControlFixture is startPolicyFixture with the external
// provider's namespace and components/external-control's RBAC applied, as
// a cell running the ExternalTailnet reconciler has them.
func startExternalControlFixture(t *testing.T) *policyFixture {
	t.Helper()
	f := startPolicyFixture(t)
	for _, path := range []string{
		filepath.Join("config", "tailnet", "external", "namespace.yaml"),
		filepath.Join("config", "tailnet", "external", "edgeprovider.yaml"),
		filepath.Join("config", "tailnet", "components", "external-control", "rbac.yaml"),
	} {
		f.apply(filepath.Join(repoRoot, path))
	}
	return f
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
			"edgeattachments", "edgeroutes", "edgeinstances", "edgeservices", "vpcs", "vpcattachments"),
		rbaccheck.Each(rbaccheck.Read, "", "", "secrets")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Patch, rbaccheck.Update}, group, tenantNS, "externaltailnets")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Update}, group, tenantNS, "externaltailnets/status",
			"externaltailnets/finalizers")...)
	allowedCalls = append(allowedCalls,
		rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, "", externalNS, "secrets")...)
	denied := rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, "", tenantNS,
		"secrets")
	denied = append(denied, rbaccheck.Each([]string{rbaccheck.Create, rbaccheck.Update, rbaccheck.Delete}, group,
		tenantNS, "externaltailnetreports")...)
	rbaccheck.Check(t, f.admin, user, groups, allowedCalls, denied)

	gatewayService := f.slotService(0)
	gatewayService.Spec.ProviderRef.Name = externalProviderID
	refused(t, "external provider EdgeService in galactic-system", createAs(f.control, gatewayService))
	listener := tailnet.DesiredSlotListener(f.slots, 0)
	listener.Spec.ProviderRef.Name = externalProviderID
	refused(t, "external provider EdgeListener", createAs(f.control, listener))
}
