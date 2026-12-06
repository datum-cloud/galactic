// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/provider"
)

const testProvider = "tailnet-external"

// testCfg is the package's envtest API server, started once by TestMain.
var testCfg *rest.Config

func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			fmt.Fprintln(os.Stderr, "KUBEBUILDER_ASSETS not set in CI")
			os.Exit(1)
		}
		// Only the envtest tests need the API server; they skip.
		os.Exit(m.Run())
	}
	te := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "..", "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := te.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testCfg = cfg
	code := m.Run()
	_ = te.Stop()
	os.Exit(code)
}

// fixture is one test's reconciler, with its own tenant and provider
// namespaces and a gVPC.
type fixture struct {
	t          *testing.T
	ctx        context.Context
	c          client.Client
	r          *Reconciler
	ns, provNS string
	vpc        *cloudv1alpha1.VPC
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if testCfg == nil {
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cloudv1alpha1.AddToScheme(scheme))
	c, err := client.New(testCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	f := &fixture{t: t, ctx: t.Context(), c: c, ns: "tenant-" + suffix, provNS: "provider-" + suffix}
	for _, ns := range []string{f.ns, f.provNS} {
		f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	f.r = &Reconciler{Client: c, Reader: c, Provider: testProvider, ProviderNamespace: f.provNS}
	f.vpc = &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: "vpc"},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"2001:db8:120::/48"}},
	}
	f.create(f.vpc)
	return f
}

func (f *fixture) create(obj client.Object) {
	f.t.Helper()
	if err := f.c.Create(f.ctx, obj); err != nil {
		f.t.Fatalf("create %T %s: %v", obj, obj.GetName(), err)
	}
}

func (f *fixture) get(key types.NamespacedName, obj client.Object) bool {
	f.t.Helper()
	err := f.c.Get(f.ctx, key, obj)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return true
}

// keySecret and keyName name the source auth key every test tailnet uses.
const (
	keySecret = "key"
	keyName   = "authkey"
)

// firstKey is the auth key the source Secret holds when created.
const firstKey = "tskey-auth-1"

// newKey creates the source auth key Secret holding firstKey.
func (f *fixture) newKey() *corev1.Secret {
	f.t.Helper()
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: keySecret},
		Data:       map[string][]byte{keyName: []byte(firstKey)},
	}
	f.create(s)
	return s
}

// newTailnet creates an ExternalTailnet advertising one /64 of the gVPC.
func (f *fixture) newTailnet(name string) *galacticv1alpha1.ExternalTailnet {
	f.t.Helper()
	et := &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: name},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: f.vpc.Name, UID: string(f.vpc.UID)},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: keySecret, Key: keyName},
			Tags:               []string{"tag:datum-test"},
			AdvertisedPrefixes: []string{"2001:db8:120:1::/64"},
			TrafficPolicy: &galacticv1alpha1.TrafficPolicyBindingSpec{
				IngressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: "to-tailnet"},
			},
		},
	}
	f.create(et)
	return et
}

func (f *fixture) reconcile(et *galacticv1alpha1.ExternalTailnet) {
	f.t.Helper()
	if _, err := f.r.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(et)}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) tailnet(et *galacticv1alpha1.ExternalTailnet) *galacticv1alpha1.ExternalTailnet {
	f.t.Helper()
	var out galacticv1alpha1.ExternalTailnet
	if !f.get(client.ObjectKeyFromObject(et), &out) {
		f.t.Fatalf("ExternalTailnet %s is gone", et.Name)
	}
	return &out
}

func (f *fixture) service(et *galacticv1alpha1.ExternalTailnet) (*galacticv1alpha1.EdgeService, bool) {
	f.t.Helper()
	var svc galacticv1alpha1.EdgeService
	ok := f.get(types.NamespacedName{Namespace: f.ns, Name: ServiceName(et.Name)}, &svc)
	return &svc, ok
}

func (f *fixture) keyCopy(et *galacticv1alpha1.ExternalTailnet) (*corev1.Secret, bool) {
	f.t.Helper()
	var s corev1.Secret
	ok := f.get(types.NamespacedName{Namespace: f.provNS, Name: KeyCopyName(f.tailnet(et).UID)}, &s)
	return &s, ok
}

func (f *fixture) condition(et *galacticv1alpha1.ExternalTailnet, typ string) metav1.Condition {
	f.t.Helper()
	c := meta.FindStatusCondition(f.tailnet(et).Status.Conditions, typ)
	if c == nil {
		f.t.Fatalf("ExternalTailnet %s has no %s condition", et.Name, typ)
	}
	return *c
}

// TestServiceAndKeyCopy covers the derived EdgeService and key copy, a
// policy change and deletion.
func TestServiceAndKeyCopy(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	et := f.newTailnet("office")
	f.reconcile(et)

	svc, ok := f.service(et)
	if !ok {
		t.Fatal("no EdgeService")
	}
	live := f.tailnet(et)
	if !metav1.IsControlledBy(svc, live) || svc.Spec.ProviderRef.Name != testProvider ||
		svc.Spec.VPCRef.UID != string(f.vpc.UID) || svc.Spec.VPCRef.Name != f.vpc.Name ||
		strings.Join(svc.Spec.Capabilities, ",") != "PacketAccess,PrefixReachability" ||
		strings.Join(svc.Spec.Prefixes, ",") != TailnetPrefix.String() ||
		svc.Spec.ClientPool != "2001:db8:120:ffff:ffff:ffff:ffff:ff00/120" ||
		svc.Spec.TrafficPolicy.IngressPolicyRef.Name != "to-tailnet" || svc.Spec.TrafficPolicy.EgressPolicyRef != nil {
		t.Fatalf("unexpected EdgeService spec %+v", svc.Spec)
	}
	cp, ok := f.keyCopy(et)
	if !ok || string(cp.Data[KeyCopyDataKey]) != firstKey || cp.Labels[LabelUID] != string(live.UID) {
		t.Fatalf("unexpected key copy %+v", cp)
	}
	if !strings.Contains(strings.Join(live.Finalizers, ","), Finalizer) {
		t.Fatalf("no finalizer: %v", live.Finalizers)
	}
	if live.Status.TailnetPrefix != TailnetPrefix.String() ||
		f.condition(et, galacticv1alpha1.ExternalTailnetRegistered).Reason != galacticv1alpha1.ExternalTailnetReasonPending ||
		f.condition(et, galacticv1alpha1.ExternalTailnetReady).Reason != "NotReady" {
		t.Fatalf("unexpected status %+v", live.Status)
	}

	// A later policy change reaches the EdgeService.
	live.Spec.TrafficPolicy.EgressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: "from-tailnet"}
	if err := f.c.Update(f.ctx, live); err != nil {
		t.Fatal(err)
	}
	f.reconcile(et)
	if svc, _ = f.service(et); svc.Spec.TrafficPolicy.EgressPolicyRef == nil ||
		svc.Spec.TrafficPolicy.EgressPolicyRef.Name != "from-tailnet" {
		t.Fatalf("policy change not propagated: %+v", svc.Spec.TrafficPolicy)
	}

	// Deleting the ExternalTailnet deletes both, then releases it.
	if err := f.c.Delete(f.ctx, f.tailnet(et)); err != nil {
		t.Fatal(err)
	}
	f.reconcile(et)
	if _, ok := f.service(et); ok {
		t.Fatal("EdgeService survived its ExternalTailnet")
	}
	var gone corev1.Secret
	if f.get(types.NamespacedName{Namespace: f.provNS, Name: KeyCopyName(live.UID)}, &gone) {
		t.Fatal("key copy survived its ExternalTailnet")
	}
	if f.get(client.ObjectKeyFromObject(et), &galacticv1alpha1.ExternalTailnet{}) {
		t.Fatal("ExternalTailnet still held by its finalizer")
	}
}

// TestKeyRotation covers a rotated source key and a missing one.
func TestKeyRotation(t *testing.T) {
	f := newFixture(t)
	et := f.newTailnet("office")
	f.reconcile(et)
	if c := f.condition(et, galacticv1alpha1.ExternalTailnetRegistered); c.Reason != "AuthKeyNotFound" {
		t.Fatalf("missing key reported as %+v", c)
	}
	if _, ok := f.keyCopy(et); ok {
		t.Fatal("copied a key that does not exist")
	}

	src := f.newKey()
	f.reconcile(et)
	src.Data[keyName] = []byte("tskey-auth-2")
	if err := f.c.Update(f.ctx, src); err != nil {
		t.Fatal(err)
	}
	f.reconcile(et)
	if cp, ok := f.keyCopy(et); !ok || string(cp.Data[KeyCopyDataKey]) != "tskey-auth-2" {
		t.Fatalf("rotated key not copied: %+v", cp)
	}
	if c := f.condition(et, galacticv1alpha1.ExternalTailnetRegistered); c.Reason !=
		galacticv1alpha1.ExternalTailnetReasonPending {
		t.Fatalf("Registered is %+v once the key exists", c)
	}
}

// TestPrefixOutsideVPC covers an advertised prefix outside the gVPC.
func TestPrefixOutsideVPC(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	et := f.newTailnet("office")
	f.reconcile(et)
	if _, ok := f.service(et); !ok {
		t.Fatal("no EdgeService for a valid ExternalTailnet")
	}
	if _, ok := f.keyCopy(et); !ok {
		t.Fatal("no key copy for a valid ExternalTailnet")
	}

	cur := f.tailnet(et)
	cur.Spec.AdvertisedPrefixes = []string{"2001:db8:120:1::/64", "2001:db8:999::/64"}
	if err := f.r.Client.Update(f.ctx, cur); err != nil {
		t.Fatal(err)
	}
	f.reconcile(et)
	if _, ok := f.service(et); ok {
		t.Fatal("kept the EdgeService for a prefix outside the gVPC")
	}
	if _, ok := f.keyCopy(et); ok {
		t.Fatal("kept the key copy for a prefix outside the gVPC")
	}
	c := f.condition(et, galacticv1alpha1.ExternalTailnetReady)
	if c.Status != metav1.ConditionFalse || c.Reason != galacticv1alpha1.ExternalTailnetReasonPrefixOutsideVPC ||
		!strings.Contains(c.Message, "2001:db8:999::/64") {
		t.Fatalf("Ready is %+v", c)
	}
}

// TestAddressOverlap covers a second ExternalTailnet on the same gVPC whose
// tailnet prefix route core refuses with PrefixConflict.
func TestAddressOverlap(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	first := f.newTailnet("first")
	f.reconcile(first)
	second := f.newTailnet("second")
	f.reconcile(second)

	firstSvc, _ := f.service(first)
	secondSvc, ok := f.service(second)
	if !ok {
		t.Fatal("no EdgeService for the second ExternalTailnet")
	}
	if firstSvc.Spec.ClientPool == secondSvc.Spec.ClientPool {
		t.Fatalf("both services have pool %s", firstSvc.Spec.ClientPool)
	}
	firstVersion := f.tailnet(first).ResourceVersion

	// Core refuses the second service's claim on the tailnet prefix route.
	podUID := uuid.NewString()
	conflict := "prefix fd7a:115c:a1e0::/48 overlaps route er-first's fd7a:115c:a1e0::/48"
	rt := &galacticv1alpha1.EdgeRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.provNS,
			Name: provider.RouteName(string(f.vpc.UID), TailnetPrefix)},
		Spec: galacticv1alpha1.EdgeRouteSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCUID:      string(f.vpc.UID), Prefix: TailnetPrefix.String(), Incarnation: uuid.NewString(),
			Claim: &galacticv1alpha1.EdgeRouteClaim{
				Attachment:   provider.AttachmentName(string(secondSvc.UID), podUID),
				HolderPodUID: podUID, HolderInstance: provider.InstanceName(podUID), InstanceEpoch: 1, Epoch: 1,
			},
		},
	}
	f.create(rt)
	meta.SetStatusCondition(&rt.Status.Conditions, metav1.Condition{
		Type: galacticv1alpha1.EdgeRouteClaimed, Status: metav1.ConditionFalse,
		Reason: string(admission.PrefixConflict), Message: conflict,
	})
	if err := f.c.Status().Update(f.ctx, rt); err != nil {
		t.Fatal(err)
	}
	f.reconcile(second)
	f.reconcile(first)

	c := f.condition(second, galacticv1alpha1.ExternalTailnetRouteAccepted)
	if c.Status != metav1.ConditionFalse || c.Reason != galacticv1alpha1.ExternalTailnetReasonAddressOverlap ||
		!strings.Contains(c.Message, "er-first") {
		t.Fatalf("second RouteAccepted is %+v", c)
	}
	if got := f.condition(first, galacticv1alpha1.ExternalTailnetRouteAccepted); got.Reason !=
		galacticv1alpha1.ExternalTailnetReasonPending {
		t.Fatalf("first RouteAccepted is %+v", got)
	}
	if v := f.tailnet(first).ResourceVersion; v != firstVersion {
		t.Fatalf("first ExternalTailnet changed: %s -> %s", firstVersion, v)
	}
	if svc, _ := f.service(first); svc.ResourceVersion != firstSvc.ResourceVersion {
		t.Fatal("first EdgeService changed")
	}
}

// TestForeignService covers an EdgeService at the derived name that the
// ExternalTailnet does not control.
func TestForeignService(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	foreign := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: ServiceName("office")},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:  galacticv1alpha1.EdgeProviderReference{Name: "other"},
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: f.vpc.Name, UID: string(f.vpc.UID)},
			Capabilities: []string{"SocketAccess"},
		},
	}
	f.create(foreign)
	et := f.newTailnet("office")
	f.reconcile(et)
	f.reconcile(et)

	svc, _ := f.service(et)
	if svc.ResourceVersion != foreign.ResourceVersion || len(svc.OwnerReferences) != 0 {
		t.Fatalf("foreign EdgeService changed: %+v", svc)
	}
	if c := f.condition(et, galacticv1alpha1.ExternalTailnetReady); c.Reason != "ServiceNameTaken" {
		t.Fatalf("Ready is %+v", c)
	}

	// Deleting the ExternalTailnet leaves the foreign service.
	if err := f.c.Delete(f.ctx, f.tailnet(et)); err != nil {
		t.Fatal(err)
	}
	f.reconcile(et)
	if svc, ok := f.service(et); !ok || svc.ResourceVersion != foreign.ResourceVersion {
		t.Fatal("deleting the ExternalTailnet deleted or changed the foreign EdgeService")
	}
}
