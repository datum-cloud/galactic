// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachment

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/diag"
	"go.datum.net/galactic/internal/edge/diag/diagtest"
)

const (
	tenantNS   = "tenant"
	providerNS = "edge"
	providerSA = "connect-ip"
	edgeNode   = "edge-1"
	vpcName    = "prod"
	vpcID      = "000000abc"
	poolA      = "fd00:10:0:e::/120"

	socketAccess  = "SocketAccess"
	authenticated = "system:authenticated"
)

var repoRoot = filepath.Join("..", "..", "..")

// fixture is a real API server with the CRDs, the shipped galactic-controller
// RBAC and the Galactic Edge policies installed, and the reconciler running
// as galactic-controller.
type fixture struct {
	t      *testing.T
	cfg    *rest.Config
	scheme *runtime.Scheme
	admin  client.Client
	vpc    *cloudv1alpha1.VPC
	// events and metrics are what the controller's diagnostics recorded.
	events  *diagtest.Recorder
	metrics prometheus.Gatherer
}

func startFixture(t *testing.T) *fixture {
	t.Helper()
	f := startAPI(t)
	f.startController()
	return f
}

// startAPI starts the API server and its fixtures without the reconciler.
func startAPI(t *testing.T) *fixture {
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
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cloudv1alpha1.AddToScheme(scheme))
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, cfg: cfg, scheme: scheme, admin: admin}
	for _, ns := range []string{"galactic-system", tenantNS, providerNS} {
		f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	for _, path := range []string{
		filepath.Join(repoRoot, "config", "galactic-controller", "serviceaccount.yaml"),
		filepath.Join(repoRoot, "config", "galactic-controller", "rbac.yaml"),
		filepath.Join(repoRoot, "config", "galactic-edge", "controller-rbac.yaml"),
		filepath.Join(repoRoot, "config", "galactic-edge", "policies.yaml"),
	} {
		applyManifest(t, admin, path)
	}
	f.create(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: edgeNode}})
	f.vpc = &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Name: vpcName, Namespace: tenantNS},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:10::/48"}},
	}
	f.create(f.vpc)
	f.vpc.Status.VPC = vpcID
	if err := admin.Status().Update(context.Background(), f.vpc); err != nil {
		t.Fatal(err)
	}
	provider := &galacticv1alpha1.EdgeProvider{
		ObjectMeta: metav1.ObjectMeta{Name: providerSA},
		Spec: galacticv1alpha1.EdgeProviderSpec{
			ContractVersions: []string{"v1alpha1"},
			Capabilities: []galacticv1alpha1.EdgeCapability{
				{Name: socketAccess, Version: "v1"}, {Name: "PacketAccess", Version: "v1"},
			},
			ServiceAccounts: []galacticv1alpha1.ServiceAccountReference{{Namespace: providerNS, Name: providerSA}},
			Configuration:   galacticv1alpha1.ConfigurationKind{Group: "connect.example.com", Kind: "Config"},
		},
	}
	f.create(provider)
	f.approve(providerSA)
	return f
}

// approve approves the named provider the way an operator does, with an
// EdgeProviderApproval.
func (f *fixture) approve(provider string) {
	f.create(&galacticv1alpha1.EdgeProviderApproval{ObjectMeta: metav1.ObjectMeta{Name: provider}})
}

// withdraw deletes the named provider's EdgeProviderApproval.
func (f *fixture) withdraw(provider string) {
	f.t.Helper()
	approval := &galacticv1alpha1.EdgeProviderApproval{ObjectMeta: metav1.ObjectMeta{Name: provider}}
	if err := f.admin.Delete(context.Background(), approval); err != nil {
		f.t.Fatal(err)
	}
}

// startController runs every core reconciler as galactic-controller, with
// exactly the permissions the shipped RBAC grants.
func (f *fixture) startController() {
	var rec *diag.Recorder
	rec, f.events, f.metrics = diagtest.New("core")
	f.run(func(mgr ctrl.Manager) error {
		return Setup(mgr, &Reconciler{
			Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(),
			Authority: admission.NewAuthority(2 * time.Second), MaxSkew: 2 * time.Second, Diag: rec,
		})
	})
}

// startBindings runs only the provider binding reconciler, as
// galactic-controller.
func (f *fixture) startBindings() {
	f.run((&ProviderBindingReconciler{}).SetupWithManager)
}

// controllerConfig acts as galactic-controller, with only the shipped RBAC.
func (f *fixture) controllerConfig() *rest.Config {
	as := rest.CopyConfig(f.cfg)
	as.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:galactic-system:galactic-controller",
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:galactic-system", authenticated},
	}
	return as
}

// run starts a manager as galactic-controller with what setup registers.
func (f *fixture) run(setup func(ctrl.Manager) error) {
	t := f.t
	mgr, err := ctrl.NewManager(f.controllerConfig(), ctrl.Options{
		Scheme: f.scheme, Metrics: metricsserver.Options{BindAddress: "0"},
		// Every test starts its own manager in this process.
		Controller: config.Controller{SkipNameValidation: ptr.To(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := setup(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("manager: %v", err)
		}
	})
}

func (f *fixture) create(obj client.Object) {
	f.t.Helper()
	if err := f.admin.Create(context.Background(), obj); err != nil {
		f.t.Fatalf("create %T %s: %v", obj, obj.GetName(), err)
	}
}

func (f *fixture) service(name, pool string, drain int32) *galacticv1alpha1.EdgeService {
	f.t.Helper()
	s := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tenantNS},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:  galacticv1alpha1.EdgeProviderReference{Name: providerSA},
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: vpcName, UID: string(f.vpc.UID)},
			Capabilities: []string{socketAccess, "PacketAccess"},
			ClientPool:   pool,
			DrainSeconds: &drain,
		},
	}
	f.create(s)
	return s
}

// laterService creates a service whose creation time is after every
// existing service's, which has one-second resolution.
func (f *fixture) laterService(name, pool string) *galacticv1alpha1.EdgeService {
	f.t.Helper()
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	return f.service(name, pool, 30)
}

// pod creates a provider pod on edgeNode and its EdgeInstance.
func (f *fixture) pod(name string) *corev1.Pod {
	f.t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: providerNS},
		Spec: corev1.PodSpec{
			NodeName: edgeNode, ServiceAccountName: providerSA,
			Containers: []corev1.Container{{Name: "provider", Image: "provider"}},
		},
	}
	f.create(p)
	f.create(&galacticv1alpha1.EdgeInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "inst-" + name, Namespace: providerNS},
		Spec: galacticv1alpha1.EdgeInstanceSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerSA},
			PodName:     name, PodUID: string(p.UID), NodeName: edgeNode, BootID: "boot",
		},
	})
	return p
}

func attachmentFor(name string, svc *galacticv1alpha1.EdgeService, pod *corev1.Pod) *galacticv1alpha1.EdgeAttachment {
	return &galacticv1alpha1.EdgeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: providerNS},
		Spec: galacticv1alpha1.EdgeAttachmentSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerSA},
			ServiceRef: galacticv1alpha1.EdgeServiceReference{
				Namespace: svc.Namespace, Name: svc.Name, UID: string(svc.UID),
			},
			InstanceRef:     galacticv1alpha1.EdgeInstanceReference{Name: "inst-" + pod.Name},
			PodUID:          string(pod.UID),
			ContractVersion: "v1alpha1",
			Capabilities:    []galacticv1alpha1.EdgeCapability{{Name: socketAccess, Version: "v1"}},
		},
	}
}

func (f *fixture) get(name string) *galacticv1alpha1.EdgeAttachment {
	f.t.Helper()
	var a galacticv1alpha1.EdgeAttachment
	err := f.admin.Get(context.Background(), client.ObjectKey{Namespace: providerNS, Name: name}, &a)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return &a
}

func (f *fixture) allocations(svc *galacticv1alpha1.EdgeService) []galacticv1alpha1.EdgeAllocation {
	f.t.Helper()
	var s galacticv1alpha1.EdgeService
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(svc), &s); err != nil {
		f.t.Fatal(err)
	}
	return s.Status.Allocations
}

func (f *fixture) waitCondition(name, cond string, status metav1.ConditionStatus,
	reason string) *galacticv1alpha1.EdgeAttachment {
	f.t.Helper()
	var got *galacticv1alpha1.EdgeAttachment
	eventually(f.t, fmt.Sprintf("%s %s=%s %s", name, cond, status, reason), func() bool {
		got = f.get(name)
		c := meta.FindStatusCondition(got.Status.Conditions, cond)
		return c != nil && c.Status == status && (reason == "" || c.Reason == reason)
	})
	return got
}

func (f *fixture) waitService(name string, status metav1.ConditionStatus, reason string) {
	f.t.Helper()
	eventually(f.t, fmt.Sprintf("EdgeService %s Admitted=%s %s", name, status, reason), func() bool {
		var s galacticv1alpha1.EdgeService
		if err := f.admin.Get(context.Background(), client.ObjectKey{Namespace: tenantNS, Name: name}, &s); err != nil {
			return false
		}
		c := meta.FindStatusCondition(s.Status.Conditions, ConditionServiceAdmitted)
		return c != nil && c.Status == status && c.Reason == reason
	})
}

// nodeReleases reports Released as galactic-edge on edgeNode would.
func (f *fixture) nodeReleases(name string) {
	f.t.Helper()
	a := f.get(name)
	meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{
		Type: galacticv1alpha1.EdgeAttachmentReleased, Status: metav1.ConditionTrue, Reason: "Released",
	})
	if err := f.admin.Status().Update(context.Background(), a); err != nil {
		f.t.Fatal(err)
	}
}

func TestAdmitAndAllocate(t *testing.T) {
	f := startFixture(t)
	svc := f.service("svc-a", poolA, 30)
	p1, p2 := f.pod("p1"), f.pod("p2")
	f.create(attachmentFor("a1", svc, p1))
	f.create(attachmentFor("a2", svc, p2))

	a1 := f.waitCondition("a1", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, ReasonAllocated)
	a2 := f.waitCondition("a2", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, ReasonAllocated)
	if a1.Status.Address == a2.Status.Address {
		t.Fatalf("both attachments hold %s", a1.Status.Address)
	}
	for _, a := range []*galacticv1alpha1.EdgeAttachment{a1, a2} {
		if a.Status.NodeName != edgeNode || a.Status.VPC != vpcID {
			t.Errorf("%s: node %q vpc %q", a.Name, a.Status.NodeName, a.Status.VPC)
		}
		if !strings.HasPrefix(a.Status.Address, "fd00:10:0:e::") || a.Status.Address == "fd00:10:0:e::" {
			t.Errorf("%s: address %s outside the pool or the anycast address", a.Name, a.Status.Address)
		}
		if len(a.Finalizers) != 1 || a.Finalizers[0] != galacticv1alpha1.EdgeAttachmentFinalizer {
			t.Errorf("%s: finalizers %v", a.Name, a.Finalizers)
		}
	}
	if got := f.allocations(svc); len(got) != 2 {
		t.Fatalf("allocations %v, want 2", got)
	}

	// Repeated reconciliation, triggered by a service change, keeps every
	// allocation where it is.
	s := f.updateService(svc, func(s *galacticv1alpha1.EdgeService) {
		s.Spec.Prefixes = []string{"fd00:10:0:f::/64"}
	})
	eventually(t, "re-admission under the new generation", func() bool {
		c := meta.FindStatusCondition(f.get("a1").Status.Conditions, galacticv1alpha1.EdgeAttachmentAdmitted)
		return c != nil && strings.Contains(c.Message, fmt.Sprintf("generation %d", s.Generation))
	})
	if got := f.get("a1"); got.Status.Address != a1.Status.Address {
		t.Errorf("a1 moved from %s to %s", a1.Status.Address, got.Status.Address)
	}
	if got := f.allocations(svc); len(got) != 2 {
		t.Errorf("allocations after re-admission %v, want 2", got)
	}

	// A later service whose pool overlaps is refused; it never revokes the
	// attachments the earlier service already holds.
	later := f.laterService("later", "fd00:10:0:e::/64")
	f.create(attachmentFor("later", later, p1))
	f.waitCondition("later", galacticv1alpha1.EdgeAttachmentAdmitted, metav1.ConditionFalse, ReasonPoolConflict)
	if c := meta.FindStatusCondition(f.get("a1").Status.Conditions,
		galacticv1alpha1.EdgeAttachmentDraining); c != nil {
		t.Errorf("earlier service's attachment drained by an overlapping later one: %+v", c)
	}
}

// TestOrphanedAllocationIsReclaimed deletes an attachment and removes its
// finalizer by hand: its allocation is reclaimed the next time the service
// allocates.
func TestOrphanedAllocationIsReclaimed(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	svc := f.service("svc-a", poolA, 30)
	p1, p2, p3, p4 := f.pod("p1"), f.pod("p2"), f.pod("p3"), f.pod("p4")
	for name, p := range map[string]*corev1.Pod{"a1": p1, "a2": p2, "a3": p3} {
		f.create(attachmentFor(name, svc, p))
		f.waitCondition(name, galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, "")
	}
	orphan := f.get("a2")
	if err := f.admin.Delete(ctx, orphan); err != nil {
		t.Fatal(err)
	}
	// Delete first so reconciliation sees a deletion timestamp and cannot
	// restore the finalizer before this update removes it.
	orphan = f.get("a2")
	orphan.Finalizers = nil
	if err := f.admin.Update(ctx, orphan); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a2 gone", func() bool { return f.get("a2") == nil })

	f.create(attachmentFor("a4", svc, p4))
	a4 := f.waitCondition("a4", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, "")
	if a4.Status.Address != orphan.Status.Address {
		t.Errorf("a4 got %s, want the lowest free address, the orphaned %s", a4.Status.Address, orphan.Status.Address)
	}
	for _, a := range f.allocations(svc) {
		if a.AttachmentUID == string(orphan.UID) {
			t.Errorf("orphaned allocation kept: %+v", a)
		}
	}
}

func TestMissingTenantStateFailsClosed(t *testing.T) {
	f := startFixture(t)
	svc := f.service("svc-a", poolA, 30)
	noPool := f.service("no-pool", "", 30)
	p := f.pod("p1")

	orphan := attachmentFor("no-instance", svc, p)
	orphan.Spec.InstanceRef.Name = "missing"
	f.create(orphan)
	f.create(attachmentFor("no-pool", noPool, p))
	ghost := attachmentFor("no-service", svc, p)
	ghost.Spec.ServiceRef.UID = "00000000-0000-0000-0000-000000000000"
	f.create(ghost)

	for name, reason := range map[string]string{
		"no-instance": ReasonInstanceMissing,
		"no-pool":     ReasonNoClientPool,
		"no-service":  string(admission.GrantRevoked),
	} {
		a := f.waitCondition(name, galacticv1alpha1.EdgeAttachmentAdmitted, metav1.ConditionFalse, reason)
		if a.Status.Address != "" || a.Status.NodeName != "" {
			t.Errorf("%s: refused attachment got address %q node %q", name, a.Status.Address, a.Status.NodeName)
		}
	}
	if got := f.allocations(svc); len(got) != 0 {
		t.Errorf("refused attachments allocated %v", got)
	}
	f.waitService("svc-a", metav1.ConditionTrue, ReasonAdmitted)
	f.waitService("no-pool", metav1.ConditionFalse, ReasonNoClientPool)

	// A conflicting pool refuses the later service's attachments, and a
	// VPC without its fabric identifier refuses everything until it has one.
	conflict := f.laterService("conflict", "fd00:10:0:e::/64")
	f.create(attachmentFor("conflicting", conflict, p))
	f.waitCondition("conflicting", galacticv1alpha1.EdgeAttachmentAdmitted, metav1.ConditionFalse, ReasonPoolConflict)
	f.waitService("conflict", metav1.ConditionFalse, ReasonPoolConflict)
	f.waitService("svc-a", metav1.ConditionTrue, ReasonAdmitted)

	// An attachment naming another provider than its service's is refused.
	wrong := attachmentFor("wrong-provider", svc, p)
	wrong.Spec.ProviderRef.Name = "tailnet"
	f.create(wrong)
	f.waitCondition("wrong-provider", galacticv1alpha1.EdgeAttachmentAdmitted, metav1.ConditionFalse,
		string(admission.ProviderNotGranted))

	// An unapproved provider is refused before allocation.
	f.withdraw(providerSA)
	other := f.service("svc-b", "fd00:10:0:d::/120", 30)
	f.create(attachmentFor("unapproved", other, p))
	f.waitCondition("unapproved", galacticv1alpha1.EdgeAttachmentAdmitted, metav1.ConditionFalse,
		string(admission.ProviderNotApproved))
	f.waitService("svc-b", metav1.ConditionFalse, string(admission.ProviderNotApproved))
	if got := f.allocations(other); len(got) != 0 {
		t.Errorf("unapproved provider allocated %v", got)
	}
}

func TestDrainAndRelease(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	svc := f.service("svc-a", poolA, 1)
	p1, p2 := f.pod("p1"), f.pod("p2")
	f.create(attachmentFor("revoked", svc, p1))
	f.create(attachmentFor("deleted", svc, p2))
	f.waitCondition("revoked", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, "")
	f.waitCondition("deleted", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, "")

	// The provider deletes its own attachment: it is held until the node
	// reports the host state released, and its address with it.
	if err := f.admin.Delete(ctx, f.get("deleted")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if f.get("deleted") == nil {
		t.Fatal("attachment finalized before its node released it")
	}
	if got := f.allocations(svc); len(got) != 2 {
		t.Fatalf("address freed before release: %v", got)
	}
	f.nodeReleases("deleted")
	eventually(t, "deleted attachment finalized", func() bool { return f.get("deleted") == nil })
	if got := f.allocations(svc); len(got) != 1 {
		t.Fatalf("allocations after release %v, want 1", got)
	}

	// The provider's pod goes away: the attachment drains for the service's
	// window, then is deleted and held for its node.
	if err := f.admin.Delete(ctx, p1, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	a := f.waitCondition("revoked", galacticv1alpha1.EdgeAttachmentDraining, metav1.ConditionTrue, ReasonPodMissing)
	if a.Status.DrainDeadline == nil {
		t.Fatal("draining attachment has no deadline")
	}
	eventually(t, "drained attachment deleted", func() bool {
		a := f.get("revoked")
		return a != nil && !a.DeletionTimestamp.IsZero()
	})
	if time.Now().Before(a.Status.DrainDeadline.Time) {
		t.Errorf("deleted before its drain deadline %s", a.Status.DrainDeadline)
	}

	// Its node is removed from the cluster: nothing is left to release.
	if err := f.admin.Delete(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: edgeNode}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "attachment of a removed node finalized", func() bool { return f.get("revoked") == nil })
	if got := f.allocations(svc); len(got) != 0 {
		t.Fatalf("allocations after all released %v", got)
	}
}

func TestExpiredGrantDrains(t *testing.T) {
	f := startFixture(t)
	svc := f.service("svc-a", poolA, 0)
	p := f.pod("p1")
	f.create(attachmentFor("a1", svc, p))
	f.waitCondition("a1", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, "")

	until := metav1.NewTime(time.Now().Add(3 * time.Second))
	f.updateService(svc, func(s *galacticv1alpha1.EdgeService) { s.Spec.ValidUntil = &until })
	f.waitCondition("a1", galacticv1alpha1.EdgeAttachmentDraining, metav1.ConditionTrue, string(admission.GrantExpired))
	eventually(t, "expired attachment deleted", func() bool {
		a := f.get("a1")
		return a != nil && !a.DeletionTimestamp.IsZero()
	})
}

// TestServiceTrafficPolicy reports on each EdgeService whether its traffic
// policy references resolve, follows the referenced policy's creation, and
// shows that changing the policy of an active attachment's service
// re-admits it in place rather than draining it.
func TestServiceTrafficPolicy(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	svc := f.service("svc-tp", poolA, 30)
	resolved := func(status metav1.ConditionStatus, reason, message string) {
		t.Helper()
		eventually(t, fmt.Sprintf("TrafficPolicyResolved=%s %s", status, reason), func() bool {
			var s galacticv1alpha1.EdgeService
			if err := f.admin.Get(ctx, client.ObjectKeyFromObject(svc), &s); err != nil {
				return false
			}
			c := meta.FindStatusCondition(s.Status.Conditions, ConditionServiceTrafficPolicy)
			return c != nil && c.Status == status && c.Reason == reason && strings.Contains(c.Message, message) &&
				c.ObservedGeneration == s.Generation
		})
	}
	resolved(metav1.ConditionTrue, "Default", "ingress: no reference: the built-in default denies everything")

	f.create(attachmentFor("a1", svc, f.pod("p1")))
	a := f.waitCondition("a1", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, ReasonAllocated)

	s := f.updateService(svc, func(s *galacticv1alpha1.EdgeService) {
		s.Spec.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{
			IngressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: "web"},
		}
	})
	resolved(metav1.ConditionFalse, "NotFound", "ingress: TrafficPolicy web does not exist")

	web := &galacticv1alpha1.TrafficPolicy{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: tenantNS}}
	web.Spec.Rules = []galacticv1alpha1.TrafficRule{{Name: "all", Action: galacticv1alpha1.ActionAllow}}
	f.create(web)
	resolved(metav1.ConditionTrue, "Resolved", "ingress: resolved to TrafficPolicy web")

	eventually(t, "re-admission under the new generation", func() bool {
		c := meta.FindStatusCondition(f.get("a1").Status.Conditions, galacticv1alpha1.EdgeAttachmentAdmitted)
		return c != nil && strings.Contains(c.Message, fmt.Sprintf("generation %d", s.Generation))
	})
	got := f.get("a1")
	if c := meta.FindStatusCondition(got.Status.Conditions, galacticv1alpha1.EdgeAttachmentDraining); c != nil {
		t.Errorf("a policy change drained the attachment: %+v", c)
	}
	if got.Status.Address != a.Status.Address {
		t.Errorf("a policy change moved the attachment from %s to %s", a.Status.Address, got.Status.Address)
	}
}

// TestFailureDiagnostics is the core half of the foundation's diagnostics:
// an admission denial, an admitted attachment's authority ending and an
// unresolved traffic policy each emit one Warning Event naming the stage,
// the reason and the provider, service, attachment and pod involved, and
// count once in galactic_edge_foundation_failures_total however often the refusal is
// decided again.
func TestFailureDiagnostics(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	svc := f.service("svc-a", poolA, 1)
	p1, p2 := f.pod("p1"), f.pod("p2")

	orphan := attachmentFor("no-instance", svc, p1)
	orphan.Spec.InstanceRef.Name = "no-such-instance"
	f.create(orphan)
	f.waitCondition("no-instance", galacticv1alpha1.EdgeAttachmentAdmitted, metav1.ConditionFalse, ReasonInstanceMissing)
	// Decided again on every change: still one transition.
	for i := range 3 {
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			a := f.get("no-instance")
			a.Annotations = map[string]string{"touch": strconv.Itoa(i)}
			return f.admin.Update(ctx, a)
		}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)
	denied := f.events.Find(diag.StageAdmission, ReasonInstanceMissing)
	if len(denied) != 1 {
		t.Fatalf("admission denial events %+v, want exactly 1", denied)
	}
	a := f.get("no-instance")
	expectCorrelation(t, denied[0], map[string]string{
		corrProvider: providerSA, "service": tenantNS + "/svc-a", "serviceUID": string(svc.UID),
		"attachment": a.Namespace + "/no-instance", "attachmentUID": string(a.UID), "podUID": string(p1.UID),
	})
	if denied[0].Name != "no-instance" || denied[0].Type != corev1.EventTypeWarning {
		t.Errorf("denial event %+v", denied[0])
	}
	expectFailures(t, f.metrics, "Admission", ReasonInstanceMissing, 1)

	// An admitted attachment whose pod goes away drains: one Event names
	// the reason and the drain deadline.
	f.create(attachmentFor("revoked", svc, p2))
	f.waitCondition("revoked", galacticv1alpha1.EdgeAttachmentAllocated, metav1.ConditionTrue, "")
	if err := f.admin.Delete(ctx, p2, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	f.waitCondition("revoked", galacticv1alpha1.EdgeAttachmentDraining, metav1.ConditionTrue, ReasonPodMissing)
	drained := f.events.Find(diag.StageAdmission, ReasonPodMissing)
	if len(drained) != 1 || !strings.Contains(drained[0].Note, "draining until") {
		t.Fatalf("drain events %+v, want one naming its deadline", drained)
	}
	expectCorrelation(t, drained[0], map[string]string{"attachment": a.Namespace + "/revoked",
		"podUID": string(p2.UID), "node": edgeNode, "serviceGeneration": strconv.FormatInt(svc.Generation, 10)})

	// A service whose policy reference does not resolve: one Policy Event
	// on the service.
	s := f.updateService(svc, func(s *galacticv1alpha1.EdgeService) {
		s.Spec.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{
			IngressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: "absent"},
		}
	})
	eventually(t, "policy denial event", func() bool { return len(f.events.Find(diag.StagePolicy, "NotFound")) == 1 })
	policy := f.events.Find(diag.StagePolicy, "NotFound")[0]
	if policy.Name != "svc-a" || !strings.Contains(policy.Note, "TrafficPolicy absent does not exist") {
		t.Errorf("policy event %+v", policy)
	}
	expectCorrelation(t, policy, map[string]string{corrProvider: providerSA, "service": tenantNS + "/svc-a",
		"serviceGeneration": strconv.FormatInt(s.Generation, 10)})
	expectFailures(t, f.metrics, "Policy", "NotFound", 1)
}

// corrProvider is the provider's key in an Event's correlation.
const corrProvider = "provider"

func expectCorrelation(t *testing.T, e diagtest.Event, want map[string]string) {
	t.Helper()
	got := e.Correlation()
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s event correlation %s=%q, want %q (note %q)", e.Reason, k, got[k], v, e.Note)
		}
	}
}

func expectFailures(t *testing.T, reg prometheus.Gatherer, stage, reason string, want float64) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "galactic_edge_foundation_failures_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["stage"] == stage && labels["reason"] == reason {
				if got := m.GetCounter().GetValue(); got != want {
					t.Errorf("failures{stage=%s,reason=%s} = %v, want %v", stage, reason, got, want)
				}
				return
			}
		}
	}
	t.Errorf("no failures{stage=%s,reason=%s} series", stage, reason)
}
