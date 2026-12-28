// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet"
)

const (
	tailnetNS  = "tailnet-system"
	gatewayNS  = "galactic-system"
	tenantNS   = "tenant"
	controlSA  = "tailnet-control"
	providerSA = "tailnet-provider"
	providerID = "tailnet"
	// otherID is another provider sharing the gateway namespace.
	otherID = "masque"
)

var repoRoot = filepath.Join("..", "..", "..")

// policyFixture is an API server with the CRDs, core's Galactic Edge RBAC
// and policies, and config/tailnet applied, and clients acting as each
// tailnet ServiceAccount with exactly what those grant.
type policyFixture struct {
	t        *testing.T
	cfg      *rest.Config
	admin    client.Client
	control  client.Client
	provider client.Client
	ingress  *cloudv1alpha1.VPC
	tailnet  *galacticv1alpha1.Tailnet
	slots    tailnet.SlotConfig
}

func startPolicyFixture(t *testing.T) *policyFixture {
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
	as := func(user string) client.Client {
		cl, err := client.New(actingAs(cfg, user), client.Options{Scheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		return cl
	}
	f := &policyFixture{t: t, cfg: cfg, admin: as(""), control: as(controlSA), provider: as(providerSA)}
	for _, ns := range []string{gatewayNS, tenantNS} {
		f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	for _, path := range []string{
		filepath.Join("config", "galactic-edge", "rbac.yaml"),
		filepath.Join("config", "galactic-edge", "controller-rbac.yaml"),
		filepath.Join("config", "galactic-edge", "policies.yaml"),
		filepath.Join("config", "tailnet", "namespace.yaml"),
		filepath.Join("config", "tailnet", "serviceaccount.yaml"),
		filepath.Join("config", "tailnet", "rbac.yaml"),
		filepath.Join("config", "tailnet", "policies.yaml"),
		filepath.Join("config", "tailnet", "edgeprovider.yaml"),
	} {
		f.apply(filepath.Join(repoRoot, path))
	}
	// What galactic-controller --edge does once the provider is approved:
	// bind the core provider role to the provider's ServiceAccount.
	f.create(&rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: tailnetNS, Name: "galactic-edge-provider"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "galactic-edge-provider"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: tailnetNS, Name: providerSA}},
	})

	f.ingress = &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: "edge-ingress-" + providerID},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:ffff::/64"}},
	}
	f.create(f.ingress)
	tenantVPC := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "prod"},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"2001:db8:7::/48"}},
	}
	f.create(tenantVPC)
	f.tailnet = &galacticv1alpha1.Tailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "corp"},
		Spec: galacticv1alpha1.TailnetSpec{
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: tenantVPC.Name, UID: string(tenantVPC.UID)},
			DevicePrefix: "2001:db8:7:0:1::/80",
			Destinations: []string{"2001:db8:7::/64"},
		},
	}
	f.create(f.tailnet)
	f.slots = tailnet.SlotConfig{
		Provider: providerID, Namespace: gatewayNS, Slots: 2, BasePort: 41641, HealthPort: 9191,
		Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::41")},
	}
	return f
}

func actingAs(cfg *rest.Config, user string) *rest.Config {
	c := rest.CopyConfig(cfg)
	if user != "" {
		c.Impersonate = rest.ImpersonationConfig{
			UserName: "system:serviceaccount:" + tailnetNS + ":" + user,
			Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + tailnetNS, "system:authenticated"},
		}
	}
	return c
}

func (f *policyFixture) create(obj client.Object) {
	f.t.Helper()
	err := retryPolicyUnsynced(func() error { return f.admin.Create(context.Background(), obj) },
		policySyncInterval, policySyncAttempts)
	if err != nil {
		f.t.Fatalf("create %T %s: %v", obj, obj.GetName(), err)
	}
}

// The API server refuses a write a new policy binding guards until it has
// synced the policy's parameter kind, and says so in the refusal. The tests
// apply policies and write at once, so they wait that out.
const (
	policyNotSynced    = "not yet synced to use for admission"
	policySyncInterval = 200 * time.Millisecond
	policySyncAttempts = 100
)

// retryPolicyUnsynced runs write until it stops failing with the policy-not-
// yet-synced refusal, at most attempts times, wait apart. Any other result,
// success or error, is returned at once.
func retryPolicyUnsynced(write func() error, wait time.Duration, attempts int) error {
	err := write()
	for i := 1; i < attempts && err != nil && strings.Contains(err.Error(), policyNotSynced); i++ {
		time.Sleep(wait)
		err = write()
	}
	return err
}

// apply creates every object in a multi-document manifest as the admin.
func (f *policyFixture) apply(path string) {
	f.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	for doc := range strings.SplitSeq(string(b), "\n---\n") {
		obj := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil {
			f.t.Fatalf("%s: %v", path, err)
		}
		if len(obj.Object) == 0 {
			continue
		}
		if err := f.admin.Create(context.Background(), obj); err != nil {
			f.t.Fatalf("apply %s %s %s: %v", path, obj.GetKind(), obj.GetName(), err)
		}
	}
}

// slotService is slot's EdgeService as tailnet-control writes it.
func (f *policyFixture) slotService(slot int) *galacticv1alpha1.EdgeService {
	f.t.Helper()
	svc, err := tailnet.DesiredSlotService(f.slots, slot, f.ingress)
	if err != nil {
		f.t.Fatal(err)
	}
	return svc
}

// tenantService is the tailnet's EdgeService as tailnet-control writes it.
func (f *policyFixture) tenantService() *galacticv1alpha1.EdgeService {
	f.t.Helper()
	svc, err := tailnet.DesiredEdgeService(f.tailnet, providerID)
	if err != nil {
		f.t.Fatal(err)
	}
	return svc
}

// write is a write tried as a dry run, so a check that retries it never
// lands an object early.
type write func(context.Context) error

// refused fails unless w is refused as forbidden or invalid, with a message
// holding each of want. Admission policies take effect a moment after they
// are created, so it retries for a while.
func refused(t *testing.T, what string, w write, want ...string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := w(context.Background())
		if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
			missing := false
			for _, s := range want {
				missing = missing || !strings.Contains(err.Error(), s)
			}
			if !missing {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: want refused (%q), got %v", what, want, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// allowed fails unless the write or read returned no error.
func allowed(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func createAs(c client.Client, obj client.Object) write {
	return func(ctx context.Context) error {
		return c.Create(ctx, obj.DeepCopyObject().(client.Object), client.DryRunAll)
	}
}

func updateAs(c client.Client, obj client.Object) write {
	return func(ctx context.Context) error {
		return c.Update(ctx, obj.DeepCopyObject().(client.Object), client.DryRunAll)
	}
}

func deleteAs(c client.Client, obj client.Object) write {
	return func(ctx context.Context) error {
		return c.Delete(ctx, obj.DeepCopyObject().(client.Object), client.DryRunAll)
	}
}

// TestControlWritesOnlyItsSlotObjects shows that tailnet-control, with the
// shipped RBAC and policy, writes its tailnets' EdgeServices and its own
// slot EdgeServices and EdgeListeners, and nothing else of either kind.
func TestControlWritesOnlyItsSlotObjects(t *testing.T) {
	f := startPolicyFixture(t)
	ctx := context.Background()

	// A listener and its ingress service of another provider, in the
	// gateway namespace, written by the platform.
	other := &galacticv1alpha1.EdgeListener{
		ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: "masque-public"},
		Spec: galacticv1alpha1.EdgeListenerSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: otherID},
			ServiceRef:  galacticv1alpha1.EdgeListenerServiceReference{Namespace: gatewayNS, Name: "masque-ingress"},
			Addresses:   []string{"2001:db8::443"},
			Ports: []galacticv1alpha1.EdgeListenerPort{
				{Protocol: galacticv1alpha1.EdgeListenerProtocolTCP, Port: 443, BackendPort: 8443},
			},
		},
	}
	f.create(other)
	otherService := f.slotService(1)
	otherService.Name, otherService.Labels = "masque-ingress", nil
	otherService.Spec.ProviderRef.Name = otherID
	f.create(otherService)

	// Refusals first: each is a dry run, retried until the policy is in
	// force.
	unlabelled := f.slotService(0)
	unlabelled.Labels = nil
	refused(t, "slot EdgeService without its slot label", createAs(f.control, unlabelled))
	mislabelled := f.slotService(1)
	mislabelled.Labels[tailnet.SlotLabel] = "2"
	refused(t, "slot EdgeService labelled with another slot", createAs(f.control, mislabelled))
	renamed := f.slotService(0)
	renamed.Name = "tailnet-ingress"
	refused(t, "EdgeService in galactic-system not named for its slot", createAs(f.control, renamed))
	foreign := f.slotService(0)
	foreign.Spec.ProviderRef.Name = otherID
	refused(t, "slot EdgeService of another provider", createAs(f.control, foreign))
	foreignTenant := f.tenantService()
	foreignTenant.Spec.ProviderRef.Name = otherID
	refused(t, "tenant EdgeService of another provider", createAs(f.control, foreignTenant))
	foreignListener := tailnet.DesiredSlotListener(f.slots, 0)
	foreignListener.Spec.ProviderRef.Name = otherID
	refused(t, "slot EdgeListener of another provider", createAs(f.control, foreignListener))
	unlabelledListener := tailnet.DesiredSlotListener(f.slots, 0)
	unlabelledListener.Labels = nil
	refused(t, "slot EdgeListener without its slot label", createAs(f.control, unlabelledListener))
	tenantListener := tailnet.DesiredSlotListener(f.slots, 0)
	tenantListener.Namespace = tenantNS
	refused(t, "EdgeListener outside galactic-system", createAs(f.control, tenantListener))

	var got galacticv1alpha1.EdgeListener
	allowed(t, "read another provider's listener", f.control.Get(ctx, client.ObjectKeyFromObject(other), &got))
	got.Spec.ProviderRef.Name = providerID
	got.Labels = map[string]string{tailnet.SlotLabel: "0"}
	refused(t, "take over another provider's listener", updateAs(f.control, &got))
	refused(t, "delete another provider's listener", deleteAs(f.control, other))
	refused(t, "delete another provider's ingress service", deleteAs(f.control, otherService))

	// What tailnet-control writes: the tailnet's EdgeService, and each
	// slot's EdgeService and EdgeListener, through their whole life.
	svc := f.tenantService()
	allowed(t, "create the tailnet's EdgeService", f.control.Create(ctx, svc))
	svc.Annotations = map[string]string{"tailnet.galactic.datumapis.com/node.ei-1": "nodekey"}
	allowed(t, "annotate the tailnet's EdgeService", f.control.Update(ctx, svc))
	for slot := range f.slots.Slots {
		s := f.slotService(slot)
		allowed(t, "create slot EdgeService", f.control.Create(ctx, s))
		l := tailnet.DesiredSlotListener(f.slots, slot)
		allowed(t, "create slot EdgeListener", f.control.Create(ctx, l))
		l.Spec.Addresses = append(l.Spec.Addresses, "192.0.2.41")
		allowed(t, "update slot EdgeListener", f.control.Update(ctx, l))
		allowed(t, "delete slot EdgeListener", f.control.Delete(ctx, l))
		allowed(t, "delete slot EdgeService", f.control.Delete(ctx, s))
	}
}

// TestProviderWritesNoServiceOrListener shows that the provider's
// ServiceAccount, holding the shipped tailnet RBAC and the core provider
// role, cannot write an EdgeService or EdgeListener, and that the core
// listener policy refuses its listener writes even when an operator binds
// it the listener authority role.
func TestProviderWritesNoServiceOrListener(t *testing.T) {
	f := startPolicyFixture(t)
	ctx := context.Background()

	refused(t, "provider creates the tailnet's EdgeService", createAs(f.provider, f.tenantService()))
	refused(t, "provider creates a slot EdgeService", createAs(f.provider, f.slotService(0)))
	refused(t, "provider creates a slot EdgeListener",
		createAs(f.provider, tailnet.DesiredSlotListener(f.slots, 0)))

	// The reads it needs: its slot's objects, and the tailnet's service.
	slot := f.slotService(0)
	f.create(slot)
	listener := tailnet.DesiredSlotListener(f.slots, 0)
	f.create(listener)
	allowed(t, "provider reads its slot EdgeService",
		f.provider.Get(ctx, client.ObjectKeyFromObject(slot), &galacticv1alpha1.EdgeService{}))
	allowed(t, "provider reads its slot EdgeListener",
		f.provider.Get(ctx, client.ObjectKeyFromObject(listener), &galacticv1alpha1.EdgeListener{}))
	allowed(t, "provider lists EdgeServices", f.provider.List(ctx, &galacticv1alpha1.EdgeServiceList{}))
	refused(t, "provider updates its slot EdgeService", updateAs(f.provider, slot))
	refused(t, "provider deletes its slot EdgeListener", deleteAs(f.provider, listener))

	// Even with the listener authority role bound to it, the provider's
	// listener writes are refused: EdgeProvider/tailnet names its account.
	f.create(&rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: "misbound-listener-authority"},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "galactic-edge-listener-authority",
		},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: tailnetNS, Name: providerSA}},
	})
	second := tailnet.DesiredSlotListener(f.slots, 1)
	refused(t, "provider creates a listener with the authority role", createAs(f.provider, second),
		"galactic-edge-provider-listener")
	refused(t, "provider deletes a listener with the authority role", deleteAs(f.provider, listener),
		"galactic-edge-provider-listener")
}
