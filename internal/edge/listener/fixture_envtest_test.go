// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	edgeroute "go.datum.net/galactic/internal/edge/route"
)

const (
	gatewayNS    = "galactic-system"
	providerNS   = "edge"
	providerName = "masque"
	// ingressIdentity is the fabric identity the fixture configures for
	// providerName's ingress gVPC.
	ingressIdentity = 4000000001
)

var (
	repoRoot      = filepath.Join("..", "..", "..")
	ingressPrefix = netip.MustParsePrefix("fd00:e1::/48")
)

// fixture is a real API server with the CRDs, the shipped galactic-controller
// RBAC and the Galactic Edge policies, and one approved provider holding
// SocketAccess and PublicListener.
type fixture struct {
	t      *testing.T
	cfg    *rest.Config
	scheme *runtime.Scheme
	admin  client.Client
}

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
	utilruntime.Must(bgpv1alpha1.AddToScheme(scheme))
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, cfg: cfg, scheme: scheme, admin: admin}
	for _, n := range []string{gatewayNS, providerNS} {
		f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}})
	}
	for _, path := range []string{
		filepath.Join(repoRoot, "config", "galactic-controller", "serviceaccount.yaml"),
		filepath.Join(repoRoot, "config", "galactic-controller", "rbac.yaml"),
		filepath.Join(repoRoot, "config", "galactic-edge", "controller-rbac.yaml"),
		filepath.Join(repoRoot, "config", "galactic-edge", "rbac.yaml"),
		filepath.Join(repoRoot, "config", "galactic-edge", "policies.yaml"),
	} {
		f.apply(path)
	}
	f.newProvider(providerName, PublicListener)
	return f
}

// newProvider creates an approved provider holding SocketAccess and the
// given capabilities.
func (f *fixture) newProvider(name string, capabilities ...string) {
	f.t.Helper()
	caps := make([]galacticv1alpha1.EdgeCapability, 0, 1+len(capabilities))
	caps = append(caps, galacticv1alpha1.EdgeCapability{Name: SocketAccess, Version: "v1"})
	for _, c := range capabilities {
		caps = append(caps, galacticv1alpha1.EdgeCapability{Name: c, Version: "v1"})
	}
	p := &galacticv1alpha1.EdgeProvider{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: galacticv1alpha1.EdgeProviderSpec{
			ContractVersions: []string{"v1alpha1"},
			Capabilities:     caps,
			ServiceAccounts:  []galacticv1alpha1.ServiceAccountReference{{Namespace: providerNS, Name: name}},
			Configuration:    galacticv1alpha1.ConfigurationKind{Group: "example.com", Kind: "Config"},
		},
	}
	f.create(p)
	f.setApproved(name, true)
}

// setApproved writes the provider's status.approved, as the provider
// binding reconciler does from its EdgeProviderApproval.
func (f *fixture) setApproved(name string, approved bool) {
	f.t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var p galacticv1alpha1.EdgeProvider
		if err := f.admin.Get(context.Background(), client.ObjectKey{Name: name}, &p); err != nil {
			return err
		}
		p.Status.Approved = approved
		return f.admin.Status().Update(context.Background(), &p)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// controllerConfig acts as galactic-controller, with only the shipped RBAC.
func (f *fixture) controllerConfig() *rest.Config {
	as := rest.CopyConfig(f.cfg)
	as.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:galactic-system:galactic-controller",
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:galactic-system", "system:authenticated"},
	}
	return as
}

// config is the listener configuration the fixture runs with.
func (f *fixture) config() Config {
	return Config{
		Namespace:     gatewayNS,
		Identities:    map[string]uint64{providerName: ingressIdentity},
		IngressPrefix: ingressPrefix,
	}
}

// run starts a manager as galactic-controller with what setup registers,
// caching leases as galactic-controller --edge does, and returns a function
// that stops it, which the test's cleanup also calls.
func (f *fixture) run(setup func(ctrl.Manager) error) (stop func()) {
	t := f.t
	mgr, err := ctrl.NewManager(f.controllerConfig(), ctrl.Options{
		Scheme: f.scheme, Metrics: metricsserver.Options{BindAddress: "0"},
		Cache: cache.Options{ByObject: edgeroute.LeaseCache()},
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
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("manager: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// start runs the listener controllers with cfg, recording Events, and
// returns a function that stops them.
func (f *fixture) start(cfg Config) func() {
	return f.run(func(mgr ctrl.Manager) error {
		cfg.Events = mgr.GetEventRecorder("galactic-controller")
		return Setup(mgr, cfg)
	})
}

func (f *fixture) apply(path string) {
	f.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, doc := range strings.Split(string(data), "\n---\n") {
		obj := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil {
			f.t.Fatal(err)
		}
		if len(obj.Object) == 0 {
			continue
		}
		if err := f.admin.Create(context.Background(), obj); err != nil {
			f.t.Fatalf("apply %s %s: %v", obj.GetKind(), obj.GetName(), err)
		}
	}
}

func (f *fixture) create(obj client.Object) {
	f.t.Helper()
	if err := f.admin.Create(context.Background(), obj); err != nil {
		f.t.Fatalf("create %T %s: %v", obj, obj.GetName(), err)
	}
}

// get reads obj by key, reporting false when it does not exist.
func (f *fixture) get(key client.ObjectKey, obj client.Object) bool {
	f.t.Helper()
	err := f.admin.Get(context.Background(), key, obj)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return true
}

// ingressVPC reads provider's ingress gVPC, or nil.
func (f *fixture) ingressVPC(provider string) *cloudv1alpha1.VPC {
	f.t.Helper()
	var vpc cloudv1alpha1.VPC
	if !f.get(client.ObjectKey{Namespace: gatewayNS, Name: IngressVPCName(provider)}, &vpc) {
		return nil
	}
	return &vpc
}

// eventually polls cond for up to 20 seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// never fails if cond holds at any poll over two seconds.
func never(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			t.Fatalf("unexpectedly %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
