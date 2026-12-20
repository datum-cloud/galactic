// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
)

const (
	testNetworkUID = "network-uid-1"
	wiPoolPrefix   = "fd20:a1b:2c3d:20:1::/80"
	wiClientPool   = "fd20:a1b:2c3d:20:2::/120"
)

const wiConfiguration = `{"audiences": ["https://gateway.example.com/projects/p"], "revision": 3,
 "renderedAt": "2026-12-01T10:00:00Z", "issuers": [], "rules": []}`

var networkContextGVK = schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha",
	Kind: "NetworkContext"}

// wiFixture is the authority's fixture with a network context controlling
// its VPC, a served endpoint and the configurations' namespace.
type wiFixture struct {
	*fixture
	c       *WorkloadIdentityController
	context *metav1.PartialObjectMetadata
}

func startWIFixture(t *testing.T) *wiFixture {
	f := startFixture(t)
	// InstallCRDs logs through controller-runtime's logger, which otherwise
	// prints a warning and a stack when nothing set it.
	ctrllog.SetLogger(logr.Discard())
	if _, err := envtest.InstallCRDs(f.cfg, envtest.CRDInstallOptions{
		Paths: []string{"testdata/networkcontext-crd.yaml"}, ErrorIfPathMissing: true}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	nc := &metav1.PartialObjectMetadata{}
	nc.SetGroupVersionKind(networkContextGVK)
	nc.SetNamespace(tenantNS)
	nc.SetName(vpcName)
	nc.SetLabels(map[string]string{LabelNetworkUID: testNetworkUID})
	f.create(networkContext(nc))
	if err := f.admin.Get(ctx, client.ObjectKeyFromObject(nc), nc); err != nil {
		t.Fatal(err)
	}
	ctrl := true
	f.vpc.OwnerReferences = []metav1.OwnerReference{{APIVersion: networkContextGVK.GroupVersion().String(),
		Kind: networkContextGVK.Kind, Name: nc.Name, UID: nc.UID, Controller: &ctrl}}
	if err := f.admin.Update(ctx, f.vpc); err != nil {
		t.Fatal(err)
	}
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tokenauth.DefaultConfigNamespace}})
	f.create(scopedEndpoint())
	return &wiFixture{fixture: f, context: nc, c: &WorkloadIdentityController{Client: f.admin, Namespace: testNS,
		Provider: testProvider, Cell: testCell}}
}

// networkContext is nc's stand-in as an object the API server can write: a
// PartialObjectMetadata can only be read.
func networkContext(nc *metav1.PartialObjectMetadata) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(networkContextGVK)
	u.SetNamespace(nc.Namespace)
	u.SetName(nc.Name)
	u.SetLabels(nc.Labels)
	u.SetResourceVersion(nc.ResourceVersion)
	return u
}

// relabel sets the network UID label of the VPC's network context.
func (f *wiFixture) relabel(networkUID string) {
	f.t.Helper()
	ctx := context.Background()
	if err := f.admin.Get(ctx, client.ObjectKeyFromObject(f.context), f.context); err != nil {
		f.t.Fatal(err)
	}
	f.context.Labels[LabelNetworkUID] = networkUID
	if err := f.admin.Update(ctx, networkContext(f.context)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *wiFixture) sync() {
	f.t.Helper()
	if err := f.c.Sync(context.Background()); err != nil {
		f.t.Fatalf("sync: %v", err)
	}
}

func networkWorkloadIdentity(name string) *galacticv1alpha1.NetworkWorkloadIdentity {
	path := galacticv1alpha1.PathPrivate
	allow := &galacticv1alpha1.TrafficPolicySpec{Rules: []galacticv1alpha1.TrafficRule{{Name: "allow-private",
		Action: galacticv1alpha1.ActionAllow, Match: &galacticv1alpha1.TrafficRuleMatch{Path: &path}}}}
	return &galacticv1alpha1.NetworkWorkloadIdentity{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name},
		Spec: galacticv1alpha1.NetworkWorkloadIdentitySpec{
			ProviderRef:   galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:        galacticv1alpha1.NetworkWorkloadIdentityVPCReference{Namespace: tenantNS, Name: vpcName},
			NetworkUID:    testNetworkUID,
			Pool:          galacticv1alpha1.NetworkWorkloadIdentityPool{Prefix: wiPoolPrefix, ClientPool: wiClientPool},
			TrafficPolicy: &galacticv1alpha1.NetworkWorkloadIdentityTrafficPolicy{Ingress: allow, Egress: allow},
			Configuration: wiConfiguration,
			Enabled:       true,
		},
	}
}

// ready returns w's Ready condition, read again.
func (f *wiFixture) ready(w *galacticv1alpha1.NetworkWorkloadIdentity) *metav1.Condition {
	f.t.Helper()
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(w), w); err != nil {
		f.t.Fatal(err)
	}
	return meta.FindStatusCondition(w.Status.Conditions, galacticv1alpha1.NetworkWorkloadIdentityReadyCondition)
}

func (f *wiFixture) expectReason(w *galacticv1alpha1.NetworkWorkloadIdentity, reason string) {
	f.t.Helper()
	if c := f.ready(w); c == nil || c.Reason != reason {
		f.t.Fatalf("Ready = %+v, want reason %s", c, reason)
	}
}

// written returns the pool and the configuration the authority wrote for
// the fixture's VPC, nil when absent.
func (f *wiFixture) written() (*galacticv1alpha1.EdgeService, *corev1.ConfigMap) {
	f.t.Helper()
	ctx := context.Background()
	pool := &galacticv1alpha1.EdgeService{}
	key := client.ObjectKey{Namespace: tenantNS, Name: PoolName(string(f.vpc.UID))}
	if err := f.admin.Get(ctx, key, pool); err != nil {
		if !apierrors.IsNotFound(err) {
			f.t.Fatal(err)
		}
		pool = nil
	}
	cm := &corev1.ConfigMap{}
	if err := f.admin.Get(ctx, client.ObjectKey{Namespace: tokenauth.DefaultConfigNamespace,
		Name: tokenauth.ConfigMapName(string(f.vpc.UID))}, cm); err != nil {
		if !apierrors.IsNotFound(err) {
			f.t.Fatal(err)
		}
		cm = nil
	}
	return pool, cm
}

func (f *wiFixture) expectNothingWritten(what string) {
	f.t.Helper()
	if pool, cm := f.written(); pool != nil || cm != nil {
		f.t.Fatalf("%s: pool %v, configuration %v left in the cell", what, pool != nil, cm != nil)
	}
}

// expectWrittenStatus fails unless w's status names the fixture's VPC and
// revision, or, with revision 0, names nothing written.
func (f *wiFixture) expectWrittenStatus(w *galacticv1alpha1.NetworkWorkloadIdentity, revision int64) {
	f.t.Helper()
	f.ready(w)
	written := w.Status.VPCUID == string(f.vpc.UID) && w.Status.Revision == revision && w.Status.RenderedAt != nil
	if revision == 0 {
		written = w.Status.VPCUID == "" && w.Status.Revision == 0 && w.Status.RenderedAt == nil
	}
	if !written {
		f.t.Fatalf("status %+v, want revision %d written", w.Status, revision)
	}
}

// update reads w again, changes it and writes it: the controller's status
// writes move its resourceVersion.
func (f *wiFixture) update(w *galacticv1alpha1.NetworkWorkloadIdentity,
	change func(*galacticv1alpha1.NetworkWorkloadIdentity)) {
	f.t.Helper()
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(w), w); err != nil {
		f.t.Fatal(err)
	}
	change(w)
	if err := f.admin.Update(context.Background(), w); err != nil {
		f.t.Fatal(err)
	}
}

// TestWorkloadIdentityController writes a network's pool, traffic policies
// and configuration for a NetworkWorkloadIdentity, follows its changes, and
// removes them for every reason it stops serving the network.
func TestWorkloadIdentityController(t *testing.T) { //nolint:gocyclo // one ordered scenario over one API server
	f := startWIFixture(t)
	ctx := context.Background()
	w := networkWorkloadIdentity("network")
	f.create(w)
	f.sync()

	// Applied: the pool, its policies and the configuration, byte for byte.
	f.expectReason(w, ReasonApplied)
	if w.Status.VPCUID != string(f.vpc.UID) || w.Status.Revision != 3 || w.Status.RenderedAt == nil {
		t.Fatalf("status %+v", w.Status)
	}
	pool, cm := f.written()
	if pool == nil || cm == nil {
		t.Fatalf("pool written %v, configuration written %v", pool != nil, cm != nil)
		return
	}
	if pool.Labels[tokenauth.LabelKey] != tokenauth.LabelPool ||
		pool.Labels[LabelManagedBy] != ManagedByWorkloadIdentity ||
		pool.Spec.ProviderRef.Name != testProvider || pool.Spec.VPCRef.UID != string(f.vpc.UID) ||
		len(pool.Spec.Prefixes) != 1 || pool.Spec.Prefixes[0] != wiPoolPrefix || pool.Spec.ClientPool != wiClientPool ||
		pool.Spec.TrafficPolicy == nil || pool.Spec.TrafficPolicy.IngressPolicyRef == nil {
		t.Fatalf("pool %+v %+v", pool.Labels, pool.Spec)
	}
	var policy galacticv1alpha1.TrafficPolicy
	if err := f.admin.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: pool.Spec.TrafficPolicy.IngressPolicyRef.Name},
		&policy); err != nil {
		t.Fatalf("ingress policy: %v", err)
	}
	want := `{"network":{"namespace":"tenant","name":"vpc","uid":"` + string(f.vpc.UID) + `"},` + wiConfiguration[1:]
	if cm.Labels[tokenauth.LabelKey] != tokenauth.LabelConfig || cm.Data[tokenauth.ConfigKey] != want {
		t.Fatalf("configuration %v %q", cm.Labels, cm.Data[tokenauth.ConfigKey])
	}

	// A new revision is written; a refused one leaves the last written.
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, `"revision": 4`, 1)
	})
	f.sync()
	if _, cm := f.written(); !strings.Contains(cm.Data[tokenauth.ConfigKey], `"revision": 4`) {
		t.Fatal("revision 4 not written")
	}
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Configuration = `{"Network": {}, ` + wiConfiguration[1:]
	})
	f.sync()
	f.expectReason(w, ReasonConfigurationRefused)
	if _, cm := f.written(); cm == nil || !strings.Contains(cm.Data[tokenauth.ConfigKey], `"revision": 4`) {
		t.Fatal("a refused configuration replaced the last one written")
	}
	f.expectWrittenStatus(w, 4)

	// Another incarnation of the network: everything goes, and comes back.
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Configuration = wiConfiguration })
	f.relabel("network-uid-2")
	f.sync()
	f.expectReason(w, ReasonNetworkMismatch)
	f.expectNothingWritten("another network")
	f.expectWrittenStatus(w, 0)
	policyKey := client.ObjectKey{Namespace: tenantNS, Name: policy.Name}
	if err := f.admin.Get(ctx, policyKey, &policy); !apierrors.IsNotFound(err) {
		t.Fatalf("the pool's policy is left: %v", err)
	}
	f.relabel(testNetworkUID)
	f.sync()
	f.expectReason(w, ReasonApplied)
	f.expectWrittenStatus(w, 3)

	// Disabled, then deleted: nothing stays.
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.expectReason(w, ReasonDisabled)
	f.expectNothingWritten("disabled")
	f.expectWrittenStatus(w, 0)
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
	f.sync()
	f.expectReason(w, ReasonApplied)
	if err := f.admin.Delete(ctx, w); err != nil {
		t.Fatal(err)
	}
	f.sync()
	f.expectNothingWritten("deleted")

	// Refusals that write nothing.
	for _, tc := range []struct {
		name, reason string
		change       func(*galacticv1alpha1.NetworkWorkloadIdentity)
	}{
		{"not-served", ReasonNotServed, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Configuration = strings.Replace(wiConfiguration, "gateway.example.com", "other.example.com", 1)
		}},
		{"over-a-ledger", ReasonPrefixConflict, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Pool.Prefix = testConnectors.String()
		}},
		{"outside-the-vpc", ReasonInvalidSpec, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Pool.Prefix = "fd99::/80"
		}},
		{"pool-ranges-overlap", ReasonInvalidSpec, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
			w.Spec.Pool.ClientPool = "fd20:a1b:2c3d:20:1::/120" // inside the prefix, wiPoolPrefix
		}},
		{"no-vpc", ReasonVPCNotFound, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.VPCRef.Name = "none" }},
	} {
		w := networkWorkloadIdentity(tc.name)
		tc.change(w)
		f.create(w)
		f.sync()
		f.expectReason(w, tc.reason)
		f.expectNothingWritten(tc.name)
		if err := f.admin.Delete(ctx, w); err != nil {
			t.Fatal(err)
		}
	}

	// Another provider's resource is left to its authority.
	other := networkWorkloadIdentity("other-provider")
	other.Spec.ProviderRef.Name = "another-provider"
	f.create(other)
	f.sync()
	if c := f.ready(other); c != nil {
		t.Fatalf("another provider's resource got %+v", c)
	}
	f.expectNothingWritten("another provider")
	if err := f.admin.Delete(ctx, other); err != nil {
		t.Fatal(err)
	}

	// A pool an operator applied for the VPC holds it: the follower would
	// refuse a second.
	operator := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "operator-pool",
			Labels: map[string]string{tokenauth.LabelKey: tokenauth.LabelPool}},
		Spec: galacticv1alpha1.EdgeServiceSpec{ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: vpcName, UID: string(f.vpc.UID)},
			Capabilities: []string{packetAccess, prefixReachability}, Prefixes: []string{"fd20:a1b:2c3d:30:1::/80"},
			ClientPool: "fd20:a1b:2c3d:30:2::/120"},
	}
	f.create(operator)
	conflict := networkWorkloadIdentity("conflict")
	f.create(conflict)
	f.sync()
	f.expectReason(conflict, ReasonPoolConflict)
	f.expectNothingWritten("an operator's pool")
}
