// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/attachment"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

const (
	testProvider        = "masque"
	testConfigNamespace = DefaultConfigNamespace
)

func TestSourceFollowsTheCluster(t *testing.T) {
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }, Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	c := fakeCluster(t)
	ctx, cancel := context.WithCancel(hostContext())
	defer cancel()
	src := &Source{Client: c, Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Resync: time.Second}
	// Before the first list, an unknown network is a retryable refusal.
	if _, err := auth.Authorize(ctx, f.token("early"), testVPC); err == nil ||
		errors.Is(err, connectip.ErrForbidden) || errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Authorize before the first list: %v, want a retryable error", err)
	}
	go src.Run(ctx)

	pool := func(name, provider string) *galacticv1alpha1.EdgeService {
		return &galacticv1alpha1.EdgeService{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testNamespace, Name: name, UID: types.UID("service-uid-" + name),
				Labels: map[string]string{LabelKey: LabelPool},
			},
			Spec: galacticv1alpha1.EdgeServiceSpec{
				ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: provider},
				VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: testVPCUID},
				Prefixes:    []string{testPool},
			},
			Status: admitted(metav1.ConditionTrue),
		}
	}
	config := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
			Labels: map[string]string{LabelKey: LabelConfig},
		},
		Data: map[string]string{ConfigKey: string(f.configJSON(testNow.Add(-time.Minute), true, testRoute))},
	}
	authorize := func(id string) error {
		_, err := auth.Authorize(ctx, f.token(id), testVPC)
		return err
	}

	// A pool for another provider admits nothing here.
	mustCreate(t, c, pool("elsewhere", "other-provider"))
	mustCreate(t, c, config)
	mustCreate(t, c, pool("masque-pool", testProvider))
	eventually(t, "a join once the pool and the configuration exist", func() bool { return authorize("a") == nil })

	// A second pool for the network is refused: changing or deleting it ends nothing.
	second := pool("second-pool", testProvider)
	mustCreate(t, c, second)
	second.Labels["touched"] = "yes"
	if err := c.Update(ctx, second); err != nil {
		t.Fatalf("update the second pool: %v", err)
	}
	mustDelete(t, c, second)
	// A ConfigMap not named for its network is refused: deleting it ends nothing.
	misnamed := config.DeepCopy()
	misnamed.Name, misnamed.ResourceVersion = "another-name", ""
	mustCreate(t, c, misnamed)
	mustDelete(t, c, misnamed)
	// A ConfigMap named for another VPC UID that names this network's selector is refused, and
	// deleting it ends nothing.
	var content map[string]any
	if err := json.Unmarshal(f.configJSON(testNow.Add(-time.Minute), true, testRoute), &content); err != nil {
		t.Fatal(err)
	}
	content["network"].(map[string]any)["uid"] = "another-vpc-uid"
	other := config.DeepCopy()
	other.Name, other.ResourceVersion = ConfigMapName("another-vpc-uid"), ""
	other.Data = map[string]string{ConfigKey: string(mustMarshal(t, content))}
	mustCreate(t, c, other)
	mustDelete(t, c, other)
	time.Sleep(200 * time.Millisecond)
	if err := authorize("a2"); err != nil {
		t.Fatalf("a join after a refused second pool and a refused misnamed ConfigMap came and went: %v", err)
	}

	mustDelete(t, c, config)
	eventually(t, "no configuration once the ConfigMap is deleted", func() bool {
		var refusal workloadidentity.RefusalError
		return errors.As(authorize("b"), &refusal) && refusal.Reason == reasonNoConfig
	})

	config.ResourceVersion = ""
	mustCreate(t, c, config)
	eventually(t, "a join once the ConfigMap is back", func() bool { return authorize("c") == nil })

	mustDelete(t, c, pool("masque-pool", testProvider))
	eventually(t, "a refusal once the pool is deleted", func() bool {
		return errors.Is(authorize("d"), connectip.ErrForbidden)
	})
}

// TestSourceForgetsARecreatedVPCsConfiguration re-creates a VPC and its pool
// under the same names, as the Source sees it when it misses the deletion: the
// new VPC admits nothing until its own configuration arrives.
func TestSourceForgetsARecreatedVPCsConfiguration(t *testing.T) {
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	c := fakeCluster(t)
	src := &Source{Client: c, Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Log: slog.Default()}
	src.configs, src.configUID = map[string]*workloadidentity.Config{}, map[string]string{}
	src.holder, src.pools, src.vpcIDs = map[string]string{}, map[string]Network{}, map[string]string{}
	configMap := func(cfg []byte, uid string) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testConfigNamespace, Name: ConfigMapName(uid),
				Labels: map[string]string{LabelKey: LabelConfig},
			},
			Data: map[string]string{ConfigKey: string(cfg)},
		}
	}
	pool := func(serviceUID, vpcUID string) *galacticv1alpha1.EdgeService {
		return &galacticv1alpha1.EdgeService{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testNamespace, Name: testPoolName, UID: types.UID(serviceUID),
				Labels: map[string]string{LabelKey: LabelPool},
			},
			Spec: galacticv1alpha1.EdgeServiceSpec{
				ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
				VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: vpcUID},
				Prefixes:    []string{testPool},
			},
			Status: admitted(metav1.ConditionTrue),
		}
	}
	ctx := hostContext()
	src.applyConfig(configMap(f.configJSON(testNow.Add(-time.Minute), true, testRoute), testVPCUID))
	src.applyPool(ctx, pool(testServiceUID, testVPCUID))
	before, err := auth.Authorize(ctx, f.token("before"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	mustDelete(t, c, &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testVPCName}})
	mustCreate(t, c, &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testVPCName, UID: testRecreatedVPCUID},
		Status:     cloudv1alpha1.VPCStatus{VPC: testRecreatedVPCID},
	})
	src.applyPool(ctx, pool(testRecreatedServiceUID, testRecreatedVPCUID))
	if _, err := auth.Refresh(ctx, before); err == nil {
		t.Fatal("the earlier VPC's session was refreshed after the VPC was re-created")
	}
	_, err = auth.Authorize(ctx, f.token("early"), testVPC)
	var refusal workloadidentity.RefusalError
	if !errors.As(err, &refusal) || refusal.Reason != reasonNoConfig {
		t.Fatalf("Authorize before the new VPC's configuration: %v, want %s", err, reasonNoConfig)
	}

	src.applyConfig(configMap(mustMarshal(t, recreatedConfig(t, f)), testRecreatedVPCUID))
	g, err := auth.Authorize(ctx, f.token("after"), testVPC)
	if err != nil {
		t.Fatalf("Authorize with the new VPC's configuration: %v", err)
	}
	if g.VPCUID != testRecreatedVPCUID || g.VPCID != testRecreatedVPCID {
		t.Fatalf("grant for VPC %s (%s), want %s (%s)", g.VPCUID, g.VPCID, testRecreatedVPCUID, testRecreatedVPCID)
	}
}

// recreatedConfig is the fixture's configuration, for the re-created VPC.
func recreatedConfig(t *testing.T, f *fixture) map[string]any {
	t.Helper()
	var content map[string]any
	if err := json.Unmarshal(f.configJSON(testNow.Add(-time.Minute), true, testRoute), &content); err != nil {
		t.Fatal(err)
	}
	content["network"].(map[string]any)["uid"] = testRecreatedVPCUID
	return content
}

// TestAPoolThatFailsToApplyStaysRetryable checks a pool core admitted whose
// VPC has no fabric identifier yet: once synced, its network is retryable, not
// forbidden, and admits once the identifier appears.
func TestAPoolThatFailsToApplyStaysRetryable(t *testing.T) {
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }, Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	c := fakeCluster(t)
	ctx, cancel := context.WithCancel(hostContext())
	defer cancel()
	vpc := &cloudv1alpha1.VPC{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: testVPCName}, vpc); err != nil {
		t.Fatal(err)
	}
	vpc.Status.VPC = ""
	if err := c.Update(ctx, vpc); err != nil {
		t.Fatal(err)
	}
	mustCreate(t, c, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
			Labels: map[string]string{LabelKey: LabelConfig},
		},
		Data: map[string]string{ConfigKey: string(f.configJSON(testNow.Add(-time.Minute), true, testRoute))},
	})
	mustCreate(t, c, &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace, Name: testPoolName, UID: testServiceUID,
			Labels: map[string]string{LabelKey: LabelPool},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: testVPCUID},
			Prefixes:    []string{testPool},
		},
		Status: admitted(metav1.ConditionTrue),
	})
	src := &Source{Client: c, Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Resync: time.Second}
	go src.Run(ctx)
	eventually(t, "synced: another network forbidden", func() bool {
		_, err := auth.Authorize(ctx, f.token("other"), "project-1/other")
		return errors.Is(err, connectip.ErrForbidden)
	})
	_, err = auth.Authorize(ctx, f.token("early"), testVPC)
	if _, retry := errors.AsType[*connectip.RetryAfterError](err); !retry || errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize while the pool can't be added: %v, want retryable", err)
	}
	vpc.Status.VPC = testVPCID
	if err := c.Update(ctx, vpc); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a join once the VPC has its fabric identifier", func() bool {
		_, err := auth.Authorize(ctx, f.token("late"), testVPC)
		return err == nil
	})
}

// TestARefusedConfigurationNeverReturns replaces a network's configuration
// with one its pool's network refuses, then removes the pool and adds it back:
// the last good configuration is the one installed, never the refused one.
func TestARefusedConfigurationNeverReturns(t *testing.T) {
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	src := &Source{Client: fakeCluster(t), Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Log: slog.Default()}
	src.configs, src.configUID = map[string]*workloadidentity.Config{}, map[string]string{}
	src.holder, src.pools, src.vpcIDs = map[string]string{}, map[string]Network{}, map[string]string{}
	configMap := func(revision int, network string) *corev1.ConfigMap {
		var content map[string]any
		if err := json.Unmarshal(f.configJSON(testNow.Add(-time.Minute), true, testRoute), &content); err != nil {
			t.Fatal(err)
		}
		content["revision"] = revision
		content["network"].(map[string]any)["name"] = network
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
				Labels: map[string]string{LabelKey: LabelConfig},
			},
			Data: map[string]string{ConfigKey: string(mustMarshal(t, content))},
		}
	}
	pool := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace, Name: testPoolName, UID: testServiceUID,
			Labels: map[string]string{LabelKey: LabelPool},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: testVPCUID},
			Prefixes:    []string{testPool},
		},
		Status: admitted(metav1.ConditionTrue),
	}
	ctx := hostContext()
	revision := func(id string) int64 {
		t.Helper()
		g, err := auth.Authorize(ctx, f.token(id), testVPC)
		if err != nil {
			t.Fatalf("Authorize %s: %v", id, err)
		}
		return g.Revision
	}
	src.applyPool(ctx, pool)
	src.applyConfig(configMap(1, testVPCName))
	if got := revision("good"); got != 1 {
		t.Fatalf("revision %d, want 1", got)
	}
	// The same VPC UID, but another network's name: the Authorizer refuses it.
	src.applyConfig(configMap(2, "another-network"))
	if got := revision("after-refused"); got != 1 {
		t.Fatalf("revision %d after a refused configuration, want the last good one, 1", got)
	}
	src.dropPool(testNamespace + "/" + testPoolName)
	src.applyPool(ctx, pool)
	if got := revision("re-added"); got != 1 {
		t.Fatalf("revision %d once the pool is back, want the last good one, 1", got)
	}
}

// TestThePoolBundleMakesANetwork reads the EdgeService that
// config/masque/workload-identity-pool ships, fills in its placeholders as an
// overlay does, and admits a token through the network it makes.
func TestThePoolBundleMakesANetwork(t *testing.T) {
	f := newFixture(t)
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "config", "masque", "workload-identity-pool",
		"edgeservice.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := &galacticv1alpha1.EdgeService{}
	if err := yaml.UnmarshalStrict(b, bundle); err != nil {
		t.Fatal(err)
	}
	bundle.Namespace, bundle.UID = testNamespace, "service-uid-bundle"
	bundle.Spec.VPCRef = galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: testVPCUID}
	bundle.Status = admitted(metav1.ConditionTrue)
	config := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
			Labels: map[string]string{LabelKey: LabelConfig},
		},
		Data: map[string]string{ConfigKey: string(f.configJSON(testNow.Add(-time.Minute), true, testRoute))},
	}
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }, Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(hostContext())
	defer cancel()
	src := &Source{Client: fakeCluster(t, bundle, config), Auth: auth, Provider: testProvider,
		ConfigNamespace: testConfigNamespace, Resync: time.Second}
	go src.Run(ctx)

	var g masque.Grant
	eventually(t, "a join through the bundle's pool", func() bool {
		g, err = auth.Authorize(ctx, f.token("bundle"), testVPC)
		return err == nil
	})
	pool := netip.MustParsePrefix(bundle.Spec.Prefixes[0])
	if g.Service.Name != bundle.Name || !pool.Contains(g.Prefix.Addr()) {
		t.Fatalf("grant from service %s for %s, want one from %s in %s", g.Service.Name, g.Prefix, bundle.Name, pool)
	}
}

// TestSourceUsesOnlyAdmittedPools checks that a pool offers its network only
// while core admits it, and that the network carries the pool's validUntil.
func TestSourceUsesOnlyAdmittedPools(t *testing.T) {
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }, Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	validUntil := metav1.NewTime(testNow.Add(30 * time.Minute).Truncate(time.Second))
	pool := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace, Name: testPoolName, UID: testServiceUID,
			Labels: map[string]string{LabelKey: LabelPool},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: testVPCUID},
			Prefixes:    []string{testPool},
			ValidUntil:  &validUntil,
		},
	}
	config := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
			Labels: map[string]string{LabelKey: LabelConfig},
		},
		Data: map[string]string{ConfigKey: string(f.configJSON(testNow.Add(-time.Minute), true, testRoute))},
	}
	c := fakeCluster(t, pool, config)
	ctx, cancel := context.WithCancel(hostContext())
	defer cancel()
	go (&Source{Client: c, Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Resync: time.Second}).Run(ctx)

	eventually(t, "a pool core hasn't admitted offers nothing", func() bool {
		_, err := auth.Authorize(ctx, f.token("a"), testVPC)
		return errors.Is(err, connectip.ErrForbidden)
	})
	setStatus := func(status metav1.ConditionStatus) {
		t.Helper()
		if err := c.Get(ctx, client.ObjectKeyFromObject(pool), pool); err != nil {
			t.Fatal(err)
		}
		pool.Status = admitted(status)
		pool.Status.ObservedGeneration = pool.Generation
		if err := c.Update(ctx, pool); err != nil {
			t.Fatal(err)
		}
	}
	setStatus(metav1.ConditionTrue)
	var g masque.Grant
	eventually(t, "a join once core admits the pool", func() bool {
		g, err = auth.Authorize(ctx, f.token("b"), testVPC)
		return err == nil
	})
	if !g.NotAfter.Equal(validUntil.Time) {
		t.Fatalf("NotAfter %s, want the pool's validUntil %s", g.NotAfter, validUntil.Time)
	}

	// A renewal core hasn't observed yet keeps the network, with the new
	// validUntil.
	if err := c.Get(ctx, client.ObjectKeyFromObject(pool), pool); err != nil {
		t.Fatal(err)
	}
	renewed := metav1.NewTime(validUntil.Add(time.Hour))
	pool.Spec.ValidUntil = &renewed
	pool.Generation = pool.Status.ObservedGeneration + 1
	if err := c.Update(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(pool), pool); err != nil {
		t.Fatal(err)
	}
	if pool.Generation == pool.Status.ObservedGeneration {
		t.Fatal("the fake cluster kept no generation ahead of the status")
	}
	eventually(t, "the renewed validUntil, before core observes it", func() bool {
		r, err := auth.Refresh(ctx, g)
		return err == nil && r.NotAfter.Equal(renewed.Time)
	})
	// So does a provider that starts in the middle of the renewal.
	restarted, err := New(nil, Options{Now: func() time.Time { return f.now }, Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	go (&Source{Client: c, Auth: restarted, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Resync: time.Second}).Run(ctx)
	eventually(t, "a join at a provider started during the renewal", func() bool {
		_, err := restarted.Authorize(ctx, f.token("c"), testVPC)
		return err == nil
	})

	setStatus(metav1.ConditionFalse)
	eventually(t, "the network dropped once core revokes the pool", func() bool {
		_, err := auth.Refresh(ctx, g)
		return errors.Is(err, connectip.ErrUnauthenticated)
	})
}

func TestTheAdmittedConditionIsCores(t *testing.T) {
	if conditionAdmitted != attachment.ConditionServiceAdmitted {
		t.Fatalf("conditionAdmitted is %q, core's is %q", conditionAdmitted, attachment.ConditionServiceAdmitted)
	}
}

// admitted is an EdgeService status whose Admitted condition is status, at
// generation 0, which is what the fake client keeps.
func admitted(status metav1.ConditionStatus) galacticv1alpha1.EdgeServiceStatus {
	return galacticv1alpha1.EdgeServiceStatus{Conditions: []metav1.Condition{{
		Type: conditionAdmitted, Status: status, Reason: "Test", LastTransitionTime: metav1.NewTime(testNow),
	}}}
}

// fakeCluster returns a client of a fake cluster that holds the test VPC and
// objs.
func fakeCluster(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, galacticv1alpha1.AddToScheme, cloudv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	vpc := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testVPCName, UID: testVPCUID},
		Status:     cloudv1alpha1.VPCStatus{VPC: testVPCID},
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objs, vpc)...).Build()
}

func mustCreate(t *testing.T, c client.Client, o client.Object) {
	t.Helper()
	if err := c.Create(context.Background(), o); err != nil {
		t.Fatalf("create %s: %v", o.GetName(), err)
	}
}

func mustDelete(t *testing.T, c client.Client, o client.Object) {
	t.Helper()
	if err := c.Delete(context.Background(), o); err != nil {
		t.Fatalf("delete %s: %v", o.GetName(), err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAPoolIsUsedWhileCoreAdmitsIt(t *testing.T) {
	es := &galacticv1alpha1.EdgeService{Status: admitted(metav1.ConditionTrue)}
	if why := notAdmitted(es); why != "" {
		t.Fatalf("an admitted pool: %q", why)
	}
	// A renewal core hasn't judged yet keeps the earlier admission.
	es.Generation = 2
	es.Status.ObservedGeneration = 1
	if why := notAdmitted(es); why != "" {
		t.Fatalf("an admitted pool whose renewal core hasn't observed: %q", why)
	}
	if notAdmitted(&galacticv1alpha1.EdgeService{Status: admitted(metav1.ConditionFalse)}) == "" {
		t.Fatal("a pool core refused counts as admitted")
	}
	if notAdmitted(&galacticv1alpha1.EdgeService{}) == "" {
		t.Fatal("a pool with no Admitted condition counts as admitted")
	}
}

// TestAPoolEventNeverInstallsAnOlderConfiguration races a pool event, which
// installs the network's recorded configuration, against a configuration event
// that installs a newer one. Once both are done, the newer one is in force.
func TestAPoolEventNeverInstallsAnOlderConfiguration(t *testing.T) {
	r := newRaceFixture(t)
	r.src.applyPool(r.ctx, r.pool)
	r.src.applyConfig(r.configMap(1))
	for revision := 2; revision <= raceRounds; revision++ {
		next := r.configMap(revision)
		r.race(func() { r.src.applyPool(r.ctx, r.pool) }, func() { r.src.applyConfig(next) })
		if got := r.inForce(); got != int64(revision) {
			t.Fatalf("revision %d in force after a pool event raced revision %d's configuration", got, revision)
		}
	}
}

// TestAPoolEventNeverInstallsARemovedConfiguration races a pool event against
// the removal of the network's configuration. Once both are done, the network
// has none. The order that would install it again, a removal between the pool
// event's read and its install, needs the pool event preempted between two
// statements, so this checks the outcome rather than forcing that order.
func TestAPoolEventNeverInstallsARemovedConfiguration(t *testing.T) {
	r := newRaceFixture(t)
	r.src.applyPool(r.ctx, r.pool)
	for revision := 1; revision <= raceRounds; revision++ {
		r.src.applyConfig(r.configMap(revision))
		r.race(func() { r.src.applyPool(r.ctx, r.pool) }, func() { r.src.dropConfig(ConfigMapName(testVPCUID)) })
		if got := r.inForce(); got != -1 {
			t.Fatalf("revision %d in force after its configuration was removed", got)
		}
	}
}

// raceRounds is how many races each race test runs.
const raceRounds = 200

// raceFixture is a Source whose events a test calls directly, from two
// goroutines at once.
type raceFixture struct {
	t    *testing.T
	f    *fixture
	auth *Authorizer
	src  *Source
	ctx  context.Context
	pool *galacticv1alpha1.EdgeService
}

func newRaceFixture(t *testing.T) *raceFixture {
	t.Helper()
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	src := &Source{Client: fakeCluster(t), Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Log: slog.New(slog.DiscardHandler)}
	src.configs, src.configUID = map[string]*workloadidentity.Config{}, map[string]string{}
	src.holder, src.pools, src.vpcIDs = map[string]string{}, map[string]Network{}, map[string]string{}
	pool := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace, Name: testPoolName, UID: testServiceUID,
			Labels: map[string]string{LabelKey: LabelPool},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
			VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: testVPCName, UID: testVPCUID},
			Prefixes:    []string{testPool},
		},
		Status: admitted(metav1.ConditionTrue),
	}
	return &raceFixture{t: t, f: f, auth: auth, src: src, ctx: hostContext(), pool: pool}
}

// configMap returns the test network's configuration at revision.
func (r *raceFixture) configMap(revision int) *corev1.ConfigMap {
	r.t.Helper()
	var content map[string]any
	if err := json.Unmarshal(r.f.configJSON(testNow.Add(-time.Minute), true, testRoute), &content); err != nil {
		r.t.Fatal(err)
	}
	content["revision"] = revision
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
			Labels: map[string]string{LabelKey: LabelConfig},
		},
		Data: map[string]string{ConfigKey: string(mustMarshal(r.t, content))},
	}
}

// inForce returns the revision of the configuration the Authorizer holds for
// the test network, or -1 when it holds none.
func (r *raceFixture) inForce() int64 {
	r.auth.mu.Lock()
	defer r.auth.mu.Unlock()
	n := r.auth.networks[testVPC]
	if n == nil || n.cfg == nil {
		return -1
	}
	return n.cfg.Revision
}

// race runs a and b at once, while another goroutine keeps taking the
// Authorizer's lock for a moment, as admissions and refreshes do. So each of a
// and b often waits between reading the Source's state and changing the
// Authorizer's, which is where the two events' order could be lost.
func (r *raceFixture) race(a, b func()) {
	stop := make(chan struct{})
	var load sync.WaitGroup
	load.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			r.auth.mu.Lock()
			time.Sleep(50 * time.Microsecond)
			r.auth.mu.Unlock()
		}
	})
	start := make(chan struct{})
	var both sync.WaitGroup
	for _, event := range []func(){a, b} {
		both.Go(func() {
			<-start
			event()
		})
	}
	close(start)
	both.Wait()
	close(stop)
	load.Wait()
}
