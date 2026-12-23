// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

func TestTheSyncedGaugeFollowsMarkSynced(t *testing.T) {
	a, err := New(nil, Options{Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(syncedGauge); got != 0 {
		t.Fatalf("synced = %v before MarkSynced, want 0", got)
	}
	a.MarkSynced()
	if got := testutil.ToFloat64(syncedGauge); got != 1 {
		t.Fatalf("synced = %v after MarkSynced, want 1", got)
	}
}

func TestConfiguredNetworksCountsConfigurationsInForce(t *testing.T) {
	f := newFixture(t)
	check := func(when string, want float64) {
		t.Helper()
		if got := testutil.ToFloat64(configuredNetworks); got != want {
			t.Fatalf("configured networks = %v %s, want %v", got, when, want)
		}
	}
	check("with a configuration", 1)
	f.a.ClearConfig(testVPC)
	check("once it is cleared", 0)
	f.setConfig(testNow.Add(-time.Minute), true, testRoute)
	check("once it is back", 1)
	f.a.RemoveNetwork(testVPC)
	check("once the network is removed", 0)
}

func TestRefusedConfigurationsAreCounted(t *testing.T) {
	f := newFixture(t)
	auth, err := New(nil, Options{Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	src := &Source{Client: fakeCluster(t), Auth: auth, Provider: testProvider, ConfigNamespace: testConfigNamespace,
		Log: slog.Default()}
	src.configs, src.configUID = map[string]*workloadidentity.Config{}, map[string]string{}
	src.holder, src.pools, src.vpcIDs = map[string]string{}, map[string]Network{}, map[string]string{}
	src.applyPool(hostContext(), &galacticv1alpha1.EdgeService{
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
	configMap := func(data []byte) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testConfigNamespace, Name: ConfigMapName(testVPCUID),
				Labels: map[string]string{LabelKey: LabelConfig},
			},
			Data: map[string]string{ConfigKey: string(data)},
		}
	}
	invalid, network := configurationsRefused.WithLabelValues(refusedInvalid),
		configurationsRefused.WithLabelValues(refusedNetwork)
	beforeInvalid, beforeNetwork := testutil.ToFloat64(invalid), testutil.ToFloat64(network)
	src.applyConfig(configMap([]byte("not a configuration")))
	content := recreatedConfig(t, f)
	content["network"].(map[string]any)["uid"] = testVPCUID
	content["network"].(map[string]any)["name"] = "another-network"
	src.applyConfig(configMap(mustMarshal(t, content)))
	if got := testutil.ToFloat64(invalid) - beforeInvalid; got != 1 {
		t.Fatalf("%v configurations refused as invalid, want 1", got)
	}
	if got := testutil.ToFloat64(network) - beforeNetwork; got != 1 {
		t.Fatalf("%v configurations refused for their network, want 1", got)
	}
}

// TestListErrorsAreCounted lets only the configurations' list fail: the
// failures are counted, and the Authorizer isn't synced on its pools alone.
func TestListErrorsAreCounted(t *testing.T) {
	failing := interceptor.NewClient(fakeCluster(t), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, configs := list.(*corev1.ConfigMapList); configs {
				return errors.New("forbidden")
			}
			return c.List(ctx, list, opts...)
		},
	})
	auth, err := New(nil, Options{Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	counter := listErrors.WithLabelValues("ConfigMap")
	before := testutil.ToFloat64(counter)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Source{Client: failing, Auth: auth, Provider: testProvider, Log: slog.Default()}).Run(ctx)
	eventually(t, "a failed list counted", func() bool { return testutil.ToFloat64(counter) > before })
	time.Sleep(200 * time.Millisecond)
	if got := testutil.ToFloat64(syncedGauge); got != 0 {
		t.Fatalf("synced = %v while the configurations can't be listed, want 0", got)
	}
	if _, err := auth.Authorize(hostContext(), "a.b.c", "project-1/other"); errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize before the configurations are listed: %v, want retryable", err)
	}
}
