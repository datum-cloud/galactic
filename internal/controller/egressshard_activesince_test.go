// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"net/netip"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	utilptr "k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

var activeSinceStart = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func adoptedIdentity() EgressShardIdentity {
	return EgressShardIdentity{
		ShardSID:         netip.MustParseAddr(testNAT66ShardSIDVal),
		ShardAddressIPv6: netip.MustParseAddr(testNAT66ShardAddr),
	}
}

// A restart that adopts the datapath its predecessor programmed kept serving,
// so it publishes no start time and a rollout moves no workload. A start that
// finds nothing adopted, as after a reboot, publishes its start.
func TestEgressShardReconciler_OnlyAColdStartPublishesActiveSince(t *testing.T) {
	for name, tc := range map[string]struct {
		adopted bool
		want    time.Time
	}{
		"adopted datapath": {adopted: true},
		"cold datapath":    {want: activeSinceStart},
	} {
		datapath := &fakeEgressDatapath{attached: true}
		if tc.adopted {
			if err := datapath.Program(adoptedIdentity()); err != nil {
				t.Fatalf("%s: program: %v", name, err)
			}
		}
		r := &EgressShardReconciler{Datapath: datapath, Now: func() time.Time { return activeSinceStart }}
		r.markColdStart()
		if !r.startedAt.Equal(tc.want) {
			t.Errorf("%s: startedAt = %v, want %v", name, r.startedAt, tc.want)
		}
		shard := newEgressShard(testNAT66NodeA)
		r.setActiveSince(shard, true)
		if got := shard.Status.ActiveSince != nil; got != !tc.want.IsZero() {
			t.Errorf("%s: ActiveSince published = %v, want %v", name, got, !tc.want.IsZero())
		}
	}
}

// The shard publishes its cold start once per process: a later pass in the same
// process keeps it, and an older value from before the reboot is replaced.
func TestEgressShardReconciler_PublishesTheColdStartOnce(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	previous := metav1.NewTime(activeSinceStart.Add(-time.Hour))
	shard.Status.ActiveSince = &previous
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.startedAt = activeSinceStart

	for pass := 1; pass <= 2; pass++ {
		got, err := reconcileShard(t, r, c)
		if err != nil {
			t.Fatalf("pass %d: Reconcile() error = %v", pass, err)
		}
		if got.Status.ActiveSince == nil || !got.Status.ActiveSince.Time.Equal(activeSinceStart) {
			t.Fatalf("pass %d: ActiveSince = %v, want the cold start %v", pass, got.Status.ActiveSince, activeSinceStart)
		}
	}
}

// A host that reboots with its clock behind publishes its start even when the
// status holds a later time from before the reboot, and keeps it on later
// passes of the same process.
func TestEgressShardReconciler_ColdStartReplacesALaterPublishedTime(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	later := metav1.NewTime(activeSinceStart.Add(48 * time.Hour))
	shard.Status.ActiveSince = &later
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.startedAt = activeSinceStart

	for pass := 1; pass <= 2; pass++ {
		got, err := reconcileShard(t, r, c)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if !got.Status.ActiveSince.Time.Equal(activeSinceStart) {
			t.Fatalf("pass %d: ActiveSince = %v, want the cold start %v", pass, got.Status.ActiveSince, activeSinceStart)
		}
	}
}

// A process that adopted its datapath leaves a published value alone.
func TestEgressShardReconciler_AdoptedDatapathLeavesActiveSinceAlone(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	previous := metav1.NewTime(activeSinceStart.Add(-time.Hour))
	shard.Status.ActiveSince = &previous
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	if err := datapath.Program(adoptedIdentity()); err != nil {
		t.Fatalf("program: %v", err)
	}
	r := newNAT66Reconciler(c, scheme, datapath)
	r.Now = func() time.Time { return activeSinceStart }
	r.markColdStart()

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if got.Status.ActiveSince == nil || !got.Status.ActiveSince.Time.Equal(previous.Time) {
		t.Fatalf("ActiveSince = %v after a restart that kept the datapath, want %v", got.Status.ActiveSince, previous)
	}
}

// SetupWithManager is where the cold start is recorded. Without it the fix does
// nothing, and the tests of the pieces would still pass.
func TestEgressShardReconciler_SetupRecordsTheColdStart(t *testing.T) {
	scheme := nat66TestScheme(t)
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Controller:             config.Controller{SkipNameValidation: utilptr.To(true)},
	})
	if err != nil {
		t.Skipf("manager unavailable without a cluster: %v", err)
	}
	for name, tc := range map[string]struct {
		adopted bool
		want    time.Time
	}{
		"cold start": {want: activeSinceStart},
		"warm start": {adopted: true},
	} {
		datapath := &fakeEgressDatapath{attached: true}
		if tc.adopted {
			if err := datapath.Program(adoptedIdentity()); err != nil {
				t.Fatalf("%s: program: %v", name, err)
			}
		}
		r := &EgressShardReconciler{
			Client: mgr.GetClient(), Scheme: scheme, NodeName: testNAT66NodeA, Datapath: datapath,
			Now: func() time.Time { return activeSinceStart },
		}
		if err := r.SetupWithManager(mgr); err != nil {
			t.Fatalf("%s: SetupWithManager: %v", name, err)
		}
		if !r.startedAt.Equal(tc.want) {
			t.Errorf("%s: startedAt = %v, want %v", name, r.startedAt, tc.want)
		}
	}
}
