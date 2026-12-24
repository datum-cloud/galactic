// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachment

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/diag"
	"go.datum.net/galactic/internal/edge/diag/diagtest"
)

const stuckMetric = "galactic_edge_foundation_release_stuck_attachments"

func gaugeValue(t *testing.T, g prometheus.Gatherer, name string) float64 {
	t.Helper()
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, fam := range families {
		if fam.GetName() == name && len(fam.GetMetric()) > 0 {
			return fam.GetMetric()[0].GetGauge().GetValue()
		}
	}
	return 0
}

// TestReleaseStuck marks a deleted attachment whose node never reports
// Released: it waits quietly until the deadline, then gets ReleaseStuck and
// counts in the stuck-release gauge, and keeps its finalizer. Once the node
// reports Released, the finalizer goes and the gauge drops.
func TestReleaseStuck(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := galacticv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	deleted := metav1.NewTime(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	att := &galacticv1alpha1.EdgeAttachment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns", Name: "att", UID: "uid-1", DeletionTimestamp: &deleted,
			Finalizers: []string{galacticv1alpha1.EdgeAttachmentFinalizer},
		},
		Status: galacticv1alpha1.EdgeAttachmentStatus{NodeName: "node-1", VPC: "vpc", Address: "2001:db8::1"},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&galacticv1alpha1.EdgeAttachment{}).
		WithObjects(att, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}).Build()
	rec, events, gatherer := diagtest.New("core")
	now := deleted.Time
	r := &Reconciler{
		Client: c, APIReader: c, Diag: rec, ReleaseDeadline: 10 * time.Minute,
		Now: func() time.Time { return now },
	}
	key := client.ObjectKeyFromObject(att)
	reconcile := func() ctrl.Result {
		t.Helper()
		res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	stuck := func() bool {
		t.Helper()
		var got galacticv1alpha1.EdgeAttachment
		if err := c.Get(context.Background(), key, &got); err != nil {
			t.Fatal(err)
		}
		return meta.IsStatusConditionTrue(got.Status.Conditions, galacticv1alpha1.EdgeAttachmentReleaseStuck)
	}

	now = deleted.Add(9 * time.Minute)
	if res := reconcile(); res.RequeueAfter != time.Minute || stuck() {
		t.Fatalf("before the deadline: requeue %v, stuck %v", res.RequeueAfter, stuck())
	}
	now = deleted.Add(9*time.Minute + 30*time.Second)
	if res := reconcile(); res.RequeueAfter != 30*time.Second {
		t.Fatalf("requeue near the deadline = %v, want the time left", res.RequeueAfter)
	}
	if got := gaugeValue(t, gatherer, stuckMetric); got != 0 {
		t.Fatalf("stuck gauge before the deadline = %v", got)
	}

	now = deleted.Add(10 * time.Minute)
	if res := reconcile(); res.RequeueAfter != time.Minute {
		t.Fatalf("requeue past the deadline = %v", res.RequeueAfter)
	}
	if !stuck() {
		t.Fatal("no ReleaseStuck condition after the deadline")
	}
	if got := gaugeValue(t, gatherer, stuckMetric); got != 1 {
		t.Fatalf("stuck gauge = %v, want 1", got)
	}
	reconcile()
	if got := len(events.Find(diag.StageCleanup, ReasonReleaseTimedOut)); got != 1 {
		t.Fatalf("%d ReleaseTimedOut events for one stuck attachment, want 1", got)
	}
	var held galacticv1alpha1.EdgeAttachment
	if err := c.Get(context.Background(), key, &held); err != nil || len(held.Finalizers) != 1 {
		t.Fatalf("stuck attachment lost its finalizer: %v %v", held.Finalizers, err)
	}

	meta.SetStatusCondition(&held.Status.Conditions, metav1.Condition{
		Type: galacticv1alpha1.EdgeAttachmentReleased, Status: metav1.ConditionTrue, Reason: "Released",
	})
	if err := c.Status().Update(context.Background(), &held); err != nil {
		t.Fatal(err)
	}
	reconcile()
	if err := c.Get(context.Background(), key, &held); err == nil {
		t.Fatal("attachment kept after its node reported Released")
	}
	if got := gaugeValue(t, gatherer, stuckMetric); got != 0 {
		t.Fatalf("stuck gauge after release = %v, want 0", got)
	}
}
