// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/event"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestListenerAPIServed: the listener controllers run only where discovery
// serves EdgeListener.
func TestListenerAPIServed(t *testing.T) {
	without := apimeta.NewDefaultRESTMapper(nil)
	with := apimeta.NewDefaultRESTMapper(nil)
	with.Add(galacticv1alpha1.GroupVersion.WithKind("EdgeListener"), apimeta.RESTScopeNamespace)
	for _, tt := range []struct {
		name   string
		mapper apimeta.RESTMapper
		want   bool
	}{{"Served", with, true}, {"NotInstalled", without, false}} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ListenerAPIServed(tt.mapper)
			if err != nil || got != tt.want {
				t.Errorf("ListenerAPIServed = %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

// TestInNamespace: a listener outside the gateway namespace is ignored.
func TestInNamespace(t *testing.T) {
	p := inNamespace(gatewayNS)
	in := &galacticv1alpha1.EdgeListener{ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: "a"}}
	out := &galacticv1alpha1.EdgeListener{ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "a"}}
	if !p.Create(event.CreateEvent{Object: in}) || p.Create(event.CreateEvent{Object: out}) ||
		p.Update(event.UpdateEvent{ObjectOld: out, ObjectNew: out}) {
		t.Error("inNamespace admits a listener outside the gateway namespace, or refuses one inside")
	}
}

// TestLeaseHolding: a renewal of a live lease does not reach the listeners;
// a change of holder, epoch or release does, and so does a renewal that
// revives a lease that had expired.
func TestLeaseHolding(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	r := &Reconciler{MaxSkew: 2 * time.Second, LeaseDuration: 15 * time.Second, Now: func() time.Time { return now }}
	base := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "ei-a", Annotations: map[string]string{
			galacticv1alpha1.EdgeLeaseReleasedAnnotation: "false", galacticv1alpha1.EdgeLeaseSequenceAnnotation: "1",
		}},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("proc"), LeaseTransitions: ptr.To[int32](1),
			RenewTime: ptr.To(metav1.NewMicroTime(now.Add(-5 * time.Second)))},
	}
	for _, tt := range []struct {
		name   string
		mutate func(*coordinationv1.Lease)
		want   bool
	}{
		{"Renewal", func(l *coordinationv1.Lease) {
			l.Spec.RenewTime = ptr.To(metav1.NewMicroTime(now))
			l.Annotations[galacticv1alpha1.EdgeLeaseSequenceAnnotation] = "2"
		}, false},
		{"RevivesExpired", nil, true},
		{"Holder", func(l *coordinationv1.Lease) { l.Spec.HolderIdentity = nil }, true},
		{"Epoch", func(l *coordinationv1.Lease) { l.Spec.LeaseTransitions = ptr.To[int32](2) }, true},
		{"Released", func(l *coordinationv1.Lease) {
			l.Annotations[galacticv1alpha1.EdgeLeaseReleasedAnnotation] = "true"
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old, n := base.DeepCopy(), base.DeepCopy()
			if tt.mutate == nil {
				old.Spec.RenewTime = ptr.To(metav1.NewMicroTime(now.Add(-time.Minute)))
				n.Spec.RenewTime = ptr.To(metav1.NewMicroTime(now))
			} else {
				tt.mutate(n)
			}
			if got := r.leaseHolding().Update(event.UpdateEvent{ObjectOld: old, ObjectNew: n}); got != tt.want {
				t.Errorf("leaseHolding = %v, want %v", got, tt.want)
			}
		})
	}
}
