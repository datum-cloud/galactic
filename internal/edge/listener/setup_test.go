// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"testing"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/event"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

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

// TestLeaseHolding: a renewal does not reach the listeners; a change of
// holder, epoch or release does.
func TestLeaseHolding(t *testing.T) {
	base := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "ei-a", Annotations: map[string]string{
			galacticv1alpha1.EdgeLeaseReleasedAnnotation: "false", galacticv1alpha1.EdgeLeaseSequenceAnnotation: "1",
		}},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("proc"), LeaseTransitions: ptr.To[int32](1),
			RenewTime: &metav1.MicroTime{}},
	}
	for _, tt := range []struct {
		name   string
		mutate func(*coordinationv1.Lease)
		want   bool
	}{
		{"Renewal", func(l *coordinationv1.Lease) {
			l.Spec.RenewTime = ptr.To(metav1.NowMicro())
			l.Annotations[galacticv1alpha1.EdgeLeaseSequenceAnnotation] = "2"
		}, false},
		{"Holder", func(l *coordinationv1.Lease) { l.Spec.HolderIdentity = nil }, true},
		{"Epoch", func(l *coordinationv1.Lease) { l.Spec.LeaseTransitions = ptr.To[int32](2) }, true},
		{"Released", func(l *coordinationv1.Lease) {
			l.Annotations[galacticv1alpha1.EdgeLeaseReleasedAnnotation] = "true"
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := base.DeepCopy()
			tt.mutate(n)
			if got := leaseHolding.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: n}); got != tt.want {
				t.Errorf("leaseHolding = %v, want %v", got, tt.want)
			}
		})
	}
}
