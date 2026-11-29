// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package provider

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
)

// TestLeaseRecordRoundTrip: a record the store writes reads back unchanged,
// a released one included, and a Lease with a malformed protocol annotation
// is refused rather than read as zero.
func TestLeaseRecordRoundTrip(t *testing.T) {
	want := claim.Record{Key: "ei-1", Holder: "p1", Incarnation: "uid-1", Epoch: 3, Sequence: 7,
		RenewStart: 42 * time.Second, Released: true, Version: "uid-1/9"}
	s := InstanceStore{}
	spec := s.spec(want, 3)
	l := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: want.Key, UID: "uid-1", ResourceVersion: "9",
			Annotations: protocolAnnotations(want)},
		Spec: spec,
	}
	got, err := record(l)
	if err != nil || got != want {
		t.Fatalf("round trip %+v, %v; want %+v", got, err, want)
	}
	for _, key := range []string{galacticv1alpha1.EdgeLeaseRenewStartAnnotation,
		galacticv1alpha1.EdgeLeaseSequenceAnnotation, galacticv1alpha1.EdgeLeaseReleasedAnnotation} {
		bad := l.DeepCopy()
		bad.Annotations[key] = "x"
		if _, err := record(bad); err == nil {
			t.Errorf("malformed %s read", key)
		}
	}
	if _, err := leaseEpoch(1 << 31); err == nil {
		t.Error("an epoch past leaseTransitions' range was accepted")
	}
}

// TestInstanceName: an instance's name is ei- and the pod UID, the name the
// galactic-edge-provider policy requires.
func TestInstanceName(t *testing.T) {
	const uid = "0f3c9a1e-6b2d-4e8f-9a7c-1d2e3f4a5b6c"
	if got := InstanceName(uid); got != "ei-"+uid {
		t.Errorf("InstanceName(%q) = %q, want ei-%s", uid, got, uid)
	}
	if inst := NewInstance("ns", "p", "pod", uid, "node", "boot"); inst.Name != InstanceName(uid) {
		t.Errorf("NewInstance named %q, want %q", inst.Name, InstanceName(uid))
	}
}

// TestHoldsLease: an instance holds its lease only while its bound Lease
// names a holder and is not released.
func TestHoldsLease(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(coordinationv1.AddToScheme(scheme))
	inst := NewInstance("ns", "p", "pod", "pod-uid", "node", "boot")
	inst.UID = "inst-uid"
	lease := func(holder string, released bool, owner types.UID) *coordinationv1.Lease {
		r := claim.Record{Key: inst.Name, Holder: holder, Epoch: 1, Released: released}
		annotations := protocolAnnotations(r)
		annotations[galacticv1alpha1.EdgeLeasePodUIDAnnotation] = inst.Spec.PodUID
		return &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: inst.Namespace, Name: inst.Name,
				Labels:          map[string]string{galacticv1alpha1.EdgeLeaseProviderLabel: "p"},
				Annotations:     annotations,
				OwnerReferences: []metav1.OwnerReference{{Kind: "EdgeInstance", Name: inst.Name, UID: owner}},
			},
			Spec: InstanceStore{}.spec(r, 1),
		}
	}
	for _, tt := range []struct {
		name  string
		lease *coordinationv1.Lease
		want  bool
	}{
		{"NoLease", nil, false},
		{"Held", lease("proc", false, inst.UID), true},
		{"Released", lease("proc", true, inst.UID), false},
		{"NoHolder", lease("", false, inst.UID), false},
		{"NotBound", lease("proc", false, "other"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(scheme)
			if tt.lease != nil {
				b = b.WithObjects(tt.lease)
			}
			got, err := HoldsLease(context.Background(), b.Build(), inst)
			if err != nil || got != tt.want {
				t.Errorf("HoldsLease = %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

// TestWallExpiry: a lease expires its duration after its renewal time, by
// the cell's lease duration when it records none, and has no expiry without
// a renewal time.
func TestWallExpiry(t *testing.T) {
	renew := metav1.NewMicroTime(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	for _, tt := range []struct {
		name   string
		spec   coordinationv1.LeaseSpec
		want   time.Time
		wantOK bool
	}{
		{"Recorded", coordinationv1.LeaseSpec{RenewTime: &renew, LeaseDurationSeconds: ptrInt32(10)},
			renew.Add(10 * time.Second), true},
		{"Fallback", coordinationv1.LeaseSpec{RenewTime: &renew}, renew.Add(15 * time.Second), true},
		{"NoRenewal", coordinationv1.LeaseSpec{LeaseDurationSeconds: ptrInt32(10)}, time.Time{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok, err := WallExpiry(&coordinationv1.Lease{Spec: tt.spec}, 15*time.Second)
			if err != nil || ok != tt.wantOK || !got.Equal(tt.want) {
				t.Errorf("WallExpiry = %v, %v, %v; want %v, %v", got, ok, err, tt.want, tt.wantOK)
			}
		})
	}
}

func ptrInt32(v int32) *int32 { return &v }
