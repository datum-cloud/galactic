// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"errors"
	"testing"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestOwnerReference checks every derived object would be collected with
// its tailnet, and that the EdgeService uses the same reference.
func TestOwnerReference(t *testing.T) {
	tn := testTailnet(0)
	ref := OwnerReference(tn)
	if ref.Kind != TailnetKind || ref.Name != tn.Name || ref.UID != tn.UID ||
		ref.APIVersion != galacticv1alpha1.GroupVersion.String() {
		t.Errorf("owner reference = %+v, want the tailnet", ref)
	}
	if ref.Controller == nil || !*ref.Controller || ref.BlockOwnerDeletion == nil || !*ref.BlockOwnerDeletion {
		t.Errorf("owner reference = %+v, want controller and blockOwnerDeletion", ref)
	}
	svc, err := DesiredEdgeService(tn, testProvider)
	if err != nil {
		t.Fatal(err)
	}
	if len(svc.OwnerReferences) != 1 || svc.OwnerReferences[0].UID != ref.UID {
		t.Errorf("EdgeService owner references = %+v, want %+v", svc.OwnerReferences, ref)
	}
}

// TestCheckReference covers a reference from the tailnet itself and from
// an earlier tailnet of the same name.
func TestCheckReference(t *testing.T) {
	tn := testTailnet(0)
	cases := []struct {
		name  string
		ref   galacticv1alpha1.TailnetReference
		stale bool
	}{
		{"Current", Reference(tn), false},
		{"Recreated", galacticv1alpha1.TailnetReference{Name: tn.Name, UID: "earlier-tailnet-uid"}, true},
		{"OtherName", galacticv1alpha1.TailnetReference{Name: "other", UID: string(tn.UID)}, true},
		{"NoUID", galacticv1alpha1.TailnetReference{Name: tn.Name}, true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckReference(tn, tt.ref)
			if got := errors.Is(err, ErrStaleReference); got != tt.stale {
				t.Errorf("CheckReference(%+v) = %v, want stale %v", tt.ref, err, tt.stale)
			}
		})
	}
}
