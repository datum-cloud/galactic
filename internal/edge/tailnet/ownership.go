// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"errors"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TailnetKind is the Tailnet resource's kind.
const TailnetKind = "Tailnet"

// ErrStaleReference is returned for a device or key whose tailnet reference
// names another Tailnet object, such as one deleted and recreated under the
// same name.
var ErrStaleReference = errors.New("tailnet reference names another tailnet object")

// OwnerReference is the reference every object derived from a Tailnet
// carries: its EdgeService, devices and keys. The Tailnet is the
// controlling owner, so deleting it garbage-collects them all.
func OwnerReference(t *galacticv1alpha1.Tailnet) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{
		APIVersion:         galacticv1alpha1.GroupVersion.String(),
		Kind:               TailnetKind,
		Name:               t.Name,
		UID:                t.UID,
		Controller:         &yes,
		BlockOwnerDeletion: &yes,
	}
}

// Reference returns the tailnet reference a new device or key of t
// carries.
func Reference(t *galacticv1alpha1.Tailnet) galacticv1alpha1.TailnetReference {
	return galacticv1alpha1.TailnetReference{Name: t.Name, UID: string(t.UID)}
}

// CheckReference refuses a device or key reference that does not name t by
// both name and UID. A Tailnet recreated under an old name has a new UID,
// so the old tailnet's devices and keys, until garbage collection removes
// them, register nothing and forward nothing in the new one.
func CheckReference(t *galacticv1alpha1.Tailnet, ref galacticv1alpha1.TailnetReference) error {
	if ref.Name != t.Name || ref.UID != string(t.UID) {
		return fmt.Errorf("%w: %s/%s has uid %s, reference has %s/%s",
			ErrStaleReference, t.Namespace, t.Name, t.UID, ref.Name, ref.UID)
	}
	return nil
}
