// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"reflect"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// Capabilities are the capabilities a tailnet's EdgeService grants: packet
// attachments for the provider, and routes for the shards.
var Capabilities = []string{"PacketAccess", "PrefixReachability"}

// DesiredEdgeService returns the EdgeService that grants provider the
// tailnet's VPC, every shard of its device prefix and its traffic policy.
// It has the Tailnet's name and namespace, and the Tailnet as its
// controlling owner, so deleting the Tailnet deletes the grant.
func DesiredEdgeService(t *galacticv1alpha1.Tailnet, provider string) (*galacticv1alpha1.EdgeService, error) {
	shards, err := ShardPrefixes(t)
	if err != nil {
		return nil, err
	}
	prefixes := make([]string, len(shards))
	for i, s := range shards {
		prefixes[i] = s.String()
	}
	yes := true
	return &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Name:      t.Name,
			Namespace: t.Namespace,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         galacticv1alpha1.GroupVersion.String(),
				Kind:               "Tailnet",
				Name:               t.Name,
				UID:                t.UID,
				Controller:         &yes,
				BlockOwnerDeletion: &yes,
			}},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:   galacticv1alpha1.EdgeProviderReference{Name: provider},
			VPCRef:        t.Spec.VPCRef,
			Capabilities:  append([]string(nil), Capabilities...),
			Prefixes:      prefixes,
			TrafficPolicy: t.Spec.TrafficPolicy.DeepCopy(),
		},
	}, nil
}

// UpdateEdgeService copies the mutable fields of desired onto existing and
// reports whether anything changed. Only the traffic policy is copied: the
// provider, VPC UID and capabilities are immutable in the API, and the
// prefixes already list every shard the tailnet can use.
func UpdateEdgeService(existing, desired *galacticv1alpha1.EdgeService) bool {
	if reflect.DeepEqual(existing.Spec.TrafficPolicy, desired.Spec.TrafficPolicy) {
		return false
	}
	existing.Spec.TrafficPolicy = desired.Spec.TrafficPolicy.DeepCopy()
	return true
}
