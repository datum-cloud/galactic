// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"net/netip"
	"reflect"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// Capabilities are the capabilities a tailnet's EdgeService grants: packet
// attachments for the provider, and routes for the shards.
var Capabilities = []string{"PacketAccess", "PrefixReachability"}

// ClientPool returns the client pool of the tailnet's EdgeService: the last
// /96 of its device prefix. No shard uses it, since only the first Shards
// of the prefix's /96s hold devices. The provider's PacketAccess
// attachments take their addresses from it.
func ClientPool(t *galacticv1alpha1.Tailnet) (netip.Prefix, error) {
	p, err := devicePrefix(t)
	if err != nil {
		return netip.Prefix{}, err
	}
	return shard(p, poolShard), nil
}

// poolShard is the index of the /96 the client pool takes.
const poolShard = 1<<(galacticv1alpha1.TailnetShardPrefixLength-devicePrefixBits) - 1

// DesiredEdgeService returns the EdgeService that grants provider the
// tailnet's VPC, every shard of its device prefix, a client pool for the
// provider's attachments, and its traffic policy.
// It has the Tailnet's name and namespace, and the Tailnet as its
// controlling owner, so deleting the Tailnet deletes the grant.
func DesiredEdgeService(t *galacticv1alpha1.Tailnet, provider string) (*galacticv1alpha1.EdgeService, error) {
	shards, err := ShardPrefixes(t)
	if err != nil {
		return nil, err
	}
	pool, err := ClientPool(t)
	if err != nil {
		return nil, err
	}
	prefixes := make([]string, len(shards))
	for i, s := range shards {
		prefixes[i] = s.String()
	}
	return &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Name:            t.Name,
			Namespace:       t.Namespace,
			OwnerReferences: []metav1.OwnerReference{OwnerReference(t)},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:   galacticv1alpha1.EdgeProviderReference{Name: provider},
			VPCRef:        t.Spec.VPCRef,
			Capabilities:  append([]string(nil), Capabilities...),
			Prefixes:      prefixes,
			ClientPool:    pool.String(),
			TrafficPolicy: t.Spec.TrafficPolicy.DeepCopy(),
		},
	}, nil
}

// UpdateEdgeService copies the mutable fields of desired onto existing and
// reports whether anything changed. The traffic policy is copied, and the
// client pool is added to a service that has none, as one issued before
// pools were set has; the API fixes a pool once set. The provider, VPC UID
// and capabilities are immutable in the API, and the prefixes already list
// every shard the tailnet can use.
func UpdateEdgeService(existing, desired *galacticv1alpha1.EdgeService) bool {
	changed := false
	if existing.Spec.ClientPool == "" && desired.Spec.ClientPool != "" {
		existing.Spec.ClientPool = desired.Spec.ClientPool
		changed = true
	}
	if !reflect.DeepEqual(existing.Spec.TrafficPolicy, desired.Spec.TrafficPolicy) {
		existing.Spec.TrafficPolicy = desired.Spec.TrafficPolicy.DeepCopy()
		changed = true
	}
	return changed
}
