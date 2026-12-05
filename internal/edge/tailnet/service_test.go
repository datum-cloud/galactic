// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"reflect"
	"slices"
	"testing"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const testProvider = "tailnet"

func policy(ingress, egress string) *galacticv1alpha1.TrafficPolicyBindingSpec {
	p := &galacticv1alpha1.TrafficPolicyBindingSpec{}
	if ingress != "" {
		p.IngressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: ingress}
	}
	if egress != "" {
		p.EgressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: egress}
	}
	return p
}

// TestDesiredEdgeService derives the grant from a fixture Tailnet.
func TestDesiredEdgeService(t *testing.T) {
	tn := testTailnet(0)
	tn.Spec.TrafficPolicy = policy("devices-in", "devices-out")
	svc, err := DesiredEdgeService(tn, testProvider)
	if err != nil {
		t.Fatal(err)
	}

	if svc.Name != tn.Name || svc.Namespace != tn.Namespace {
		t.Errorf("metadata = %s/%s, want the tailnet's name and namespace", svc.Namespace, svc.Name)
	}
	owner := svc.OwnerReferences
	if len(owner) != 1 || owner[0].Kind != TailnetKind || owner[0].UID != tn.UID || owner[0].Controller == nil ||
		!*owner[0].Controller || owner[0].BlockOwnerDeletion == nil || !*owner[0].BlockOwnerDeletion {
		t.Errorf("ownerReferences = %+v, want the tailnet as controller", owner)
	}
	if svc.Spec.ProviderRef.Name != testProvider {
		t.Errorf("providerRef = %q, want %q", svc.Spec.ProviderRef.Name, testProvider)
	}
	if svc.Spec.VPCRef != tn.Spec.VPCRef {
		t.Errorf("vpcRef = %+v, want %+v", svc.Spec.VPCRef, tn.Spec.VPCRef)
	}
	if !slices.Equal(svc.Spec.Capabilities, []string{"PacketAccess", "PrefixReachability"}) {
		t.Errorf("capabilities = %v", svc.Spec.Capabilities)
	}
	if !reflect.DeepEqual(svc.Spec.TrafficPolicy, tn.Spec.TrafficPolicy) {
		t.Errorf("trafficPolicy = %+v, want %+v", svc.Spec.TrafficPolicy, tn.Spec.TrafficPolicy)
	}
	if svc.Spec.TrafficPolicy == tn.Spec.TrafficPolicy {
		t.Error("trafficPolicy aliases the tailnet's")
	}
	if svc.Spec.ClientPool != "2001:db8:7:0:1:ffff::/96" || svc.Spec.ValidUntil != nil {
		t.Errorf("clientPool %q, validUntil %v: want the device prefix's last /96 and no validUntil",
			svc.Spec.ClientPool, svc.Spec.ValidUntil)
	}

	p := svc.Spec.Prefixes
	if len(p) != Shards {
		t.Fatalf("%d prefixes, want %d", len(p), Shards)
	}
	if p[0] != "2001:db8:7:0:1::/96" || p[1] != "2001:db8:7:0:1:1::/96" || p[Shards-1] != "2001:db8:7:0:1:3f::/96" {
		t.Errorf("prefixes = %s, %s ... %s", p[0], p[1], p[Shards-1])
	}
	if len(slices.Compact(slices.Clone(p))) != Shards {
		t.Error("prefixes repeat")
	}

	// Every address the allocator issues is inside a granted prefix.
	shards, err := ShardPrefixes(tn)
	if err != nil {
		t.Fatal(err)
	}
	device, _ := devicePrefix(tn)
	for _, i := range []int64{0, SlotsPerShard, Capacity - 1} {
		a, err := assign(device, i)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(shards, a.Shard) {
			t.Errorf("index %d: shard %s not granted", i, a.Shard)
		}
	}
}

// TestDesiredEdgeServiceNoPolicy leaves the policy unset, so both
// directions take the deny-all default.
func TestDesiredEdgeServiceNoPolicy(t *testing.T) {
	svc, err := DesiredEdgeService(testTailnet(0), testProvider)
	if err != nil {
		t.Fatal(err)
	}
	if svc.Spec.TrafficPolicy != nil {
		t.Errorf("trafficPolicy = %+v, want nil", svc.Spec.TrafficPolicy)
	}
}

// TestDesiredEdgeServiceBadPrefix refuses a tailnet the API would refuse.
func TestDesiredEdgeServiceBadPrefix(t *testing.T) {
	tn := testTailnet(0)
	tn.Spec.DevicePrefix = "2001:db8:7::/64"
	if _, err := DesiredEdgeService(tn, testProvider); err == nil {
		t.Fatal("want an error for a /64 device prefix")
	}
}

// TestUpdateEdgeService checks an update copies the traffic policy and
// leaves the immutable and generation-bearing fields as issued.
func TestUpdateEdgeService(t *testing.T) {
	issued := testTailnet(0)
	issued.Spec.TrafficPolicy = policy("devices-in", "")
	existing, err := DesiredEdgeService(issued, testProvider)
	if err != nil {
		t.Fatal(err)
	}
	before := existing.DeepCopy()

	t.Run("Unchanged", func(t *testing.T) {
		desired, _ := DesiredEdgeService(issued, testProvider)
		if UpdateEdgeService(existing, desired) {
			t.Error("reported a change for an identical desired service")
		}
	})

	t.Run("PolicyAndOthers", func(t *testing.T) {
		changed := testTailnet(0)
		changed.Spec.TrafficPolicy = policy("devices-in", "devices-out")
		changed.Spec.VPCRef = galacticv1alpha1.EdgeVPCReference{Name: "other", UID: "other-uid"}
		changed.Spec.DevicePrefix = "2001:db8:7:0:2::/80"
		desired, err := DesiredEdgeService(changed, "other-provider")
		if err != nil {
			t.Fatal(err)
		}
		if !UpdateEdgeService(existing, desired) {
			t.Fatal("reported no change for a new traffic policy")
		}
		if !reflect.DeepEqual(existing.Spec.TrafficPolicy, changed.Spec.TrafficPolicy) {
			t.Errorf("trafficPolicy = %+v, want %+v", existing.Spec.TrafficPolicy, changed.Spec.TrafficPolicy)
		}
		want := before.Spec
		want.TrafficPolicy = existing.Spec.TrafficPolicy
		if !reflect.DeepEqual(existing.Spec, want) {
			t.Errorf("update changed fields other than trafficPolicy:\n got %+v\nwant %+v", existing.Spec, want)
		}
		if !reflect.DeepEqual(existing.ObjectMeta, before.ObjectMeta) {
			t.Errorf("update changed metadata")
		}
	})

	t.Run("AddsMissingPool", func(t *testing.T) {
		old, _ := DesiredEdgeService(issued, testProvider)
		old.Spec.ClientPool = ""
		desired, _ := DesiredEdgeService(issued, testProvider)
		if !UpdateEdgeService(old, desired) {
			t.Fatal("reported no change for a service without a client pool")
		}
		if old.Spec.ClientPool != desired.Spec.ClientPool {
			t.Errorf("clientPool = %q, want %q", old.Spec.ClientPool, desired.Spec.ClientPool)
		}
	})
}

// TestClientPoolOutsideShards checks the pool overlaps no shard the
// EdgeService grants.
func TestClientPoolOutsideShards(t *testing.T) {
	tn := testTailnet(0)
	pool, err := ClientPool(tn)
	if err != nil {
		t.Fatal(err)
	}
	shards, _ := ShardPrefixes(tn)
	for _, s := range shards {
		if s.Overlaps(pool) {
			t.Fatalf("pool %s overlaps shard %s", pool, s)
		}
	}
	device, _ := devicePrefix(tn)
	if !device.Contains(pool.Addr()) || pool.Bits() != galacticv1alpha1.TailnetShardPrefixLength {
		t.Fatalf("pool %s is not a /96 of %s", pool, device)
	}
}
