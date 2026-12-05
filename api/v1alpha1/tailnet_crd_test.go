// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	tailnetDevicePrefix    = "2001:db8:7:0:1::/80"
	tailnetShard           = "2001:db8:7:0:1::/96"
	tailnetAddress         = "2001:db8:7:0:1::1"
	tailnetNodeKey         = "nodekey:0000000000000000000000000000000000000000000000000000000000000001"
	tailnetDigest          = "0000000000000000000000000000000000000000000000000000000000000002"
	tailnetName            = "tailnet"
	tailnetUID             = "00000000-0000-0000-0000-0000000000a1"
	otherTailnetUID        = "00000000-0000-0000-0000-0000000000a2"
	errTailnetRefImmutable = "tailnetRef is immutable"
	tailnetDestination     = "2001:db8:7::/64"
	errDevicePrefix        = "masked IPv6 /80"
	errDeviceAddress       = "IPv6 address in canonical form"
	errUsedAtSet           = "usedAt cannot be cleared or changed once set"
)

func tailnet(name string) *galacticv1alpha1.Tailnet {
	return &galacticv1alpha1.Tailnet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: galacticv1alpha1.TailnetSpec{
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: "vpc", UID: "00000000-0000-0000-0000-000000000001"},
			DevicePrefix: tailnetDevicePrefix,
			Destinations: []string{tailnetDestination},
		},
	}
}

func tailnetDevice(name string) *galacticv1alpha1.TailnetDevice {
	return &galacticv1alpha1.TailnetDevice{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: galacticv1alpha1.TailnetDeviceSpec{
			TailnetRef:          galacticv1alpha1.TailnetReference{Name: tailnetName, UID: tailnetUID},
			NodeKey:             tailnetNodeKey,
			Shard:               tailnetShard,
			Address:             tailnetAddress,
			AllowedDestinations: []string{tailnetDestination},
			Enabled:             true,
			ExpiresAt:           metav1.NewTime(time.Now().Add(time.Hour).Truncate(time.Second)),
		},
	}
}

func tailnetAuthKey(name string) *galacticv1alpha1.TailnetAuthKey {
	return &galacticv1alpha1.TailnetAuthKey{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: galacticv1alpha1.TailnetAuthKeySpec{
			TailnetRef: galacticv1alpha1.TailnetReference{Name: tailnetName, UID: tailnetUID},
			Digest:     tailnetDigest,
			ExpiresAt:  metav1.NewTime(time.Now().Add(time.Hour).Truncate(time.Second)),
		},
	}
}

// dropStatus removes status entirely. The Go client always sends a status
// object, so only a raw patch reaches the case where a rule placed on status
// itself would not run.
var dropStatus = client.RawPatch(types.MergePatchType, []byte(`{"status":null}`))

// schemaCase is one create or update and the error text it must produce,
// empty when the write is admitted.
type schemaCase[T client.Object] struct {
	name   string
	mutate func(T)
	want   string
}

// checkWrite fails the test unless err matches want.
func checkWrite(t *testing.T, op string, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: err = %v, want it to contain %q", op, err, want)
	}
}

// runSchemaCases creates a fresh object per create case after mutating it,
// and per update case creates it unchanged, mutates it, and updates it.
func runSchemaCases[T client.Object](t *testing.T, c client.Client, prefix string, build func(string) T,
	creates, updates []schemaCase[T],
) {
	t.Helper()
	ctx := context.Background()
	for i, tt := range creates {
		t.Run("Create"+tt.name, func(t *testing.T) {
			o := build(fmt.Sprintf("%s-create-%d", prefix, i))
			tt.mutate(o)
			checkWrite(t, "Create", c.Create(ctx, o), tt.want)
		})
	}
	for i, tt := range updates {
		t.Run("Update"+tt.name, func(t *testing.T) {
			o := build(fmt.Sprintf("%s-update-%d", prefix, i))
			if err := c.Create(ctx, o); err != nil {
				t.Fatal(err)
			}
			tt.mutate(o)
			checkWrite(t, "Update", c.Update(ctx, o), tt.want)
		})
	}
}

// TestTailnetSchema covers the device prefix, the shard size, the bound on
// destinations, the key expiry range and the immutable fields.
func TestTailnetSchema(t *testing.T) {
	c, _ := startAPIServer(t)
	type tn = *galacticv1alpha1.Tailnet

	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("2001:db8:7:%x::/64", i)
	}
	creates := []schemaCase[tn]{
		{"ValidTailnet", func(tn) {}, ""},
		{"Shard96", func(n tn) { n.Spec.ShardPrefixLength = 96 }, ""},
		{"Shard64", func(n tn) { n.Spec.ShardPrefixLength = 64 }, "spec.shardPrefixLength"},
		{"Shard112", func(n tn) { n.Spec.ShardPrefixLength = 112 }, "spec.shardPrefixLength"},
		{"Prefix64", func(n tn) { n.Spec.DevicePrefix = tailnetDestination }, errDevicePrefix},
		{"PrefixUnmasked", func(n tn) { n.Spec.DevicePrefix = "2001:db8:7:0:1:1::/80" }, errDevicePrefix},
		{"PrefixNotCanonical", func(n tn) { n.Spec.DevicePrefix = "2001:0db8:7:0:1::/80" }, errDevicePrefix},
		{"PrefixIPv4", func(n tn) { n.Spec.DevicePrefix = "192.0.2.0/24" }, errDevicePrefix},
		{"64Destinations", func(n tn) { n.Spec.Destinations = tooMany[:64] }, ""},
		{"65Destinations", func(n tn) { n.Spec.Destinations = tooMany }, "spec.destinations"},
		{"DestinationUnmasked", func(n tn) { n.Spec.Destinations = []string{"2001:db8:7::1/64"} }, "masked IPv6 CIDR"},
		{"DestinationIPv4", func(n tn) { n.Spec.Destinations = []string{"192.0.2.0/24"} }, "masked IPv6 CIDR"},
		{"KeyExpiry", func(n tn) { n.Spec.DeviceKeyExpiry = &metav1.Duration{Duration: 24 * time.Hour} }, ""},
		{"KeyExpiryShort", func(n tn) {
			n.Spec.DeviceKeyExpiry = &metav1.Duration{Duration: time.Minute}
		}, "deviceKeyExpiry must be from 1h to 8760h"},
		{"KeyExpiryLong", func(n tn) {
			n.Spec.DeviceKeyExpiry = &metav1.Duration{Duration: 8761 * time.Hour}
		}, "deviceKeyExpiry must be from 1h to 8760h"},
	}
	updates := []schemaCase[tn]{
		{"Destinations", func(n tn) { n.Spec.Destinations = []string{"2001:db8:8::/64"} }, ""},
		{"TrafficPolicy", func(n tn) {
			n.Spec.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{
				EgressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: "egress"},
			}
		}, ""},
		{"VPCRef", func(n tn) { n.Spec.VPCRef.UID = "00000000-0000-0000-0000-000000000002" }, "vpcRef is immutable"},
		{"DevicePrefix", func(n tn) { n.Spec.DevicePrefix = "2001:db8:7:0:2::/80" }, "devicePrefix is immutable"},
	}
	runSchemaCases(t, c, "tailnet", tailnet, creates, updates)

	t.Run("DefaultShard", func(t *testing.T) {
		n := tailnet("default-shard")
		if err := c.Create(context.Background(), n); err != nil {
			t.Fatal(err)
		}
		if n.Spec.ShardPrefixLength != galacticv1alpha1.TailnetShardPrefixLength {
			t.Errorf("shardPrefixLength = %d, want %d", n.Spec.ShardPrefixLength, galacticv1alpha1.TailnetShardPrefixLength)
		}
	})

	// Status is a subresource, so the allocator's write does not need to
	// carry the spec and a spec write cannot move the index.
	t.Run("StatusSubresource", func(t *testing.T) {
		ctx := context.Background()
		n := tailnet("status")
		if err := c.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		n.Status.NextDeviceIndex = 7
		if err := c.Status().Update(ctx, n); err != nil {
			t.Fatalf("status update: %v", err)
		}
		n.Status.NextDeviceIndex = 0
		n.Spec.Destinations = nil
		if err := c.Update(ctx, n); err != nil {
			t.Fatal(err)
		}
		var got galacticv1alpha1.Tailnet
		if err := c.Get(ctx, client.ObjectKeyFromObject(n), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.NextDeviceIndex != 7 {
			t.Errorf("nextDeviceIndex = %d after a spec write, want 7", got.Status.NextDeviceIndex)
		}

		// The index only increases, whoever writes the status.
		got.Status.NextDeviceIndex = 3
		checkWrite(t, "status update", c.Status().Update(ctx, &got), "nextDeviceIndex cannot decrease")
		got.Status.NextDeviceIndex = 0
		checkWrite(t, "status update", c.Status().Update(ctx, &got), "nextDeviceIndex cannot decrease")
		got.Status.NextDeviceIndex = 8
		checkWrite(t, "status update", c.Status().Update(ctx, &got), "")

		// Dropping status entirely would also reset the index, so the rule
		// sits on the object, where it runs even then.
		checkWrite(t, "status patch", c.Status().Patch(ctx, &got, dropStatus), "nextDeviceIndex cannot decrease")
	})
}

// TestTailnetDeviceSchema covers the node key, shard and address forms, the
// address-in-shard rule, the bound on destinations and the immutable fields.
func TestTailnetDeviceSchema(t *testing.T) {
	c, _ := startAPIServer(t)
	type dev = *galacticv1alpha1.TailnetDevice

	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("2001:db8:7:%x::/64", i)
	}
	creates := []schemaCase[dev]{
		{"ValidDevice", func(dev) {}, ""},
		{"NoTailnetUID", func(d dev) { d.Spec.TailnetRef.UID = "" }, "spec.tailnetRef.uid"},
		{"NodeKeyNoPrefix", func(d dev) { d.Spec.NodeKey = strings.TrimPrefix(tailnetNodeKey, "nodekey:") }, "spec.nodeKey"},
		{"NodeKeyUpper", func(d dev) { d.Spec.NodeKey = strings.ToUpper(tailnetNodeKey) }, "spec.nodeKey"},
		{"Shard80", func(d dev) { d.Spec.Shard = tailnetDevicePrefix }, "masked IPv6 /96"},
		{"ShardUnmasked", func(d dev) { d.Spec.Shard = "2001:db8:7:0:1::1/96" }, "masked IPv6 /96"},
		{"AddressWithLength", func(d dev) { d.Spec.Address = tailnetAddress + "/128" }, errDeviceAddress},
		{"AddressNotCanonical", func(d dev) { d.Spec.Address = "2001:db8:7:0:1:0:0:1" }, errDeviceAddress},
		{"AddressIPv4", func(d dev) { d.Spec.Address = "192.0.2.1" }, errDeviceAddress},
		{"AddressOutsideShard", func(d dev) { d.Spec.Address = "2001:db8:7:0:1:1:0:1" }, "address must be inside shard"},
		{"AddressSlotZero", func(d dev) { d.Spec.Address = "2001:db8:7:0:1::" }, "not its first address"},
		{"64Destinations", func(d dev) { d.Spec.AllowedDestinations = tooMany[:64] }, ""},
		{"65Destinations", func(d dev) { d.Spec.AllowedDestinations = tooMany }, "spec.allowedDestinations"},
	}
	updates := []schemaCase[dev]{
		{"Enabled", func(d dev) { d.Spec.Enabled = false }, ""},
		{"ExpiresAt", func(d dev) { d.Spec.ExpiresAt = metav1.NewTime(d.Spec.ExpiresAt.Add(time.Hour)) }, ""},
		{"AllowedDestinations", func(d dev) { d.Spec.AllowedDestinations = nil }, ""},
		{"TailnetRef", func(d dev) { d.Spec.TailnetRef.Name = otherValue }, errTailnetRefImmutable},
		{"TailnetUID", func(d dev) { d.Spec.TailnetRef.UID = otherTailnetUID }, errTailnetRefImmutable},
		{"NodeKey", func(d dev) {
			d.Spec.NodeKey = strings.TrimSuffix(tailnetNodeKey, "1") + "2"
		}, "nodeKey is immutable"},
		{"Address", func(d dev) { d.Spec.Address = "2001:db8:7:0:1::2" }, "address is immutable"},
		{"Shard", func(d dev) {
			d.Spec.Shard = "2001:db8:7:0:1:1::/96"
			d.Spec.Address = "2001:db8:7:0:1:1:0:1"
		}, "shard is immutable"},
	}
	runSchemaCases(t, c, "device", tailnetDevice, creates, updates)
}

// TestTailnetAuthKeySchema covers the digest form, the immutable fields and
// the used mark that cannot be cleared.
func TestTailnetAuthKeySchema(t *testing.T) {
	c, _ := startAPIServer(t)
	type key = *galacticv1alpha1.TailnetAuthKey

	creates := []schemaCase[key]{
		{"ValidKey", func(key) {}, ""},
		{"NoTailnetUID", func(k key) { k.Spec.TailnetRef.UID = "" }, "spec.tailnetRef.uid"},
		{"Reusable", func(k key) { k.Spec.Reusable = true }, ""},
		{"DigestShort", func(k key) { k.Spec.Digest = tailnetDigest[1:] }, "spec.digest"},
		{"DigestUpper", func(k key) { k.Spec.Digest = strings.ToUpper("ab" + tailnetDigest[2:]) }, "spec.digest"},
	}
	updates := []schemaCase[key]{
		{"ExpiresAt", func(k key) { k.Spec.ExpiresAt = metav1.NewTime(k.Spec.ExpiresAt.Add(time.Hour)) }, ""},
		{"TailnetRef", func(k key) { k.Spec.TailnetRef.Name = otherValue }, errTailnetRefImmutable},
		{"TailnetUID", func(k key) { k.Spec.TailnetRef.UID = otherTailnetUID }, errTailnetRefImmutable},
		{"Digest", func(k key) { k.Spec.Digest = "f" + tailnetDigest[1:] }, "digest is immutable"},
		{"Reusable", func(k key) { k.Spec.Reusable = true }, "reusable is immutable"},
	}
	runSchemaCases(t, c, "authkey", tailnetAuthKey, creates, updates)

	t.Run("StatusSubresource", func(t *testing.T) {
		ctx := context.Background()
		k := tailnetAuthKey("status")
		if err := c.Create(ctx, k); err != nil {
			t.Fatal(err)
		}
		now := metav1.NewTime(time.Now().Truncate(time.Second))
		k.Status.UsedAt = &now
		if err := c.Status().Update(ctx, k); err != nil {
			t.Fatalf("status update: %v", err)
		}
		var got galacticv1alpha1.TailnetAuthKey
		if err := c.Get(ctx, client.ObjectKeyFromObject(k), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.UsedAt == nil {
			t.Fatal("usedAt not stored")
		}

		// A used single-use key stays used, whoever writes the status.
		used := *got.Status.UsedAt
		got.Status.UsedAt = nil
		checkWrite(t, "status update", c.Status().Update(ctx, &got), errUsedAtSet)
		later := metav1.NewTime(used.Add(time.Hour))
		got.Status.UsedAt = &later
		checkWrite(t, "status update", c.Status().Update(ctx, &got), errUsedAtSet)
		got.Status.UsedAt = &used
		checkWrite(t, "status update", c.Status().Update(ctx, &got), "")
		checkWrite(t, "status patch", c.Status().Patch(ctx, &got, dropStatus), errUsedAtSet)
	})
}
