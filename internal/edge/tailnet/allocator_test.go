// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const testDevicePrefix = "2001:db8:7:0:1::/80"

var testKey = types.NamespacedName{Namespace: "tenant", Name: "office"}

func testTailnet(next int64) *galacticv1alpha1.Tailnet {
	return &galacticv1alpha1.Tailnet{
		ObjectMeta: metav1.ObjectMeta{Name: testKey.Name, Namespace: testKey.Namespace, UID: "tailnet-uid"},
		Spec: galacticv1alpha1.TailnetSpec{
			VPCRef:            galacticv1alpha1.EdgeVPCReference{Name: "vpc", UID: "vpc-uid"},
			DevicePrefix:      testDevicePrefix,
			ShardPrefixLength: galacticv1alpha1.TailnetShardPrefixLength,
		},
		Status: galacticv1alpha1.TailnetStatus{NextDeviceIndex: next},
	}
}

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := galacticv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// newClient returns a fake client holding tn, with funcs intercepting its
// calls.
func newClient(t *testing.T, tn *galacticv1alpha1.Tailnet, funcs interceptor.Funcs) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithObjects(tn).
		WithStatusSubresource(&galacticv1alpha1.Tailnet{}).
		WithInterceptorFuncs(funcs).
		Build()
}

func getTailnet(t *testing.T, c client.Client) *galacticv1alpha1.Tailnet {
	t.Helper()
	var tn galacticv1alpha1.Tailnet
	if err := c.Get(context.Background(), testKey, &tn); err != nil {
		t.Fatal(err)
	}
	return &tn
}

// TestAllocateUniqueInsideShard issues addresses across three shards and
// checks each is new, inside its shard, inside the device prefix and never a
// shard's first address.
func TestAllocateUniqueInsideShard(t *testing.T) {
	c := newClient(t, testTailnet(0), interceptor.Funcs{})
	device := netip.MustParsePrefix(testDevicePrefix)
	seen := map[netip.Addr]bool{}
	shards := map[netip.Prefix]int{}
	const n = 2*SlotsPerShard + 10
	for i := range n {
		a, err := Allocate(context.Background(), c, testKey)
		if err != nil {
			t.Fatalf("Allocate %d: %v", i, err)
		}
		if a.Index != int64(i) {
			t.Fatalf("Allocate %d: index %d", i, a.Index)
		}
		if seen[a.Address] {
			t.Fatalf("Allocate %d: %s issued twice", i, a.Address)
		}
		seen[a.Address] = true
		if a.Shard.Bits() != 96 || a.Shard != a.Shard.Masked() || !device.Contains(a.Shard.Addr()) {
			t.Fatalf("Allocate %d: shard %s is not a /96 of %s", i, a.Shard, device)
		}
		if !a.Shard.Contains(a.Address) || a.Address == a.Shard.Addr() {
			t.Fatalf("Allocate %d: %s is not a usable address of %s", i, a.Address, a.Shard)
		}
		shards[a.Shard]++
	}
	if len(shards) != 3 {
		t.Errorf("used %d shards, want 3", len(shards))
	}
	if got := getTailnet(t, c).Status.NextDeviceIndex; got != n {
		t.Errorf("nextDeviceIndex = %d, want %d", got, n)
	}
}

// TestAllocateConcurrent runs allocators on many goroutines at once, as
// control server replicas would, and checks every address is distinct.
func TestAllocateConcurrent(t *testing.T) {
	const workers, each = 32, 8
	c := newClient(t, testTailnet(0), interceptor.Funcs{})
	var mu sync.Mutex
	seen := map[netip.Addr]bool{}
	var wg sync.WaitGroup
	errs := make(chan error, workers*each)
	for range workers {
		wg.Go(func() {
			for range each {
				// A Conflict error means the retries ran out under
				// contention, and the call can be repeated, as a replica does
				// on a loaded node.
				var a Assignment
				var err error
				for {
					a, err = Allocate(context.Background(), c, testKey)
					if !apierrors.IsConflict(err) {
						break
					}
				}
				if err != nil {
					errs <- err
					return
				}
				mu.Lock()
				if seen[a.Address] {
					errs <- fmt.Errorf("%s issued twice", a.Address)
				}
				seen[a.Address] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if len(seen) != workers*each {
		t.Errorf("%d distinct addresses, want %d", len(seen), workers*each)
	}
	if got := getTailnet(t, c).Status.NextDeviceIndex; got != workers*each {
		t.Errorf("nextDeviceIndex = %d, want %d", got, workers*each)
	}
}

// TestAllocateNeverReissuesDeleted deletes a device and checks its address
// is not issued again. The allocator reads only the Tailnet's counter, so
// deleting a device leaves nothing that could hand its address back.
func TestAllocateNeverReissuesDeleted(t *testing.T) {
	ctx := context.Background()
	c := newClient(t, testTailnet(0), interceptor.Funcs{})
	devices := make([]*galacticv1alpha1.TailnetDevice, 0, 3)
	for i := range 3 {
		a, err := Allocate(ctx, c, testKey)
		if err != nil {
			t.Fatal(err)
		}
		d := &galacticv1alpha1.TailnetDevice{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("device-%d", i), Namespace: testKey.Namespace},
			Spec: galacticv1alpha1.TailnetDeviceSpec{
				TailnetRef: Reference(testTailnet(0)),
				Shard:      a.Shard.String(),
				Address:    a.Address.String(),
				Enabled:    true,
			},
		}
		if err := c.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
		devices = append(devices, d)
	}
	deleted := devices[2]
	if err := c.Delete(ctx, deleted); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		a, err := Allocate(ctx, c, testKey)
		if err != nil {
			t.Fatal(err)
		}
		if a.Address.String() == deleted.Spec.Address {
			t.Fatalf("deleted device's address %s issued again at index %d", a.Address, a.Index)
		}
	}
}

// TestAllocateSpillsIntoNextShard checks the last slot of a shard and the
// first of the next.
func TestAllocateSpillsIntoNextShard(t *testing.T) {
	c := newClient(t, testTailnet(SlotsPerShard-1), interceptor.Funcs{})
	last, err := Allocate(context.Background(), c, testKey)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Allocate(context.Background(), c, testKey)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		got     Assignment
		shard   string
		address string
	}{
		{"LastOfShard0", last, "2001:db8:7:0:1::/96", "2001:db8:7:0:1::400"},
		{"FirstOfShard1", next, "2001:db8:7:0:1:1::/96", "2001:db8:7:0:1:1:0:1"},
	}
	for _, tt := range cases {
		if tt.got.Shard.String() != tt.shard || tt.got.Address.String() != tt.address {
			t.Errorf("%s: got %s in %s, want %s in %s", tt.name, tt.got.Address, tt.got.Shard, tt.address, tt.shard)
		}
	}
}

// TestAllocateExhaustedWritesNothing issues the last address, then checks
// the next request is refused without a write.
func TestAllocateExhaustedWritesNothing(t *testing.T) {
	writes := 0
	c := newClient(t, testTailnet(Capacity-1), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption,
		) error {
			writes++
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			writes++
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			writes++
			return c.Update(ctx, obj, opts...)
		},
	})
	last, err := Allocate(context.Background(), c, testKey)
	if err != nil {
		t.Fatalf("last address: %v", err)
	}
	if want := "2001:db8:7:0:1:3f:0:400"; last.Address.String() != want {
		t.Errorf("last address = %s, want %s", last.Address, want)
	}
	before := getTailnet(t, c).ResourceVersion
	writes = 0
	if _, err := Allocate(context.Background(), c, testKey); !errors.Is(err, ErrExhausted) {
		t.Fatalf("Allocate after the last address: err = %v, want ErrExhausted", err)
	}
	if writes != 0 {
		t.Errorf("exhausted Allocate wrote %d times, want 0", writes)
	}
	if after := getTailnet(t, c); after.ResourceVersion != before || after.Status.NextDeviceIndex != Capacity {
		t.Errorf("tailnet changed: resourceVersion %s -> %s, index %d", before, after.ResourceVersion,
			after.Status.NextDeviceIndex)
	}
}

// TestAllocateRetriesConflict has another writer advance the counter between
// the allocator's read and write, and checks the allocator rereads rather
// than issuing the other writer's address.
func TestAllocateRetriesConflict(t *testing.T) {
	raced := false
	c := newClient(t, testTailnet(0), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption,
		) error {
			if !raced {
				raced = true
				var other galacticv1alpha1.Tailnet
				if err := c.Get(ctx, testKey, &other); err != nil {
					return err
				}
				other.Status.NextDeviceIndex = 5
				if err := c.Status().Update(ctx, &other); err != nil {
					return err
				}
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	a, err := Allocate(context.Background(), c, testKey)
	if err != nil {
		t.Fatal(err)
	}
	if a.Index != 5 {
		t.Errorf("index = %d after a conflicting write, want 5", a.Index)
	}
}

// TestAllocateRefusesBadSpec covers a Tailnet the API would have refused.
func TestAllocateRefusesBadSpec(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*galacticv1alpha1.Tailnet)
	}{
		{"Prefix64", func(tn *galacticv1alpha1.Tailnet) { tn.Spec.DevicePrefix = "2001:db8:7::/64" }},
		{"Unmasked", func(tn *galacticv1alpha1.Tailnet) { tn.Spec.DevicePrefix = "2001:db8:7:0:1::1/80" }},
		{"Shard112", func(tn *galacticv1alpha1.Tailnet) { tn.Spec.ShardPrefixLength = 112 }},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			tn := testTailnet(0)
			tt.mutate(tn)
			c := newClient(t, tn, interceptor.Funcs{})
			if _, err := Allocate(context.Background(), c, testKey); err == nil || errors.Is(err, ErrExhausted) {
				t.Fatalf("err = %v, want a spec error", err)
			}
			if got := getTailnet(t, c).Status.NextDeviceIndex; got != 0 {
				t.Errorf("nextDeviceIndex = %d, want 0", got)
			}
		})
	}
}

// TestAllocateMissingTailnet returns the API's not-found error.
func TestAllocateMissingTailnet(t *testing.T) {
	c := newClient(t, testTailnet(0), interceptor.Funcs{})
	_, err := Allocate(context.Background(), c, types.NamespacedName{Namespace: "tenant", Name: "missing"})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("err = %v, want NotFound", err)
	}
}
