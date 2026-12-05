// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	// Shards is how many /96 shards of a tailnet's /80 hold devices. It is
	// the MaxItems of EdgeServiceSpec.Prefixes, which lists every shard.
	// The tailnet's EdgeService grants them all from the start, so opening
	// a shard does not change the grant and re-admit every attachment.
	Shards = 64

	// SlotsPerShard is how many devices one shard, and so one provider
	// instance, holds. Slot 0, the shard's first address, is never used.
	SlotsPerShard = 1024

	// Capacity is how many addresses a tailnet issues in its lifetime.
	Capacity = Shards * SlotsPerShard

	devicePrefixBits = 80
)

// allocateBackoff spaces retries after a conflicting write, so control
// server replicas registering devices at once all get an address.
var allocateBackoff = wait.Backoff{
	Steps: 20, Duration: 10 * time.Millisecond, Factor: 1.5, Jitter: 0.2, Cap: time.Second,
}

// ErrExhausted is returned once a tailnet has issued every address it can.
var ErrExhausted = errors.New("tailnet device prefix exhausted")

// Assignment is one device address and the shard holding it.
type Assignment struct {
	// Index is the counter value the address was issued at.
	Index int64
	// Shard is the /96 the address is in.
	Shard netip.Prefix
	// Address is the device's /128.
	Address netip.Addr
}

// devicePrefix parses a Tailnet's device prefix. The API already refuses
// anything but a masked IPv6 /80 and a shard size other than /96.
func devicePrefix(t *galacticv1alpha1.Tailnet) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(t.Spec.DevicePrefix)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() || p.Bits() != devicePrefixBits {
		return netip.Prefix{}, fmt.Errorf("tailnet %s/%s: device prefix %q is not a masked IPv6 /80",
			t.Namespace, t.Name, t.Spec.DevicePrefix)
	}
	if l := t.Spec.ShardPrefixLength; l != 0 && l != galacticv1alpha1.TailnetShardPrefixLength {
		return netip.Prefix{}, fmt.Errorf("tailnet %s/%s: shard prefix length %d is not %d",
			t.Namespace, t.Name, l, galacticv1alpha1.TailnetShardPrefixLength)
	}
	return p, nil
}

// shard returns the i-th /96 of prefix.
func shard(prefix netip.Prefix, i int) netip.Prefix {
	b := prefix.Addr().As16()
	binary.BigEndian.PutUint16(b[10:12], uint16(i))
	return netip.PrefixFrom(netip.AddrFrom16(b), galacticv1alpha1.TailnetShardPrefixLength)
}

// ShardPrefixes returns the tailnet's Shards /96 shards in order.
func ShardPrefixes(t *galacticv1alpha1.Tailnet) ([]netip.Prefix, error) {
	p, err := devicePrefix(t)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, Shards)
	for i := range out {
		out[i] = shard(p, i)
	}
	return out, nil
}

// assign returns the address issued at index: shard index/SlotsPerShard,
// slot index%SlotsPerShard+1, so a full shard spills into the next.
func assign(prefix netip.Prefix, index int64) (Assignment, error) {
	if index < 0 || index >= Capacity {
		return Assignment{}, ErrExhausted
	}
	s := shard(prefix, int(index/SlotsPerShard))
	b := s.Addr().As16()
	binary.BigEndian.PutUint32(b[12:16], uint32(index%SlotsPerShard)+1)
	return Assignment{Index: index, Shard: s, Address: netip.AddrFrom16(b)}, nil
}

// Next returns the address the tailnet issues next, without issuing it.
func Next(t *galacticv1alpha1.Tailnet) (Assignment, error) {
	p, err := devicePrefix(t)
	if err != nil {
		return Assignment{}, err
	}
	a, err := assign(p, t.Status.NextDeviceIndex)
	if err != nil {
		return Assignment{}, fmt.Errorf("tailnet %s/%s: %w", t.Namespace, t.Name, err)
	}
	return a, nil
}

// Allocate issues the tailnet's next device address. It advances the
// Tailnet's status counter with a resourceVersion precondition, rereading
// and retrying on conflict, so two callers never get the same address. It
// writes nothing when the tailnet is exhausted. An address whose device is
// never created, or is later deleted, is not issued again. A Conflict error
// means the retries ran out under contention; the call can be repeated.
func Allocate(ctx context.Context, c client.Client, key types.NamespacedName) (Assignment, error) {
	var out Assignment
	err := retry.RetryOnConflict(allocateBackoff, func() error {
		var t galacticv1alpha1.Tailnet
		if err := c.Get(ctx, key, &t); err != nil {
			return err
		}
		a, err := Next(&t)
		if err != nil {
			return err
		}
		t.Status.NextDeviceIndex = a.Index + 1
		if err := c.Status().Update(ctx, &t); err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}
