// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/reconcile"
)

var errPlatformAddress = errors.New("exit prefix overlaps an address the platform owns")

// ReasonCoversPlatformAddress is the status reason of a rule one of whose
// prefixes overlaps an address the platform owns on another shard or elsewhere.
const ReasonCoversPlatformAddress = "PrefixCoversPlatformAddress"

// platformFence is the set of prefixes a rule's exit prefix must not overlap,
// because advertising it would hijack traffic to an address the platform owns:
//
//   - every EgressShard's addresses, the SID locator and the masquerade
//     addresses, whichever node the shard is on, since each is advertised across
//     the fabric. The reserved set of the node's own table covers the local
//     shard and the node's addresses; this covers the rest;
//   - every BGPAdvertisement the router's address fence guards
//     (reconcile.PlatformOwnedAdvertisement): the gateway and service addresses
//     whose allocation the platform anchors.
//
// A rule's prefixes live in the tenant's address space, and an exit prefix only
// attracts replies to the dedicated addresses the operator assigned, so a
// prefix that overlaps one of these would pull other traffic into this shard.
type platformFence struct {
	prefixes []fenced
}

type fenced struct {
	prefix netip.Prefix
	owner  string
}

// loadFence reads the fence from the cluster. The shard list is the one the
// pass already read; the advertisements are read from every namespace.
func loadFence(ctx context.Context, c client.Reader, shards []bgpv1alpha1.EgressShard) (*platformFence, error) {
	f := &platformFence{}
	for i := range shards {
		s := &shards[i]
		if raw := s.Status.ShardSID; raw != "" {
			if a, err := netip.ParseAddr(raw); err == nil && a.Is6() {
				f.add(netip.PrefixFrom(a, uformat.LocatorBits).Masked(), "EgressShard "+s.Name)
			}
		}
		for _, raw := range []string{s.Status.ShardAddressIPv4, s.Status.ShardAddressIPv6} {
			if a, err := netip.ParseAddr(raw); err == nil {
				a = a.Unmap()
				f.add(netip.PrefixFrom(a, a.BitLen()), "EgressShard "+s.Name)
			}
		}
	}
	var advs bgpv1alpha1.BGPAdvertisementList
	if err := c.List(ctx, &advs); err != nil {
		return nil, fmt.Errorf("list BGPAdvertisements: %w", err)
	}
	for i := range advs.Items {
		adv := &advs.Items[i]
		if !reconcile.PlatformOwnedAdvertisement(adv) {
			continue
		}
		for _, raw := range adv.Spec.Prefixes {
			if p, err := netip.ParsePrefix(string(raw)); err == nil {
				f.add(p.Masked(), "BGPAdvertisement "+adv.Namespace+"/"+adv.Name)
			}
		}
	}
	return f, nil
}

func (f *platformFence) add(p netip.Prefix, owner string) {
	f.prefixes = append(f.prefixes, fenced{prefix: p, owner: owner})
}

// filter returns prefixes less those that overlap a platform address. What the
// shard advertises goes through it, so a fenced prefix is never claimed, whether
// the table holds it live, draining or adopted from before a restart.
func (f *platformFence) filter(prefixes []netip.Prefix) []netip.Prefix {
	if f == nil {
		return prefixes
	}
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !slices.ContainsFunc(f.prefixes, func(x fenced) bool { return p.Overlaps(x.prefix) }) {
			out = append(out, p)
		}
	}
	return out
}

// check returns an error naming the first platform address any of prefixes
// overlaps, and nil when none does.
func (f *platformFence) check(prefixes []netip.Prefix) error {
	if f == nil {
		return nil
	}
	var hits []string
	for _, p := range prefixes {
		for _, x := range f.prefixes {
			if p.Overlaps(x.prefix) {
				hits = append(hits, fmt.Sprintf("%s overlaps %s of %s", p, x.prefix, x.owner))
				break
			}
		}
		if len(hits) == 3 {
			break
		}
	}
	if len(hits) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", errPlatformAddress, strings.Join(hits, "; "))
}
