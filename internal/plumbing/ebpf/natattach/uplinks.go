// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natattach

import (
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
)

// detectUplinksFn is an override point so ResolveUplinks' tests can substitute
// a fake route view without touching the host network stack. The netlink
// override points ResolveTargets uses (linkByNameFn, linkListFn) live in
// attach.go.
var detectUplinksFn = attach.DetectUplinks

// ErrNoUplinks is ResolveUplinks' error when nothing resolves at all. On an
// auto-detected node it is what a shard sees when it starts before any fabric
// route has been learned, which waiting fixes.
var ErrNoUplinks = errors.New("natattach: no uplink interfaces resolved")

// SelectUplinks returns this node's logical uplinks: the interfaces the
// egress translation shard is pointed at, before any bond is expanded to its
// members. These are the transport sides the shard validates and reports
// (docs/designs/vlan-transport/contract.md).
//
// A non-empty override is used as given. Otherwise the uplinks are
// auto-detected with the same derivation the CNI's SRv6 datapath uses
// (attach.DetectUplinks), so the shard and the CNI on one node converge on the
// same uplinks with no per-node configuration. The override exists for a
// multi-homed node where that derivation cannot be confident.
//
// A detection that finds no route yet is ErrNoUplinks.
func SelectUplinks(override []string) ([]string, error) {
	if len(override) != 0 {
		return override, nil
	}
	detected, err := detectUplinksFn()
	if errors.Is(err, attach.ErrNoUplinkRoute) {
		return nil, fmt.Errorf("%w: %w", ErrNoUplinks, err)
	}
	if err != nil {
		return nil, fmt.Errorf("natattach: auto-detect uplinks: %w", err)
	}
	if len(detected) == 0 {
		return nil, ErrNoUplinks
	}
	return detected, nil
}

// ResolveUplinks returns the interfaces Attach should attach the egress
// translation program to: SelectUplinks' logical uplinks passed through
// ResolveTargets, so a bonding master resolves to its slaves and never to
// itself, native XDP on a master being unreliable.
//
// An empty result is ErrNoUplinks. The datapath claims a packet only on an
// interface it is attached to, so too few uplinks is a silent blackhole rather
// than a degraded mode.
//
// The result is only as current as the routes it was derived from. A caller
// keeps it current by calling again as routes change, which
// xdpattach.Watch does.
func ResolveUplinks(override []string) ([]string, error) {
	names, err := SelectUplinks(override)
	if err != nil {
		return nil, err
	}
	return UplinkTargets(names)
}

// UplinkTargets expands logical uplinks, from SelectUplinks, to the
// interfaces Attach attaches to (ResolveTargets). An empty result is
// ErrNoUplinks.
func UplinkTargets(names []string) ([]string, error) {
	targets, err := ResolveTargets(names)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, ErrNoUplinks
	}
	return targets, nil
}

// NewUplinkResolveErrors creates <namespace>_uplink_resolve_errors_total on
// the instrumentation library's registry: how often re-resolving the uplinks
// after a link or route change failed. namespace is the caller's own metric
// prefix.
func NewUplinkResolveErrors(namespace string) prometheus.Counter {
	return metrics.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "uplink_resolve_errors_total",
		Help: "Times re-resolving this node's uplinks after a link or route change failed. The shard keeps " +
			"its previous coverage, so a steady rise means uplinks that appeared since are not covered.",
	})
}
