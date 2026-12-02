// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// uplinkIndexCacheTTL bounds how long UplinkIndexes serves an already-resolved
// set before resolving again. Callers hit it once per egress route write, and
// a node converging a full EVPN RIB writes thousands in a burst, so resolving
// per call would turn every burst into a storm of route and link dumps. The
// window is short enough that an interface appearing or moving is picked up
// well inside BGP's own convergence time.
//
// A var, not a const, so tests can shrink or disable it.
var uplinkIndexCacheTTL = 15 * time.Second

// uplinkIndexNow is time.Now, overridable so cache-expiry tests need no sleep.
var uplinkIndexNow = time.Now

var uplinkIndexCache struct {
	mu       sync.Mutex
	indexes  map[int]struct{}
	resolved time.Time
}

// watchedUplinks is the attached set the running Watch loop last reconciled to,
// in this process: the interfaces ResolveInterfaces names plus any it keeps
// through a detach hold-down. Nil when no Watch loop runs here, as in the CNI
// plugin binary. It assumes one Watch loop per process, as StartWatching
// runs: a second loop would overwrite the first's set, and the first to exit
// would clear both.
var watchedUplinks struct {
	mu    sync.Mutex
	names []string
}

// setWatchedUplinks records names as the attached set and drops the cached
// ifindexes, so the next UplinkIndexes call sees the change. Nil clears it.
func setWatchedUplinks(names []string) {
	watchedUplinks.mu.Lock()
	if len(names) == 0 {
		watchedUplinks.names = nil
	} else {
		watchedUplinks.names = slices.Clone(names)
	}
	watchedUplinks.mu.Unlock()
	InvalidateUplinkIndexes()
}

// watchedUplinkNames returns the attached set setWatchedUplinks last recorded.
func watchedUplinkNames() []string {
	watchedUplinks.mu.Lock()
	defer watchedUplinks.mu.Unlock()
	return slices.Clone(watchedUplinks.names)
}

// UplinkIndexes returns the ifindexes of the interfaces the SRv6 datapath
// attaches to: the set ResolveInterfaces names, plus every interface the
// running Watch loop keeps attached through its detach hold-down.
//
// The hold-down exists because the underlay routing daemon withdraws an
// uplink's BGP routes while it restarts or reinstalls them, and that uplink
// drops out of ResolveInterfaces until they return. The datapath keeps
// forwarding through it meanwhile, so a route leaving through it is still
// good. Judging routes against ResolveInterfaces alone rejected every egress
// shard reached over that uplink for as long as it was missing, and emptied
// every egress shard group on the node. When resolution fails outright, the
// attached set alone is used, if there is one.
//
// It exists so a caller resolving where to send an encapsulated packet can
// reject a route that leaves through some other interface. A node's management
// NIC almost always carries an IPv6 default route, so an ordinary route lookup
// for a SID the fabric has not advertised yet does not fail -- it silently
// resolves through management. Writing that result into the datapath produces
// a correctly encapsulated packet handed to a network that has never heard of
// the destination locator, which is indistinguishable from a blackhole at both
// ends.
//
// Names are resolved to indexes here rather than compared as strings because
// that is what both netlink route results and the datapath's own entries carry,
// and an index cannot go stale in the way a renamed interface's name can.
//
// An interface in the resolved set that no longer exists is skipped rather than
// failing the call: ResolveInterfaces may legitimately name an interface that
// has since gone away, and the remaining ones are still usable. An empty result
// is an error, since accepting every route is exactly the behavior this guards
// against.
func UplinkIndexes() (map[int]struct{}, error) {
	uplinkIndexCache.mu.Lock()
	defer uplinkIndexCache.mu.Unlock()

	if uplinkIndexCache.indexes != nil &&
		uplinkIndexNow().Sub(uplinkIndexCache.resolved) < uplinkIndexCacheTTL {
		return uplinkIndexCache.indexes, nil
	}

	names, err := ResolveInterfaces()
	watched := watchedUplinkNames()
	if err != nil {
		if len(watched) == 0 {
			return nil, fmt.Errorf("attach: resolve SRv6 uplink interfaces: %w", err)
		}
		slog.Warn("attach: could not resolve SRv6 uplink interfaces; judging egress routes against the attached set",
			"attached", watched, "err", err)
		names = nil
	}
	for _, name := range watched {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}

	indexes := make(map[int]struct{}, len(names))
	for _, name := range names {
		link, err := linkByNameFn(name)
		if err != nil {
			continue
		}
		indexes[link.Attrs().Index] = struct{}{}
	}
	if len(indexes) == 0 {
		return nil, fmt.Errorf("attach: none of the %d resolved SRv6 uplink interfaces exist on this host: %v",
			len(names), names)
	}

	uplinkIndexCache.indexes = indexes
	uplinkIndexCache.resolved = uplinkIndexNow()
	return indexes, nil
}

// InvalidateUplinkIndexes drops the cached uplink set so the next UplinkIndexes
// call resolves again. The watch loop calls it when the attachment set changes,
// so a newly attached interface is accepted as an egress link immediately
// rather than after the TTL.
func InvalidateUplinkIndexes() {
	uplinkIndexCache.mu.Lock()
	defer uplinkIndexCache.mu.Unlock()
	uplinkIndexCache.indexes = nil
}
