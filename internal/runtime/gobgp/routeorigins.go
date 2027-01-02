// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gobgp

import (
	"net"
	"slices"

	bgp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// routeOrigins tracks, for each installed route, the gateway every live
// originator advertises for it.
//
// Several nodes can advertise one prefix into the same table, each as its own
// EVPN route under its own route distinguisher, and the best-path watch
// reports and withdraws each separately. A route must therefore stay while any
// of them remains, rather than following whichever event arrived last, and use
// every one of them (#1751).
//
// A route's gateways are listed best-ranked first, then most recently
// advertised, without repeats. A caller that can use only one takes the first,
// so a standby shard advertised later never displaces the active one (#2025).
//
// It is not safe for concurrent use; its owner serializes access.
type routeOrigins[K comparable] struct {
	seq   uint64
	paths map[K]map[string]originPath
}

type originPath struct {
	gateway net.IP
	rank    routeRank
	seq     uint64
}

// routeRank is how an originator ranks its advertisement, from the BGP
// LOCAL_PREF and MULTI_EXIT_DISC attributes. A higher local preference wins,
// then a lower MED.
type routeRank struct {
	localPref uint32
	med       uint32
}

// defaultRank is the rank of an advertisement that carries neither attribute:
// BGP's default local preference and a MED of zero.
var defaultRank = routeRank{localPref: 100}

// better reports whether r outranks other.
func (r routeRank) better(other routeRank) bool {
	if r.localPref != other.localPref {
		return r.localPref > other.localPref
	}
	return r.med < other.med
}

// pathRank reads the rank an EVPN path's originator advertised, falling back
// to defaultRank for an attribute the path does not carry.
func pathRank(attrs []bgp.PathAttributeInterface) routeRank {
	rank := defaultRank
	for _, attr := range attrs {
		switch a := attr.(type) {
		case *bgp.PathAttributeLocalPref:
			rank.localPref = a.Value
		case *bgp.PathAttributeMultiExitDisc:
			rank.med = a.Value
		}
	}
	return rank
}

func newRouteOrigins[K comparable]() routeOrigins[K] {
	return routeOrigins[K]{paths: make(map[K]map[string]originPath)}
}

// add records origin's gateway and rank for key and returns every gateway
// key's route should now use.
func (o *routeOrigins[K]) add(key K, origin string, gateway net.IP, rank routeRank) []net.IP {
	byOrigin, ok := o.paths[key]
	if !ok {
		byOrigin = make(map[string]originPath)
		o.paths[key] = byOrigin
	}
	o.seq++
	byOrigin[origin] = originPath{gateway: gateway, rank: rank, seq: o.seq}
	return liveGateways(byOrigin)
}

// remove drops origin's path for key. remaining reports whether another
// originator still advertises key, in which case gateways are the ones its
// route should now use and changed whether they differ from before. A key with
// no recorded originator reports nothing remaining, so its route is removed as
// it was before originators were tracked.
func (o *routeOrigins[K]) remove(key K, origin string) (gateways []net.IP, changed, remaining bool) {
	byOrigin := o.paths[key]
	before := liveGateways(byOrigin)
	delete(byOrigin, origin)
	if len(byOrigin) == 0 {
		delete(o.paths, key)
		return nil, false, false
	}
	after := liveGateways(byOrigin)
	return after, !sameGateways(before, after), true
}

// forget drops every key match selects.
func (o *routeOrigins[K]) forget(match func(K) bool) {
	for key := range o.paths {
		if match(key) {
			delete(o.paths, key)
		}
	}
}

// liveGateways lists byOrigin's gateways, best-ranked first and, among equal
// ranks, most recently advertised first, each once.
func liveGateways(byOrigin map[string]originPath) []net.IP {
	paths := make([]originPath, 0, len(byOrigin))
	for _, p := range byOrigin {
		paths = append(paths, p)
	}
	slices.SortFunc(paths, func(a, b originPath) int {
		switch {
		case a.rank.better(b.rank):
			return -1
		case b.rank.better(a.rank):
			return 1
		case a.seq > b.seq:
			return -1
		case a.seq < b.seq:
			return 1
		}
		return 0
	})
	gateways := make([]net.IP, 0, len(paths))
	for _, p := range paths {
		if !slices.ContainsFunc(gateways, p.gateway.Equal) {
			gateways = append(gateways, p.gateway)
		}
	}
	return gateways
}

// sameGateways reports whether a and b list the same gateways in the same
// order.
func sameGateways(a, b []net.IP) bool {
	return slices.EqualFunc(a, b, net.IP.Equal)
}
