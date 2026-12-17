// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gobgp

import (
	"net"
	"slices"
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
// A route's gateways are listed most recently advertised first, without
// repeats. A caller that can use only one takes the first.
//
// It is not safe for concurrent use; its owner serializes access.
type routeOrigins[K comparable] struct {
	seq   uint64
	paths map[K]map[string]originPath
}

type originPath struct {
	gateway net.IP
	seq     uint64
}

func newRouteOrigins[K comparable]() routeOrigins[K] {
	return routeOrigins[K]{paths: make(map[K]map[string]originPath)}
}

// add records origin's gateway for key and returns every gateway key's route
// should now use.
func (o *routeOrigins[K]) add(key K, origin string, gateway net.IP) []net.IP {
	byOrigin, ok := o.paths[key]
	if !ok {
		byOrigin = make(map[string]originPath)
		o.paths[key] = byOrigin
	}
	o.seq++
	byOrigin[origin] = originPath{gateway: gateway, seq: o.seq}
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

// liveGateways lists byOrigin's gateways, most recently advertised first, each
// once.
func liveGateways(byOrigin map[string]originPath) []net.IP {
	paths := make([]originPath, 0, len(byOrigin))
	for _, p := range byOrigin {
		paths = append(paths, p)
	}
	slices.SortFunc(paths, func(a, b originPath) int {
		switch {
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
