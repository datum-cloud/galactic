// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gobgp

import "net"

// routeOrigins tracks, for each installed route, the gateway every live
// originator advertises for it.
//
// Several nodes can advertise one prefix into the same table, each as its own
// EVPN route under its own route distinguisher, and the best-path watch
// reports and withdraws each separately. A route must therefore stay while any
// of them remains, rather than following whichever event arrived last (#1751).
//
// The installed gateway is the most recently advertised live one, as before
// any originator was tracked. When that originator withdraws, the route falls
// back to the most recent of those left.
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

// add records origin's gateway for key and returns the gateway key's route
// should now use.
func (o *routeOrigins[K]) add(key K, origin string, gateway net.IP) net.IP {
	byOrigin, ok := o.paths[key]
	if !ok {
		byOrigin = make(map[string]originPath)
		o.paths[key] = byOrigin
	}
	o.seq++
	byOrigin[origin] = originPath{gateway: gateway, seq: o.seq}
	return gateway
}

// remove drops origin's path for key. remaining reports whether another
// originator still advertises key, in which case gateway is the one its route
// should now use and changed whether that differs from before. A key with no
// recorded originator reports nothing remaining, so its route is removed as it
// was before originators were tracked.
func (o *routeOrigins[K]) remove(key K, origin string) (gateway net.IP, changed, remaining bool) {
	byOrigin := o.paths[key]
	before := latestOrigin(byOrigin)
	delete(byOrigin, origin)
	if len(byOrigin) == 0 {
		delete(o.paths, key)
		return nil, false, false
	}
	after := latestOrigin(byOrigin)
	return after.gateway, after.seq != before.seq, true
}

// forget drops every key match selects.
func (o *routeOrigins[K]) forget(match func(K) bool) {
	for key := range o.paths {
		if match(key) {
			delete(o.paths, key)
		}
	}
}

func latestOrigin(byOrigin map[string]originPath) originPath {
	var latest originPath
	for _, p := range byOrigin {
		if p.seq > latest.seq {
			latest = p
		}
	}
	return latest
}
