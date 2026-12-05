// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"net/netip"
	"slices"
	"sync"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// hub wakes every open map stream when anything a netmap reads changes.
// Each stream rebuilds its own netmap and sends it only if it differs from
// the last one sent, so a change reaches only the nodes it affects.
type hub struct {
	mu sync.Mutex
	ch chan struct{}
}

func newHub() *hub { return &hub{ch: make(chan struct{})} }

// changed returns a channel closed at the next kick.
func (h *hub) changed() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ch
}

func (h *hub) kick() {
	h.mu.Lock()
	defer h.mu.Unlock()
	close(h.ch)
	h.ch = make(chan struct{})
}

// live is what a node last reported about itself in a map request.
type live struct {
	disco     key.DiscoPublic
	endpoints []netip.AddrPort
	homeDERP  int
	hostinfo  *tailcfg.Hostinfo
	version   tailcfg.CapabilityVersion
}

// liveStates holds every node's live state, keyed by node key.
type liveStates struct {
	hub *hub
	mu  sync.Mutex
	m   map[key.NodePublic]live
}

func newLiveStates(h *hub) *liveStates {
	return &liveStates{hub: h, m: map[key.NodePublic]live{}}
}

func (l *liveStates) get(nk key.NodePublic) live {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m[nk]
}

// record merges what req reports into the node's live state and wakes the
// streams when the result differs. Only what req sets is merged: a
// streaming request often carries no disco key or endpoints, and must not
// clear them, but when it does carry them they seed the state of a node
// the server has none for, as after a restart or a leader change.
func (l *liveStates) record(req *tailcfg.MapRequest) {
	l.mu.Lock()
	old := l.m[req.NodeKey]
	cur := old
	cur.version = req.Version
	if !req.DiscoKey.IsZero() {
		cur.disco = req.DiscoKey
	}
	if len(req.Endpoints) > 0 || (!req.Stream && req.Endpoints != nil) {
		cur.endpoints = usableEndpoints(req.Endpoints)
	}
	if req.Hostinfo != nil {
		cur.hostinfo = req.Hostinfo.Clone()
		if ni := req.Hostinfo.NetInfo; ni != nil && ni.PreferredDERP != 0 {
			cur.homeDERP = ni.PreferredDERP
		}
	}
	l.m[req.NodeKey] = cur
	l.mu.Unlock()
	if cur.disco != old.disco || cur.homeDERP != old.homeDERP || !slices.Equal(cur.endpoints, old.endpoints) ||
		!cur.hostinfo.Equal(old.hostinfo) {
		l.hub.kick()
	}
}

// forget drops the live state of a node that is no longer registered.
func (l *liveStates) forget(nk key.NodePublic) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, nk)
}

// maxEndpoints bounds the endpoints relayed for one node.
const maxEndpoints = 32

// usableEndpoints keeps the endpoints a peer could reach: no loopback,
// unspecified, multicast, link-local or zoned address. A node's endpoints go
// to its peers, so an address only reachable inside the server's or a
// holder's network is never relayed.
func usableEndpoints(eps []netip.AddrPort) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, min(len(eps), maxEndpoints))
	for _, ep := range eps {
		a := ep.Addr().Unmap()
		if !ep.IsValid() || ep.Port() == 0 || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() ||
			a.IsLinkLocalUnicast() || a.Zone() != "" {
			continue
		}
		if out = append(out, ep); len(out) == maxEndpoints {
			break
		}
	}
	return out
}

// sessions tracks the one open map stream of each node. A new stream ends
// the node's previous one.
type sessions struct {
	mu   sync.Mutex
	next uint64
	m    map[key.NodePublic]session
}

type session struct {
	id   uint64
	done chan struct{}
}

func newSessions() *sessions { return &sessions{m: map[key.NodePublic]session{}} }

// open registers a stream for nk, ends nk's previous stream, and returns
// a channel closed when a newer stream replaces this one, and a release
// function to call when the stream ends.
func (s *sessions) open(nk key.NodePublic) (replaced <-chan struct{}, release func() (last bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.m[nk]; ok {
		close(old.done)
	}
	s.next++
	cur := session{id: s.next, done: make(chan struct{})}
	s.m[nk] = cur
	return cur.done, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.m[nk].id != cur.id {
			return false
		}
		delete(s.m, nk)
		return true
	}
}

// online reports whether nk holds an open stream.
func (s *sessions) online(nk key.NodePublic) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[nk]
	return ok
}
