// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"tailscale.com/tailcfg"
)

func (s *Server) serveMap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	mk, ok := machineKey(r)
	if !ok {
		http.Error(w, "no machine key", http.StatusBadRequest)
		return
	}
	req := new(tailcfg.MapRequest)
	if err := readJSON(r, req); err != nil || req.NodeKey.IsZero() {
		http.Error(w, "bad map request", http.StatusBadRequest)
		return
	}
	if req.Version < s.MinCapabilityVersion {
		http.Error(w, fmt.Sprintf("this Tailscale client is too old: capability version %d, minimum %d; upgrade Tailscale",
			req.Version, s.MinCapabilityVersion), http.StatusBadRequest)
		return
	}
	n, err := s.resolve(ctx, req.NodeKey, mk)
	if err != nil {
		s.refuseMap(w, req, err)
		return
	}
	if n.device != nil && !s.Clock.Now().Before(n.device.Spec.ExpiresAt.Time) {
		http.Error(w, "the registration expired; register again with an auth key", http.StatusForbidden)
		return
	}
	s.live.record(req)
	compress := req.Compress == "zstd"
	if !req.Stream {
		// An update: the client reports its endpoints, disco key or
		// hostinfo, and reads one response.
		res := &tailcfg.MapResponse{}
		if !req.OmitPeers {
			nm, err := s.buildNetmap(ctx, n, s.Clock.Now())
			if err != nil {
				s.refuseMap(w, req, err)
				return
			}
			res = nm.res
		}
		b, err := encode(res, compress)
		if err != nil {
			http.Error(w, "encode map", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = writeMapMessage(w, b)
		return
	}
	s.stream(w, r, req, compress)
}

// refuseMap answers a map request the server will not serve.
func (s *Server) refuseMap(w http.ResponseWriter, req *tailcfg.MapRequest, err error) {
	switch {
	case errors.Is(err, errUnknownNode):
		http.Error(w, "unknown node; register first", http.StatusForbidden)
	case errors.Is(err, errRefused):
		s.Log.Info("map refused", "nodeKey", req.NodeKey.ShortString(), "reason", err)
		http.Error(w, err.Error(), http.StatusForbidden)
	default:
		s.Log.Error("map failed", "nodeKey", req.NodeKey.ShortString(), "error", err)
		http.Error(w, "map failed; retry later", http.StatusInternalServerError)
	}
}

// stream serves a node's map long-poll until the client goes away, a newer
// stream replaces it, or the node is no longer registered or its
// registration expires. Each wake rebuilds the node's netmap and sends it
// only if it changed.
func (s *Server) stream(w http.ResponseWriter, r *http.Request, req *tailcfg.MapRequest, compress bool) {
	ctx := r.Context()
	nk := req.NodeKey
	mk, _ := machineKey(r)
	replaced, release := s.sessions.open(nk)
	mapStreams.Inc()
	// Peers see the node online while it holds a stream.
	s.Kick()
	defer func() {
		mapStreams.Dec()
		if release() {
			s.Kick()
		}
	}()
	keepAlive := s.Clock.NewTicker(s.KeepAlive)
	defer keepAlive.Stop()
	w.WriteHeader(http.StatusOK)

	var last []byte
	var lastPeers []tailcfg.NodeID
	for {
		changed := s.hub.changed()
		now := s.Clock.Now()
		n, err := s.resolve(ctx, nk, mk)
		if err != nil {
			s.Log.Info("map stream ended", "nodeKey", nk.ShortString(), "reason", err)
			if errors.Is(err, errUnknownNode) || errors.Is(err, errRefused) {
				s.live.forget(nk)
			}
			return
		}
		// An expired device gets one last map, whose KeyExpiry has passed
		// and which has no peers, so the client knows to register again.
		expired := n.device != nil && !now.Before(n.device.Spec.ExpiresAt.Time)
		nm, err := s.buildNetmap(ctx, n, now)
		if err != nil {
			s.Log.Error("build netmap", "nodeKey", nk.ShortString(), "error", err)
			return
		}
		cur, err := json.Marshal(nm.res)
		if err != nil {
			return
		}
		if !bytes.Equal(cur, last) {
			ids := make([]tailcfg.NodeID, len(nm.res.Peers))
			for i, p := range nm.res.Peers {
				ids[i] = p.ID
			}
			// An empty Peers means "unchanged" to the client, so the last
			// peers are removed explicitly.
			if len(ids) == 0 {
				nm.res.PeersRemoved = lastPeers
			}
			b, err := encode(nm.res, compress)
			if err != nil || writeMapMessage(w, b) != nil {
				return
			}
			last, lastPeers = cur, ids
		}
		if expired {
			s.Log.Info("map stream ended", "nodeKey", nk.ShortString(), "reason", "registration expired")
			return
		}
		var wake <-chan time.Time
		if !nm.wake.IsZero() {
			wake = s.Clock.After(nm.wake.Sub(s.Clock.Now()))
			// The clock may have passed the wake time while the timer was
			// armed for it; rebuild now rather than miss it.
			if !s.Clock.Now().Before(nm.wake) {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-replaced:
			return
		case <-changed:
		case <-wake:
		case <-keepAlive.C():
			b, err := encode(&tailcfg.MapResponse{KeepAlive: true}, compress)
			if err != nil || writeMapMessage(w, b) != nil {
				return
			}
		}
	}
}
