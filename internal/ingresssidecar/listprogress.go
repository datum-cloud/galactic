// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"io"
	"net/http"
	"path"
	"sync"

	"sigs.k8s.io/controller-runtime/pkg/cache"
)

// ListProgress counts the bytes the API server has sent for the first list of
// each informer, so that a long list can be told from a stuck one. For each URL
// it keeps the most any one response has reached, so that a list that keeps
// breaking off at the same place does not count as arriving.
type ListProgress struct {
	mu        sync.Mutex
	bytes     map[string]map[string]int64
	informers map[string]cache.Informer
}

// NewListProgress returns a ListProgress that counts nothing until Track.
func NewListProgress() *ListProgress { return &ListProgress{bytes: map[string]map[string]int64{}} }

// Track sets the informers to follow, by plural resource name.
func (p *ListProgress) Track(informers map[string]cache.Informer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.informers = informers
}

// Bytes returns the bytes received so far for the informers that have not
// synced. It leaves the others out because their watches keep receiving. It can
// fall when an informer syncs, so compare it for change.
func (p *ListProgress) Bytes() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	var n int64
	for resource, i := range p.informers {
		if i.HasSynced() {
			delete(p.bytes, resource)
			continue
		}
		for _, reached := range p.bytes[resource] {
			n += reached
		}
	}
	return n
}

// Wrap returns a transport that counts the successful reads made through rt,
// other than ProbeWatched's.
func (p *ListProgress) Wrap(rt http.RoundTripper) http.RoundTripper {
	return roundTripper(func(req *http.Request) (*http.Response, error) {
		resp, err := rt.RoundTrip(req)
		if err != nil || req.Method != http.MethodGet || resp.StatusCode != http.StatusOK ||
			req.URL.Query().Get("limit") == "1" {
			return resp, err
		}
		resp.Body = &countedBody{ReadCloser: resp.Body, progress: p, resource: path.Base(req.URL.Path),
			url: req.URL.String()}
		return resp, nil
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type countedBody struct {
	io.ReadCloser
	progress *ListProgress
	resource string
	url      string
	reached  int64
}

func (b *countedBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	b.reached += int64(n)
	b.progress.reached(b.resource, b.url, b.reached)
	return n, err
}

func (p *ListProgress) reached(resource, url string, n int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i, ok := p.informers[resource]; !ok || i.HasSynced() {
		return
	}
	if p.bytes[resource] == nil {
		p.bytes[resource] = map[string]int64{}
	}
	p.bytes[resource][url] = max(p.bytes[resource][url], n)
}
