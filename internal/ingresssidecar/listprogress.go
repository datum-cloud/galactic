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
// each informer, so that a long list can be told from a stuck one. For each page
// of a list it keeps the most any one attempt has reached, so that a list that
// keeps breaking off at the same place does not count as arriving. Pages go by
// their position, because attempts at the same page differ in their URL: a list
// loaded as a watch has a random timeout, and a continue token names a
// resource version.
type ListProgress struct {
	mu        sync.Mutex
	lists     map[string]*listAttempts
	informers map[string]cache.Informer
}

// listAttempts is one informer's first list: the page being read, and the most
// bytes any attempt got of each page.
type listAttempts struct {
	page    int
	reached map[int]int64
}

// NewListProgress returns a ListProgress that counts nothing until Track.
func NewListProgress() *ListProgress { return &ListProgress{lists: map[string]*listAttempts{}} }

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
			delete(p.lists, resource)
			continue
		}
		if l := p.lists[resource]; l != nil {
			for _, reached := range l.reached {
				n += reached
			}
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
		if l, page := p.begin(path.Base(req.URL.Path), req.URL.Query().Get("continue") != ""); l != nil {
			resp.Body = &countedBody{ReadCloser: resp.Body, progress: p, list: l, page: page}
		}
		return resp, nil
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// begin records that a page of resource's first list is about to be read, the
// first page or the one after the last. It returns nil for a resource whose
// first list is not awaited.
func (p *ListProgress) begin(resource string, next bool) (*listAttempts, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i, ok := p.informers[resource]; !ok || i.HasSynced() {
		return nil, 0
	}
	l := p.lists[resource]
	if l == nil {
		l = &listAttempts{reached: map[int]int64{}}
		p.lists[resource] = l
	}
	if next {
		l.page++
	} else {
		l.page = 0
	}
	return l, l.page
}

type countedBody struct {
	io.ReadCloser
	progress *ListProgress
	list     *listAttempts
	page     int
	n        int64
}

func (b *countedBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	b.n += int64(n)
	b.progress.mu.Lock()
	b.list.reached[b.page] = max(b.list.reached[b.page], b.n)
	b.progress.mu.Unlock()
	return n, err
}
