// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/cache"
)

// fakeInformer reports a settable sync state.
type fakeInformer struct {
	cache.Informer
	synced bool
}

func (f *fakeInformer) HasSynced() bool { return f.synced }

// TestListProgress checks that only a first list that gets further than before
// counts as arriving.
func TestListProgress(t *testing.T) {
	var body string
	status := http.StatusOK
	slices, attachments := &fakeInformer{}, &fakeInformer{synced: true}
	p := NewListProgress()
	p.Track(map[string]cache.Informer{"endpointslices": slices, "vpcattachments": attachments})
	rt := p.Wrap(roundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}))
	const firstPage = "/endpointslices?limit=500"
	steps := []struct {
		name, path, body string
		status           int
		moves            bool
	}{
		{"FirstPart", firstPage, "12345", http.StatusOK, true},
		{"BreaksOffAtTheSamePlace", firstPage, "12345", http.StatusOK, false},
		{"BreaksOffSooner", firstPage, "123", http.StatusOK, false},
		{"GetsFurther", firstPage, "1234567", http.StatusOK, true},
		{"NextPage", "/endpointslices?limit=500&continue=a", "123", http.StatusOK, true},
		{"Probe", "/endpointslices?limit=1", "123456789", http.StatusOK, false},
		{"Refusal", firstPage, "123456789", http.StatusForbidden, false},
		{"SyncedInformersWatch", "/vpcattachments?watch=true", "123456789", http.StatusOK, false},
	}
	for _, s := range steps {
		body, status = s.body, s.status
		before := p.Bytes()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api"+s.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if moved := p.Bytes() != before; moved != s.moves {
			t.Errorf("%s: progress = %t, want %t", s.name, moved, s.moves)
		}
	}
	slices.synced = true
	if got := p.Bytes(); got != 0 {
		t.Errorf("Bytes after every informer synced = %d, want 0", got)
	}
}
