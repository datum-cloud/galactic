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
	const (
		slicesPath = "/endpointslices?"
		list       = slicesPath + "limit=500&resourceVersion=0"
		watch      = slicesPath + "allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&sendInitialEvents=true&" +
			"watch=true&timeoutSeconds="
	)
	steps := []struct {
		name, path, body string
		status           int
		moves            bool
	}{
		// client-go loads a first list as a watch with a random timeout.
		{"WatchFirstPart", watch + "437", "12345", http.StatusOK, true},
		{"WatchBreaksOffAtTheSamePlace", watch + "501", "12345", http.StatusOK, false},
		{"WatchBreaksOffSooner", watch + "322", "123", http.StatusOK, false},
		{"WatchGetsFurther", watch + "599", "1234567", http.StatusOK, true},
		{"ListBreaksOffSooner", list, "12345", http.StatusOK, false},
		{"ListGetsFurther", list, "12345678", http.StatusOK, true},
		{"NextPage", list + "&continue=rv1", "123", http.StatusOK, true},
		{"PageAfterThat", list + "&continue=rv1b", "123", http.StatusOK, true},
		{"FirstPageAgain", list, "12345678", http.StatusOK, false},
		{"NextPageAtALaterVersion", list + "&continue=rv2", "123", http.StatusOK, false},
		{"Probe", slicesPath + "limit=1", "1234567890", http.StatusOK, false},
		{"Refusal", watch + "400", "1234567890", http.StatusForbidden, false},
		{"SyncedInformersWatch", "/vpcattachments?watch=true", "1234567890", http.StatusOK, false},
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
