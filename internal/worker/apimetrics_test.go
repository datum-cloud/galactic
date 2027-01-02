// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package worker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.miloapis.com/instrumentation/metrics"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// advResource is a resource the table below names more than once.
const advResource = "bgpadvertisements"

func TestAPIRequestLabels(t *testing.T) {
	const g = "/apis/galactic.datumapis.com/v1alpha1"
	for _, tc := range []struct {
		method, path, query, resource, verb string
	}{
		{http.MethodGet, g + "/namespaces/ns/bgpadvertisements", "labelSelector=a%3Db", advResource, verbList},
		{http.MethodGet, g + "/edgeattachments", "", "edgeattachments", verbList},
		{http.MethodGet, g + "/namespaces/ns/bgpvrfinstances/x", "", "bgpvrfinstances", verbGet},
		{http.MethodGet, g + "/bgprouters", "watch=true&resourceVersion=1", "bgprouters", "watch"},
		{http.MethodGet, "/api/v1/namespaces/ns/pods/p/log", "", "pods/log", verbGet},
		{"POST", "/apis/authentication.k8s.io/v1/tokenreviews", "", "tokenreviews", "create"},
		{"PUT", g + "/namespaces/ns/bgpvrfinstances/x", "", "bgpvrfinstances", "update"},
		{"PATCH", g + "/namespaces/ns/bgpvrfinstances/x/status", "", "bgpvrfinstances/status", "patch"},
		{"DELETE", g + "/namespaces/ns/bgpadvertisements/a", "", advResource, "delete"},
		{"DELETE", g + "/namespaces/ns/bgpadvertisements", "", advResource, "deletecollection"},
		{http.MethodGet, "/api/v1/namespaces/foo/status", "", "namespaces/status", verbGet},
		{http.MethodGet, "/version", "", resourceOther, verbGet},
	} {
		r := httptest.NewRequestWithContext(context.Background(), tc.method,
			"https://api.example.test"+tc.path+"?"+tc.query, nil)
		if resource, verb := apiRequestLabels(r); resource != tc.resource || verb != tc.verb {
			t.Errorf("%s %s?%s = %q, %q; want %q, %q", tc.method, tc.path, tc.query, resource, verb,
				tc.resource, tc.verb)
		}
	}
}

// TestAPIRequestsExposeResourceAndVerb sends requests through the wrapped
// transport and reads the series back from the scrape, as Prometheus would.
func TestAPIRequestsExposeResourceAndVerb(t *testing.T) {
	rt := WrapAPITransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	}))
	for range 3 {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
			"https://api.example.test/apis/galactic.datumapis.com/v1alpha1/namespaces/ns/bgpadvertisements", nil)
		if _, err := rt.RoundTrip(r); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	want := `galactic_worker_api_requests_total{code="200",resource="bgpadvertisements",verb="list"}`
	var found string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.Contains(line, want) {
			found = line
		}
	}
	if found == "" {
		t.Fatalf("scrape has no series %s:\n%s", want, rec.Body.String())
	}
	if !strings.HasSuffix(found, " 3") {
		t.Fatalf("series = %q, want a count of 3", found)
	}
}
