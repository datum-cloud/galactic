// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package worker

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"
)

// apiRequestsTotal counts Worker's requests to the Kubernetes API server.
// client-go's rest_client_requests_total is labelled only by code, host and
// method, so it cannot say which resource a read is for.
var apiRequestsTotal = metrics.NewCounterVec(prometheus.CounterOpts{
	Name: "galactic_worker_api_requests_total",
	Help: "Requests Worker made to the Kubernetes API server, by resource, verb (get, list, watch, create, " +
		"update, patch, delete or deletecollection) and response code. A request that got no response has code 0. " +
		"A watch counts once, when the server answers, so errors in a running stream are not counted.",
}, []string{labelResource, labelVerb, labelCode})

// Verb and resource label values the parser returns more than once.
const (
	verbGet       = "get"
	verbList      = "list"
	resourceOther = "other"
)

// Label names with no instrumentation constant.
const (
	labelResource = "resource"
	labelVerb     = "verb"
	labelCode     = "code"
)

// WrapAPITransport counts every request the wrapped transport sends in
// galactic_worker_api_requests_total. Set it on the rest.Config of every
// client Worker builds, with rest.Config.Wrap.
func WrapAPITransport(next http.RoundTripper) http.RoundTripper {
	return apiCounter{next: next}
}

type apiCounter struct{ next http.RoundTripper }

func (c apiCounter) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(r)
	code := 0
	if resp != nil {
		code = resp.StatusCode
	}
	resource, verb := apiRequestLabels(r)
	apiRequestsTotal.WithLabelValues(resource, verb, strconv.Itoa(code)).Inc()
	return resp, err
}

// apiRequestLabels names the resource and verb of a Kubernetes API request.
// The resource is the plural name, with "/<subresource>" when there is one, and
// "other" for a path that is not a resource request, such as /version.
func apiRequestLabels(r *http.Request) (resource, verb string) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// /api/<version>/... or /apis/<group>/<version>/...
	switch {
	case len(parts) >= 2 && parts[0] == "api":
		parts = parts[2:]
	case len(parts) >= 3 && parts[0] == "apis":
		parts = parts[3:]
	default:
		return resourceOther, strings.ToLower(r.Method)
	}
	// [namespaces/<ns>/]<resource>[/<name>[/<subresource>]]
	// The core namespaces resource has its own subresources, which are not a
	// namespaced resource.
	if len(parts) >= 3 && parts[0] == "namespaces" && parts[2] != "status" && parts[2] != "finalize" {
		parts = parts[2:]
	}
	if len(parts) == 0 {
		return resourceOther, strings.ToLower(r.Method)
	}
	resource = parts[0]
	named := len(parts) >= 2
	if len(parts) >= 3 {
		resource += "/" + parts[2]
	}
	switch r.Method {
	case http.MethodGet:
		switch {
		case r.URL.Query().Get("watch") == "true" || r.URL.Query().Get("watch") == "1":
			verb = "watch"
		case named:
			verb = verbGet
		default:
			verb = verbList
		}
	case http.MethodPost:
		verb = "create"
	case http.MethodPut:
		verb = "update"
	case http.MethodPatch:
		verb = "patch"
	case http.MethodDelete:
		verb = "delete"
		if !named {
			verb = "deletecollection"
		}
	default:
		verb = strings.ToLower(r.Method)
	}
	return resource, verb
}
