// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/healthz"

	"go.datum.net/galactic/internal/edge/agent"
)

type recordedChecks struct{ healthz, readyz []string }

func (r *recordedChecks) AddHealthzCheck(name string, _ healthz.Checker) error {
	r.healthz = append(r.healthz, name)
	return nil
}

func (r *recordedChecks) AddReadyzCheck(name string, _ healthz.Checker) error {
	r.readyz = append(r.readyz, name)
	return nil
}

// TestRegisterChecksReportsWorkerOwnedScopes pins that a scope Galactic Worker
// owns is reported through readiness, and that liveness does not carry it: a
// restart cannot give the process the scope.
func TestRegisterChecksReportsWorkerOwnedScopes(t *testing.T) {
	r := &recordedChecks{}
	if err := registerChecks(r, &agent.Agent{}); err != nil {
		t.Fatal(err)
	}
	has := func(names []string, want string) bool {
		for _, n := range names {
			if n == want {
				return true
			}
		}
		return false
	}
	if !has(r.readyz, "worker-owned-scopes") {
		t.Errorf("readyz checks %v lack worker-owned-scopes", r.readyz)
	}
	if has(r.healthz, "worker-owned-scopes") {
		t.Errorf("healthz checks %v carry worker-owned-scopes", r.healthz)
	}
	if !has(r.healthz, "scope-ownership") {
		t.Errorf("healthz checks %v lack scope-ownership", r.healthz)
	}
}
