// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"fmt"
	"strings"
	"testing"
)

// notServicePolicyMaps are the datapath's service maps that hold no service
// authorization. A new service map must land in ServicePolicyMapNames or here,
// with a reason.
var notServicePolicyMaps = map[string]string{
	// A flow pin only chooses among a route's current producers, which are
	// checked against the producer set and identity tokens on every packet.
	"service_flow_table":  "flow pins grant nothing",
	"service_fib_scratch": "per-CPU scratch space",
	// A fragment row holds only the ports a first fragment carried; every
	// fragment is still authorized like an unfragmented packet.
	"service_fragment_table": "fragment ports grant nothing",
	// The router reads it before granting an edge link; no program reads it,
	// so a row authorizes no packet.
	"service_guard_prog_table": "guarded program IDs grant nothing",
}

// Every name in ServicePolicyMapNames must be a map the datapath declares, so a
// renamed map cannot silently drop out of the drain and the token fence.
func TestServicePolicyMapNamesExistInDatapath(t *testing.T) {
	spec, err := LoadUsid()
	if err != nil {
		t.Fatalf("load usid collection spec: %v", err)
	}
	for _, name := range ServicePolicyMapNames {
		if _, ok := spec.Maps[name]; !ok {
			t.Errorf("service policy map %q is not declared by the usid datapath", name)
		}
	}
}

// Every service map the datapath declares is classified, so a new one that
// holds authorization cannot be left out of the drain and the token fence.
func TestEveryServiceMapIsClassified(t *testing.T) {
	spec, err := LoadUsid()
	if err != nil {
		t.Fatalf("load usid collection spec: %v", err)
	}
	for name := range spec.Maps {
		if !strings.HasPrefix(name, "service_") && !strings.HasPrefix(name, "attachment_") {
			continue
		}
		if _, ok := notServicePolicyMaps[name]; ok == IsServicePolicyMap(name) {
			t.Errorf("map %q must be in exactly one of ServicePolicyMapNames and notServicePolicyMaps", name)
		}
	}
}

// galactic-cni tells policy maps apart by kernel name, which the kernel cuts to
// 15 bytes, and by shape. Two policy maps sharing a cut name must differ in
// shape, or swapping them between roles would keep identity tokens.
func TestServicePolicyMapsAreDistinctByKernelNameAndShape(t *testing.T) {
	spec, err := LoadUsid()
	if err != nil {
		t.Fatalf("load usid collection spec: %v", err)
	}
	seen := map[string]string{}
	for _, name := range ServicePolicyMapNames {
		m := spec.Maps[name]
		if m == nil {
			continue // TestServicePolicyMapNamesExistInDatapath reports it
		}
		kernelName := name
		if len(kernelName) > 15 {
			kernelName = kernelName[:15]
		}
		key := fmt.Sprintf("%s/%d/%d/%d", kernelName, m.Type, m.KeySize, m.ValueSize)
		if other, ok := seen[key]; ok {
			t.Errorf("policy maps %q and %q share kernel name and shape %s", other, name, key)
		}
		seen[key] = name
	}
}
