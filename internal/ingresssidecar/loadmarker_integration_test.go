// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
)

// TestLoadMarkerLivesWithTheNetworkNamespace checks the marker's lifetime: a
// restarted container, which enters the same network namespace again, finds it,
// and a new pod, or any pod after a node reboot, has a new namespace without it.
func TestLoadMarkerLivesWithTheNetworkNamespace(t *testing.T) {
	requireRoot(t)
	newPod := func() ns.NetNS {
		n, err := ns.TempNetNS()
		if err != nil {
			t.Fatalf("create test netns: %v", err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	inPod := func(n ns.NetNS, f func()) {
		t.Helper()
		if err := n.Do(func(ns.NetNS) error { f(); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	const marker = "galactic-vrf test"
	pod := newPod()
	inPod(pod, func() {
		if got := loadMarker(); got != "" {
			t.Errorf("marker in a new pod = %q, want none", got)
		}
		for range 2 {
			if err := setLoadMarker(marker); err != nil {
				t.Fatal(err)
			}
		}
	})
	inPod(pod, func() {
		if got := loadMarker(); got != marker {
			t.Errorf("marker after a container restart = %q, want %q", got, marker)
		}
	})
	inPod(newPod(), func() {
		if got := loadMarker(); got != "" {
			t.Errorf("marker in the replacement pod = %q, want none", got)
		}
	})
}
