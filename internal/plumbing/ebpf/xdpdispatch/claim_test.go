// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpdispatch

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// TestClaim_OnBpffsBesideTheDispatcher runs xdpmode.Claim on a real bpffs, in
// the claim directory under the dispatcher's own pins, as galactic-gateway and
// galactic-nat do.
//
// It also covers an upgrade. A dispatcher opened in native mode by a release
// older than claims leaves a host_mode record and no claim. A new component
// forced to generic claims past it, since that record is never read as a
// claim, and its own Open then overwrites the record as before, so the
// dispatcher's migration rules are unchanged.
func TestClaim_OnBpffsBesideTheDispatcher(t *testing.T) {
	dir := testPinDir(t)
	claimDir := filepath.Join(dir, "modes")

	old := openDispatcherInMode(t, dir, xdpmode.Native)
	if recorded, ok, err := old.recordedHostMode(); err != nil || !ok || recorded != xdpmode.Native {
		t.Fatalf("host mode before the upgrade = %s, %v, %v; want native", recorded, ok, err)
	}

	forced := xdpmode.Decision{Mode: xdpmode.Generic, Source: xdpmode.SourceForced, Reason: "test"}
	nat, err := xdpmode.Claim(context.Background(), claimDir, "galactic-nat", forced)
	if err != nil {
		t.Fatalf("Claim beside a dispatcher with no claims: %v", err)
	}
	t.Cleanup(func() { _ = nat.Release() })

	upgraded := openDispatcherInMode(t, dir, xdpmode.Generic)
	if recorded, ok, err := upgraded.recordedHostMode(); err != nil || !ok || recorded != xdpmode.Generic {
		t.Errorf("host mode after the upgrade = %s, %v, %v; want generic", recorded, ok, err)
	}

	driver := xdpmode.Decision{Mode: xdpmode.Native, Source: xdpmode.SourceDriver, Reason: "test"}
	if _, err := xdpmode.Claim(context.Background(), claimDir, "galactic-gateway", driver); !errors.Is(err,
		xdpmode.ErrHostModeConflict) {
		t.Errorf("Claim in the other mode on bpffs: got %v, want ErrHostModeConflict", err)
	}
	if err := nat.Release(); err != nil {
		t.Fatal(err)
	}
	gateway, err := xdpmode.Claim(context.Background(), claimDir, "galactic-gateway", driver)
	if err != nil {
		t.Fatalf("Claim after the peer released: %v", err)
	}
	_ = gateway.Release()
}
