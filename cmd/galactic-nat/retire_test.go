// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// TestRetireFor_OnlyAnOverrideRetiresWhileRunning covers issue #1552's
// in-process half: an explicit uplink selection takes the datapath off an
// interface it drops, while an auto-detected set, which follows routes, leaves
// that to the next startup so a route flap never bounces an uplink twice.
func TestRetireFor_OnlyAnOverrideRetiresWhileRunning(t *testing.T) {
	set, err := xdpattach.NewSet(new(ebpf.Program), nil, nil, xdpmode.Native)
	if err != nil {
		t.Fatal(err)
	}
	if retireFor(context.Background(), nil, set, nil) != nil {
		t.Error("an auto-detected uplink set retires while the process runs")
	}
	if retireFor(context.Background(), []string{"bond0.101"}, set, nil) == nil {
		t.Error("an uplink override does not retire while the process runs")
	}
}
