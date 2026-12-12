// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"slices"
	"testing"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// Synthetic uplink names.
const (
	rtUplink0 = "eth0"
	rtUplink1 = "eth1"
	rtUplink2 = "eth2"
)

// TestUplinkRetirer_RetiresOnlyOnceCoveredAndOnlyOnceWhenAutoDetected covers
// issue #1552's NAT policy: nothing comes off while a selected uplink is
// uncovered; the first covered pass clears what an earlier process left; and
// later passes retire again only with an explicit override, since an
// auto-detected set follows routes and a flap would bounce an uplink twice.
func TestUplinkRetirer_RetiresOnlyOnceCoveredAndOnlyOnceWhenAutoDetected(t *testing.T) {
	for _, tc := range []struct {
		name     string
		override []string
		want     [][]string
	}{
		{"auto-detected", nil, [][]string{{rtUplink1}}},
		{"override", []string{"bond0.101"}, [][]string{{rtUplink1}, {rtUplink2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := xdpattach.NewSet(new(ebpf.Program), nil, nil, xdpmode.Native)
			if err != nil {
				t.Fatal(err)
			}
			r := retireFor(context.Background(), tc.override, set, nil)
			var got [][]string
			r.retire = func(uplinks []string) { got = append(got, uplinks) }

			r.afterCoverage([]string{rtUplink0}, []string{rtUplink0})
			r.afterCoverage([]string{rtUplink1}, nil)
			r.afterCoverage([]string{rtUplink2}, nil)
			if !slices.EqualFunc(got, tc.want, slices.Equal) {
				t.Errorf("retired %v, want %v", got, tc.want)
			}
		})
	}
}

// TestUplinkRetirer_NilRetiresNothing covers a datapath with no retirer,
// which afterCoverage must tolerate.
func TestUplinkRetirer_NilRetiresNothing(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("afterCoverage on a nil retirer panicked: %v", p)
		}
	}()
	var r *uplinkRetirer
	r.afterCoverage([]string{rtUplink0}, nil)
}
