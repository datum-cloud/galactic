// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
)

// gatherLocalPackets scrapes c and returns galactic_worker_local_packets_total
// by result.
func gatherLocalPackets(t *testing.T, c prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "galactic_worker_local_packets_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == labelResult {
					out[l.GetValue()] = m.GetCounter().GetValue()
				}
			}
		}
	}
	return out
}

// Every Local counter is exported, the size drops among them, at zero when
// the program has not counted it.
func TestStatsCollectorExportsEveryCounter(t *testing.T) {
	c := &StatsCollector{read: func() (map[string]uint64, error) {
		return map[string]uint64{"rx_too_big": 3, "pair_too_big": 2, "rx_deliver": 7}, nil
	}}
	got := gatherLocalPackets(t, c)
	if len(got) != len(localprog.StatNames) {
		t.Fatalf("exported %d results, want one per counter, %d", len(got), len(localprog.StatNames))
	}
	for name, want := range map[string]float64{"rx_too_big": 3, "pair_too_big": 2, "link_too_big": 0, "rx_deliver": 7} {
		if got[name] != want {
			t.Errorf("result %q = %v, want %v", name, got[name], want)
		}
	}
}

// Before the Local programs load there is no pinned map and no series.
func TestStatsCollectorExportsNothingWithoutPin(t *testing.T) {
	if n := testutil.CollectAndCount(NewStatsCollector(t.TempDir())); n != 0 {
		t.Fatalf("exported %d series with no lt_stats pin, want 0", n)
	}
}

// A map that cannot be read is reported to the scrape, not hidden.
func TestStatsCollectorReportsReadError(t *testing.T) {
	c := &StatsCollector{read: func() (map[string]uint64, error) { return nil, errors.New("boom") }}
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	if _, err := reg.Gather(); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("gather error = %v, want the read error", err)
	}
}
