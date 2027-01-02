// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"

	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
)

// labelResult names what a Local program did with a packet: one of
// localprog.StatNames.
const labelResult = "result"

var localPacketsDesc = prometheus.NewDesc(
	"galactic_worker_local_packets_total",
	"Packets the Local programs handled, by what they did with each (lt_stats map). *_too_big results are "+
		"packets too big for the interface they were for; galactic_usid_pmtu_packets_total counts the errors "+
		"sent about them.",
	[]string{labelResult}, nil,
)

// StatsCollector exports the Local programs' counters, read from the pinned
// lt_stats map on every scrape. Before the programs are first loaded there is
// no pin and nothing is exported.
type StatsCollector struct {
	read func() (map[string]uint64, error)
}

// NewStatsCollector reads lt_stats pinned under localPinDir.
func NewStatsCollector(localPinDir string) *StatsCollector {
	return &StatsCollector{read: func() (map[string]uint64, error) {
		m, err := ebpf.LoadPinnedMap(filepath.Join(localPinDir, "lt_stats"), &ebpf.LoadPinOptions{ReadOnly: true})
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("local: open lt_stats: %w", err)
		}
		defer func() { _ = m.Close() }()
		return localprog.Stats(m)
	}}
}

// Describe implements prometheus.Collector.
func (c *StatsCollector) Describe(ch chan<- *prometheus.Desc) { ch <- localPacketsDesc }

// Collect implements prometheus.Collector.
func (c *StatsCollector) Collect(ch chan<- prometheus.Metric) {
	stats, err := c.read()
	if err != nil {
		ch <- prometheus.NewInvalidMetric(localPacketsDesc, err)
		return
	}
	if stats == nil {
		return
	}
	for _, name := range localprog.StatNames {
		ch <- prometheus.MustNewConstMetric(localPacketsDesc, prometheus.CounterValue, float64(stats[name]), name)
	}
}
