// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	instmetrics "go.miloapis.com/instrumentation/metrics"
)

// srcFilterControlNamespace and srcFilterControlSubsystem name galactic-cni's
// source filter control series.
const (
	srcFilterControlNamespace = "galactic"
	srcFilterControlSubsystem = "cni"
)

// SourceFilterControl reports galactic-cni's control of the SRv6 source
// filter's mode. All methods are safe on a nil receiver, which tests use.
type SourceFilterControl struct {
	disableFailing prometheus.Gauge
	configuredMode prometheus.Gauge
}

// NewSourceFilterControl creates the series on the instrumentation library's
// registry.
func NewSourceFilterControl() *SourceFilterControl {
	return &SourceFilterControl{
		disableFailing: instmetrics.NewGauge(prometheus.GaugeOpts{
			Namespace: srcFilterControlNamespace,
			Subsystem: srcFilterControlSubsystem,
			Name:      "src_filter_disable_failing",
			Help: "1 while galactic-cni is configured to turn the SRv6 source filter off and cannot write " +
				"mode off to its map, so the mode an earlier run wrote stays in force; 0 otherwise.",
		}),
		configuredMode: instmetrics.NewGauge(prometheus.GaugeOpts{
			Namespace: srcFilterControlNamespace,
			Subsystem: srcFilterControlSubsystem,
			Name:      "src_filter_configured_mode",
			Help: "SRv6 source filter mode galactic-cni is configured with, whether or not the rest of its " +
				"configuration is valid: 0 off, 1 audit, 2 enforce, -1 when the setting names no mode. " +
				"Reads 0 until galactic-cni has loaded its datapath and read the setting. " +
				"galactic_usid_src_filter_mode is the mode in force.",
		}),
	}
}

// SetConfiguredMode records the mode galactic-cni is configured with, or -1
// when the setting names no mode.
func (c *SourceFilterControl) SetConfiguredMode(mode int) {
	if c == nil {
		return
	}
	c.configuredMode.Set(float64(mode))
}

// SetDisableFailing records whether the latest attempt to write mode off failed.
func (c *SourceFilterControl) SetDisableFailing(failing bool) {
	if c == nil {
		return
	}
	v := 0.0
	if failing {
		v = 1
	}
	c.disableFailing.Set(v)
}
