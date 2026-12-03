// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestSourceFilterControlSetDisableFailing(t *testing.T) {
	c := &SourceFilterControl{disableFailing: prometheus.NewGauge(prometheus.GaugeOpts{Name: "t"})}
	c.SetDisableFailing(true)
	if got := testutil.ToFloat64(c.disableFailing); got != 1 {
		t.Errorf("after failing: %v, want 1", got)
	}
	c.SetDisableFailing(false)
	if got := testutil.ToFloat64(c.disableFailing); got != 0 {
		t.Errorf("after recovery: %v, want 0", got)
	}
	var nilControl *SourceFilterControl
	nilControl.SetDisableFailing(true)
}

func TestSourceFilterControlSetConfiguredMode(t *testing.T) {
	c := &SourceFilterControl{configuredMode: prometheus.NewGauge(prometheus.GaugeOpts{Name: "t"})}
	for _, mode := range []int{2, 1, 0, -1} {
		c.SetConfiguredMode(mode)
		if got := testutil.ToFloat64(c.configuredMode); got != float64(mode) {
			t.Errorf("SetConfiguredMode(%d): gauge %v", mode, got)
		}
	}
	var nilControl *SourceFilterControl
	nilControl.SetConfiguredMode(2)
}
