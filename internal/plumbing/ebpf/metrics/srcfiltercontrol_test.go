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
