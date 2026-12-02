// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"testing"

	"go.datum.net/galactic/internal/edge/listener"
)

// TestRuleDrainDelayMatchesListener: the listener controller holds a
// listener's backend /128s past the gateway's drain delay, which it knows as
// listener.GatewayDrainDelay; the two must not drift apart.
func TestRuleDrainDelayMatchesListener(t *testing.T) {
	if ruleDrainDelay != listener.GatewayDrainDelay {
		t.Errorf("ruleDrainDelay = %s, listener.GatewayDrainDelay = %s; update both together",
			ruleDrainDelay, listener.GatewayDrainDelay)
	}
	if listener.DefaultWithdrawDelay <= ruleDrainDelay {
		t.Errorf("listener.DefaultWithdrawDelay %s does not exceed ruleDrainDelay %s",
			listener.DefaultWithdrawDelay, ruleDrainDelay)
	}
}
