// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srv6

import (
	"errors"
	"fmt"
	"testing"
)

// TestOnlyUnusable: only an uplink with no carrier or no neighbor, or no
// candidate at all, makes ResolveFabricUplink report ErrNoFabricUplink. A
// netlink failure is passed through, so the stored row is kept.
func TestOnlyUnusable(t *testing.T) {
	unusable := fmt.Errorf("%w: eth1 has no carrier", errUnusable)
	netlinkErr := errors.New("look up interface \"eth2\": dump interrupted")
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no candidates", errNoCandidates, true},
		{"one unusable", unusable, true},
		{"all unusable", errors.Join(unusable, fmt.Errorf("%w: no neighbor on eth2", errUnusable)), true},
		{"one netlink failure", errors.Join(unusable, netlinkErr), false},
		{"netlink failure alone", netlinkErr, false},
	} {
		if got := onlyUnusable(tc.err); got != tc.want {
			t.Errorf("%s: onlyUnusable = %v, want %v", tc.name, got, tc.want)
		}
	}
}
