// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import "testing"

// TestAssignPublicUplinkSlots: every slot names a live row, every live row
// gets a share, a row going down moves only its own slots, and with no row
// live every slot names row 0.
func TestAssignPublicUplinkSlots(t *testing.T) {
	all := AssignPublicUplinkSlots([]bool{true, true, true, false})
	held := map[uint32]int{}
	for _, row := range all {
		held[row]++
	}
	for row := range uint32(3) {
		if held[row] < PublicUplinkSlots/8 {
			t.Errorf("row %d holds %d of %d slots, want at least %d: %v", row, held[row], PublicUplinkSlots,
				PublicUplinkSlots/8, held)
		}
	}
	if held[3] != 0 {
		t.Errorf("down row 3 holds %d slots", held[3])
	}

	without1 := AssignPublicUplinkSlots([]bool{true, false, true, false})
	for slot := range without1 {
		if without1[slot] == 1 {
			t.Errorf("slot %d names row 1, which is down", slot)
		}
		if all[slot] != 1 && without1[slot] != all[slot] {
			t.Errorf("slot %d moved from row %d to row %d; only row 1's slots may move", slot, all[slot],
				without1[slot])
		}
	}

	for slot, row := range AssignPublicUplinkSlots(make([]bool, 8)) {
		if row != 0 {
			t.Errorf("no live row: slot %d names row %d, want 0", slot, row)
		}
	}
}
