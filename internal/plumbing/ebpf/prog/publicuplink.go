// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

// PublicUplinkSlots is public_uplink_slot_table's slot count,
// USID_PUBLIC_UPLINK_SLOTS in usid.c.
const PublicUplinkSlots = 64

// AssignPublicUplinkSlots returns public_uplink_slot_table's contents for a
// public_uplink_table whose row i is live when live[i] is: for every slot, the
// live row that rendezvous hashing ranks first for that slot, or row 0 when no
// row is live. usid_egress reads the slot a flow's hash picks, so every packet
// of a flow takes one row. A row going down or coming up changes only the
// slots it loses or wins, so only those flows move.
func AssignPublicUplinkSlots(live []bool) []uint32 {
	slots := make([]uint32, PublicUplinkSlots)
	for slot := range slots {
		found := false
		var bestScore uint64
		for row, ok := range live {
			if !ok {
				continue
			}
			score := publicUplinkScore(uint64(slot), uint64(row))
			if !found || score > bestScore {
				slots[slot], bestScore, found = uint32(row), score, true
			}
		}
	}
	return slots
}

// publicUplinkScore ranks row for slot with the SplitMix64 finalizer, which
// spreads inputs that differ in few bits.
func publicUplinkScore(slot, row uint64) uint64 {
	x := slot*0x9e3779b97f4a7c15 ^ (row + 1)
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ (x >> 31)
}
