// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

// Capacities of the dedicated egress maps, mirroring the datapath's
// NAT_EXIT_* sizes. A rule's identifier is an index below ExitMaxRules. A
// dedicated session is two rows of the session table, so it holds
// ExitConnEntries / 2 sessions.
const (
	ExitMaxRules     uint32 = 16384
	ExitBlockEntries uint32 = 65536
	ExitAddrEntries  uint32 = 262144
	ExitConnEntries  uint32 = 131072
)

// ExitRuleFlagActive is nat_exit_rule's NAT_EXIT_RULE_ACTIVE: set, the rule
// admits new dedicated sessions.
const ExitRuleFlagActive uint32 = 0x1

// ExitAddrFlagDraining is nat_exit_addr's NAT_EXIT_ADDR_DRAINING: set, the
// entry is found only until its deadline.
const ExitAddrFlagDraining uint32 = 0x1

// ExitAddrFlagSuspended is nat_exit_addr's NAT_EXIT_ADDR_SUSPENDED: set, the
// entry is a prefix of its rule's allow-list that an operator has cut off. The
// longest match decides, so it shadows the wider prefix around it. A flow that
// selects the address is dropped, and so is a packet addressed to it.
const ExitAddrFlagSuspended uint32 = 0x2

// ExitMaxBases is the most IPv6 bases a rule may hold, mirroring
// NAT_EXIT_MAX_BASES.
const ExitMaxBases = 16

// ExitRowFlagForward is nat_exit_conn_table's NAT_EXIT_ROW_FWD: the row is a
// session's forward row, the one that counts against its rule's budget.
const ExitRowFlagForward uint32 = 0x1

// Address families as the exit-address lookup keys them, mirroring
// NAT_FAMILY_V4 and NAT_FAMILY_V6.
const (
	ExitFamilyV4 uint8 = 4
	ExitFamilyV6 uint8 = 6
)

// Results of a session admission, mirroring NAT_EXIT_ADMIT_*.
const (
	ExitAdmitOK     uint32 = 0
	ExitAdmitExists uint32 = 1
	ExitAdmitBudget uint32 = 2
	ExitAdmitFull   uint32 = 3
	ExitAdmitNoRule uint32 = 4
)

// Operations of the nat_exit_probe program, mirroring NAT_EXIT_PROBE_*.
const (
	ExitProbeBlock   uint32 = 1
	ExitProbeAddr    uint32 = 2
	ExitProbeAdmit   uint32 = 3
	ExitProbeRelease uint32 = 4
	ExitProbeReap    uint32 = 5
	ExitProbeLookup  uint32 = 6
)

// Indices into nat_exit_stats, mirroring the datapath's nat_exit_stat enum.
// ExitStatSlots is the map's size, larger than ExitStatCount so a later
// counter is an append.
const (
	ExitStatBlockHit        uint32 = 0
	ExitStatBlockMiss       uint32 = 1
	ExitStatAddrHit         uint32 = 2
	ExitStatAddrDrainingHit uint32 = 3
	ExitStatAddrMiss        uint32 = 4
	ExitStatAdmitted        uint32 = 5
	ExitStatRefusedBudget   uint32 = 6
	ExitStatRefusedFull     uint32 = 7
	ExitStatRefusedNoRule   uint32 = 8
	ExitStatReleased        uint32 = 9
	ExitStatExpired         uint32 = 10
	ExitStatFallback        uint32 = 11
	ExitStatSuspended       uint32 = 12
	ExitStatCount           uint32 = 13
	ExitStatSlots           uint32 = 16
)

// ExitStatNames maps each ExitStat* index to a short, stable,
// metrics-friendly name.
var ExitStatNames = map[uint32]string{
	ExitStatBlockHit:        "block_hit",
	ExitStatBlockMiss:       "block_miss",
	ExitStatAddrHit:         "addr_hit",
	ExitStatAddrDrainingHit: "addr_draining_hit",
	ExitStatAddrMiss:        "addr_miss",
	ExitStatAdmitted:        "admitted",
	ExitStatRefusedBudget:   "refused_budget",
	ExitStatRefusedFull:     "refused_table_full",
	ExitStatRefusedNoRule:   "refused_no_rule",
	ExitStatReleased:        "released",
	ExitStatExpired:         "expired",
	ExitStatFallback:        "fallback_shared",
	ExitStatSuspended:       "suspended",
}
