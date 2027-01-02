// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exitrule is the control loop of a NAT shard that programs dedicated
// egress rules (EgressExitRule) into the shard's exit tables and reports, on
// each rule, whether this shard applied it.
//
// A pass reads every rule, resolves each rule's workload to its current
// private block, VPC argument and source SID, and writes the rule's entries as
// one unit. It runs whenever a rule, an attachment, a router or the shard
// itself changes. Five timers exist for the rules, and a sixth for
// advertisements, each for a thing no event reports: the retry backoff after a
// failed pass, the grace deadline of a workload whose
// attachment is briefly missing or not yet examined by the source check, the
// drain deadline of a removed prefix, which is also when the shard stops
// advertising it, the sweep of expired dedicated sessions, and a 250
// millisecond debounce that folds the burst of events one workload start
// produces into one pass.
//
// The loop also advertises the exit prefixes of the rules the shard holds,
// through an Advertiser, at one preference. A rule lives on the shard on its
// workload's node alone, so there is no second advertiser and no ranking; see
// advertise.go and docs/nat/active-active.md. A shard on a node in hashed egress
// mode (Options.NodeEgressMode) holds no rule and says so on the rule. A lease on what it
// advertises is a sixth timer: while the shard advertises anything, a pass runs
// every LeaseRenew to renew it, and a loop that stops lets the routes lapse.
// Before it programs a rule, the loop refuses any prefix that overlaps an
// address the platform owns (see fence.go).
package exitrule
