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
// itself changes. Five timers exist, each for a thing no event reports: the
// retry backoff after a failed pass, the grace deadline of a workload whose
// attachment is briefly missing or not yet examined by the source check, the
// drain deadline of a removed prefix, the sweep of expired dedicated sessions,
// and a 250 millisecond debounce that folds the burst of events one workload
// start produces into one pass.
package exitrule
