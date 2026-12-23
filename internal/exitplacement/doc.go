// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exitplacement decides which NAT shard serves a workload that holds
// a dedicated-egress rule.
//
// A workload without a rule is placed by the egress shard groups, which hash
// its source address, so the many exit sources of one workload spread across
// every shard. A workload with a rule must use one shard for every flow,
// because replies to its dedicated prefixes can reach only the shard that
// advertises them. This package ranks the cluster's shards for each such
// workload with rendezvous hashing, so every node, and the shard that
// advertises the workload's prefixes, agree on the order without exchanging
// state. The first usable shard in that order is the active shard and the
// next one is the standby.
//
// A workload is identified by its namespace and VPCAttachment name, never by
// its private block. The attachment keeps its name when the workload is
// replaced and its block changes, so the placement follows the name and only
// the datapath key moves.
//
// The package holds no clock of its own and starts no timers: Placer.Plan
// returns the next instant at which its answer can change without an event,
// and the caller arms one timer for it.
package exitplacement
