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
// workload with rendezvous hashing. The ranking depends only on the workload
// and the shard names, so a consumer that ranks the same shard set gets the
// same order without exchanging state. The first shard in that order that is
// not draining is the active shard and the next one is the standby.
//
// A workload is identified by its namespace and VPCAttachment name, never by
// its private block. The attachment keeps its name when the workload is
// replaced and its block changes, so the placement follows the name and only
// the datapath key moves.
//
// The package holds no clock of its own and starts no timers: Placer.Plan
// returns the next instant at which its answer can change without an event,
// and the caller arms one timer for it.
//
// # Contract for consumers
//
// The advertisement of a rule's exit prefixes must come from the shard the
// compute node sends the workload to, or replies are lost. Every node and the
// advertisement agree on that shard by deriving it from the same input, the
// status the shards publish, so no node publishes which shard it chose and no
// consumer second-guesses it.
//
//   - Candidates. The shards that are ranked are those in galactic-cni's
//     namespace that have a status.shardSID, are Programmed and Ready, are not
//     being deleted, and serve every translation class the node routes: they
//     translate NAT66, and each NAT64 prefix the node is configured with, and
//     none is a NAT64 standby (spec.nat64Standby) while the node routes a NAT64
//     class. A NAT64 standby is never ranked on a node that routes NAT64,
//     although ordinary placement holds one out only while a sibling that is
//     not a standby is alive. A dedicated row replaces the group for all of the
//     workload's flows, NAT64 and shared-address ones included, so a shard
//     that cannot translate one of those classes must not take the workload.
//     A shard that fails any of these is dropped before ranking, not ranked
//     and skipped, so it does not shift the order. A node that routes no NAT64
//     class ignores the NAT64 side and the standby flag. Nothing about a node's
//     own view enters the candidate set.
//   - Ranking and the active shard. Use Rank(workload, shards) with the
//     workload's namespace and VPCAttachment name and the EgressShard names of
//     the candidate set. The active shard is the first ranked candidate that is
//     not Draining (spec.drain), and the standby is the next ranked candidate
//     that is not Draining. Two different candidate sets give different orders.
//   - Failover is status. When the active shard stops being a candidate (it is
//     not Ready, is being deleted, or no longer serves a class) or starts
//     draining, the workload moves to the standby, and a consumer ranking the
//     same status makes the same move.
//   - Node-local reachability never promotes a lower ranked shard. A node can
//     use a remote candidate when its SID resolves to an uplink neighbor, and a
//     candidate on the node itself when the workload's VRF has an
//     egress_local_shard row naming that shard, the test ordinary placement
//     applies to send a VPC to its own shard. When the node cannot use the
//     active shard, the workload is a gap on that node, reported as state gap
//     with the blocked shard named, and not moved to the second ranked shard.
//   - A flow with no one shard. A flow that selects a dedicated address is
//     dropped on a shard that is not advertising that address, and never sent
//     from the shared address. The advertisement and the datapath that consume
//     this package have to keep that rule: it is what stops a flow from leaving
//     with a source its replies cannot return to. A gap on one node sends that
//     node's flows through ordinary placement; the dedicated addresses then
//     have no usable shard from that node, and replies to them may not return.
//   - Gap. The node logs the state change at warning level and counts it; the
//     shard programming task surfaces it in the rule's status. A gap also
//     occurs when no shard is a candidate.
//   - Drain deadline. The one hold a node applies against the ranking is the
//     planned drain: a workload already on a shard that starts draining stays
//     on it, while the node can still use it, until the drain limit passes,
//     then moves to the standby. A shard that is draining takes no new
//     workload.
//   - Failback (current behavior). The ranking is stateless. When a shard that
//     ranks first recovers, the workloads that moved off it return to it at the
//     next pass, with no hold, so their sessions reset a second time. A next
//     hop that flaps repeats this on every flap. There is no hold before
//     failback.
//   - Drain state is in memory. When a shard is first seen draining, the Placer
//     records the time, and the workload moves off the shard once the drain
//     limit has passed. After a galactic-cni restart the Placer has no record
//     of the shard a workload was on, so a workload whose first ranked shard is
//     draining moves to its standby at the first pass: the drain limit is not
//     preserved, and the rows already written are replaced by the new choice.
//   - Datapath key. The row is keyed by the workload's VRF routing table and
//     its current private block, never by the block alone, so two VPCs that
//     choose the same range keep separate rows.
package exitplacement
