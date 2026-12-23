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
// not draining and that the node can reach is the active shard and the next one
// is the standby.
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
// The advertisement of a rule's exit prefixes must reach the shard the compute
// node sends the workload to, or replies are lost. A node cannot publish its
// choice, and a dead shard's node cannot publish anything, so the two agree by
// deriving the order from the same input, the status the shards publish, and by
// letting the underlay pick among the advertisers: the advertisement of a
// shard that is dead is withdrawn, and the node moves past a shard it cannot
// reach.
//
//   - Candidates. The shards that are ordered are those in galactic-cni's
//     namespace that have a status.shardSID, are Programmed and Ready, are not
//     being deleted, and serve every translation class the node routes: they
//     translate NAT66, and each NAT64 prefix the node is configured with. A
//     dedicated row replaces the group for all of the workload's flows, NAT64
//     and shared-address ones included, so a shard that cannot translate one of
//     those classes must not take the workload. A shard that fails any of these
//     is dropped before ranking, not ranked and skipped, so it does not shift
//     the order. A node that routes no NAT64 class ignores the NAT64 side and
//     the standby flag. Nothing about a node's own view enters the candidate
//     set.
//   - Order. Use Rank(workload, shards) with the workload's namespace and
//     VPCAttachment name and the EgressShard names of the candidate set. On a
//     node that routes NAT64, a NAT64 standby (spec.nat64Standby) is ordered
//     after every candidate that is not a standby, each group by Rank, and is
//     used only when none of those is usable, as ordinary placement does. The
//     active shard is the first candidate in that order that is not Draining
//     (spec.drain) and that the node can use, and the standby is the next one
//     that is not Draining. Two different candidate sets give different
//     orders.
//   - Advertise the first and the next. The advertisement must come from both
//     the first candidate in the order and the next one, or the next several:
//     the first at the preferred route preference, the others at a lower one.
//     The underlay then delivers replies to the best advertiser that is alive,
//     which is the first shard in the order that the node can reach, the one the
//     node chose. A shard that dies stops advertising, so replies move to the
//     next at the moment the node does, with no dependence on any node's status.
//   - Failover is status or reachability. When the active shard stops being a
//     candidate (it is not Ready, is being deleted, or no longer serves a
//     class), starts draining, or cannot be reached by the node, the workload
//     moves to the next shard in the order. A node can use a remote candidate
//     when its SID resolves to an uplink neighbor, and a candidate on the node
//     itself when the workload's VRF has an egress_local_shard row naming that
//     shard, the test ordinary placement applies to send a VPC to its own
//     shard.
//   - A flow with no one shard. A flow that selects a dedicated address is
//     dropped on a shard that is not advertising that address, and never sent
//     from the shared address. The advertisement and the datapath that consume
//     this package have to keep that rule: it is what stops a flow from leaving
//     with a source its replies cannot return to.
//   - Gap. When no candidate is usable the workload is a gap: the node logs the
//     state change at warning level and counts it, and the shard programming
//     task surfaces it in the rule's status. The node's flows go through
//     ordinary placement; the dedicated addresses then have no usable shard
//     from that node, and replies to them may not return. A gap also occurs
//     when no shard is a candidate.
//   - Drain deadline. The one hold a node applies against the order is the
//     planned drain: a workload already on a shard that starts draining stays
//     on it, while the node can still use it, until the drain limit passes,
//     then moves to the next shard. The advertisement must hold the same way:
//     keep advertising the draining shard's prefixes at the preferred route
//     preference until its own drain deadline, and only then prefer the next
//     shard, rather than preferring the first non-draining shard at once. The
//     node and the advertisement measure the deadline independently, each from
//     when it first saw the drain, so the two can differ by seconds. A shard
//     that is draining takes no new workload.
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
