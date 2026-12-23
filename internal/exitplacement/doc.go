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
// same order without exchanging state. The first usable shard in that order is
// the active shard and the next usable one is the standby.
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
// compute node sends the workload to, or replies are lost. These are the
// points a consumer such as the advertisement task has to honor.
//
//   - Ranking. Use Rank(workload, shards) with the workload's namespace and
//     VPCAttachment name and the EgressShard names, over the same shard set the
//     node ranks. Two different shard sets give different orders.
//   - Candidates. The node ranks every EgressShard in galactic-cni's namespace
//     that has a status.shardSID, is Programmed and Ready, and is not being
//     deleted, and serves every translation class the node routes: it
//     translates NAT66, and each NAT64 prefix the node is configured with, and
//     is not a NAT64 standby (spec.nat64Standby) while the node routes a NAT64
//     class. A NAT64 standby is never ranked on a node that routes NAT64,
//     although ordinary placement holds one out only while a sibling that is
//     not a standby is alive. A dedicated row replaces the group for all of the
//     workload's flows, NAT64 and shared-address ones included, so a shard
//     that cannot translate one of those classes must not take the workload. An
//     EgressShard that fails any of these is dropped before ranking, not
//     ranked and skipped, so it does not shift the order. A node that routes
//     no NAT64 class ignores the NAT64 side and the standby flag.
//   - Usable. Within the ranking the node picks the first shard that is Alive
//     and not Draining. Alive means this node resolved the shard's SID to an
//     uplink neighbor. A draining shard is also kept as the active shard for a
//     workload already on it until the drain limit passes, and takes no new
//     workload.
//   - Local shard (known mismatch). A shard that runs on the placing node is
//     ranked but is never Alive for that node, because its SID is not reached
//     over the underlay. A workload on that node whose first-ranked shard is
//     local is therefore sent to the next-ranked shard, while a consumer that
//     simply takes the first-ranked shard advertises from the local one.
//     Replies then reach a shard that holds no session. The advertisement task
//     must resolve this, either by advertising from the shard the node actually
//     picks or by adding a path to the local shard. This package does not.
//   - Gap. When no shard is usable the node removes the workload's row and its
//     flows use ordinary placement, which hashes the source address across
//     the shard group. The dedicated addresses then have no one active shard,
//     so replies to them may not return. The node logs the state change at
//     warning level and counts it; the shard programming task surfaces it in
//     the rule's status.
//   - A shard that is not advertising. A flow that selects a dedicated address
//     must be dropped on a shard that is not advertising that address, never
//     sent from the shared address. The advertisement and the datapath that
//     consume this package have to keep that rule: it is what stops a flow
//     from leaving with a source its replies cannot return to.
//   - Failback (current behavior). The ranking is stateless. When a shard that
//     ranks first recovers, the workloads that moved off it return to it at the
//     next pass, with no hold, so their sessions reset a second time. A next
//     hop that flaps repeats this on every flap. There is no hold before
//     failback. The one hold the Placer has is for a draining shard, and it is
//     kept in memory, so a galactic-cni restart during a drain moves the
//     workload at once instead of after the drain limit.
//   - Datapath key. The row is keyed by the workload's VRF routing table and
//     its current private block, never by the block alone, so two VPCs that
//     choose the same range keep separate rows.
//   - Drain state is in memory. When a shard is first seen draining, the
//     Placer records the time, and the workload moves off the shard once the
//     drain limit has passed. A galactic-cni restart during a drain loses that
//     time and restarts the limit. The rows already written survive the
//     restart, so no flow moves because of it. This is accepted: a drain is
//     an operator action that the limit only bounds, not a deadline the
//     platform promises.
package exitplacement
