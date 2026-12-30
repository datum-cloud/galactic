// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exitplacement decides which NAT shard serves a workload that holds
// a dedicated-egress rule.
//
// Dedicated egress follows the node's own datapath. A rule applies only when
// the workload's node runs ordered egress mode and has a NAT shard of its own
// (an EgressShard whose spec.targetRef names the node). That local shard holds
// the rule's entries and serves every flow of the workload. Dedicated egress
// never places a workload on a shard of another node, ranks no shard, and does
// not depend on the shard pool that hashed egress spreads ordinary tenants
// over.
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
//   - Applicability. The caller sets Placer.NotApplicable before each pass when
//     dedicated egress does not apply on the node: the node runs hashed egress
//     mode, or no EgressShard targets it. Every workload that holds a rule and
//     is attached to the node is then StateNotApplicable, with the reason, and
//     gets no datapath row, so its flows use ordinary placement. The caller
//     reports the state; nothing is sent to another node's shard.
//   - Candidates. In ordered mode the only candidate is the node's own shard,
//     and only if it has a status.shardSID, is Programmed and Ready, is not
//     being deleted, has dedicated egress on (spec.disableDedicatedEgress
//     unset), and serves every translation class the node routes: it translates
//     NAT66 and each NAT64 prefix the node is configured with. RulesSynced is
//     not read: it is False for the first pass after every restart and after a
//     failed list, and gating on it would drop the workload on each rollout or
//     blip. For a given workload the shard must also hold the workload's rule:
//     its entry in the rule's status.shards is Applied or counts entries it
//     still serves (RuleHolders, Rule.Holders), so a refused update of a
//     working rule does not drop it. A dedicated row replaces the group for all
//     of the workload's flows, NAT64 and shared-address ones included, so a
//     shard that cannot translate one of those classes must not take the
//     workload.
//   - Reachability. The local shard is reached through the workload's VRF, not
//     over the underlay. It is usable when the VRF has an egress_local_shard
//     row naming it, the test ordinary placement applies to send a VPC to its
//     own shard (Placer.LocalReady).
//   - Gap. When the node has a local shard but it cannot serve the workload (it
//     is not a candidate, holds no entry of the rule, or the VRF has no ready
//     path into it), the workload is StateGap: the node logs the state change
//     at warning level and counts it, and the shard programming task surfaces it
//     in the rule's status. The node's flows go through ordinary placement, so
//     replies to the dedicated addresses may not return. A node with no local
//     shard is not a gap but StateNotApplicable.
//   - Drain. spec.drain on the local shard does not affect a rule. The shard
//     keeps the rule's entries, the workload stays on it, and it keeps
//     advertising the rule's prefixes. Draining still removes the shard from
//     the hashed pool other nodes use for ordinary tenants; that is separate
//     from dedicated egress. A shard past its drain hold is placed the same as
//     one that is not draining.
//   - A flow with no one shard. A flow that selects a dedicated address is
//     dropped on a shard that is not advertising that address, and never sent
//     from the shared address. The advertisement and the datapath that consume
//     this package have to keep that rule: it is what stops a flow from leaving
//     with a source its replies cannot return to.
//   - Restart. The placement keeps nothing the next pass needs to reproduce
//     it: the candidates and the rule holders are read again.
//   - Datapath key. The row is keyed by the workload's VRF routing table and
//     its current private block, never by the block alone, so two VPCs that
//     choose the same range keep separate rows.
package exitplacement
