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
// reach. The agreement is not complete. Reachability is each node's own view,
// and the advertisement does not share it; see "Known disagreement".
//
//   - Candidates. The shards that are ordered are those in galactic-cni's
//     namespace that have a status.shardSID, are Programmed and Ready, are not
//     being deleted, and serve every translation class the node routes: they
//     translate NAT66, and each NAT64 prefix the node is configured with
//     (PublishedSID is the first tests). RulesSynced is not read: it is False
//     for the first pass after every restart and after a failed list, and
//     gating on it would move every dedicated workload off the shard on each
//     rollout or blip. For a given workload a candidate also holds the
//     workload's rule: its entry in the rule's status.shards is Applied or
//     counts entries the shard still serves (RuleHolders, Rule.Holders), so a
//     refused update of a working rule does not drop it. A shard that has not
//     loaded the rule, or refused it with nothing held, holds none of its
//     entries, so its flows would leave from the shared address. A dedicated row
//     replaces the group for all of the workload's flows, NAT64 and
//     shared-address ones included, so a shard that cannot translate one of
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
//     active shard is the first candidate in that order that the node can use
//     and that is not draining past its limit (see "Drain deadline"), and the
//     standby is the next one that is not draining. Two different candidate
//     sets give different orders.
//   - Advertise the first and the next. This is what Advisor does for the
//     galactic-nat shards, through BGPAdvertisements (see exitrule.Advertiser).
//     The advertisement must come from both
//     the first candidate in the order and the next one, or the next several:
//     the first at the preferred route preference, the others each at a
//     strictly lower one (PreferenceLadder), as many as the ladder has rungs.
//     BGP local preference holds only inside one iBGP domain; see
//     docs/nat/active-active.md for where it does not.
//     The underlay then delivers replies to the best advertiser that is alive.
//     A shard that dies stops advertising, so replies move to the next with no
//     dependence on any node's status, and in the usual case that is the shard
//     the node chose too. It is not guaranteed to be: see "Known
//     disagreement".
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
//     planned drain, and it applies to every ruled workload alike, whether it
//     was on the shard when the drain started, its rule was added during the
//     drain, or the node restarted during it. The shard publishes when its
//     drain started, status.drainStartTime, and the node treats a draining
//     shard as not draining until that time plus the drain limit, while it can
//     still use it, then moves every workload to the next shard together. The
//     limit is the one the shard publishes in status.drainHold (Shard.DrainHold,
//     PublishedHold), so the nodes and the advertisement hold a shard for the
//     same time from one value; a reader's own limit applies only to a shard
//     that publishes none. The advertisement reads the same field: keep
//     advertising the draining shard's prefixes at the preferred route
//     preference until drainStartTime plus that limit, and only then prefer the
//     next shard.
//     Nothing the node remembers enters it, so a restart changes nothing. The
//     deadline is evaluated on two clocks, the node's and the advertiser's, and
//     they can differ by seconds. A shard whose status carries no drainStartTime
//     falls back, on a node, to the time that node first saw the drain, which
//     the advertisement cannot share.
//   - Known disagreement. A node can use a shard when its SID resolves to an
//     uplink neighbor, and a node that cannot resolve the first shard's SID
//     moves on to the next, while that shard, still alive, may still advertise
//     at the preferred preference, so replies come back to a shard the node
//     did not use. The node holds a shard's last next hop for the neighbor
//     grace that ordinary shard groups use, ShardNeighborGrace, so one failed
//     solicit does not cause it. No signal narrows it: the advertiser cannot
//     see a node's reachability and nodes publish no placement, so it is a
//     known limit, kept visible in the node's gap log and metric. The
//     advertiser also cannot see the translation classes a node routes, beyond
//     NAT66; see docs/nat/active-active.md. The ordered-mode local-first route is the
//     other known case, where the node sends a ruled workload to the local
//     shard whatever its active shard is.
//   - Failback hold. A shard that became a candidate less than its hold ago is
//     ordered after every settled candidate, within its NAT64 group, so a
//     workload that moved off it stays put until the hold ends and then
//     returns. The time is published, the latest of the Programmed and Ready
//     condition transition times and status.activeSince, which the shard sets
//     when it comes up with nothing adopted from a previous process and when it
//     gets the API server back after 30 seconds or more of being unreachable
//     (PublishedSince, Shard.CandidateSince), and the hold is the shard's
//     status.drainHold or the reader's drain limit, so a node and the
//     advertisement order the same shards the same way. A shard that flaps
//     inside the hold moves a workload once, since each recovery starts the
//     hold again. The shard stays a candidate, so it takes the workload when
//     the settled ones are lost, and a shard that is not a candidate is never
//     held. Shards that are recovering queue by recovery time, earliest first,
//     then by rank, so two shards that flap a minute apart move a workload
//     twice and not four times. When every candidate of a group recovers within
//     sharedRecoveryWindow of the others, as after one API server outage they
//     all rode out, none is better settled than another: the order stays the
//     rank order and the group settles together. The hold is not covered for a
//     shard that regains a rule's entries or has the gate switched back on,
//     which publish no such time; nor for a node's own reachability flap. The
//     hold is the drain hold, so raising it for long planned drains also keeps
//     recovered shards idle for that long. The caller arms one timer for the
//     end of the hold, which Plan and Advise return.
//   - Restart. The placement keeps nothing the next pass needs to reproduce
//     it: the candidates, the drain start and the shards' reachability are all
//     read again. After a galactic-cni restart a workload is placed where the
//     others are, including on a draining shard still inside its limit.
//   - Datapath key. The row is keyed by the workload's VRF routing table and
//     its current private block, never by the block alone, so two VPCs that
//     choose the same range keep separate rows.
package exitplacement
