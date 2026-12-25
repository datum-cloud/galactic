# Active/active egress

By default a compute node sends each tenant VRF to one shard: the first entry
of `GALACTIC_CNI_EGRESS_SHARD_SIDS` that resolves, with every later entry
standing by. Hashed mode spreads tenants across every healthy shard in the
cluster instead, so each shard carries a share of the metro's egress and
losing one costs only the sessions it held. Staging and production rollout,
and rollback, follow
[active-active-rollout.md](active-active-rollout.md).

| Option                | Environment Variable                  | Set on                                          | Default   |
| --------------------- | ------------------------------------- | ----------------------------------------------- | --------- |
| Egress mode           | `GALACTIC_CNI_EGRESS_MODE`            | `galactic-cni`'s `credential-refresh` container | `ordered` |
| Hash                  | `GALACTIC_CNI_EGRESS_HASH`            | `galactic-cni`'s `credential-refresh` container | `source`  |
| Pin idle timeout      | `GALACTIC_CNI_EGRESS_PIN_IDLE`        | `galactic-cni`'s `credential-refresh` container | `2h4m`    |
| Prefer local shard    | `GALACTIC_CNI_EGRESS_PREFER_LOCAL`    | `galactic-cni`'s `credential-refresh` container | `false`   |
| Pool minimum (alerts) | `GALACTIC_CNI_EGRESS_POOL_MIN_ACTIVE` | `galactic-cni`'s `credential-refresh` container | `1`       |

Unlike the shard list, these are read by `galactic-cni run`, the long-running
container, not by the init container. A value that does not parse stops the
container at startup rather than falling back to ordered mode, and so does
hashed mode with more than three NAT64 prefixes in
`GALACTIC_CNI_NAT64_PREFIX`.

### Prerequisites

- **The `EgressShard` CRD with `spec.drain`.** `galactic-cni` is built
  against the `network` API version that adds it, but a Go dependency does
  not change a cluster's schema: install the CRD from that `network` release
  in every cluster first. Without it the API server prunes `spec.drain` and
  a drain silently does nothing. Check by writing the field and reading it
  back:
  `kubectl patch egressshard <name> -n galactic-system --type=merge -p '{"spec":{"drain":false}}'`
  then `kubectl get egressshard <name> -n galactic-system -o jsonpath='{.spec.drain}'`
  must print `false`. The same CRD adds `status.drainStartTime`, which
  dedicated placement holds a drain against; without it a node counts the
  drain from when it first saw it.
- **`galactic-cni` may watch `EgressShard`s.** `config/galactic-cni/rbac.yaml`
  grants `get`, `list` and `watch` on `egressshards`;
  `kubectl auth can-i watch egressshards.galactic.datumapis.com -n galactic-system --as=system:serviceaccount:galactic-system:galactic-cni`
  must answer `yes`.
- **Every shard has its own identity and return route.** Each shard needs a
  distinct `shardSID` locator, a distinct `shardAddressIPv6` and, for NAT64,
  a distinct `shardAddressIPv4`, each originated from that shard's own node.
  In ordered mode only the first shard carried traffic, so a second shard's
  addresses may never have been tested: check that a reply to each of them
  reaches that shard before tenants are spread onto it.

### How a shard is chosen

- **One group per translation class.** A compute node needs `::/0` for
  NAT66 and one route per entry of `GALACTIC_CNI_NAT64_PREFIX` for NAT64.
  Each route names the group for its class, and a group holds only the shards
  that can translate that class: NAT66 needs a `shardAddressIPv6`; NAT64
  toward a prefix needs a `shardAddressIPv4` and that prefix as the shard's
  `nat64Prefix`, or, for the Well-Known Prefix `64:ff9b::/96`,
  `translatesWellKnownPrefix`. A NAT66-only shard therefore never receives
  NAT64 traffic, and a shard translating another NAT64 prefix never receives
  this one's. A shard that is ready but cannot serve a class is counted as
  `ineligible` for it and logged. When no shard can serve NAT66, `::/0`
  gets no route, as an empty shard list gives none. When no shard can serve
  a configured NAT64 prefix, its route still names its own empty group, so
  its packets are dropped and counted as `group_empty` instead of matching
  `::/0` and reaching a NAT66 shard. Either way
  `GalacticEgressClassUnserved` fires. A cluster whose shards all serve one
  family is a legitimate single-family deployment.
- **The pool is the cluster.** One metro is one cluster, so a class's pool is
  every eligible `EgressShard` in `galactic-cni`'s namespace. A shard is a
  candidate once its status carries a `shardSID` and both `Programmed` and
  `Ready` are `True`, and it is not being deleted.
  `GALACTIC_CNI_EGRESS_SHARD_SIDS` is not used for placement in hashed mode.
- **A NAT64 standby serves NAT64 only when no primary can.** A site whose
  shards share one IPv4 unicast prefix announces it from every edge, with
  the standby's announcement prepended, so replies to the standby's
  `shardAddressIPv4` arrive at the primary's node, which holds no session
  for them and drops them. Mark that shard `spec.nat64Standby: true`. In
  every NAT64 class, a standby is held out of the group while any shard
  without the flag resolves, draining or not, and its pins stop being
  honoured, so tenants pinned to it during a failover move back to the
  primary on their next packet. Once no such shard resolves, the standby
  takes the class. A standby's NAT66 placement is unchanged, since each
  shard's IPv6 address is advertised from its own node. A held standby is
  counted as `standby`, and `GalacticEgressPoolBelowMinimum` counts it
  toward the pool minimum, since it takes over without anyone acting. A
  primary running on this node is local and never resolves, so on the
  primary's own node the standby still takes NAT64 tenants, except in a
  VPC that takes the local shard (below), where the local primary holds the
  standby too.

  Moving between a primary and a standby is not a failover of sessions.
  When a held standby takes the class, or is held again once a primary
  resolves, every NAT64 flow pinned to the shard it leaves is re-placed
  onto a shard that holds no state for it, so those connections reset.
  Nothing damps this: each sweep decides afresh, so a primary SID route
  that flaps resets the class's NAT64 flows each time, and compute nodes
  see a primary's loss at slightly different moments.

  A draining primary still holds the standby out, because it still
  attracts the standby's IPv4 replies. Draining the last primary therefore
  leaves the class with no active shard until the drain ends, and new
  NAT64 flows are dropped as `group_empty`; `GalacticEgressPoolEmpty`
  fires. Do not drain the last primary expecting the standby to take over.

  On the primary's own node, the standby that takes NAT64 tenants still
  has its IPv4 replies attracted to that node, so NAT64 from tenants on a
  primary's node does not work in this topology. Marking every shard
  `nat64Standby` holds none of them out, which leaves the same reply
  problem the flag exists to avoid; the API accepts it.

- **A shard counts only while it is reachable.** A dead node's `EgressShard`
  status goes stale, but its BGP session drops and the route to its SID is
  withdrawn. A candidate takes tenants only while its SID resolves to a
  neighbor on an SRv6 uplink through a route more specific than the
  default: once the SID's route is withdrawn, a lookup that falls through
  to a default route, even one over an uplink, counts as unreachable.
  Only shard SIDs are held to this rule. A remote node's SID in an EVPN
  route may resolve through a default route over an uplink (see
  [the CNI architecture](../cni/architecture.md#key-design-decisions)).
  `galactic-cni` rebuilds the groups on every
  route or neighbor change that can affect a candidate, and every 30 seconds
  as a backstop, so failover takes as long as BGP takes to withdraw the
  route, plus a fraction of a second.
- **A lost neighbor entry is not a lost shard.** Tenant traffic to a shard is
  forwarded in eBPF, so the kernel never sees its next hop in use. The entry
  goes stale, and the kernel's neighbor GC may delete it whenever the table
  holds more than `net.ipv6.neigh.default.gc_thresh1` entries. When a member
  that was serving has a route over the same uplink but no neighbor entry,
  `galactic-cni` keeps it in the group on the MAC it last published, sweeps
  again 1 second after each attempt to solicit the next hop, and logs
  `Egress shard's next hop did not resolve; it keeps serving on its last known next hop`.
  A member whose next hop stops answering while its route stays advertised
  leaves the group within about 16 seconds of losing its entry: the first
  sweep's 2 second solicit, a 10 second grace, and one more sweep (1 second
  retry, 250 ms debounce, 2 second solicit). Each further unresolved member
  adds 2 seconds to every sweep.
- **The datapath picks per packet.** `usid_egress` hashes the packet and looks
  the hash up in the group's 1021-slot Maglev table. When a shard joins or
  leaves, about `1/N` of tenant addresses move.
- **Placement is per node.** The hash includes the VRF's Linux routing table
  ID, which each compute node allocates for itself. Every node builds the same
  Maglev table, but the same tenant address on two nodes may land on two
  shards. Nothing depends on it doing otherwise: a tenant's NAT sessions,
  its pins and the source SID a shard replies to are all specific to the node
  it runs on, so a workload that moves to another node starts new sessions
  wherever it lands.
- **`source` hashes the tenant's address.** Every connection from one tenant
  address uses one shard per class and so one public address per family,
  which RFC 4787 REQ-2 asks for and which sites that tie a login to the
  client address rely on. One heavy tenant address can never use more than
  one shard. `flow` hashes the 5-tuple and spreads that address over every
  shard, but gives up the single public address. Placement balances
  addresses (or flows), not bytes: shards serving a few heavy tenants carry
  more traffic than their count suggests.
- **Fragments.** In `flow` mode every fragment of a datagram, the first
  included, hashes on its addresses and protocol only, so the fragments of
  one datagram reach one shard. That keeps the shard choice consistent; it
  says nothing about whether the shard translates fragments, which the NAT
  datapath does not fully support (see Known constraints).
- **Pins hold sessions in place.** The first packet from a tenant address
  (in `flow` mode, from a flow) records the shard it went to. Later packets
  follow that pin while the shard is reachable, even after a new shard joins
  or the pinned shard starts draining. A pin expires after
  `GALACTIC_CNI_EGRESS_PIN_IDLE` without a packet, which matches the shard's
  longest idle timeout, so a pin never outlives the session it protects. Pins
  live in a 65536-entry LRU on each compute node and are not shared between
  nodes. One evicted under pressure falls back to the Maglev table, which
  gives the same shard unless the membership changed since it was made. A
  zero duration (`0`, `0s` or `0m`) turns pins off.
- **Sessions are not replicated.** A session lives on one shard. When a shard
  fails, its sessions break and their tenants are placed elsewhere; only
  sessions on surviving shards continue.

### Draining and removing a shard

Removing a shard without breaking its sessions takes three steps:

1. Set `spec.drain: true`:

   ```sh
   kubectl patch egressshard <name> -n galactic-system --type=merge -p '{"spec":{"drain":true}}'
   ```

   A draining shard takes no new tenant address, and every pinned one keeps
   reaching it until it goes idle. The shard itself changes nothing: it keeps
   translating, advertising its SID and receiving replies.
2. Wait for its sessions to end: `galactic_nat_sessions` on its node falls to
   zero, or to a level you accept losing. A tenant address that keeps
   sending refreshes its pin forever and keeps the shard busy; drain cannot
   move it without breaking its sessions, so decide how long to wait.
3. Delete the `EgressShard` (and remove the node's `nat=enabled` label).

Deleting an `EgressShard` is not a drain. Deletion withdraws the shard's
advertisement and clears its datapath at once, every session on it breaks,
and `galactic-cni` drops it from every group as soon as it sees the deletion.
With pins turned off (`GALACTIC_CNI_EGRESS_PIN_IDLE=0`) there is nothing to
hold a tenant on a draining shard, so draining moves every one of its tenant
addresses at once and breaks their sessions just as a failure would.

### When nothing is reachable

There is no spill-over to another metro. When no shard of a class is
reachable, a new attachment fails its ADD, as it does in ordered mode, and an
existing VRF's packets of that class are dropped and counted as `group_empty`
rather than sent untranslated into the node's main table. A cluster with no
`EgressShard` at all gives VRFs no egress route, which is not an error. A
[single-node site](#a-single-node-site) is the exception.

### A single-node site

A single-node site runs its tenants and the cluster's only EgressShard on one
node. It is the one case where CNI ADD names a group with no active member.
Each class's group then has the local shard as its only candidate, and the
base view never makes it active, so ADD would otherwise fail every attachment,
including the first one in a VPC, which Galactic Worker needs before it writes
the VPC's `egress_local_shard` row. galactic-cni records in each group whether
the cluster lists exactly one EgressShard and that shard targets the node,
counting every EgressShard whatever its readiness. ADD writes the group routes
when that holds, the shard is the group's one candidate, and it takes new
tenants in the local view, so it is not draining. A cluster with any other
EgressShard, ready or not, fails ADD as before, so a multi-node site whose
other shards are restarting or being upgraded is unchanged, and so does a
draining sole shard. Until the VPC's row exists its egress is dropped, counted
as `group_empty`; once the row exists every tenant of the VPC on the node
takes the local shard. This is the same as ordered mode, which writes its
routes onto the node's own shard ahead of the row. The row needs
galactic-worker and galactic-nat's Worker integration
(`GALACTIC_NAT_WORKER_SOCKET`), and the VPC's local pair must be ready. ADD
logs a warning naming that dependency, and a VPC whose row never appears shows
as `GalacticEgressShardGroupDropping` with `result="group_empty"`. The pool
metrics read the base view, so the shard reads `local` and no member reads
`active`; `galactic_cni_egress_pool_local_only` reads 1 while the shard serves
the site, and `GalacticEgressPoolEmpty` and `GalacticEgressPoolBelowMinimum`
skip such a group ([Observability](#observability)).

### How the groups are published

A group is one immutable snapshot: its Maglev table and every member's SID,
next hop, drain state and slot generation in a single value. `galactic-cni`
writes a new one-entry inner map for every change and swaps it into
`egress_shard_groups`, an `ARRAY_OF_MAPS`, in one update. A packet therefore
sees the old snapshot or the new one, never a mix of the two; an earlier
design that updated ordinary array values in place let a packet read one
shard's SID with another's MAC addresses while a slot was rewritten.

Every member slot carries a generation that identifies the shard's tenure of
it; a pin is honoured only while its slot still carries the generation it
recorded. Generations come from a counter published in the snapshot
(`next_slot_generation`) and a high-water mark in the running process that
also covers snapshots it built but failed to publish. Neither goes down:
disabling a group keeps the counter, and a restarted `galactic-cni` resumes
from the published value. A generation only an unpublished snapshot held was
never visible to a packet, so no pin can hold it. The counter is 32 bits and
skips 0; wrapping takes four billion slot assignments, far longer than any
pin lives.

### Changing the NAT64 prefix list

A group keeps the class it was first published for, so a class keeps its
group across edits to `GALACTIC_CNI_NAT64_PREFIX` and across restarts. The
pinned group map is the record of which group serves which class; nothing
depends on the order of the list.

- **Reordering** the list changes nothing.
- **Adding** a prefix gives it a group that has never been used, or a retired
  one that no route names any more.
- **Removing** a prefix retires its group. Within one sweep of `galactic-cni`
  restarting, the group is marked closing, so no CNI ADD names it again, and
  every VRF's route toward the removed prefix is deleted. That leaves the
  VRF exactly as an attachment made under the new list: traffic to the old
  prefix follows `::/0`. The next sweep that finds no route naming the group
  disables it, and only then can another prefix take it.
- **Replacing** a prefix when all three NAT64 groups are in use takes two
  sweeps: the new prefix gets a group once the old one is disabled, and has
  no group, so no route, until then.

A route the ingress sidecar owns is never deleted by `galactic-cni`, so a
group it still names stays retired but enabled, serving its old class, and a
new prefix waits for it. A route that names a group published for a
different class, which only an earlier release could leave behind, is moved
to its own class's group, even an empty one, which drops rather than
translate the wrong class.

### Turning it on and off

Follow [active-active-rollout.md](active-active-rollout.md). In short: install
the prerequisites, set `GALACTIC_CNI_EGRESS_MODE=hashed` and roll
`galactic-cni`. Within one sweep of starting, each node builds the groups and
moves every VRF route that pointed at a shard onto its class's group. The
move breaks sessions whose new shard differs from the one they were on,
roughly `(N-1)/N` of them, once.

To go back, set `GALACTIC_CNI_EGRESS_MODE=ordered` and roll `galactic-cni`
again, with `GALACTIC_CNI_EGRESS_SHARD_SIDS` still set on the init container.
Each node first marks its groups closing, so no CNI ADD writes a new route
naming one while they keep forwarding; then moves every route back to the
first reachable shard of the static list; and disables the groups only after
a sweep that read and rewrote every route without an error and found none
left. A sweep that fails leaves the groups forwarding and is retried. A CNI
ADD that read the groups open checks again after writing its routes and
rewrites them in ordered mode if the groups closed meanwhile.
`galactic_cni_egress_group_routes` reaching `0` on every node is the signal
that no route names a group any more. **Do not roll back to a release that
predates hashed mode until it does.** An older `usid_egress` reads a group
route as a redirect to a nonexistent interface and drops the traffic.

### Observability

| Metric                                                     | Meaning                                                                                                                                                                                               |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_cni_egress_mode{mode}`                           | 1 for the configured mode. Always present, so a node configured for hashed mode that never published a group still says so.                                                                           |
| `galactic_cni_egress_shard_watch_synced`                   | 1 once the `EgressShard` watch has listed the cluster.                                                                                                                                                |
| `galactic_cni_egress_group_routes{class}`                  | Routes naming each class's group after the last successful sweep. Must be 0 before rolling back to an older release.                                                                                  |
| `galactic_cni_egress_sweep_errors_total{stage}`            | Sweep failures: `apply`, `refresh`, `watch`, `close`, `disable`.                                                                                                                                      |
| `galactic_cni_egress_pool_members{class,state}`            | Each class's shards: `active`, `draining`, `unreachable`, `local` (runs on this node), `standby` (a NAT64 standby held out while a primary serves the class), and `ineligible` (cannot translate it). |
| `galactic_cni_egress_pool_enabled{class}`                  | 1 while the class's group takes new routes; 0 while it is being retired.                                                                                                                              |
| `galactic_cni_egress_pool_local_only{class}`               | 1 while the class's group is a [single-node site](#a-single-node-site)'s: the cluster's only EgressShard runs on this node and takes its tenants through the local view. The pool alerts skip it.     |
| `galactic_cni_egress_pool_min_active`                      | `GALACTIC_CNI_EGRESS_POOL_MIN_ACTIVE`.                                                                                                                                                                |
| `galactic_cni_egress_shard_packets_total{shard_sid,class}` | Tenant packets this node sent to each shard for each class, since the shard took its slot. `..._bytes_total` is the same in bytes.                                                                    |
| `galactic_cni_egress_shard_selections_total{result}`       | How each packet was placed: `maglev`, `pin_hit`, `pin_stale` (re-placed), or dropped as `group_empty`, `shard_dead`, `parse_failed`.                                                                  |

A node that never published a group exports no `pool_*` series. That is not
a healthy empty pool: read it together with `galactic_cni_egress_mode` and
`galactic_cni_egress_shard_watch_synced`.

A shard whose `spec.targetRef` names the node itself is `local` on that node.
The node originates the shard's locator, so the SID never resolves over an
uplink there, and the shard takes no tenant from that node over the underlay;
it takes them only through a VPC's local pair, below.
Hashed mode does not resolve a local shard's SID at all. Ordered mode, which
tries each SID in the list, fails to resolve it and moves on.

With galactic-worker, a VPC whose service-internal veth pair to the local
shard is ready takes the shard without crossing the underlay
([Local NAT shards](../worker/contract.md#local-nat-shards)). Its tenants
choose from a second view of each group in which the local shard is alive,
and ordered mode places its routes on the local shard when that shard comes
first among the usable shards of the list; give each such node its own
order with
[`GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE`](configuration.md#per-node-shard-order).
Every other VPC, and every node
without galactic-worker, behaves as described above.

An edge node that runs the cluster's only shard and no tenant has no active
member either, but nothing to send, so
`GalacticEgressPoolEmpty` and `GalacticEgressPoolBelowMinimum` fire only on a
node with routes on the group (`galactic_cni_egress_group_routes` above 0):
an empty pool on a node with nothing to egress is no outage. `config/monitoring/` alerts on these
(`GalacticEgressPoolEmpty`, `GalacticEgressPoolBelowMinimum`,
`GalacticEgressClassUnserved`, `GalacticEgressShardGroupDropping`,
`GalacticEgressShardWatchNotSynced`, `GalacticEgressSweepFailing`,
`GalacticCNIMetricsDown`). That file is the tested source of the rules; a
deployment that evaluates its own copy elsewhere has to install them there
before they take effect.
To compare shards' load from their own side, compare `galactic_nat_sessions`
across the cluster's shard nodes.

### Preferring the local shard

In the second view a VPC with a ready local shard chooses from, the local
shard is one Maglev member among N, so it takes about 1/N of the VPC's tenant
addresses and the rest cross the underlay to remote shards.
`GALACTIC_CNI_EGRESS_PREFER_LOCAL=true` gives the local shard every Maglev
slot of that view while it is alive and not draining, so every new tenant
address of the VPC stays on the node. When the local shard cannot take new
tenants, the VPC's tenants hash across the remote shards, the same table the
base view uses:

| Local shard                                            | New tenant addresses                                                        |
| ------------------------------------------------------ | --------------------------------------------------------------------------- |
| Alive, not draining                                    | The local shard.                                                            |
| Draining                                               | The remote shards. Tenants pinned to the local shard stay on it.            |
| Not ready (the Worker removed the VPC's row)           | The remote shards, through the base view. Pins to the local shard go stale. |
| A NAT64 standby held behind an alive primary           | The remote shards.                                                          |
| Cannot translate the class (not a member of the group) | The remote shards: the group has no local view.                             |

A live pin still wins. A tenant pinned to a remote shard, because the local
one was draining or not ready, or because it was placed before the setting
was turned on, stays on that shard until its pin idles out after
`GALACTIC_CNI_EGRESS_PIN_IDLE` without a packet. Its next packet then goes to
the local shard.

The setting changes only the local view. The base view, and so every VPC
without an `egress_local_shard` row and every node without a local shard,
hashes exactly as before, and with the setting off nothing changes. Unlike
ordered mode's per-node order, it keeps the rest of the cluster active/active.
The local shard then carries all of its node's new tenant addresses for those
VPCs, so its NAT capacity has to fit them.

galactic-cni records the setting in the local view's flags
(`USID_EGRESS_GROUP_PREFER_LOCAL`), which the datapath ignores, so a group
closing for the move back to ordered mode keeps the same local view.

### Dedicated egress placement

A workload that holds an `EgressExitRule` is not placed by the hash above, in
either egress mode. Its exit sources spread across every shard under a source
hash, and replies to a dedicated prefix can reach only the shard that
advertises it, so every flow of the workload goes to one shard.

- **The workload, not its block, is the identity.** `galactic-cni run` reads
  the rules and the node's `VPCAttachment`s with informers and names a
  workload by its namespace and attachment name. The datapath row
  (`egress_dedicated_place`) is keyed by the VRF table and the attachment's
  current block, so a replaced workload keeps its shard and only the key
  changes. Two VPCs with the same range never share a row.
- **One active shard and one standby.** The shards are ranked per workload by
  rendezvous hashing over the shard name and the workload's namespace and
  attachment name. The ranking depends only on those names, so anything that
  ranks the same set of shards gets the same order. The node ranks every
  `EgressShard` in its namespace that has a `status.shardSID`, is `Programmed`
  and `Ready`, is not being deleted, and serves every translation class the
  node routes: NAT66, and each configured NAT64 prefix. `RulesSynced` is not
  read: it is `False` for the first pass after every restart and after a failed
  list, and gating on it would move every dedicated workload off the shard on
  each rollout or apiserver blip, and back. For a given workload it also
  requires the shard to hold the rule: its entry in the rule's `status.shards`
  reports `applied: true`, or counts `ipv4Entries` or `ipv6Entries` it still
  serves. The counts matter because a shard whose update of a working rule is
  refused (the budget, an address in use, the entry limit) keeps serving the
  entries it holds and reports the rule not applied, and one refused `/32` must
  not empty the preferred set. A shard drops the counts with the entries, and a
  restarted shard adopts the entries it held and reports their counts, so
  neither a restart nor a failed read clears them until the shard truly drops
  the rule. A shard that has not loaded the rule, or refused it with nothing
  held, holds none of its entries, so a workload placed on it would leave from
  the shared address, and a shard the rule's selector does not match never has
  an entry.
  Both tests read published status only, so a node and the advertisement see the
  same set. The rule's observed generation is not compared: a shard keeps
  serving the entries it holds while it applies a newer generation, and moving
  the workload at every edit would reset its sessions. A dedicated row
  replaces the group for all of the workload's flows, NAT64 and shared-address
  ones included, so a shard that cannot translate one class would break it for
  the workload. A shard failing any of these is dropped before ranking and does
  not shift the order. On a node that routes NAT64, a NAT64 standby is ordered
  after every shard that is not a standby and is used only when none of those
  is usable, as ordinary placement does, so a site with one primary and one
  standby has a takeover when the primary is lost or has drained. The active
  shard is the first in that order that the node can use and that is not
  draining past its limit, and the standby is the next. Different workloads rank differently, so
  they spread. The candidate set comes from the status the shards publish.
- **Failover is status or reachability.** When the active shard stops being
  Ready, is deleted, stops serving a class, or cannot be reached by the node,
  the workload moves to the next shard in the order. A draining shard keeps
  its workloads until its drain start plus the hold. A
  shard whose node died keeps its `Ready` status, since only that node writes
  it, so the node's own reachability is what moves the workload. The node
  keeps a shard on its last next hop for ten seconds when only its neighbor
  entry fails to resolve, the grace ordinary shard groups use, so one failed
  solicit does not move a workload.
- **A drain is held until its published deadline, for every workload.** The
  shard publishes when its drain began in `status.drainStartTime`. A draining
  shard keeps every ruled workload, and takes any placed during the drain,
  until that time plus the hold, if the node can still use it, then all move
  together. The hold is the shard's own, published in `status.drainHold` from
  its `GALACTIC_NAT_EXIT_HOLD_DRAIN`; a node uses its
  `GALACTIC_CNI_EGRESS_DEDICATED_DRAIN` only for a shard that publishes none. This holds for a rule added mid-drain
  and across a `galactic-cni` restart, since nothing the node remembers enters
  it. A shard whose status has no start time falls back, on a node, to when
  that node first saw the drain, and a restart then restarts the clock.
- **The shards advertise the rule's exit prefixes: the first and the next ones.**
  Each `galactic-nat` shard advertises the exit prefixes of the rules it holds
  when it is among the first four shards of the workload's order that are not
  draining past their hold, and nothing otherwise. It ranks the same candidate
  set as the nodes (see above), with the same `Rank` and NAT64 standby order, so
  the shard a node sends the workload to is the one advertising it. The
  preferences are a fixed ladder of BGP local preference, strictly descending:
  the first shard advertises at 200, the next shard that is not draining at 100,
  then 50 and 25. Each advertisement also carries a MED that rises with the
  rung, 0, 100, 200 and 300 (`spec.med`), so the order survives an eBGP session
  (see the eBGP bullet below). Four rungs bound the routes one workload adds to
  the fabric and leave a route to a live shard after a second loss. The underlay delivers
  replies to the best advertiser that is alive, and a dead shard's
  advertisement is withdrawn, so replies move to the next with no dependence on
  any node's status. The shard advertises through `BGPAdvertisement` objects on
  its node's `BGPRouter`, the path its own address uses: EVPN plain
  reachability, one object per rung (more when one holds over 256 prefixes),
  labelled with the shard's name (`galactic.datumapis.com/egress-exit-shard`)
  and named `<shard>-exit-r<rung>-<n>`. IPv4 and IPv6 prefixes, a /24, a /32 or
  a /128, go the same way. Announcing the tenant's prefixes to the internet
  stays with the operator.
- **The advertisements follow their shard and lapse with a hung loop.** Each
  object is owned by its `EgressShard`, so deleting the shard deletes its routes
  with it, and the shard's cleanup also deletes them by the label, so they go
  at once whichever node handles the delete. A node with no shard of its own to
  name, because its shard was deleted or a second one targets it, clears the
  exit advertisements of its `BGPRouter` by that label. Each object carries a
  lease, `spec.expiresAt`, of three minutes that the control loop renews every
  minute while it runs, so a `galactic-nat` that hangs lets the preferred route
  age out in the router and replies move to the next shard. A change is
  written before anything is deleted, so a prefix moving between objects is
  never withdrawn in between.
- **A rule's prefixes may not cover an address the platform owns.** The shard
  refuses a rule, reporting `PrefixCoversPlatformAddress` on its entry and as
  a warning event, when a prefix overlaps the SID locator or the masquerade
  addresses of any `EgressShard` in the cluster, not only its own, or a
  `BGPAdvertisement` the router's address fence guards (the gateway and service
  addresses anchored to a `NetworkServiceAddress`). It is checked on every
  pass, so a shard created later cannot be overlapped by a rule that already
  holds its entries: the entries stay, as for any refused update, and the rule
  reports the refusal. A fenced prefix is also left out of everything the shard
  advertises, whether the table holds it live, draining or adopted after a
  restart. The VIPs a `NetworkGateway` advertises for a `NetworkService`, which
  carry the network rule label, are in the fenced set with the service
  addresses. The node's own addresses and the shard's own are also refused by
  the datapath table (`PrefixCoversNodeAddress`).
- **An outage does not withdraw routes the datapath still serves.** A pass that
  fails on a read before it reaches the advertisement, such as an apiserver
  outage or the cluster-wide advertisement list, renews the leases of what the
  last good pass advertised, and arms the next renewal. It computes nothing
  new, so a rule deleted meanwhile is withdrawn by the next good pass. If the
  process itself hangs or the apiserver stays down past the three minute lease,
  the routes lapse, as designed.
- **What a shard advertises for a rule follows its table.** The prefixes the
  shard holds for the rule are advertised, less the suspended ones. A suspended
  prefix is withdrawn in the pass that suspends it. A prefix removed from the
  rule stays advertised until its drain deadline, `GALACTIC_NAT_EXIT_DRAIN_LIMIT`
  after the removal, as the table keeps it claiming replies, and is then
  withdrawn; a removed prefix that was already suspended stays withdrawn. A rule
  that no longer applies, is deleted, or does not select the shard is withdrawn
  at once, and so is everything when the shard has no programmed identity. A
  rule adopted from the maps after a restart is advertised from the first pass,
  in rebind grace or with its write refused, since the table still serves its
  entries and withdrawing would blackhole their replies; the spec's
  suspensions stand in for the ones the table does not report until the shard
  has written the rule. A prefix the previous process was already draining
  resumes from the table's own deadline, read from the maps, so the
  advertisement never outlives the table's claim over an address another rule
  may have taken. On a takeover the standby advertises at the preferred
  preference and the former shard, no longer a candidate, withdraws.
- **The gate is a rollback, and it cuts.** `spec.disableDedicatedEgress` on an
  `EgressShard` turns dedicated egress off on that shard without a restart; see
  [Turning dedicated egress off on a shard](configuration.md#turning-dedicated-egress-off-on-a-shard).
  The shard deletes its exit advertisements by label in the pass that reads the
  gate, clears its entries and releases its entry in each rule's status. It is
  no candidate for the nodes, which read the field too, so they release their
  pins and place the workload on the next ranked shard, whose advertisement
  moves up to the preferred preference, or send it from the shared address when
  none is left. Unlike a planned drain it does not hold anything: open dedicated
  sessions are reset at once, because the workload's source address changes.
  To roll back without breaking sessions, set `spec.drain` first and wait, as in
  [Draining and removing a shard](#draining-and-removing-a-shard).

  Before you set or clear the gate, check that the `DedicatedEgress` condition
  is present on every `EgressShard`. The gate is safe only once every shard runs
  this version: nodes honour the field at once, while an older shard ignores it,
  keeps its entries and its preferred route, and receives the replies of flows
  that have already moved, on a shard with no sessions for them. This matters
  most during a rollback.

  Rollback order: set the gate on the shards that serve the rule, one at a
  time, watching `DedicatedEgress` and `galactic_nat_dedicated_egress_enabled`;
  the last gated shard leaves the workload on the shared address, and a rule
  every selecting shard has gated reports `Applied` False with reason
  `DisabledByGate`. Roll forward the reverse way: clear the gate on one shard,
  check its `DedicatedEgress` is `True` and the rule's entry for it is
  `Applied`, then the next. Clearing the gate is also disruptive. Workloads move
  back to their top-ranked shard as soon as it reports the rule `Applied`,
  which cuts their sessions a second time, so plan a roll-forward as you plan a
  rollback. A gated shard's routes are gone from the fabric once its
  advertisements are deleted, which `galactic-router` turns into a BGP
  withdraw.
- **A drain is held on the same published start and hold.** During a planned
  drain the draining shard keeps its prefixes at the preferred preference until
  `status.drainStartTime` plus `status.drainHold`, then the advertisers move
  on: the draining shard withdraws and the next shard prefers. The shard
  publishes `status.drainHold` from its own `GALACTIC_NAT_EXIT_HOLD_DRAIN`, and
  the compute nodes and the advertisement both read that value, so the two move
  on at the same instant without a second setting that has to match; a node
  uses its `GALACTIC_CNI_EGRESS_DEDICATED_DRAIN` only for a shard that publishes
  none. The deadline is evaluated on two clocks, the
  node's and the shard's, which can differ by seconds, so for that long a
  workload can be sent to the shard the advertisement has already moved off,
  or the reverse.
- **Known limit: reachability is each node's own view.** A node moves past a
  shard whose SID it cannot resolve, while that shard, still alive, may keep
  advertising at the preferred preference, so replies can return to a shard the
  node did not use. Nodes differ, so a shard can be reachable from some and
  not others. The neighbor grace above removes the common cause, one failed
  solicit, not the case. No signal narrows it: a node's view is its own and a
  shard cannot see it, and nodes publish no placement, by design, so the
  disagreement stays visible in the node's gap log and metric rather than being
  hidden.
- **Across an eBGP border the order rides on MED.** BGP local preference is
  honoured only from an iBGP peer, so an eBGP session does not carry it and a
  policy can rewrite it. Each exit advertisement therefore also sets MED, the
  lower value preferred: 0 for the first shard, then 100, 200 and 300, in the
  order of the local preference ladder. A router that compares paths from one
  neighbouring AS reaches MED after local preference and AS path length, so
  where the local preferences are equal it picks the same shard local
  preference would. Inside one iBGP domain the local preferences differ, the
  decision ends there and MED changes nothing. AS path prepending was not
  used: the router filters a locally originated path that holds its own AS on
  every iBGP peer, which would break that domain.
  What is verified: unit tests show that the MED rises with the rung for every
  pair of rungs, that every advertisement carries it, and that the router builds
  the BGP path with the MED attribute. What is not: no live fabric and no
  containerlab border scenario has run it, so a real eBGP neighbour's choice is
  untested. Two limits remain. A router compares MED only among paths from the
  same neighbouring AS, unless it is set to compare across ASes, and the
  attribute is not passed on over a second eBGP hop, so a border that
  re-advertises to a further AS has to carry the order in its own policy. A
  failure shows as dedicated flows dropped on a shard that is not the first
  (see "A flow whose address is not advertised is dropped").
- **Known limit: the translation classes a node routes.** A node drops a shard
  that does not serve every class it routes, NAT66 and each configured NAT64
  prefix. A shard cannot know the nodes' configured classes, so its ranking
  requires only a NAT66 address and uses the shard's `spec.nat64Standby` as a
  node that routes NAT64 does. In a cluster whose nodes and shards are
  configured alike the sets are equal. A shard that lacks a prefix the nodes
  route is ranked by the advertisement and dropped by the nodes, and a node
  that routes no NAT64 does not rank standbys last.
- **A remote shard is usable when its SID resolves, and a local one through its
  VPC's row.** A remote shard is usable when its SID resolves to an uplink
  neighbor. A shard on the node itself is usable when the workload's VPC has an
  `egress_local_shard` row naming it by locator, the test ordinary placement
  uses to send a VPC to its own shard; the row sends the workload's packets
  into that path instead of encapsulating them, so a site whose only shard is
  local is not a gap once the path is ready.
- **Failback is held.** A shard that has just become a candidate again is
  ordered after every candidate that has been one for the hold, so the
  workloads that moved off it stay where they are and return only when the hold
  ends. The shard publishes when it recovered: the later of the transition times
  of its `Programmed` and `Ready` conditions. The hold is its `status.drainHold`,
  or the reader's drain limit when it publishes none. Compute nodes and the
  advertisement apply the same rule to the same status, so replies keep
  arriving at the shard the workloads use, and a shard that flaps inside the
  hold moves a workload once, since each recovery starts the hold again. Shards
  that are recovering queue by recovery time, earliest first, then by rank, so
  two shards that flap a minute apart move a workload twice and not four times.
  A shard is still a candidate during the hold, so when the settled ones are
  lost it takes the workload at once, and a shard that is no longer a candidate
  is never held. The hold does not cover a shard host that crashes, reboots or
  is cut off: its status stays `Ready` while it is down and `galactic-nat`
  attaches before it publishes, so the time never moves and nodes fail back as
  soon as they can reach it again (tracked in #1952). It also does not cover a
  shard that regains a rule's entries or has the dedicated egress gate switched
  back on, which publish no such time, or a next hop that flaps on one node,
  which is that node's own view. The failback hold is the drain hold, so
  raising `GALACTIC_NAT_EXIT_HOLD_DRAIN` for long planned drains also keeps
  recovered shards idle for that long.
- **A flow whose address is not advertised is dropped.** A flow that selects a
  dedicated address is dropped on a shard that is not advertising it, never
  sent from the shared address. The advertisement has to keep this.
- **A missing attachment is held.** A replaced workload's attachment can
  vanish and be recreated under the same name. The previous placement is kept
  for one minute so the flows do not flap to ordinary placement and back.
- **A gap.** When no shard is a candidate, or the node can use none, the
  workload's row is removed and its flows fall back to ordinary placement,
  which hashes the source address across the shard group, so replies to the
  dedicated addresses may not return. The node logs the state change at warning
  level, naming the head of the order, and counts it in
  `galactic_cni_egress_dedicated_placements{state="gap"}`. The shard
  programming task reports it in the rule's status.
- **An ordered-mode route already on the local shard.** In ordered mode, a VPC
  with an `egress_local_shard` row has its class routes rewritten to go to the
  local shard through the kernel when that shard comes before every configured
  shard that resolves, not only when it is first in the configured list. A
  ruled workload's row is still consulted on such a route. When the row names
  another shard, the packet is encapsulated toward it and the traffic policy
  decides on that shard, so the workload goes where the advertisement says.
  When the row names the local shard, the packet stays on the route. A
  workload without a row is unchanged, except that its IPv6 traffic on such a
  route now pays one dedicated-row lookup.
- **The watch must sync.** The node watches rules, its own attachments and the
  shards. A watch that does not sync within two minutes, for example because the
  role lacks a permission, is logged as an error each two minutes and shows as
  `galactic_cni_egress_dedicated_watch_synced` at 0, and no workload is placed.
  Every node lists all attachments in the cluster, trimmed to a few fields each,
  because the attachment API offers no server-side filter by node.

The row applies only to traffic whose route goes to a NAT shard, so a ruled
workload still reaches its VPC's other prefixes. `galactic_cni_egress_shard_selections_total{result="dedicated"}`
counts packets placed this way.

## Rollout

Use the [staging acceptance and rollback checklist](active-active-rollout.md) before enabling hashed mode. The [configuration reference](configuration.md) defines node and shard settings.
