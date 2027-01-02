# Dedicated egress addresses

A dedicated egress address is an exit address that one workload owns. Without
a rule, a workload's internet traffic leaves from its shard's shared address.
With an `EgressExitRule`, a flow leaves from an address that you reserved for
that workload's tenant, and replies come back to the same workload.

This guide is for operators. It covers the rule, how a workload picks an
address, the runbook for changing and reading rules, placement,
the source-check rollout, the feature gate and the known limits.
[Configuration](configuration.md#dedicated-egress-rules) defines the settings,
and [active/active egress](active-active.md#dedicated-egress-placement) holds
the placement details. The [API reference](../api/network-gateway.md#egressexitrule)
lists every field.

Dedicated egress carries outbound traffic and its replies only. Nothing here
accepts inbound connections to an exit address. Announcing the tenant's
prefixes to the internet, DNS and geolocation stay with you. A prefix outside
your site's aggregates needs a route at the border to get replies back: see
[Reach the exit prefixes from the border](#reach-the-exit-prefixes-from-the-border).

Every manifest in this guide uses documentation addresses
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). A unit
test applies each of them to an API server, so each one passes the rule's
validation. Replace the addresses and names with your own.

## The rule

A rule names one workload and lists the addresses it may use.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressExitRule
metadata:
  name: workload-a-exit
  namespace: galactic-system
spec:
  workloadRef:
    namespace: project-a
    vpcRef: vpc-a
    vpcAttachmentRef: nic-a
  tenantRef:
    name: tenant-a
  ipv4Prefixes:
    - 203.0.113.0/24
    - 198.51.100.7/32
  ipv6Prefixes:
    - 2001:db8:a::/112
    - 2001:db8:b::/96
  ipv6Bases:
    - 2001:db8:a::/96
    - 2001:db8:b::/96
  shardSelector:
    matchLabels:
      galactic.datumapis.com/egress-pool: default
```

| Field                          | Meaning                                                                                                                             |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| `workloadRef`                  | The workload: the namespace of its VPC and attachment, the VPC name and the `VPCAttachment` name. Immutable.                        |
| `tenantRef.name`               | The tenant that holds the addresses. Immutable, so the record of who held an address stays true.                                    |
| `ipv4Prefixes`, `ipv6Prefixes` | The allow-lists. Each entry is a whole subnet or a single host (`/32`, `/128`). At most 4096 entries each. One list at least.       |
| `ipv6Bases`                    | Ordered `/96` prefixes that build IPv6 exit addresses, up to 16. Required when `ipv6Prefixes` is set. Each overlaps an IPv6 prefix. |
| `shardSelector`                | Labels that pick the `EgressShard`s that serve the rule. It must name at least one label or expression.                             |
| `suspendedPrefixes`            | Prefixes cut off at once. Each lies inside an allow-list entry. At most 32.                                                         |

The rule follows the attachment, not the workload's private block. When the
workload is replaced and keeps its attachment, it keeps its exit addresses.

Write access to this kind belongs to operators, because a rule decides which
tenant's traffic leaves from which address. The API refuses `0.0.0.0/0`,
`::/0`, multicast, link-local and the NAT64 prefix `64:ff9b::/96`, and any
entry that is not masked (`203.0.113.5/24` is refused).

## How a workload picks its exit address

The workload chooses. The low 32 bits of its private IPv6 source address
select the exit address. The shard does nothing else: no per-flow state and
no list of connections.

### IPv4 destinations (NAT64)

The low 32 bits are read as an IPv4 address. If that address is inside an
`ipv4Prefixes` entry, the flow leaves from it.

| Workload source      | Low 32 bits as IPv4 | Result                                              |
| -------------------- | ------------------- | --------------------------------------------------- |
| `fd20:60::cb00:7105` | `203.0.113.5`       | Inside `203.0.113.0/24`: leaves from `203.0.113.5`. |
| `fd20:60::c633:6407` | `198.51.100.7`      | Matches the host entry: leaves from `198.51.100.7`. |
| `fd20:60::c633:6408` | `198.51.100.8`      | In no entry: leaves from the shared address.        |

A subnet entry makes every address in it available to the workload. A host
entry makes exactly one available, and the workload must use the matching
source address to reach it.

### IPv6 destinations (NAT66)

The exit address is a base's top 96 bits with the workload's low 32 bits. The
shard tries the bases in list order and uses the first one whose address is
inside an `ipv6Prefixes` entry. With the rule above:

| Workload source | Under `2001:db8:a::/96`  | Under `2001:db8:b::/96`    | Result                                        |
| --------------- | ------------------------ | -------------------------- | --------------------------------------------- |
| `fd20:60::5`    | `2001:db8:a::5`, allowed | `2001:db8:b::5`, allowed   | First base wins: leaves from `2001:db8:a::5`. |
| `fd20:60::1:5`  | `2001:db8:a::1:5`, no    | `2001:db8:b::1:5`, allowed | Leaves from `2001:db8:b::1:5`.                |

`2001:db8:a::/112` covers only the low 16 bits, so `fd20:60::1:5` does not fit
under the first base. A rule with a single IPv6 host looks like this.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressExitRule
metadata:
  name: workload-b-exit
  namespace: galactic-system
spec:
  workloadRef:
    namespace: project-b
    vpcRef: vpc-b
    vpcAttachmentRef: nic-b
  tenantRef:
    name: tenant-b
  ipv6Prefixes:
    - 2001:db8:c::9/128
  ipv6Bases:
    - 2001:db8:c::/96
  shardSelector:
    matchLabels:
      galactic.datumapis.com/egress-pool: default
```

Only the source `fd20:60::9` builds `2001:db8:c::9`. Every other source of this
workload leaves from the shared IPv6 address.

### What the guest needs

A workload that picks a source address other than its declared one sends from
an address its interface does not hold. Replies to it come back through the
host, which hands each one to the attachment's link with the attachment's
declared address as the next hop. The host never resolves the address the
workload chose, so the frame reaches the link addressed to the declared
address's hardware address, and the guest does not answer neighbor discovery
for the chosen address.

Whether the guest's stack then accepts the frame is the guest's own network
configuration, and no test has run a real guest. The guest has to treat the
chosen address as local, and changing a route or an address in the guest takes
`CAP_NET_ADMIN` in the guest's network namespace. A datapath test proves the
host side only. No test has run a guest that accepts replies for a whole block
with one local route (for example `ip -6 route add local <block> dev lo`), so
this guide does not claim that one route is enough, and names no guest setting
as verified.

### Flows outside the allow-list, and workloads with no rule

- A new flow whose selected address is in no entry leaves from the shared
  address, the same as before the rule. The shard counts these packets as
  `fallback_shared`, one per packet, and exports the total as
  `galactic_nat_exit_events_total{event="fallback_shared"}`. The count is for
  the whole shard, not per rule, and no status field shows it. A flow of
  another destination class is not affected.
- A workload with no rule leaves from the shared address. Nothing about the
  workload changes.
- A prefix that is draining, a rule that is not in effect and a rule with no
  budget left take no new flow. Flows already open keep their dedicated
  address, in both directions.
- A flow already open on the shared address when the rule arrives stays on it.
- A flow that selects a suspended address is dropped. The shard never falls
  back to the shared address for it.
- A rule never uses an address that another rule holds.
- Pings to an exit address are not answered.

## Runbook

Examples use `kubectl`. The rules and shards live in the `galactic-system`
namespace in these commands.

### Add or remove a prefix

Edit the lists and apply the whole rule. Carry `suspendedPrefixes` over
unchanged: a manifest that leaves it out lifts every live suspension. The
examples below keep the suspension that [Cut one address off](#cut-one-address-off)
sets. The shard writes new entries before it
removes old ones, so an edit leaves no gap. This manifest adds `192.0.2.0/25`
to the rule above.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressExitRule
metadata:
  name: workload-a-exit
  namespace: galactic-system
spec:
  workloadRef:
    namespace: project-a
    vpcRef: vpc-a
    vpcAttachmentRef: nic-a
  tenantRef:
    name: tenant-a
  ipv4Prefixes:
    - 203.0.113.0/24
    - 198.51.100.7/32
    - 192.0.2.0/25
  ipv6Prefixes:
    - 2001:db8:a::/112
    - 2001:db8:b::/96
  ipv6Bases:
    - 2001:db8:a::/96
    - 2001:db8:b::/96
  shardSelector:
    matchLabels:
      galactic.datumapis.com/egress-pool: default
  suspendedPrefixes:
    - 203.0.113.128/25
```

A removed prefix drains. Removing `198.51.100.7/32` from the rule keeps its
address claiming replies until `GALACTIC_NAT_EXIT_DRAIN_LIMIT` passes (default
`5m`, at most `1h`) and then deletes it. Open sessions on it keep working for
that time, outbound and inbound. A new flow no longer selects it. At the
deadline every flow on it falls back and the replies are dropped. Each
removal raises an `ExitAddressDraining` event, and the deletion an
`ExitAddressRemoved` event.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressExitRule
metadata:
  name: workload-a-exit
  namespace: galactic-system
spec:
  workloadRef:
    namespace: project-a
    vpcRef: vpc-a
    vpcAttachmentRef: nic-a
  tenantRef:
    name: tenant-a
  ipv4Prefixes:
    - 203.0.113.0/24
    - 192.0.2.0/25
  ipv6Prefixes:
    - 2001:db8:a::/112
    - 2001:db8:b::/96
  ipv6Bases:
    - 2001:db8:a::/96
    - 2001:db8:b::/96
  shardSelector:
    matchLabels:
      galactic.datumapis.com/egress-pool: default
  suspendedPrefixes:
    - 203.0.113.128/25
```

Changing `ipv6Bases` writes in place. A new flow can select by the old list
until the write finishes. Open flows are not affected.

A deleted rule is removed at once, with no drain. If the workload's attachment
goes missing for a moment, the rule keeps its entries for two minutes and
rebinds to the new block when the attachment returns. The addresses do not
change.

### Read per-shard status

```sh
kubectl get egressexitrule -n galactic-system
kubectl get egressexitrule workload-a-exit -n galactic-system -o yaml
```

The list shows the VPC, the attachment, the tenant and whether the rule is
`Applied`. In the full object, read these fields.

| Field               | Meaning                                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------------------------- |
| `status.resolved`   | The VPC identifier and private block the shard found for the attachment.                                   |
| `status.shards[]`   | One entry per selected shard: `applied`, entry counts, `reason` and `message`.                             |
| `status.conditions` | `Applied`, `Conflicting`, `SourceCheckEnforced`, `PlacementPinned`, `WorkloadResolved`, `AttachmentInVPC`. |

Each shard writes only its own `status.shards` entry. A shard that stops
matching `shardSelector` removes its entry. The `reason` on a shard that has
not applied the rule says why:

Some reasons keep the entries the shard already holds and some cut them. The
difference decides whether the tenant loses its address.

Reasons that keep the entries. The table refused a write, so the shard keeps
what it holds and retries with a backoff. What tightens the rule still
applies: removed prefixes drain and suspensions take effect.

| Reason                        | Meaning                                                                 |
| ----------------------------- | ----------------------------------------------------------------------- |
| `Applied`                     | The shard holds the rule's entries.                                     |
| `BudgetExceeded`              | The rule would take the shard's budgets past its session table.         |
| `AddressInUse`                | Another rule still drains an address this rule asks for.                |
| `PrefixCoversNodeAddress`     | A prefix contains an address on the node.                               |
| `PrefixCoversPlatformAddress` | A prefix overlaps an address the platform owns. See the fence below.    |
| `WriteFailed`                 | The table refused the write for another reason.                         |
| `RebindGrace`                 | The attachment is missing. The shard keeps the entries for two minutes. |

`TooManyEntries` also keeps the entries, but it is a different case: the rule
is over a limit of the table, so the shard refuses the update as a whole
instead of writing it. The table limits the allow-list to 8192 prefixes and
the suspensions to 32. Each is counted on its own, so suspensions do not use up
the allow-list. The shard reports `Applied=false` and a message that names the
limit the rule passed. It does not retry.

The refusal does not hold back what tightens the rule. The shard writes that
part to the entries it holds:

- Prefixes removed from the allow-list drain.
- Suspensions of addresses inside the held allow-list take effect, and those
  addresses stop sending traffic.
- A suspension inside a prefix the same update adds waits. The prefix is not
  held, so the address keeps sending traffic until the rule applies in full.
- When the spec suspends more than 32 addresses, the shard writes 32, the
  spec's first, inside the held allow-list. Suspensions it already holds that
  the spec no longer names fill any slots left. The rest wait.

Once a write succeeds, the message adds what that pass wrote: the spec's
removals, its suspensions inside the entries held, or both. The message does
not say so when the write failed or the shard wrote nothing. A rule that is
already over the limit when a shard restarts still takes new suspensions of
the addresses it holds.

Reasons that cut. The shard removes the rule's entries at once, with no drain.
The tenant loses its address, the workload leaves from the shared address, and
open dedicated sessions reset.

| Reason                   | Meaning                                                                                                              |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| `SourceCheckNotEnforced` | The workload or a neighbour on its node is not in source-check enforce mode. See the rollout below.                  |
| `Conflicting`            | An older rule holds an overlapping prefix.                                                                           |
| `FamilyNotServed`        | The shard has no masquerade address for a family the rule uses.                                                      |
| `OutsideVPC`             | The attachment belongs to a different VPC than `vpcRef`.                                                             |
| `WorkloadUnresolved`     | The attachment is missing or has no block yet. A rule that holds entries keeps them for the rebind grace, then cuts. |

The end of the rebind grace cuts the same way.

One reason does not cut. When the node routes a translation class the shard
does not translate, for example a NAT64 prefix that differs from the prefix the
shard translates, the shard still holds the rule's entries and `Applied` stays
True, but the node cannot place the workload on the shard. The shard's entry
carries reason `PlacementGap` and the rule's `PlacementPinned` reads False with
that reason. `galactic-cni` reports the cause in the shard's `NodeClassesServed`
condition, which names the class. Give the node a list that matches its shard
with
[`GALACTIC_CNI_NAT64_PREFIX_BY_NODE`](configuration.md#per-node-nat64-prefixes).

When the workload is resolved and no `EgressShard` runs on its node, the rule's
`Applied` and `PlacementPinned` conditions read False with reason `NoLocalShard`.
No shard can serve the rule until a shard runs on that node.

When the workload is on a node whose shard has `GALACTIC_NAT_NODE_EGRESS_MODE=hashed`,
the same two conditions read False with reason `HashedEgressMode`.

Each shard also reports `RulesSynced` on its `EgressShard`. It is `False` until
the shard's first pass has read every rule. It never changes `Ready`.

### Resolve a conflict

Exit addresses are not scoped to a VPC or a tenant. Two rules conflict when
their IPv4 lists overlap or their IPv6 lists overlap. The older rule (by
creation time, then namespace and name) keeps its entries. Every shard picks
the same winner. The newer rule reports `Conflicting` and programs nothing, so
its workload leaves from the shared address.

1. Find the pair. The newer rule's `Conflicting` condition names the overlap.
2. Decide which tenant owns the prefix.
3. Edit the newer rule so its lists no longer overlap the older rule's, or
   delete the rule that should not hold the prefix.

**Editing an older rule so it overlaps a newer working rule takes the address
from the newer tenant at once.** The older rule wins, and the newer rule
becomes `Conflicting`. The shard removes its entries with no drain, and its
open sessions reset. Check the lists of every other rule before you add a
prefix.

When one pass moves a prefix from one rule to another, the shard releases it
before it writes the rule that takes it. An address that another rule still
drains reports `AddressInUse` until the drain ends.

### Size the session budget

Dedicated sessions live in their own table, which never evicts. It holds 65536
sessions per shard, two rows each. `GALACTIC_NAT_EXIT_SESSION_BUDGET` is the
number of sessions one rule may hold open on a shard. The default is 4096. It
must be between 1 and 32768.

1. Count the rules that select the shard.
2. Multiply by the budget. The total must stay at or below 65536. A rule that
   would take the sum past it is refused with `BudgetExceeded`, and the shard
   keeps its old entries.
3. A rule at its budget refuses only its own new dedicated sessions. They are
   counted in `galactic_nat_drops_total{reason="exit_budget"}`. No other rule
   and no shared session is affected.

Watch `galactic_nat_exit_rule_sessions` against
`galactic_nat_exit_rule_session_budget` for each rule, and
`galactic_nat_exit_rule_refused_total{reason="budget"}` for its refusals.
`rule` is the datapath's rule slot, not the rule name. The per-rule series are
bounded by the 16384 slots and carry no other label. A rule that is removed
has no series at the next scrape. `exit_budget` in `galactic_nat_drops_total`
gives the shard's total. A steady rate means the workload needs a larger
budget or fewer connections. Raising the budget needs a shard restart, and
the sum rule applies to the new value. Expired sessions are reaped every 30
seconds, so short flows on many source ports do not hold a rule at its budget.
A destination whose candidate ports are all held refuses flows to that
destination only (`nat64_pat_exhausted` or `nat66_pat_exhausted`).

### Alerts

Three alerts watch dedicated egress. Each is a warning with a link to its entry below.

#### GalacticNatDedicatedFallbackShared

`galactic_nat_exit_events_total{event="fallback_shared"}` has risen on a shard
for 30 minutes.

- **What raises it.** New flows of workloads that hold an applied rule whose
  selected address is in no entry of the rule, so they leave from the shared
  address. A draining prefix counts here too. It
  also rises in normal use, so a short or low rate is expected; the alert waits
  for a rate that holds.
- **What it does not cover.** The count is for the whole shard, not per rule.
  It leaves out workloads with no rule and rules that are not in effect, which
  never reach the counter. A flow that selects a suspended address is dropped,
  not counted here.
- **Next step.** Read the status of the rules on that shard
  ([Read per-shard status](#read-per-shard-status)) for a prefix that is
  draining or a reason other than `Applied`.

#### GalacticNatExitRuleNearBudget

A rule's `galactic_nat_exit_rule_sessions` has stayed at or above 80% of its
`galactic_nat_exit_rule_session_budget` for 15 minutes. It clears when the
sessions fall below 80%.

- **What raises it.** A workload holds many open dedicated sessions. At the
  budget the rule refuses its own new sessions, which
  `GalacticNatExitRuleRefusing` reports.
- **What it does not cover.** Sessions on the shared address and the shard's
  whole session table. A destination whose candidate ports are all held refuses
  flows to it only and shows in `galactic_nat_drops_total` as `nat64_pat_exhausted`
  or `nat66_pat_exhausted`.
- **Next step.** See [Size the session budget](#size-the-session-budget).

#### GalacticNatExitRuleRefusing

`galactic_nat_exit_rule_refused_total{reason="budget"}` has risen for a rule
for 10 minutes.

- **What raises it.** The rule was at its budget when a new flow arrived.
- **What it does not cover.** `reason="table_full"` refusals, which mean the
  dedicated session table has no room, and refusals of a workload with no rule.
- **Next step.** A steady rate means the workload needs a larger budget or
  fewer connections. See [Size the session budget](#size-the-session-budget).

#### Find the rule behind a slot

The `rule` label is the datapath's slot, below 16384, not the rule name. A shard
gives a rule the lowest free slot when it installs the rule, keeps the number
only in memory, and does not log it. Nothing the shard or the controller exports
maps a slot to an `EgressExitRule`, and a restart can renumber the slots.

To find the rule, list the rules that apply on the shard's node
(`kubectl get egressexitrule -n galactic-system` and each rule's
`status.shards[]`), then match the alert's time against which workload opened
the connections. `galactic_nat_exit_rule_sessions` for each slot on the same
shard narrows the list to the rules with the same session count.

### Cut one address off

Add the prefix to `suspendedPrefixes`. The prefix must lie inside an
allow-list entry. The rest of the allow-list keeps working.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressExitRule
metadata:
  name: workload-a-exit
  namespace: galactic-system
spec:
  workloadRef:
    namespace: project-a
    vpcRef: vpc-a
    vpcAttachmentRef: nic-a
  tenantRef:
    name: tenant-a
  ipv4Prefixes:
    - 203.0.113.0/24
    - 192.0.2.0/25
  ipv6Prefixes:
    - 2001:db8:a::/112
    - 2001:db8:b::/96
  ipv6Bases:
    - 2001:db8:a::/96
    - 2001:db8:b::/96
  shardSelector:
    matchLabels:
      galactic.datumapis.com/egress-pool: default
  suspendedPrefixes:
    - 203.0.113.128/25
```

Suspension acts at once and does not drain.

- The shard releases the address's open sessions and gives their places back
  to the budget.
- A new flow that selects the address is dropped, and so is any packet
  addressed to it, a reply included. The drop reason is `exit_suspended`.
- The shard withdraws the address from its advertisement in the same pass.
- Removing the wider prefix does not bring the address back. It stays
  suspended until the entry goes with the prefix at its deadline.

Remove the entry from `suspendedPrefixes` to lift it.

### Read who held an address at a time

- The rule's `spec.tenantRef` and `spec.workloadRef` are immutable. A rule
  that lists an address names its tenant for as long as the rule exists.
- Each applied, draining, removed or suspended prefix raises an event on the
  rule: `ExitAddressApplied`, `ExitAddressDraining`, `ExitAddressRemoved` or
  `ExitAddressSuspended`. The message reads `tenant=<tenant>
  rule=<namespace>/<name> prefixes=<list>`.

  ```sh
  kubectl get events -n galactic-system \
    --field-selector involvedObject.kind=EgressExitRule
  ```

- One event lists every prefix of a change. A message over 1024 bytes ends in
  a count of the rest.
- Kubernetes drops events after the API server's retention, one hour by
  default. For a longer history, read the shard's log, which has the full
  prefix list and a digest for every change, or export the events.
- To move an address to another tenant, create a new rule. That keeps the
  record true.

## Placement

Replies to a dedicated address can reach only the shard that advertises it.
So every flow of a ruled workload goes to one shard, and that shard is the one
on the workload's own node. A rule applies on a node only when the node runs
ordered egress mode and has a local NAT shard. No node ranks the cluster's
shards for a rule, and a rule does not depend on the shard pool that hashed
egress spreads ordinary tenants over.

- **Where a rule applies.** A node places a ruled workload on its local shard
  when the node runs `GALACTIC_CNI_EGRESS_MODE=ordered` and an `EgressShard`
  targets the node. The workload's VPC must also have an `egress_local_shard`
  row naming that shard, the row ordinary placement uses to send a VPC to its
  own shard. Without the row the node reports a gap, and the workload leaves
  from the shared address even though the rule reads `Applied` and
  `PlacementPinned` True, because only the node sees the row. The shard that
  runs on the workload's node programs the rule's entries, unless its
  `GALACTIC_NAT_NODE_EGRESS_MODE` says the node runs hashed mode. A shard on any other node removes any entries it holds for the
  rule and releases its entry in the rule's `status.shards`.
- **Not applicable.** A node in hashed mode, or a node with no local shard,
  never sends a ruled workload to another node's shard. It writes no placement
  row for the workload, so the workload's flows use ordinary placement. The node
  logs the state at info level with the reason, and counts it in
  `galactic_cni_egress_dedicated_placements{state="not_applicable"}`. When no
  shard runs on the workload's node, the rule reads `PlacementPinned` False with
  reason `NoLocalShard`. The shard on a hashed-mode node holds no rule either:
  with `GALACTIC_NAT_NODE_EGRESS_MODE=hashed` it removes the rule's entries,
  advertises nothing for it, and the rule reads `Applied` and `PlacementPinned`
  False with reason `HashedEgressMode`. The two settings,
  `GALACTIC_NAT_NODE_EGRESS_MODE` on the shard and `GALACTIC_CNI_EGRESS_MODE` on
  the node, must match. Nothing checks them. A shard left at `ordered` on a
  hashed-mode node still programs and advertises the rule, so flows that the
  hash sends to it use the dedicated addresses and the rest use shared egress.
- **Candidates.** The local shard serves a workload only if it has a SID, is
  `Programmed` and `Ready`, is not being deleted, has not turned dedicated
  egress off, serves every translation class the node routes, and holds the
  rule (`applied: true` in the rule's status, or entries it still serves).
  `RulesSynced` is not read. When the local shard is not usable the workload is
  a gap: it falls back to ordinary placement, and replies to its dedicated
  addresses may not return. The node logs the gap at warning level and counts it
  in `galactic_cni_egress_dedicated_placements{state="gap"}`.
- **No failover.** A node does not move a ruled workload to a standby or a
  ranked shard when the local shard fails. There is no failback hold either.
  Plan for the loss of the node's shard as the loss of its dedicated egress.
- **Advertisement.** The shard on the workload's node advertises the rule's exit
  prefixes at one route preference, 200, with MED 0. No other shard advertises
  them, so there is no preference ladder.
- **Lease.** Every advertisement object carries a lease of 3 minutes that the
  shard renews every minute. A `galactic-nat` that hangs stops renewing, and
  its routes age out. A pass that fails on a read renews the last good set, but
  renewing is a write. If the API server is down for longer than the 3 minute
  lease, the router withdraws every dedicated route on its own clock while the
  entries stay loaded, and replies stop arriving until the shard renews.
- **What failure does to sessions.** Session state lives on the shard. A shard
  that fails takes its sessions with it, and a peer can see a reset.
- **Drain does not affect rules.** Set `spec.drain` on a shard to retire it from
  the hashed pool that other nodes use for ordinary egress. A draining local
  shard keeps its rules' entries, keeps advertising their prefixes and keeps
  serving its node's ruled workloads, with no hold and no deadline. Draining
  does not move a ruled workload. To stop serving a rule from a shard, delete
  the rule, or set the feature gate (see "Turn the feature off").
- **Some flows fall back to the shared address.** A new flow that selects a
  draining address, or a flow of a rule that is not in effect, leaves from the
  shared address. A flow that selects a suspended address is dropped.

See [draining and removing a shard](active-active.md#draining-and-removing-a-shard).

## Reach the exit prefixes from the border

The shard advertises a rule's exit prefixes as EVPN routes inside the overlay,
so only the nodes of the fabric learn them. A reply comes from the internet,
and the routers that carry it back to the site learn nothing from EVPN. For a
prefix inside an aggregate your site already announces, those routers deliver
the reply to the site and the overlay takes it from there. For any other
prefix they have no route, and the reply never arrives. Galactic reports no
error for this: the shard translates the outbound flow and sees no reply.

### Let the shard originate the route

Set `GALACTIC_NAT_ORIGINATE_EXIT_PREFIXES=true` on the NAT shard to have it
write the routes below for you. It is off by default, because announcing a
tenant's prefixes toward the internet is your decision. For each prefix the
shard serves, it creates a `Discard` `BGPStaticRoute` and adds the prefix to a
unicast `BGPAdvertisement` (one per address family), both on the node's fabric
router: the `BGPRouter` on that node that has a `routerClassName` and
`plane: Underlay`. Both are owned by the node's `EgressShard` and labelled
`galactic.datumapis.com/egress-exit-unicast-shard`. A node with no fabric
router originates nothing until it has one. A node with two is reported as an
error and originates nothing.

The shard updates and deletes these objects on the same events that change its
EVPN advertisement: the rule is deleted, the prefix is removed or listed in
`suspendedPrefixes` (a removed prefix stays until its drain limit passes), the
shard stops serving the rule because of a different selector, a failover or a
deleted shard, dedicated egress is turned off, or the node runs in hashed
mode. When the workload and its shard move to another node, the shard on the
new node writes the objects and the shard on the old node deletes its own.
Turning the option off deletes every object the shard wrote.

Writing or deleting an object does not change what the border sees. The fabric
router applies a `BGPStaticRoute` or `BGPAdvertisement` only when a fabric
release promotes a revision that contains it (see
[fabric routing](../fabric-routing/operations.md)), and a node still on the
ConfigMap source ignores both objects. So the route appears, moves and
disappears at the border on the next fabric release of each node involved, not
when the rule changes. Until a release withdraws it, the old node keeps
announcing a prefix whose rule was deleted or moved, and the new node does not
announce it yet. Replies for an address that no shard serves are dropped, and
replies for a moved address reach the old node and are dropped.

The shard sets no lease on these advertisements, because the fabric compiler
ignores `expiresAt`, and a lease renewed every minute would also produce a new
fabric revision on every node each time. A shard that hangs therefore keeps its
prefixes announced until the objects are deleted and a release applies the
change.

The option does not change what the section below says about your side:

- the fabric router needs the unicast family in `addressFamilies`, the
  extended next hop capability for an IPv4 route toward IPv6-only peers, and
  an export policy on its peers unless the router class turns off
  `ebgpRequiresPolicy`;
- each peer toward the border still needs the prefix in its export policy, and
  your upstream's filter or IRR entry must allow it. The export policy is the
  only control over what leaves your network: the shard originates every prefix
  of every rule it holds, including a prefix inside an aggregate you already
  announce, and it checks none of them against an allocated pool. A rule with
  a prefix you do not own would be announced unless the export policy refuses
  it, so list only the prefixes you mean to announce;
- a prefix longer than the upstream accepts needs a covering prefix, which the
  shard does not create;
- the node must have a fabric router in its topology;
- one shard per prefix is still the supported case, so pick a `shardSelector`
  that matches a single shard.

The shard needs the RBAC in `config/galactic-nat/rbac.yaml` for
`bgpstaticroutes`. Without the option, the rest of this section describes the
objects to write by hand.

For each rule prefix outside the site's aggregates, originate the prefix as a
plain unicast route (IPv4 or IPv6, not EVPN) from the fabric router on the node
that runs the shard serving the prefix. Originate it from that node and not
from an aggregate elsewhere, because the reply must reach the node whose
datapath holds the flow's state. The route can point at `Discard`: the shard's
XDP program claims a reply before the FIB lookup, so the route only attracts
traffic and never forwards it. A packet that does reach the discard route is
one no shard claimed, and dropping it is the point.

Two objects do this. A `BGPStaticRoute` installs the route in the router's
table, and a unicast `BGPAdvertisement` originates it, because originating
needs a matching route in the table and installing never advertises.

Both must name the node's fabric router, the `BGPRouter` that has a
`routerClassName` and `plane: Underlay` (see [fabric routing](../fabric-routing/README.md)).
That is not the router that the shard's exit advertisements use. A node can
carry both, the Galactic EVPN router and a fabric router. Only the fabric
router implements static routes and unicast advertisements, and the EVPN router
accepts both objects and ignores them, so a wrong `routerRef` fails with no
error and no replies. A node with no fabric router cannot originate the route;
add one to the node's fabric topology first. The fabric router also has to
compile the objects. Its `addressFamilies` must list the unicast family of the
route, an IPv4 route toward IPv6-only peers needs the extended next hop
capability, and its peers need an export policy unless the router class turns
off `ebgpRequiresPolicy`. A revision that does not compile reports
`Accepted: False` and originates nothing. See
[fabric routing configuration](../fabric-routing/configuration.md).

A revision that compiles can still keep the route on the node. An export
policy that filters by prefix list drops a prefix it does not list, so add the
rule's prefix to the export policy of each peer toward the border, and to the
filter or IRR entry that your upstream checks. Without that, the static route
and the advertisement are accepted, the prefix never leaves the node, and
replies never come back, with no error from Galactic or the router.

The IPv4 pair:

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: BGPStaticRoute
metadata:
  name: exit-203-0-113-0-24
  namespace: galactic-system
spec:
  routerRef:
    name: shard-node-a-fabric
  addressFamily: ipv4
  destination: 203.0.113.0/24
  action: Discard
```

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: BGPAdvertisement
metadata:
  name: exit-203-0-113-0-24
  namespace: galactic-system
spec:
  routerRef:
    name: shard-node-a-fabric
  addressFamily:
    afi: ipv4
    safi: unicast
  prefixes:
    - 203.0.113.0/24
```

The IPv6 pair:

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: BGPStaticRoute
metadata:
  name: exit-2001-db8-b-96
  namespace: galactic-system
spec:
  routerRef:
    name: shard-node-a-fabric
  addressFamily: ipv6
  destination: 2001:db8:b::/96
  action: Discard
```

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: BGPAdvertisement
metadata:
  name: exit-2001-db8-b-96
  namespace: galactic-system
spec:
  routerRef:
    name: shard-node-a-fabric
  addressFamily:
    afi: ipv6
    safi: unicast
  prefixes:
    - 2001:db8:b::/96
```

Your upstream must accept what you originate. Many upstreams drop IPv6
prefixes longer than a `/48` and IPv4 prefixes longer than a `/24`, so the
`/96` above would not propagate past them. Then originate a covering prefix
that they accept, from the same node. A covering prefix attracts replies for
every address inside it, so use one only when this shard serves all of them.
Another shard's prefix inside the same cover sends that shard's replies here.

With the option off, Galactic does not manage these objects, so nothing removes
them. Delete the pair yourself when:

- the rule is deleted, or the prefix leaves `ipv4Prefixes` or `ipv6Prefixes`.
  Until you do, the border keeps attracting replies for an address no shard
  serves, and they are dropped.
- the prefix is in `suspendedPrefixes`. The shard drops a suspended prefix's
  flows and its replies, so the route is harmless, but it keeps attracting
  traffic. Delete it if the suspension is long.
- the rule's shards change so that another node serves the prefix. Create the
  pair on the new node first, then delete the old one.

The shard that serves a prefix is the one on the workload's node (see
"Placement"), so one shard per prefix is the supported case. If a rule's
`shardSelector` matches several shards and each originates the prefix, the
border sends replies to whichever originator it prefers, and that shard may not
be the one holding the flow. Its `nat66_no_return_conn` or `nat64_no_return_conn`
counter rises and the flow breaks. Pick a selector that matches the one shard
that originates the prefix. A single originator does not fail over: while that
shard is down, replies for its prefixes have no path.

## Source-check rollout

A shard programs a rule only when the datapath checks the workload's source
address, because the workload's source picks the exit address. A workload that
could forge another source could take another tenant's address.

The check is the tenant source-block check in `galactic-cni`
(`usid_egress`). It compares each packet's IPv6 source with the block the
attachment owns. Its mode is `GALACTIC_CNI_TENANT_SOURCE_CHECK`: `off`,
`audit` or `enforce`.

1. **Roll out `galactic-cni` first**, with the mode at `audit`, and watch
   `galactic_usid_tenant_src_packets_total{result="deny_block"}` until the
   denials are understood. A workload must not send from outside its block.
2. **Create the rule.** An attachment that holds a rule is enforced
   regardless of the global mode, on the node where it is placed. So is every
   other eligible attachment of its VPC on that node, because they share the
   exit block. Attachments of the VPC on other nodes keep the global mode.
3. **The shard checks the mark.** `galactic-cni` writes the annotation
   `galactic.datum.net/source-check-eligible: "enforced"` on the attachment's
   advertisement once its row is set to `enforce`. The shard programs the rule
   only when the holder and every other attachment of the VPC on the node
   read `enforced`. Otherwise it reports `SourceCheckNotEnforced` and a
   warning event that names the attachments.
4. **Roll out `galactic-cni` before the shard.** The shard gives a neighbour
   marked `false`, or `true` without `enforced`, no grace (see item 5), so
   every node that can hold a dedicated address must run the `galactic-cni`
   that marks neighbours. `galactic-bgp` writes a new attachment's row with the
   enforce flag, attaches its egress program, and only then publishes its
   advertisement already marked `enforced`. A scale-up next to a working rule
   therefore needs no wait, and its sessions stay open. When the VPC has no
   enforced attachment yet on the node, for example while the only enforced
   attachment is being replaced, the advertisement is published unmarked, and
   `galactic-bgp` logs that it did. A new rule is refused until
   `galactic-cni run` has enforced the neighbour.
5. **An unmarked neighbour gets the rebind grace.** A neighbour whose
   advertisement carries no mark at all does not drop the entries a rule
   already holds on the first pass that sees it. The rule keeps them, reports
   `RebindGrace`, and the message names the neighbours with no mark. If the
   neighbour is still unmarked when the 2 minute grace ends, the shard drops
   the entries, and the sessions they carry. A neighbour marked `false`, or
   `true` without `enforced`, drops them at once, and a rule that holds no
   entries is not programmed beside an unmarked neighbour. An unmarked
   neighbour comes from a `galactic-bgp` from before the ordering in item 4,
   from one that could not write the row, or from a VPC with no enforced
   attachment on the node. The daemon's pass then writes the row late, and the
   daemon counter `galactic_usid_tenant_src_late_rows_total` rises, which
   marks the neighbour `enforced`.

After the last rule naming a VPC is deleted, or pointed at another VPC, the
VPC stays enforced for 1 h 7 min: the shard's 2 minute rebind grace, the 1 hour
longest drain and a 5 minute margin. The shard removes the rule's entries
after the rule is gone, and `galactic-cni` cannot read the table that holds
them. A restart of `galactic-cni` starts the hold again, so it at most doubles.

**Rollback is safe.** An older `galactic-cni` rewrites the annotation to
`"true"` on its first pass. A rollback therefore cannot leave an attachment
that reads `enforced`, and the shard stops programming rules for it.

## Platform addresses are fenced

A rule may not cover an address the platform owns. The shard refuses the rule
with `PrefixCoversPlatformAddress` and a warning event when a prefix overlaps
the SID locator or a masquerade address of any `EgressShard` in the cluster,
or a gateway or service address that the router guards. The shard checks this
on every pass, so a shard created later cannot be overlapped by a rule that
already holds entries. The table refused the write, so the entries stay, and
the rule reports the refusal. The shard never advertises a fenced prefix.

The datapath table also refuses a prefix that contains an address of the node
or of the shard (`PrefixCoversNodeAddress`).

## Turn the feature off

Dedicated egress is on by default. Each `EgressShard` has a gate,
`spec.disableDedicatedEgress`, that turns the feature off on that shard
without a restart. The
[shard configuration](configuration.md#turning-dedicated-egress-off-on-a-shard)
defines it.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressShard
metadata:
  name: shard-a
  namespace: galactic-system
spec:
  targetRef:
    kind: Node
    name: node-a
  disableDedicatedEgress: true
```

**Before you set or clear the gate on any shard, check that the
`DedicatedEgress` condition is present on every `EgressShard`.** The gate is
safe only once every shard runs a version that reads it. Nodes honour the field
at once. An older shard ignores it, keeps its entries and its preferred route,
and receives the replies of flows that already moved, with no session for them.
This matters most during a rollback.

**The gate cuts.** Open dedicated sessions are reset, not drained, because the
workload's source address changes at once. A drain does not hold a ruled
workload, so there is no way to move one without a reset.

To set it on a live shard, patch only the field.

```sh
kubectl patch egressshard <name> -n galactic-system --type=merge \
  -p '{"spec":{"disableDedicatedEgress":true}}'
```

While the gate is set, the shard:

- deletes its exit advertisements in the first step of the pass,
- removes every rule's entries,
- releases its entry in every rule's `status.shards`, and
- stops being a candidate for a ruled workload.

A workload on a gated shard's node has no usable shard, so it leaves from the
shared address. The shard keeps serving shared egress, and `Ready` does not
change. The `DedicatedEgress` condition on the shard reads `False` with reason
`DisabledByGate`, and `galactic_nat_dedicated_egress_enabled` is 0. When every
shard that selects a rule is gated, the rule reads `Applied` False with reason
`DisabledByGate`.

**Clearing the gate cuts again.** Workloads return to the local shard as soon
as it reports the rule `Applied`, and their sessions reset a second time.

To roll back, set the gate one shard at a time, check `DedicatedEgress` and the
metric on each, and stop when the workload is where you want it. The last
gated shard leaves the workload on the shared address. To roll forward, clear
the gate on one shard, check that `DedicatedEgress` is `True` and the rule's
entry for the shard is `Applied`, then the next. A shard that restarts with the
gate set removes the entries it adopts from its maps on its first pass.

To back out of the source-check change too, delete the rules, wait out the
1 h 7 min hold, and then lower the `galactic-cni` mode.

## Limits

- **Unsupported workloads.** A rule follows its `VPCAttachment`. An attachment
  belongs to the interface slot of its instance. Renaming a slot creates a
  new interface and a new attachment, which is a different workload and needs
  its own rule. A bare Pod that no compute `Instance` owns gets no interface
  from this path, so there is no attachment to name.
- **Guests that manage their own addresses** and IPv4-only attachments are not
  eligible for the source check, so a rule for them is refused.
- **One advertiser per prefix.** The shard on the workload's node is the only
  advertiser, at local preference 200 and MED 0. A shard that stops
  advertising leaves its prefixes with no path until it returns.
- **A shard that stays down longer than the hold leaves entries.** The
  entries sit in the table that its process owns. After 1 h 7 min the VPC's
  attachments return to the global source-check mode while they still match
  those entries.
- **Ordered mode and a local shard are required.** A node in hashed mode, or a
  node with no NAT shard, gets ordinary placement for its ruled workloads and
  reports `not_applicable`.
- **Fragments are not translated.** The datapath drops fragmented IPv4 replies.
