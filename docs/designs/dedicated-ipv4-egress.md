# Dedicated IPv4 egress

Status: Proposed. This records the decisions and the implementation order for
[#1863](https://github.com/datum-cloud/galactic/issues/1863). Nothing described
here is implemented yet.

## Summary

A workload reaches the internet through a NAT shard, which rewrites every flow's
source to the shard's one shared IPv4 address (`ShardPubAddr4`). Dedicated
egress lets an operator give one workload a set of tenant-owned IPv4 prefixes.
The workload picks the exit address per connection through the private source
address it sends from: each attachment owns a private IPv6 block whose low 32
bits can hold an IPv4 address, so one rule per workload covers every address it
may use. Workloads without a rule keep the shared address.

## Findings

### Open question 2: worker nodes do not check the inner source

The slice needs a worker to drop traffic from a workload that sends from a block
it does not own. Today it does not:

- The SRv6 ingress source filter (`src_filter_allows` in `prog/usid.c`) checks
  the packet's outer source against fabric peers and the arrival uplink. It
  never reads the tenant's inner source.
- `usid_egress`, the program that encapsulates tenant traffic, has no inner
  source validation. Neither does the NAT program.

Source checks are therefore part of this slice, not an assumption. Without them,
workload B could send from workload A's block and exit from A's dedicated
addresses, which fails the isolation acceptance criterion.

Decision: add an inner-source allow check on the attachment's ingress, keyed by
the attachment's own private block, with the same `off`, `audit`, `enforce`
modes and per-reason counters as the ingress source filter. Ship it in `audit`
first.

### Open question 1: capacity

`nat_conn_table` is one 65536-entry LRU shared by every flow, ICMP included. A
burst through dedicated addresses would evict other tenants' sessions, and the
reverse.

Decision: dedicated flows use their own LRU map, `nat_dedicated_conn_table`,
with `max_entries` set when the program loads from an operator setting. A
separate map gives hard isolation in both directions, which a quota inside the
shared table cannot, because LRU eviction is global. Operators size it as the
expected peak concurrent connections through dedicated addresses, times two
rows per session (forward and reverse). The default stays small until measured.

## Design

### API

A namespaced, operator-written `EgressExitRule` in `galactic.datumapis.com`:

- `spec.sourceBlock`: the workload attachment's private IPv6 block.
- `spec.prefixes`: the IPv4 prefixes the block may exit from.
- `spec.shardSelector`: which shards apply the rule. Every shard that can serve
  the workload selects the same rule, so addresses survive a shard failover.
- `spec.tenantRef`: who holds the prefixes, for attribution.
- `status.shards[]`: per shard, whether the rule is applied, the generation it
  observed, and its entry counts.

Validation rejects prefixes that overlap another rule.

### Datapath

- `exit_rule_table`: LPM trie from source block to rule ID.
- `exit_prefix_table`: LPM trie from IPv4 prefix to rule ID. Serves the forward
  membership check and the reply claim.
- Forward: a flow whose private source matches a rule takes its IPv4 from the
  source's low 32 bits, checks it against the rule's prefixes, and uses it as
  the translated source address with the existing port allocator. No match
  falls back to the shared address.
- Reply: an IPv4 destination found in `exit_prefix_table` is claimed and looked
  up in `nat_dedicated_conn_table`.
- Removing a prefix deletes only the rule entries. Sessions already in the
  conntrack keep matching on reply until they expire.
- Counters and drop reasons are separate for dedicated flows.

### Control plane

The shard watches `EgressExitRule` with an informer and programs the maps
incrementally, with no restart. It reports per-shard apply state to the rule's
status. Shard readiness waits for the first full sync, so a shard never claims
traffic before its rules load.

## Out of scope

As in the issue: a tenant API, quota and billing; IPv6 exit addresses; inbound
connections; announcing tenant prefixes and DNS or geolocation.

## Implementation order

1. This document.
2. `EgressExitRule` API and CRD tests.
3. Datapath maps and program, with `natprog` tests.
4. Shard reconciler, RBAC and status.
5. Inner-source check on the worker, audit then enforce.
6. Failover and isolation tests; operator documentation under `docs/nat/`.
