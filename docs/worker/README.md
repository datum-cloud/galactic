# Galactic Worker

Galactic Worker is a node-local service. Service agents use it to
deliver tenant traffic locally or across the fabric, and it becomes the single
writer of shared host state. These pages are the contract for
[epic #1430](https://github.com/datum-cloud/galactic/issues/1430). Every Task of
the epic implements against them on the `integration/galactic-worker` branch.

Status: the service API, reconciliation core, client library and module
interface are implemented by
[#1433](https://github.com/datum-cloud/galactic/issues/1433). The Fabric module
([#1436](https://github.com/datum-cloud/galactic/issues/1436)) serves
`fabric.srv6` and `fabric.routes`, and is the only writer of the tenant routes
of every VPC Worker owns. The Local module
([#1435](https://github.com/datum-cloud/galactic/issues/1435)) serves the
`local.*` capabilities, and
[#1437](https://github.com/datum-cloud/galactic/issues/1437) resolves shard
destinations and lets a VPC's tenants egress through their node's own NAT
shard ([Local NAT shards](contract.md#local-nat-shards)).

[#1439](https://github.com/datum-cloud/galactic/issues/1439) moves the Envoy
sidecar onto Worker: the galactic-vrf sidecar holds a `local.socket` claim per
VPC, and Worker publishes the return advertisement for the claim's addresses
([Envoy and the galactic-vrf sidecar](contract.md#envoy-and-the-galactic-vrf-sidecar)).
`examples/worker-client` is an independent client of the published API.
[#1434](https://github.com/datum-cloud/galactic/issues/1434) makes Worker the
owner of each node and VPC scope, with CNI writing that state under the fence
([ownership](ownership.md#node-and-vpc-scope)).
[#1440](https://github.com/datum-cloud/galactic/issues/1440) makes
galactic-edge, run with `--worker-socket`, claim its edge links from Worker
([connector](connector.md)).
[#1441](https://github.com/datum-cloud/galactic/issues/1441) packages Worker
for dedicated and combined placement, adds its operator diagnostics and the
handback that returns its scopes ([operations](operations.md)).

| Page                                   | Contents                                                                                  |
| -------------------------------------- | ----------------------------------------------------------------------------------------- |
| [Service contract](contract.md)        | Claims, operations, state model, errors, versions, trusted sources and worked transitions |
| [Host state ownership](ownership.md)   | Writer inventory, one authority per resource class, bootstrap, adoption and transfer      |
| [Connector](connector.md)              | Which component is the provider connector, its claims, transfer step and rollback         |
| [Branch workflow](branch-workflow.md)  | Base and start SHAs, PR target, CI, artifact tags and how Tasks close                     |
| [Qualification plan](qualification.md) | Platform, handoffs, workload, comparison method and limits                                |
| [Operations](operations.md)            | Install, diagnostics, flow tracing, drain, handback, uninstall and rollback               |

## Decision log

"Accepted" means the epic coordinator approved the decision. "Proposed" means
the decision was set while writing this contract and is open to review on its
PR. "Confirmed" means the product owner approved the decision on the date given.

| ID  | Decision                                                                                                                                                                                 | Status               | Page                                                        |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | ----------------------------------------------------------- |
| D1  | A claim is keyed by caller, node, VPC and attachment UID, and versioned by a client-assigned generation                                                                                  | Proposed             | [Contract](contract.md#claims)                              |
| D2  | Desired, programmed and observed state are kept and reported separately                                                                                                                  | Proposed             | [Contract](contract.md#state-model)                         |
| D3  | Every mutating call is idempotent per generation; retries use bounded backoff                                                                                                            | Proposed             | [Contract](contract.md#errors-and-retry)                    |
| D4  | Only the owner releases a claim, and only at its current generation                                                                                                                      | Proposed             | [Contract](contract.md#operations)                          |
| D5  | Session lease of 120 s renewed every 10 s, the XDP dispatcher's values                                                                                                                   | Proposed             | [Contract](contract.md#sessions-restart-and-stale-deletion) |
| D6  | gRPC status codes with machine reasons                                                                                                                                                   | Proposed             | [Contract](contract.md#errors-and-retry)                    |
| D7  | Protobuf package `galactic.worker.v1alpha1`, negotiated through `GetCapabilities`                                                                                                        | Accepted             | [Contract](contract.md#version-negotiation)                 |
| D8  | gRPC over a host unix socket; projected ServiceAccount token with TokenReview, `SO_PEERCRED`, and a static ServiceAccount-to-capability allowlist                                        | Confirmed 2026-11-18 | [Contract](contract.md#transport-identity-and-access)       |
| D9  | `hostPath` socket mount, including for the galactic-vrf sidecar, which does not use the host network                                                                                     | Confirmed 2026-11-18 | [Contract](contract.md#transport-identity-and-access)       |
| D10 | Trusted sources for locator, VPC, owner, backend SID and policy                                                                                                                          | Accepted             | [Contract](contract.md#trusted-sources)                     |
| D11 | Own locator resolves to Local, any other to Fabric, with no fallback from Local to Fabric                                                                                                | Proposed             | [Contract](contract.md#resolution)                          |
| D12 | One mutation authority means owning the scope's fence, or being a class's only writer; CNI writes with `Exclusive`                                                                       | Accepted             | [Ownership](ownership.md#what-one-mutation-authority-means) |
| D13 | Bootstrap, adoption and transfer use the `internal/ownership` fence, generalized                                                                                                         | Accepted             | [Ownership](ownership.md#bootstrap-adoption-and-transfer)   |
| D14 | The connector is `cmd/galactic-edge` with a Worker-backed `agent.Datapath`                                                                                                               | Accepted             | [Connector](connector.md)                                   |
| D15 | Branch workflow with start commit `451eb40`                                                                                                                                              | Accepted             | [Branch workflow](branch-workflow.md)                       |
| D16 | NIC: Broadcom NetXtreme-C/E (`bnxt_en`) in generic mode; native mode on lab veth devices                                                                                                 | Confirmed 2026-11-18 | [Qualification](qualification.md#platform)                  |
| D17 | Comparison against the main base on the same host, using the MASQUE benchmark method                                                                                                     | Proposed             | [Qualification](qualification.md#comparison-method)         |
| D18 | Numeric limits, including 1024 claims per caller                                                                                                                                         | Confirmed 2026-11-18 | [Qualification](qualification.md#limits)                    |
| D19 | The session ID travels in the `x-galactic-worker-session` metadata key; a call without a live session is `FAILED_PRECONDITION`/`NoSession`                                               | Accepted             | [Contract](contract.md#sessions-restart-and-stale-deletion) |
| D20 | Backend destinations report `DestinationKindUnsupported` until #1438 adds their resolver; #1437 resolves shards (D30-D33)                                                                | Accepted             | [Contract](contract.md#claims)                              |
| D21 | The peer check maps `SO_PEERCRED` to a pod by the cgroup path, so Worker needs `hostPID` and the host `/proc`                                                                            | Accepted             | [Contract](contract.md#transport-identity-and-access)       |
| D22 | The allowlist is a YAML file passed with `--allowlist`                                                                                                                                   | Accepted             | [Contract](contract.md#transport-identity-and-access)       |
| D23 | Worker takes a scope over with `Takeover`, which fences and adopts under one lock, so no crash leaves a scope refusing CNI writes                                                        | Accepted             | [Ownership](ownership.md#bootstrap-adoption-and-transfer)   |
| D24 | galactic-router hands Worker its tenant routes through `Routes.Sync` on the Worker socket, behind the `fabric.routes` capability, applying D8                                            | Accepted             | [Contract](contract.md#tenant-route-handoff)                |
| D25 | Each destination reports `forward_ready` and `return_ready`; `ready` requires both                                                                                                       | Accepted             | [Contract](contract.md#state-model)                         |
| D26 | A destination's addresses come from its VPCAttachment's spec; one with none reports `DestinationAddressUnknown`                                                                          | Accepted             | [Contract](contract.md#trusted-sources)                     |
| D27 | Local handoffs as #1444 proved them: native XDP on the veth peer, VLAN and checksum limits, per-path policy, Local pass-through                                                          | Proposed             | [Contract](contract.md#local-handoffs)                      |
| D28 | Local owns its handoff links and tc filters, after CNI's; status lists them; fragments to a TAP are refused                                                                              | Accepted             | [Contract](contract.md#the-local-module)                    |
| D29 | A routed link's pod end uses its attachment's addresses as `/128` routes; resolvers write steering entries                                                                               | Proposed             | [Contract](contract.md#the-local-module)                    |
| D30 | NAT names its EgressShard as a `veth_pair` claim's attachment, if allowlisted, shards only, and the VPC has an attachment on the node                                                    | Accepted             | [Contract](contract.md#claims)                              |
| D31 | `ShardRef.name` names the EgressShard; a request that sets `group` or `index` is `MalformedSpec`                                                                                         | Accepted             | [Contract](contract.md#claims)                              |
| D32 | A shard resolves by its node, toward its own SID's locator; its EgressShard is the trusted source                                                                                        | Accepted             | [Contract](contract.md#resolution)                          |
| D33 | Amends D28: `usid_egress` selects a Local shard only for a VPC with an `egress_local_shard` row; others keep today's path                                                                | Accepted             | [Contract](contract.md#local-nat-shards)                    |
| D34 | `galactic-worker handback` relinquishes a stopped Worker's scopes to a `galactic-handback:` label; only it makes them reclaimable                                                        | Accepted             | [Ownership](ownership.md#handing-scopes-back)               |
| D35 | Combined placement is a `node=edge` node with the service opt-ins and pinned guests; no new label                                                                                        | Accepted             | [Labels](../operations/node-labels.md#combined-placement)   |
| D36 | Operators read Worker's state with `galactic-worker inspect` through `kubectl exec`, and its gauges; no network endpoint serves it                                                       | Accepted             | [Operations](operations.md#read-the-diagnostics)            |
| D37 | A connector claim names galactic-edge's host link (`edge_link`); Worker registers it and never creates or deletes the link                                                               | Proposed             | [Connector](connector.md#connector-claims)                  |
| D38 | Forwarding gates stay with galactic-edge, committed under an edge gate scope only galactic-edge processes own                                                                            | Proposed             | [Connector](connector.md#ownership-transfer)                |
| D39 | galactic-edge claims its live links, then gives its VPC scope to Worker with `Relinquish`; it takes a handed-back scope with `Takeover`                                                  | Proposed             | [Connector](connector.md#rollback)                          |
| D40 | The galactic-vrf sidecar holds one `socket` claim per VPC; Worker gives every pod-bound claim its routed link whatever its destinations resolve to, and advertises the claim's addresses | Accepted             | [Contract](contract.md#envoy-and-the-galactic-vrf-sidecar)  |
| D41 | Local backends route over the routed link; Fabric backends use the sidecar's in-pod encapsulation, whose `egress_route_table` rows stay in its private table range                       | Accepted             | [Contract](contract.md#envoy-and-the-galactic-vrf-sidecar)  |
| D42 | A claim serves one pod: replacement is serialized by `ClaimHeldByAnotherPod`, and the galactic-vrf Component rolls out with `maxSurge: 0` and `maxUnavailable: 1`                        | Accepted             | [Contract](contract.md#envoy-and-the-galactic-vrf-sidecar)  |
