# Node Labeling Strategy

> How Galactic decides which DaemonSets run on which nodes.

_Last updated: 2026-10-06_

This document is cross-cutting — it covers the node-selection contract shared
by `galactic-cni`, `galactic-router`, `galactic-gateway`, `galactic-nat`,
and `fabric-router`, none of which owns it individually. See
[the documentation index](../README.md) for which component guide to read
for everything else about a given binary.

---

## The labels

| Label                                       | Deploys                                                                          | Kind                      |
| ------------------------------------------- | -------------------------------------------------------------------------------- | ------------------------- |
| `galactic.datumapis.com/node=compute`       | nothing exclusively (see below)                                                  | primary role enum         |
| `galactic.datumapis.com/node=edge`          | `galactic-vrf` (ingress sidecar pods); hosts `galactic-gateway`/`galactic-nat`   | primary role enum         |
| `galactic.datumapis.com/gateway=enabled`    | `galactic-gateway`, on a `node=edge` node only                                   | opt-in flag (edge only)   |
| `galactic.datumapis.com/nat=enabled`        | `galactic-nat`, on a `node=edge` node only                                       | opt-in flag (edge only)   |
| `galactic.datumapis.com/edge=enabled`       | `galactic-edge` and `tun-device-plugin`, on a `node=edge` node only              | opt-in flag (edge only)   |
| `galactic.datumapis.com/galactic=router`    | `galactic-cni`, `galactic-router` (plain/tenant mode)                            | mode enum                 |
| `galactic.datumapis.com/galactic=control`   | `galactic-router-rr`                                                             | mode enum                 |
| `galactic.datumapis.com/fabric=router`      | `fabric-router` (plain mode)                                                     | mode enum                 |
| `galactic.datumapis.com/fabric=control`     | `fabric-router` (reflector mode, same image)                                     | mode enum                 |

`galactic-gateway` and `galactic-nat` are **never deployed automatically**: a
node runs one only after an operator labels it, and their manifests live in
`base/` directories no default kustomization applies. Each requires
`galactic.datumapis.com/node=edge` *and* its own opt-in label, so they run
on edge nodes alongside `galactic-vrf`, and only on the edge nodes an
operator picks. They are independent of each other, so an edge node can
carry either opt-in label or both.

Every affinity also excludes Kubernetes control-plane nodes
(`node-role.kubernetes.io/control-plane: DoesNotExist`), independently of
which of the above a node carries. The single-replica controller bases set no
affinity; the opt-in `config/components/avoid-control-plane` component keeps
them off control-plane nodes (see
[Keeping the controllers off control-plane nodes](../controller/README.md#keeping-the-controllers-off-control-plane-nodes)).

---

## Two label families, each an enum, for two different reasons

The `node` label selects the primary tenant-serving role. The `galactic` and
`fabric` labels independently select each routing family's mode. A node can
run both routing families, but one family cannot be both its plain router
and its reflector on the same node because the label has one value.

Gateway, NAT and Galactic Edge are independent opt-ins. They may coexist, so
each uses its own `enabled` label and requires `node=edge`. Adding a new
primary role must not silently deploy a new packet-processing service.

## What `edge` means, and how gateway and NAT opt in

**`galactic.datumapis.com/node=edge` marks the nodes that host
`galactic-vrf`** — the ingress sidecar that runs next to Envoy and wires a
tenant VRF into the pod — **and the only nodes that may host
`galactic-gateway` and `galactic-nat`.** Like `compute`, an `edge` node also
runs `galactic-cni`, `galactic-router` and `fabric-router`, through their own
labels (`galactic=router`, `fabric=router`).

`node=edge` alone does not deploy the gateway or a shard. Each needs its own
opt-in label on top (`gateway=enabled`, `nat=enabled`), so an operator picks
which edge nodes run which, and a cluster can have edge nodes that run
neither. Their affinities require both labels, so neither ever lands on a
`compute` node, a node with no `node` value, or a control-plane node.

Earlier versions of this scheme went the other way twice. First `node=edge`
alone selected both, so they could never be placed independently (one label,
one value). Then they got their own labels but refused any node that carried
a `node` value at all, which kept them off `galactic-vrf`'s nodes. No
datapath reason required that: `galactic-vrf` claims nothing on the uplinks
(its replies arrive encapsulated to the node's own uSID, which the gateway
and the shard pass untouched), and egress shards are meant to run on edge
nodes. So all three now share the edge node. One configuration hazard
remains: an `EgressShard` whose SID reuses its node's router Block and
Node-ID captures that node's tenant ingress
([#711](https://github.com/datum-cloud/galactic/issues/711)).

Note the historical wording elsewhere in this repo: "edge XDP" describes
`galactic-gateway`'s datapath and predates this scheme; it is unrelated to
`node=edge`.

**Placement of `galactic-vrf` itself** is not defined in this repo yet (no
`config/galactic-vrf/`; see the note above `publish-galactic-vrf-image` in
`.github/workflows/publish.yaml`). Whatever defines its pods must require
`galactic.datumapis.com/node=edge`.

---

## Per-role reference

### `galactic.datumapis.com/node=compute`

The ordinary tenant-serving node. Runs (via
`galactic.datumapis.com/galactic=router`, below) `galactic-cni` and
`galactic-router`, and nothing keyed on this label itself.

`galactic-nat` used to run here, one egress shard per compute node. It now
runs on `nat=enabled` nodes (below): a compute node's tenant egress is
encapsulated toward its own site's shards instead
(`GALACTIC_CNI_EGRESS_SHARD_SIDS`, set per site, with no other site's shard as
a fallback).

### `galactic.datumapis.com/node=edge`

The nodes that host `galactic-vrf`. Runs (via
`galactic.datumapis.com/galactic=router` and
`galactic.datumapis.com/fabric=router`) `galactic-cni`, `galactic-router` and
`fabric-router`. A manifest in this repo deploys nothing on this label alone,
but it is required by `galactic-gateway` and `galactic-nat`, which run here
when the node also carries `gateway=enabled` or `nat=enabled` (below).

### `galactic.datumapis.com/gateway=enabled`

Runs `galactic-gateway`'s standalone, single-container pod
(`config/galactic-gateway/base/daemonset.yaml`). Opt-in, never automatic, and
independent of `nat`. The node must also carry
`galactic.datumapis.com/node=edge`. `galactic-router` and `galactic-cni` run
here too if the node also has `galactic=router`, as their own independent
DaemonSets.

### `galactic.datumapis.com/nat=enabled`

Runs `galactic-nat`, the egress shard
(`config/galactic-nat/base/daemonset.yaml`). Opt-in, never automatic, and
independent of `gateway`. The node must also carry
`galactic.datumapis.com/node=edge`.

A node with no gateway can use the base, whose `GALACTIC_NAT_XDP_ATTACH`
defaults to `direct`: the shard attaches its own XDP program to its uplinks.
A node that also carries `gateway=enabled` must set
`GALACTIC_NAT_XDP_ATTACH=dispatch`. An interface takes one program, so the
shard and the gateway, which runs in dispatch mode by default, each run from
their own slot of the node's shared, pinned XDP dispatcher, and either can
restart without detaching the other (see
[docs/nat/configuration.md](../nat/configuration.md)). Compute nodes reach their
site's shards over SRv6 (`GALACTIC_CNI_EGRESS_SHARD_SIDS`).

### `galactic.datumapis.com/edge=enabled`

Runs `galactic-edge`, the Galactic Edge node agent
(`config/galactic-edge/base/daemonset.yaml`), which programs and releases the
host side of every `EdgeAttachment` admitted to the node. Opt-in, never
automatic, and independent of `gateway` and `nat`. The node must also carry
`galactic.datumapis.com/node=edge`, and `galactic=router`: an attachment joins
its VPC's canonical host VRF and uSID entry, which `galactic-cni` creates.

### `galactic.datumapis.com/galactic=router`

Runs `galactic-cni` and `galactic-router` in its plain (non-reflector)
mode, together, on every `compute` and every `edge` node. Where Galactic
Worker is installed, `galactic-worker` runs beside them on the same nodes
(below).

- `config/galactic-cni/daemonset.yaml`
- `config/galactic-router/overlays/router/daemonset-patch.yaml`
- `config/galactic-worker/base/daemonset.yaml`, when installed

## Galactic Worker placement

Galactic Worker ([docs/worker/](../worker/README.md)) adds no label. It runs
on every `galactic=router` node that is `node=compute` or `node=edge`, because
each service calls the Worker on its own node. Two placements use the labels
above (D35 in the [decision log](../worker/README.md#decision-log)).

### Dedicated placement

Services run on `node=edge` nodes with their opt-ins (`gateway=enabled`,
`nat=enabled`, `edge=enabled`), and tenant workloads run on `node=compute`
nodes. Every guest a service reaches is on another node, so Worker delivers
over Fabric.

### Combined placement

A `node=edge` node with the service opt-ins also hosts TAP-backed tenant
guests. The role label stays `edge`, and each guest is pinned to the node, for
example with a `kubernetes.io/hostname` affinity. A service reaches a guest
on its own node through a Local handoff and every other guest through Fabric.

A combined node needs:

- `gateway=enabled`: `galactic-gateway`, in dispatch mode (its default), holds
  the public slot of the node's XDP dispatcher that a `local.tap` handoff
  receives through.
- `galactic-nat` in dispatch mode, since it shares the uplinks
  (`config/galactic-worker/profiles/combined`).

The Worker allowlist is the same as in dedicated placement. To return a
combined node to dedicated placement, move its pinned guests off the node
([operations](../worker/operations.md#return-a-combined-node-to-dedicated-placement)).

### `galactic.datumapis.com/galactic=control`

Runs `galactic-router-rr` (`GALACTIC_ROUTER_REFLECTOR=true`), the EVPN
route reflector every `galactic=router` node's `galactic-router` peers into
over iBGP. Mutually exclusive with `galactic=router` on the same node (one
label key, one value) — a route-reflector node never also runs plain-mode
`galactic-router`, and never runs `galactic-cni` either (a dedicated
route-reflector node hosts no tenant pods). See
`config/galactic-router/overlays/control/daemonset-patch.yaml`.

### `galactic.datumapis.com/fabric=router`

Runs `fabric-router`, the FRR underlay eBGP DaemonSet, independently of
whatever `node` or `galactic` value a node also carries. See
`config/fabric-router/daemonset.yaml`'s own affinity comment for the full
history of why this is a dedicated label rather than an enumerated list.

On stop, the `frr` container drains BGP for 15 seconds and then stops FRR,
inside a 45 second pod grace period. A node shutdown gives critical pods only
the kubelet's `shutdownGracePeriodCriticalPods`, so set that to at least 45
seconds on these nodes. Talos defaults it to 10 seconds; anything shorter cuts
the drain or kills FRR before it closes its sessions, and peers then wait out
their hold timer.

### `galactic.datumapis.com/fabric=control`

The underlay's own iBGP route reflector, distinct from the EVPN one above.
Unlike `galactic=control`, this has no separate binary or overlay to run --
`fabric-router` has no Go code of its own at all (it's a plain FRR
container), so `control` runs the identical image `router` does. The
reflector-vs-plain distinction lives entirely in the per-node `frr.conf`
`infra`'s own renderer produces for this node: a `route-reflector-client`
peer-group instead of the four canonical ones. This DaemonSet's affinity
matches both values identically; only the rendered config differs.
Mutually exclusive with `fabric=router` on the same node, the same way
`galactic`'s two values are.

---

## Worked example: the containerlab lab

| Node                                                         | `node`      | `galactic`   | `fabric`   | Runs                                                                                                                         |
| ------------------------------------------------------------ | ----------- | ------------ | ---------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `dfw-worker`, `dfw-worker4`, `sjc-worker`, `iad-worker`      | `compute`   | `router`     | `router`   | `galactic-cni`, `galactic-router`, `fabric-router`                                                                           |
| `dfw-worker2`, `dfw-worker3`, `sjc-worker2`, `iad-worker2`   | `edge`      | `router`     | `router`   | `galactic-gateway` (`gateway=enabled`), `galactic-nat` (`nat=enabled`), `galactic-cni`, `galactic-router`, `fabric-router`   |
| `iad-worker3`                                                | —           | `control`    | `router`   | `galactic-router-rr`, `fabric-router`                                                                                        |

The lab's edge workers carry `node=edge` plus both `gateway=enabled` and
`nat=enabled`, which place a `galactic-gateway` and a `galactic-nat` shard on
each; the lab deploys no `galactic-vrf` yet. The shard runs with
`GALACTIC_NAT_XDP_ATTACH=dispatch`, so it and the gateway share the uplinks
through the node's XDP dispatcher.

dfw has two compute workers, so a Worker claim between them stays inside one
cell. The second, `dfw-worker4`, also carries a lab-only taint,
`lab.galactic.datumapis.com/compute=secondary:NoSchedule`. It is not part of
the label scheme. It keeps the lab's tenant fixtures, which select
`node=compute` and were written for one compute node per site, on
`dfw-worker`, so only workloads that tolerate it (`ns80`'s second guests) land
on `dfw-worker4`. Every Galactic DaemonSet tolerates all taints, so the taint
changes no placement above. A real deployment has no reason to copy it.

The reflector row is the one that shows why `galactic` is a mode enum rather
than a boolean: `iad-worker3` carries no `node` value at all. Both `node`
roles imply `galactic=router`, and `router`/`control` are mutually exclusive
values of one key, so a reflector structurally cannot also be a compute or
edge node — it needs a worker of its own.

Every worker in the lab carries `fabric=router` today (see
`deploy/containerlab/node_files/{dfw,iad,sjc}/config.yaml`), since every
role in this topology needs the underlay. That's a property of this
particular lab's topology, not a rule the label scheme enforces — a real
deployment is free to have nodes with no galactic role at all (GPU,
monitoring, etc.), which correctly get none of these labels and none of
these DaemonSets.

---

## Migrating gateway and NAT nodes onto `node=edge`

The DaemonSet controller removes a pod from any node its affinity stops
matching, whether the node's labels or the DaemonSet's affinity changed. The
old manifests refuse a node carrying `galactic.datumapis.com/node` and the new
ones require `node=edge`, so no order avoids one restart of each gateway and
shard. Keep the gap to that restart:

1. On each gateway or NAT node, add `galactic.datumapis.com/node=edge`,
   keeping `galactic.datumapis.com/gateway=enabled` and/or
   `galactic.datumapis.com/nat=enabled`. The old manifests remove the gateway
   and shard pods from the node at once, and anything placed on `node=edge`,
   such as `galactic-vrf` and the Envoy it serves, can now land on it.
2. Apply the new manifests straight away. They place the pods back on the
   node.

A deployment that sets its own placement and already requires `node=edge` is
not affected. A gateway or NAT node that should not become an edge node has no
place in the new scheme: move its role to an edge node instead.

---

## Adding a new role

1. Decide whether it's mutually exclusive with an existing enum value in
   the same family (→ a new value of that key) or can coexist with an
   existing role (→ its own independent label). Default to the independent
   label unless you're certain the exclusivity is real and permanent — see
   the bugs list above for what happens when that assumption turns out to
   be wrong later.
2. If it needs the underlay, it still needs
   `galactic.datumapis.com/fabric=router` set explicitly — nothing infers
   this from the new label automatically.
3. If it needs `galactic-cni`/`galactic-router` (plain mode), set
   `galactic.datumapis.com/galactic=router` — don't add it to an enumerated
   list on `galactic-cni`'s or `galactic-router`'s own affinity.
4. Update the reference table at the top of this document and in
   [AGENTS.md](../../AGENTS.md)'s "Node label strategy" section.
