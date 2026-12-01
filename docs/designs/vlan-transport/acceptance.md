# Tagged and untagged transport acceptance

This matrix accompanies the [transport contract](contract.md) and the [packet-path worksheet](packet-paths.md) for epic [#1399](https://github.com/datum-cloud/galactic/issues/1399). Every row is a required deliverable, **not an executed result**. A row passes only with the evidence below; a missing, failed or skipped row is a gap, and a combination is not advertised as qualified while any of its rows is a gap.

## Evidence rules

Each result records the row and cell IDs, the exact command, UTC date, commit and image digests, environment, kernel version, NIC drivers and firmware, bond mode, XDP mode, offload settings (`ethtool -k` for `rx-vlan-offload` and `tx-vlan-offload`), and pass or fail.

Packet rows first prove a positive control, then capture at the external router side of the public link, at the edge node's public parent, at the fabric parents of the edge and compute nodes, and at the tenant attachment. Captures run on the parent or member, not on the VLAN netdevice, so the tag is visible, and with receive offload off on the capturing interface where the environment allows. Each capture records sent, received and dropped counts and capture loss. Failure and recovery rows sample at most 20 ms apart and report the interruption from the named trigger to the first packet delivered afterwards.

Performance and recovery targets are relative to the untagged baseline that [#1401](https://github.com/datum-cloud/galactic/issues/1401) records in the same environment, XDP mode and offload settings ([contract §8](contract.md#measurement-and-recovery-targets)). A failing baseline is discovery evidence, not acceptance.

## Environments

| ID  | Environment                                                                                                     | Owner                                                                                                                                           |
| --- | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| U   | Unit and root tests: `task test:unit`, and `task test:unit-root` in a privileged development environment        | The implementing task                                                                                                                           |
| L   | Containerlab with a tagged variant, run from `deploy/containerlab`, generic and native XDP on veth-backed bonds | Variant: [#1401](https://github.com/datum-cloud/galactic/issues/1401). Automation: [#1405](https://github.com/datum-cloud/galactic/issues/1405) |
| H   | Hardware with the target NICs and bonds; named by the epic's open hardware decision                             | [#1406](https://github.com/datum-cloud/galactic/issues/1406)                                                                                    |

`task verify:vlan-transport` in `deploy/containerlab` runs the L rows, taking a cell and row filter, and writes a row-by-row report ([README](../../../deploy/containerlab/README.md#acceptance-run)). It drives the lab variant in `deploy/containerlab/scripts/vlan-transport.sh`. The [lab acceptance report](../../archive/benchmarks/vlan-transport-acceptance-2026-11-30.md) records what has run.

### Lab scope for #1405

[#1405](https://github.com/datum-cloud/galactic/issues/1405) runs a tagged smoke pass in environment L, about two hours:

```sh
task verify:vlan-transport CELL="C1 C4" ROWS="XM NAA V01-V20 POST" XDP_MODES=native OFFLOADS=on CNI_SELECT=by-node
```

C1 is the untagged control and the baseline for C4's V09. Everything else in the L column moves to [#1406](https://github.com/datum-cloud/galactic/issues/1406) hardware qualification as an explicit gap, not a pass:

| Moved to #1406                                  | Rows       |
| ----------------------------------------------- | ---------- |
| Cells C2, C3, C5, C6, C4 with other IDs (C4ALT) | Every row  |
| Active-backup bonds (C1AB, C4AB)                | Every row  |
| Generic XDP mode                                | Every row  |
| VLAN receive and transmit offload off           | Every row  |
| Reconfiguration and recovery, in every cell     | V21 to V28 |

The harness still runs all of them: `task verify:vlan-transport` with no filters runs the full matrix.

## Configuration cells

All values are synthetic. Each cell is a complete node configuration; the examples cover no VLAN, two distinct IDs, configurable parents and two VLANs sharing one parent.

| Cell | Public / fabric     | Public logical interface | Fabric logical interface | Example of                                |
| ---- | ------------------- | ------------------------ | ------------------------ | ----------------------------------------- |
| C1   | Untagged / untagged | `bondpub`                | `bondfab`                | No VLAN; existing configuration unchanged |
| C2   | Tagged / untagged   | `bondpub.101`            | `bondfab`                | Public side tagged only                   |
| C3   | Untagged / tagged   | `bondpub`                | `bondfab.202`            | Fabric side tagged only                   |
| C4   | Tagged / tagged     | `bondpub.101`            | `bondfab.202`            | Two distinct IDs on two bond parents      |
| C5   | Tagged / tagged     | `bond0.101`              | `bond0.202`              | Two VLANs sharing one parent              |
| C6   | Tagged / tagged     | `pub0.101`               | `fab0.202`               | Configurable parents: VLANs on plain NICs |

Compute nodes in each cell use the fabric side's mode and ID. In every cell the Galactic settings name only the logical interfaces; no cell sets a mode or VLAN ID in Galactic.

Example settings for C4, on the edge node:

```sh
GALACTIC_GATEWAY_PUBLIC_INTERFACE=bondpub.101
GALACTIC_GATEWAY_INTERNAL_INTERFACES=bondfab.202
GALACTIC_NAT_UPLINK_INTERFACES=bondpub.101,bondfab.202
GALACTIC_CNI_EBPF_INTERFACES=bondfab.202,bondpub.101
```

For C1 the same settings name `bondpub` and `bondfab`, or are left unset where [contract §1](contract.md#1-sides-and-roles) allows auto-detection.

## Wire observation rule

"Public tag" means 101 in C2, C4, C5 and C6, and no tag in C1 and C3. "Fabric tag" means 202 in C3 to C6, and no tag in C1 and C2. Every packet row passes only if:

- frames on the public link carry exactly the public tag;
- frames on the fabric links carry exactly the fabric tag;
- the tenant attachment receives frames with no tag;
- no frame anywhere carries the other side's tag.

## Traffic directions

Run each row in every cell, in native and generic XDP mode where the environment supports native, with receive and transmit VLAN offload on and off.

| ID  | Criterion                     | Executable check and pass condition                                                                                                                                                                                                                                     | Worksheet | Env  | Owner                                                                                                                               |
| --- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- | ---- | ----------------------------------------------------------------------------------------------------------------------------------- |
| V01 | Gateway ingress               | Sequence-numbered TCP and UDP from an external client to an IPv6 VIP and an IPv4 VIP; every packet reaches the backend; wire observation rule holds.                                                                                                                    | P1        | L, H | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                        |
| V02 | DSR return                    | The backend's replies to V01 reach the client through the public side; wire observation rule holds.                                                                                                                                                                     | P3        | L, H | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                        |
| V03 | NAT66 outbound and return     | A tenant opens TCP and UDP flows to an external IPv6 host through the egress shard; both directions deliver; wire observation rule holds.                                                                                                                               | P4, P5    | L, H | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                        |
| V04 | NAT64 outbound and return     | As V03 to an external IPv4 host through the NAT64 prefix.                                                                                                                                                                                                               | P4, P5    | L, H | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                        |
| V05 | Tenant SRv6 between nodes     | Tenant traffic between attachments on two compute nodes and between a compute node and the edge node; both directions deliver; no tag at either tenant.                                                                                                                 | P6, P7    | L, H | [#1402](https://github.com/datum-cloud/galactic/issues/1402)                                                                        |
| V06 | Control plane                 | BGP sessions on each side establish and stay up; ND and ARP resolve on each logical interface; node management traffic works.                                                                                                                                           | P8        | L, H | [#1401](https://github.com/datum-cloud/galactic/issues/1401) baseline, [#1405](https://github.com/datum-cloud/galactic/issues/1405) |
| V07 | Cold and warm neighbours      | Repeat V01 to V04 after flushing the next hop's neighbour entry: the first packets take the kernel fallback (`neigh_fallbacks` rises) and later ones stay in XDP.                                                                                                       | P1, P3–P5 | L    | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                        |
| V08 | MTU, TCP, UDP and ICMP errors | At the side's IP MTU, full-size packets deliver in V01 to V05; one byte over draws the existing Packet Too Big or Fragmentation Needed where the gateway or CNI sends one today, and is otherwise dropped and counted. The wire frame is IP MTU + 18 bytes when tagged. | P1–P7     | L, H | [#1402](https://github.com/datum-cloud/galactic/issues/1402), [#1403](https://github.com/datum-cloud/galactic/issues/1403)          |
| V09 | Throughput and latency        | Per direction, against the untagged baseline: throughput at least 90%, p99 latency at most baseline plus 10%.                                                                                                                                                           | P1–P7     | H, L | [#1406](https://github.com/datum-cloud/galactic/issues/1406)                                                                        |

### Same-node gateway delivery

Required with `GALACTIC_GATEWAY_LOCAL_DELIVERY` on ([contract §3](contract.md#3-same-node-gateway-delivery)).

| ID  | Criterion          | Executable check and pass condition                                                                                                                                                               | Worksheet | Env  | Owner                                                        |
| --- | ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- | ---- | ------------------------------------------------------------ |
| V10 | Same-node delivery | With the only backend on the gateway's node, V01 and V02 deliver; `local_deliveries` rises; the gateway reports `status.localDelivery`; the tenant receives no tag; replies carry the public tag. | P2, P3    | L, H | [#1403](https://github.com/datum-cloud/galactic/issues/1403) |

## Isolation

| ID  | Criterion                                          | Executable check and pass condition                                                                                                                                                                                                                                                                                         | Env  | Owner                                                                                                                                                                                                |
| --- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V11 | Wrong VLAN                                         | Send VIP, shard and SID traffic on each side with a VLAN ID that is not that side's. No Galactic program claims it; no backend, shard or tenant receives it.                                                                                                                                                                | U, L | [#1402](https://github.com/datum-cloud/galactic/issues/1402), [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                           |
| V12 | Priority-tagged, double-tagged, 802.1ad, malformed | As V11 with VLAN ID 0, two tags, an 802.1ad outer tag, and a truncated tag header. None is claimed or delivered.                                                                                                                                                                                                            | U, L | [#1402](https://github.com/datum-cloud/galactic/issues/1402), [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                           |
| V13 | Unexpected tagged or untagged                      | Untagged traffic on a tagged side and tagged traffic on an untagged side, addressed to a VIP, shard or SID: not claimed or delivered. On an untagged side this holds for a tag in packet data ([contract §6 note](contract.md#frame-handling-per-mode)). Valid untagged traffic in untagged mode passes (V01 to V05 in C1). | U, L | [#1402](https://github.com/datum-cloud/galactic/issues/1402), [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                                           |
| V14 | Two VLANs on one parent                            | In C5, run V01 to V05 together, plus V11 between the two VLANs. Each VLAN's traffic is claimed only for its own side, on both tc and XDP paths. How XDP tells the VLANs apart is contract question Q3.                                                                                                                      | L, H | [#1401](https://github.com/datum-cloud/galactic/issues/1401) feasibility, [#1402](https://github.com/datum-cloud/galactic/issues/1402), [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| V15 | Unrelated trunk traffic                            | A third VLAN on a side's parent, carrying ordinary host traffic, reaches its own netdevice in both directions with its own tag; Galactic counters show it unclaimed.                                                                                                                                                        | L, H | [#1402](https://github.com/datum-cloud/galactic/issues/1402)                                                                                                                                         |
| V16 | No leakage, no cross-tenant delivery               | Across every V01 to V15 capture: zero frames with the other side's tag, zero tagged frames at tenants. Two VPCs with identical prefixes on tagged sides: zero cross-VPC packets, including after restart and with cold neighbours. Absolute.                                                                                | L, H | [#1405](https://github.com/datum-cloud/galactic/issues/1405)                                                                                                                                         |

## Validation and diagnostics

| ID  | Criterion                             | Executable check and pass condition                                                                                                                                                                                                                                           | Env  | Owner                                                        |
| --- | ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | ------------------------------------------------------------ |
| V17 | Derived mode is visible               | Each component reports per side: mode, VLAN ID, parent, logical interface and hook targets with XDP mode. Naming the parent where the VLAN netdevice was never created reports that side as untagged, so the mismatch with the intended configuration is visible.             | U, L | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V18 | Invalid configuration is rejected     | Each case in [contract §5](contract.md#validation) fails with an error naming the side, component, interface and rule: nonexistent interface, VLAN ID 0, 802.1ad, missing parent, stacked VLAN, unsupported parent type, both sides on one interface, components disagreeing. | U, L | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V19 | Auto-detection and explicit selection | C1 with settings unset matches C1 with settings named. In C2 to C6, explicit selection is required where both sides exist on the edge node, and auto-detection on a compute node with only a fabric side selects it correctly.                                                | U, L | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V20 | Existing configuration preserved      | A node upgraded with no VLAN configuration and unchanged settings passes V01 to V08 in C1 with the same results as the pre-change baseline.                                                                                                                                   | L    | [#1405](https://github.com/datum-cloud/galactic/issues/1405) |

## Reconfiguration and recovery

Each row follows the procedure in [contract §5](contract.md#reconfiguration), changes one side only while traffic runs on both, and passes if: the changed side recovers within the untagged baseline for the same event plus 1 s; the other side loses no packets; no hook, route or map row names the old netdevice afterwards.

| ID  | Event                                                              | Env  | Owner                                                        |
| --- | ------------------------------------------------------------------ | ---- | ------------------------------------------------------------ |
| V21 | VLAN ID change on one side                                         | L    | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V22 | Parent change on one side                                          | L    | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V23 | Untagged to tagged, and tagged to untagged                         | L    | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V24 | VLAN netdevice deleted and recreated                               | L    | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V25 | Bond member failure and replacement                                | L, H | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V26 | Route and neighbour changes on each side                           | L    | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V27 | Restart of each component, in dispatch and direct XDP attach modes | L, H | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| V28 | Rollback: each of V21 to V23 reversed                              | L    | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |

## Supported and excluded combinations

| Combination                                              | Status                                                                                  |
| -------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| C1 to C6, both XDP modes, VLAN offloads on and off       | Required                                                                                |
| Same-node gateway delivery on a tagged public side       | Required when the flag is on (V10)                                                      |
| Native VLAN plus tagged VLAN on one parent, one per side | Pending an epic decision (contract Q8); not advertised                                  |
| VLAN on a bond member                                    | Excluded: the bond owns its members ([contract §6](contract.md#6-supported-topologies)) |
| Bond modes other than 802.3ad and active-backup          | Not in the required matrix; not advertised                                              |
| QinQ, 802.1ad, stacked VLANs                             | Excluded; V12 and V18 check rejection                                                   |
| Veth parents                                             | Lab only (L), never qualified                                                           |
| Tenant-facing VLANs, bridging between sides              | Excluded by the epic                                                                    |

## Epic criteria coverage

| [#1399](https://github.com/datum-cloud/galactic/issues/1399) "Done when" criterion        | Rows                            |
| ----------------------------------------------------------------------------------------- | ------------------------------- |
| Independent per-side configuration, defaults, validation and ownership                    | V17 to V20, cells C1 to C6      |
| All four combinations pass every direction, with different IDs and no leakage             | V01 to V10, V16                 |
| Packet claims follow the configured transport context; isolation; unrelated trunk traffic | V11 to V16                      |
| Reconfiguration, recreation, bond member changes, route and neighbour changes, restarts   | V21 to V28                      |
| MTU, TCP, UDP, ICMP errors, offloads and PMTU limits                                      | V08, offload runs of V01 to V10 |
| Tests, diagnostics, guidance and hardware evidence; gaps stay explicit                    | V09, V17, every H run           |
