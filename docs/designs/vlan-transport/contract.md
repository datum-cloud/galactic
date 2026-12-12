# Tagged and untagged transport contract

Status: **proposed contract.** Nothing here is qualified. [#1403](https://github.com/datum-cloud/galactic/issues/1403) implements the gateway and NAT hook placement and transmit tagging in [§5](#logical-interface-to-hook-targets); the rest is not implemented yet. The [acceptance matrix](acceptance.md) lists the checks that must pass, and the [packet-path worksheet](packet-paths.md) traces each required direction. Issue [#1400](https://github.com/datum-cloud/galactic/issues/1400) delivers this design under epic [#1399](https://github.com/datum-cloud/galactic/issues/1399).

Source facts below were read at `main` commit `c504549a` and at `integration/galactic-worker` commit `bfd69e9c`. A statement marked **Assumption** has not been observed on a running kernel; the question it raises is assigned in [§10](#10-facts-assumptions-and-open-questions).

## Scope

An edge node has two routed transport segments:

- the **public side**: the routed adjacency between the external router and the edge node's public interface;
- the **fabric side**: the links between the edge node and compute nodes, and between compute nodes, that carry SRv6.

Each side independently uses one 802.1Q tag (tagged mode) or none (untagged mode). The four combinations are untagged/untagged, tagged/untagged, untagged/tagged and tagged/tagged, written public/fabric. Tagged/tagged may use different VLAN IDs on the two sides.

These are routed segment boundaries. The transport VLAN is never tenant identity, never bridged and never translated between sides. Tenant routing stays SRv6 with EVPN Type 5 and existing VPC policy. Out of scope: tenant VLAN attachments, VLAN-to-VPC APIs or CRDs, tenant Layer 2 extension, QinQ, external interconnect provisioning ([#631](https://github.com/datum-cloud/galactic/issues/631)) and the provider attachment model of [#992](https://github.com/datum-cloud/galactic/issues/992).

### Implementation base

[#1401](https://github.com/datum-cloud/galactic/issues/1401) to [#1405](https://github.com/datum-cloud/galactic/issues/1405) implement against `main`. The Worker integration branch ([#1430](https://github.com/datum-cloud/galactic/issues/1430)) changes the same datapath files and adds VLAN behaviour of its own. [§9](#9-main-and-the-worker-branch) and the [worksheet](packet-paths.md#worker-branch-paths) cover those paths so that the per-side rules still hold when that branch lands on `main`.

## 1. Sides and roles

Each side has four properties. None is node-wide, and no property of one side is read from the other.

| Property          | Tagged mode                                     | Untagged mode                   |
| ----------------- | ----------------------------------------------- | ------------------------------- |
| Logical interface | The VLAN netdevice, such as `bondpub.101`       | The NIC or bond, such as `pub0` |
| Parent            | The NIC or bond the VLAN netdevice sits on      | None: the interface itself      |
| VLAN ID           | The VLAN netdevice's ID, 1 to 4094              | None                            |
| Mode              | Tagged, because the logical interface is a VLAN | Untagged                        |

Galactic components map to the sides through these settings:

| Component          | Public side                                                                                                                         | Fabric side                                                          |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `galactic-gateway` | `GALACTIC_GATEWAY_PUBLIC_INTERFACE` (`edge_lb`)                                                                                     | `GALACTIC_GATEWAY_INTERNAL_INTERFACES` (`edge_return`)               |
| `galactic-nat`     | Listed in `GALACTIC_NAT_UPLINK_INTERFACES` (returns)                                                                                | Listed in `GALACTIC_NAT_UPLINK_INTERFACES` (tenant traffic)          |
| `galactic-cni`     | Listed in `GALACTIC_CNI_EBPF_INTERFACES` and named by `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` (DSR return; same-node gateway delivery) | The other entries in `GALACTIC_CNI_EBPF_INTERFACES` (`usid_ingress`) |

The settings are defined in `internal/config/gateway.go:39`, `:51`, `internal/config/nat.go:54` and `internal/config/cni.go:35`, `:54`. A compute node has only a fabric side.

`galactic-cni`'s one list can hold both sides, so `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` marks which entry is public, for every node or per node. It names an interface, never a mode or VLAN ID. Unset, every entry is unassigned and the DSR return takes the first one with a neighbor, which is correct only where a node has one side or both share an interface.

Rules:

1. **Explicit selection when detection is ambiguous.** Unset, `galactic-cni` and `galactic-nat` auto-detect the interfaces that carry the IPv6 default route and BGP-learned routes (`ResolveInterfaces` and `DetectUplinks`, `internal/plumbing/ebpf/attach/interfaces.go:66`, `:95`). Auto-detection cannot tell public from fabric. On an edge node whose two sides use different logical interfaces, the operator names every interface of both sides explicitly. Auto-detection stays supported where a node has one side, or where both sides share one untagged interface as they do today.
2. **No side overwrites the other.** The public and fabric logical interfaces of one node must be different netdevices. `galactic-gateway` already refuses internal interfaces that resolve onto its public targets (`cmd/galactic-gateway/gateway.go:158`); the same rule applies to every component and to tagged sides. Two VLANs on one parent are different netdevices and are allowed (see [§6](#6-supported-topologies)). `galactic-nat` has no public and fabric split, so for it the rule means refusing an uplink listed twice, as `sides_overlap` ([#1548](https://github.com/datum-cloud/galactic/pull/1548)).
3. **No shared-ID assumption.** No component compares or copies a VLAN ID between sides. A side's ID is read only from its own logical interface.

## 2. Routed public adjacency

The public side is an ordinary routed link. Infrastructure configures both ends. Galactic does not manage the external router.

| Concern                       | Contract                                                                                                                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Addressing                    | The node's public addresses, gateway VIP next hops and NAT public addresses are configured on the public logical interface: the VLAN netdevice in tagged mode, the NIC or bond in untagged mode.  |
| ARP and ND                    | Answered by the kernel on the logical interface. The kernel inserts the tag on transmit and removes it on receive.                                                                                |
| Routing and BGP               | Sessions run over the logical interface's addresses. FRR configuration ownership is unchanged; FRR does not know whether a side is tagged.                                                        |
| Gateway ingress               | `edge_lb` must claim VIP traffic received on the public side in either mode. Today it classifies only an untagged Ethernet header ([worksheet P1](packet-paths.md#main-paths)).                   |
| DSR return                    | A backend reply leaves through the public side with that side's tag, or none in untagged mode, and never with a fabric tag.                                                                       |
| NAT66 and NAT64               | Translated outbound traffic leaves through the public side with that side's tag. Returns received on the public side are claimed in either mode.                                                  |
| FIB and neighbour context     | Every route and neighbour entry for the public next hop is on the logical interface. XDP and tc programs take the next hop from `bpf_fib_lookup` or a map filled from those routes.               |
| Tag termination and insertion | Received: the public tag is removed before a packet is encapsulated toward the fabric or delivered to a tenant. Sent: the public tag is added only to packets that leave through the public side. |

Matching external-router configuration, as an example of what infrastructure provides (synthetic values):

```text
interface to-edge-a.101
  encapsulation dot1q 101
  ipv6 address 2001:db8:100::1/64
  ip address 192.0.2.1/24
router bgp 64500
  neighbor 2001:db8:100::a remote-as 64501
```

The edge node's matching public logical interface is `bondpub.101` with `2001:db8:100::a/64` and `192.0.2.10/24`. In untagged mode the router port carries no `encapsulation` line and the edge node uses `bondpub` directly.

## 3. Same-node gateway delivery

Same-node gateway delivery is **in the required matrix when `GALACTIC_GATEWAY_LOCAL_DELIVERY` is on** (`internal/config/gateway.go:116`; off by default).

On `main`, `edge_lb` hands a packet for a backend on its own node to the kernel with `XDP_PASS` after pushing the outer header, and `usid_ingress` on the public interface claims it ([gateway packet paths](../../gateway/packet-paths.md#packet-path-internalplumbingebpfedgeprogedgedsrc-program-edge_lb)). The gateway reports `status.localDelivery` only while `usid_ingress` is attached to the public interface and, for a VLAN or bond, every member under it (`usidIngressAttached`, `cmd/galactic-gateway/encapsource.go:190`, through `attach.IngressAttachedTo`, `internal/plumbing/ebpf/attach/health.go:98`).

Required tag handling on a tagged public side:

1. `edge_lb` claims the tagged VIP packet as it does an untagged one.
2. The packet handed up with `XDP_PASS` keeps the public side's tag context, so the kernel delivers it to the public VLAN netdevice's receive path and not to the parent's.
3. `usid_ingress` claims it on the public VLAN netdevice ahead of any cluster CNI program there: it runs at the head of that interface's tcx chain, or in clsact on a kernel without tcx ([CNI architecture](../../cni/architecture.md)). It decapsulates it and removes the tag (`bpf_skb_vlan_pop`, `internal/plumbing/ebpf/prog/usid.c:4479`).
4. The tenant receives the inner packet with no tag. The reply follows the DSR return rules in [§2](#2-routed-public-adjacency).

Until its rows in the [matrix](acceptance.md#same-node-gateway-delivery) pass, the flag is not qualified on a tagged public side, and the [gateway configuration](../../gateway/configuration.md) says so.

## 4. Selecting the mode

There is one authoritative configuration path:

1. **Infrastructure** creates and persists the VLAN netdevice (tagged mode) or leaves the NIC or bond as it is (untagged mode), assigns addresses and configures the external router to match.
2. **Galactic** is pointed at each side's logical interface through the settings in [§1](#1-sides-and-roles), or auto-detects it where [§1](#1-sides-and-roles) allows.
3. **Galactic derives** the mode, VLAN ID and parent from the selected interface through netlink. A VLAN netdevice is tagged with its own ID and parent; anything else is untagged.

There is no Galactic setting for mode or VLAN ID. A second copy of transport identity could disagree with the netdevice, and infrastructure already owns the netdevice. No ID or interface name is hard-coded.

When no VLAN is configured anywhere, every side derives untagged and existing configuration keeps working unchanged.

### Failure this design accepts

Because the mode is derived, an operator who intended tagged mode but whose provisioning never created the VLAN netdevice, and who named the parent instead, gets a node that runs **untagged without error**. The external router then drops or misroutes traffic on that side.

Galactic cannot detect this from local state alone. Instead, each component reports its derived per-side mode, VLAN ID, parent and resolved hook targets in its startup log and its diagnostics, so the mismatch with the intended configuration is visible. [#1404](https://github.com/datum-cloud/galactic/issues/1404) owns the diagnostic surface; [acceptance row V17](acceptance.md#validation-and-diagnostics) checks it.

## 5. Validation and reconfiguration

### Validation

Galactic validates each side's derived configuration at startup and on every re-resolution. A failure names the side, the component, the interface and the rule.

| Case                                                                | Required behaviour                                                                                                                                        |
| ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Selected interface does not exist                                   | Fail startup with the side and the name. Today `galactic-cni` logs and passes an unresolvable override through (`expandBondSlaves`, `interfaces.go:304`). |
| VLAN ID outside 1 to 4094 (0 is priority-tagged, 4095 reserved)     | Fail: not a usable transport VLAN.                                                                                                                        |
| VLAN protocol 802.1ad (`0x88a8`)                                    | Fail: QinQ is excluded.                                                                                                                                   |
| Parent missing or unresolvable                                      | Fail: tagged mode needs a parent to attach physical hooks to.                                                                                             |
| Parent is itself a VLAN (stacked tags)                              | Fail: QinQ is excluded.                                                                                                                                   |
| Parent is not a NIC or bond                                         | Fail, except a veth parent in a test environment, which is accepted and never qualified.                                                                  |
| Public and fabric resolve to the same logical interface             | Fail: one side would overwrite the other ([§1](#1-sides-and-roles) rule 2).                                                                               |
| One side's logical interface is the parent of the other side's VLAN | Not in the required matrix. Pending an epic decision ([§10](#10-facts-assumptions-and-open-questions) Q8).                                                |
| Components on one node disagree about a side's logical interface    | Fail the later component's readiness with both values.                                                                                                    |

### Logical interface to hook targets

Each component turns a side's logical interface into hook targets and tag context:

| Logical interface | tc ingress (`usid_ingress`, today)        | XDP (`edge_lb`, `edge_return`, NAT, today) | Tag context for the hook                                                                        |
| ----------------- | ----------------------------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| NIC               | The NIC                                   | The NIC                                    | None                                                                                            |
| Bond              | The bond and its members                  | The members (`bond.XDPTargets`)            | None                                                                                            |
| VLAN on a NIC     | The VLAN netdevice                        | The VLAN netdevice, always in generic mode | None at the hook. For transmit, `vlan_egress` maps the VLAN netdevice to its parent and VLAN ID |
| VLAN on a bond    | The VLAN netdevice and the bond's members | The VLAN netdevice, always in generic mode | As above, with the bond as the parent                                                           |

The tc column is `expandBondSlaves` and `vlanBondMaster` (`interfaces.go:304`, `:365`). The XDP column is `edgeattach.ResolveTargets` and `natattach.ResolveTargets` (`internal/plumbing/ebpf/edgeattach/attach.go:150`, `internal/plumbing/ebpf/natattach/attach.go:138`), which expand bonds but not VLANs.

A tagged side's XDP hooks run on its VLAN netdevice in generic mode, whatever the host's mode ([#1403](https://github.com/datum-cloud/galactic/issues/1403); `xdpmode.ForLink`). The kernel offers a VLAN netdevice no native XDP, and generic XDP runs there after the kernel has matched the frame's VLAN ID and removed the tag, whatever the parent's receive VLAN offload. So the programs never parse a transport tag, each side's hook sees only its own VLAN, and the shared XDP dispatcher stays free of packet parsing. Every other interface keeps the host's mode.

On transmit, `bpf_fib_lookup` names the VLAN netdevice, and a native redirect to it drops every frame (#1401 Q4). `edgedsr.c` and `nat.c` look the egress interface up in their `vlan_egress` map, which each component fills from netlink for its configured sides only (`internal/plumbing/ebpf/vlanegress`). For a tagged side's VLAN netdevice the program pushes exactly that side's tag and leaves through the parent, with `XDP_TX` when the parent is the ingress interface. A bond parent receives the redirect on the bond master, which transmits in both modes. The VLAN ID is derived from the netdevice, never from a separate setting.

### Reconfiguration

Seamless live migration is not assumed. Each change below affects only the side it names; the other side keeps forwarding.

| Change on one side                                   | Procedure                                                                                                                                                                                                       | Expected interruption on that side                                       |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| VLAN ID change                                       | 1. Change the external router. 2. Infrastructure replaces the VLAN netdevice. 3. Update the Galactic setting if the name changed. 4. Restart `galactic-cni`, `galactic-gateway` and `galactic-nat` on the node. | From the netdevice's removal until the restarted components report ready |
| Parent change                                        | As above, with the new parent                                                                                                                                                                                   | As above                                                                 |
| Untagged to tagged, or tagged to untagged            | As above; the setting moves between the parent and the VLAN netdevice                                                                                                                                           | As above                                                                 |
| VLAN netdevice recreated with the same ID and parent | Restart the same components                                                                                                                                                                                     | As above                                                                 |
| Bond member replaced or failed                       | No action; hooks follow bond membership                                                                                                                                                                         | Bounded by bond failover, measured against the untagged baseline         |

A restart must leave no stale hooks, routes or map rows that name the old netdevice. Rollback is the same procedure with the old values. The XDP dispatcher's links are pinned and outlive the restart, so `galactic-gateway` and `galactic-nat` retire their roles from every interface they no longer select, and detach the dispatcher wherever no Galactic role is left ([#1552](https://github.com/datum-cloud/galactic/issues/1552); [XDP mode](../../operations/xdp-attach-mode.md#interfaces-a-component-no-longer-selects)).

Each component also reconciles a change that keeps the selected names. On a netlink link event, `galactic-cni`'s watch loop re-attaches `usid_ingress` by name and rewrites `transport_vlan_table`, and `galactic-gateway` and `galactic-nat` re-resolve their XDP targets and rewrite `vlan_egress`. All three derive the side through `internal/plumbing/transport` and rewrite each ifindex-keyed map in full, so a deleted VLAN's row goes away and a reused ifindex never keeps another device's tag context. Each reports the derived side and every change (`recreated`, `vlan_id_changed`, `parent_changed`, `members_changed`, `mode_changed`) in its log and in `galactic_transport_side_changes_total`, and each refusal in `galactic_transport_validation_failures_total`. Root tests cover the map rewrite after recreation; recovery time without a restart is unmeasured until [#1405](https://github.com/datum-cloud/galactic/issues/1405)'s lab pass, so the restart above stays the documented procedure.

## 6. Supported topologies

| Topology                                                     | Untagged mode                              | Tagged mode                                                                                                                                                  |
| ------------------------------------------------------------ | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Single NIC                                                   | Required                                   | VLAN on the NIC: required                                                                                                                                    |
| Bond, LACP (802.3ad) or active-backup                        | Required                                   | VLAN on the bond: required                                                                                                                                   |
| Two VLANs on one parent (one per side)                       | Not applicable                             | Required for tc and XDP paths. Each side's XDP hook runs on its own VLAN netdevice, which isolates them ([§10](#10-facts-assumptions-and-open-questions) Q3) |
| An untagged side on the parent of the other side's VLAN (Q8) | Not supported                              | Not supported: XDP on that parent sees a frame whose tag is in skb metadata as untagged, so it cannot keep the VLAN's traffic out of the untagged side       |
| VLAN on a bond member                                        | Not applicable                             | Excluded: the bond owns its members                                                                                                                          |
| Other bond modes                                             | Not in the required matrix; not advertised | Not in the required matrix; not advertised                                                                                                                   |
| QinQ, 802.1ad, stacked VLANs                                 | Not applicable                             | Excluded                                                                                                                                                     |

Other requirements:

- **XDP mode.** Native and generic both apply. `xdpmode` picks one mode per host (`internal/plumbing/ebpf/xdpmode/mode.go:121`; generic where a `bnxt_en` NIC is present, or as `GALACTIC_XDP_MODE` forces it). That mode applies to every untagged side's hooks. A tagged side's hooks always run in generic mode on its VLAN netdevice ([§5](#logical-interface-to-hook-targets)). Every required row runs in both host modes where the environment supports native XDP.
- **Offloads.** Required with receive VLAN offload (`rx-vlan-offload`) on and off, and transmit VLAN offload (`tx-vlan-offload`) on and off. With receive offload on, the tag is in skb metadata at tc and, for native XDP, outside packet data; with it off, the tag is in packet data. Checksum and segmentation offloads keep their current support.

### Frame handling per mode

| Frame received on a side          | Untagged mode                                                           | Tagged mode                                                                  |
| --------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Untagged                          | Processed                                                               | Not claimed by any Galactic program; the kernel handles it as parent traffic |
| Tagged with this side's ID        | Not claimed; the kernel handles it (no VLAN netdevice exists); see note | Processed                                                                    |
| Tagged with another ID            | Not claimed; see note                                                   | Not claimed; delivered to that VLAN's own netdevice or dropped by the kernel |
| Priority-tagged (VLAN ID 0)       | Not claimed                                                             | Not claimed                                                                  |
| Two tags, or 802.1ad outer tag    | Not claimed                                                             | Not claimed                                                                  |
| Malformed tag or truncated header | Not claimed                                                             | Not claimed                                                                  |

"Not claimed" means no Galactic program forwards, translates or delivers the frame to a tenant. It continues to the kernel unchanged, so unrelated trunk traffic keeps its intended path. A Galactic program never forwards a frame between the two sides at Layer 2, and never delivers a frame to a tenant with a transit tag.

Other programs on the parent, such as a cluster CNI's VLAN filter, are outside this contract and can still drop a VLAN's frames there, for example until they admit a VLAN netdevice added later. `TestVLANTransport_UnrelatedVLANHostTraffic` (`internal/plumbing/ebpf/edgeattach`) shows Galactic's own hooks carry such a VLAN both ways.

**Note: receive VLAN offload on an untagged side.** The two noted rows hold when the tag is in packet data. With receive VLAN offload on, a single 802.1Q tag is in skb metadata, which native XDP on the untagged side's interface cannot read. The side may then claim the frame as untagged when it is addressed to that side's VIP, shard or SID. This is accepted:

- Q8 excludes any other VLAN on an untagged side's parent, so such a frame can only come from the one peer on that link.
- It reaches only what the same peer reaches untagged, and tenant isolation is unaffected.

[Acceptance row V13](acceptance.md#isolation) stays strict for a tag in packet data. A device-bound program could read the tag with `bpf_xdp_metadata_rx_vlan_tag` and close the gap. That is a possible [#1406](https://github.com/datum-cloud/galactic/issues/1406) follow-up, only if a target NIC needs it.

## 7. Ownership

| Resource                                          | Owner                                                       |
| ------------------------------------------------- | ----------------------------------------------------------- |
| VLAN netdevice creation and persistence           | Infrastructure provisioning                                 |
| External router interface and BGP configuration   | Infrastructure                                              |
| Addresses on each side's logical interface        | Infrastructure                                              |
| Fabric routing (FRR)                              | Unchanged: [fabric routing](../../fabric-routing/README.md) |
| Side selection settings                           | The component's deployment configuration                    |
| tc and XDP hooks, the shared XDP dispatcher, maps | The Galactic component that attaches them, as today         |
| Per-VLAN tag context in maps                      | Derived by the component that needs it, from netlink only   |
| Attachment coverage and tenant isolation          | Unchanged: SRv6 VPC routing, EVPN Type 5 and traffic policy |

Galactic creates no VLAN netdevice and adds no tenant VLAN CRD or provider attachment lifecycle.

## 8. Requirements

### MTU and frame capacity

A side's IP MTU is the logical interface's MTU. In tagged mode the frame on the wire is 4 bytes longer than in untagged mode at the same IP MTU, so the parent and every switch port on the path must carry IP MTU + 18 (Ethernet header, tag and FCS) bytes. The kernel keeps a VLAN netdevice's MTU at or below its parent's.

The datapath sizes its clamps from the MTU of the interfaces it attaches to, or from an explicit value ([`GALACTIC_CNI_TCP_MSS_CLAMP`](../../cni/environment-variables.md#galactic_cni_tcp_mss_clamp)). Where hooks attach to both a VLAN netdevice and its parent's members, the smallest MTU wins. Existing PMTU limits remain: Packet Too Big and Fragmentation Needed are sent only where the [gateway](../../gateway/packet-paths.md) and [CNI](../../cni/environment-variables.md) already send them. This contract does not add PMTU discovery.

### Required directions

Every row of the [worksheet](packet-paths.md) is required in every mode combination: gateway ingress, DSR return, same-node delivery (flag on), NAT66 and NAT64 outbound and return, tenant SRv6 ingress and egress, control-plane traffic on each side, and unrelated trunk traffic. TCP, UDP and applicable ICMP errors are each exercised. Cold-neighbour fallback and warm-neighbour forwarding are each exercised where the path has both.

### Measurement and recovery targets

Targets are relative to the untagged baseline that [#1401](https://github.com/datum-cloud/galactic/issues/1401) measures on the same environment, XDP mode and offload settings. A tagged result is compared only with that baseline.

| Measure                                             | Target                                                    | Reason                                                                                                                               |
| --------------------------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Cross-side tag leakage                              | Zero frames                                               | Absolute: a leaked tag breaks the routed boundary                                                                                    |
| Cross-tenant delivery                               | Zero packets                                              | Absolute: tenant isolation                                                                                                           |
| Throughput per direction                            | At least 90% of the untagged baseline                     | The tag adds 4 bytes, under 0.3% of a 1500-byte frame. A larger loss means the path changed, such as a fallback to the kernel stack. |
| Latency, p99 per direction                          | At most the untagged p99 plus 10%                         | As above                                                                                                                             |
| Recovery after each event in [§5](#reconfiguration) | At most the untagged baseline for the same event plus 1 s | Tagging must not add a recovery step. The 1 s covers netdevice recreation and the 20 ms sampling uncertainty.                        |

On a host whose mode is native, a tagged side runs its XDP hooks in generic mode on its VLAN netdevice, which builds an skb for every frame before the program runs. Its throughput and latency may therefore miss the targets above against a native untagged baseline, even though nothing falls back to the kernel stack. This cost is accepted. A host already in generic mode, such as one with a `bnxt_en` NIC, pays nothing extra.

The [lab](../../archive/benchmarks/vlan-transport-acceptance-2026-11-30.md) measured it on veth bonds in cell C4, against the earlier C1 baseline of its smoke pass: 64% to 75% of the untagged tenant throughput, 89% to 92% for NAT, and a p99 latency 9% to 17% higher. [#1406](https://github.com/datum-cloud/galactic/issues/1406) measures it on the target hardware.

[#1401](https://github.com/datum-cloud/galactic/issues/1401) records the baselines. If a baseline itself fails, it is discovery evidence, not acceptance, and the target is revisited in the epic.

### Diagnostics

Each component reports, per side: derived mode, VLAN ID, parent, logical interface, hook targets with their XDP mode, and the reason for any validation failure. Counters for unclaimed tagged frames and for redirect transmit drops (`internal/plumbing/ebpf/xmitdrops`) are visible per interface.

### Environments

| Environment                                                   | Purpose                                                       | Owner                                                                                                                                                      |
| ------------------------------------------------------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unit and root tests (`task test:unit`, `task test:unit-root`) | Validation, map contents, program behaviour with test packets | [#1402](https://github.com/datum-cloud/galactic/issues/1402) to [#1404](https://github.com/datum-cloud/galactic/issues/1404)                               |
| Containerlab with a tagged variant                            | Every matrix row on veth-backed bonds, generic and native XDP | Variant created by [#1401](https://github.com/datum-cloud/galactic/issues/1401), automated by [#1405](https://github.com/datum-cloud/galactic/issues/1405) |
| Hardware with target NICs                                     | Offloads, native XDP and performance targets                  | [#1406](https://github.com/datum-cloud/galactic/issues/1406); the environment is an open epic decision                                                     |

## 9. Main and the Worker branch

The contract applies to `main`. The Worker branch adds VLAN behaviour on the same files; the table records how each path relates to the contract.

| Worker branch behaviour                                                                                                                                                                                                                       | On `main` | Contract position                                                                                                                                       |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nat_vlan_egress` (`natprog/nat.c:745`): for a Local forward whose route leaves through a VLAN netdevice, `vlan_push_if_needed` (`nat.c:1388`) pushes the tag and redirects to the lower device, because native XDP cannot redirect to a VLAN | No        | Consistent: the public tag is inserted only for traffic leaving through the public side. Covered by worksheet W1.                                       |
| `syncVLANs` (`cmd/galactic-nat/workerlocal.go:166`) fills `nat_vlan_egress` from every host VLAN, accepting 802.1Q and 802.1ad (`VLANTable`, `internal/plumbing/ebpf/natmap/local.go`)                                                        | No        | **Conflict:** this contract rejects 802.1ad. Reconcile when [#1430](https://github.com/datum-cloud/galactic/issues/1430) lands.                         |
| `local_rx` receivers (`receiverDevices`, `internal/worker/local/kernel.go:695`): the VLANs above a dispatcher interface or its bond when any exist, otherwise the interface; `lt_rx` maps each receiver to its reply device                   | No        | Consistent: the public logical interface is the receiving device. Covered by worksheet W2.                                                              |
| `local_pair_rx` pops a tag left in skb metadata by a generic-XDP redirect ([#1497](https://github.com/datum-cloud/galactic/pull/1497), fixing [#1488](https://github.com/datum-cloud/galactic/issues/1488); `localprog/local.c:763`)          | No        | Required: a tenant never receives a transit tag. Covered by worksheet W3.                                                                               |
| Worker contract VLAN constraints (`docs/worker/contract.md`, Local handoffs)                                                                                                                                                                  | No        | Adopted: native XDP does not attach to a VLAN netdevice; with receive offload, XDP on the lower device sees frames untagged and selects by destination. |
| Handoff rig VLAN cells (`deploy/containerlab/scripts/handoff-observe.sh`, VLAN ID 120 on a veth)                                                                                                                                              | No        | Supporting evidence only: veth parents are not qualified. Covered by worksheet W4.                                                                      |

The Worker branch adds no setting that selects a VLAN or an interface, so [§4](#4-selecting-the-mode) applies unchanged.

## 10. Facts, assumptions and open questions

Source facts used by this contract:

- `edge_lb`, `edge_return` and `nat_ingress` classify only Ethernet type IPv4 or IPv6 (`internal/plumbing/ebpf/edgeprog/edgedsr.c:1306`, `:1472`; `internal/plumbing/ebpf/natprog/nat.c:3068`). A frame whose tag is in packet data is not claimed.
- `usid_ingress` pops a metadata tag after decapsulation (`bpf_skb_vlan_pop` in `usid.c`). A single 802.1Q tag never reaches it in packet data: the kernel moves it into `skb->vlan_tci` before tc ingress whatever the offload settings ([baseline](../../archive/benchmarks/vlan-transport-baseline-2026-11-30.md#finding-a-single-8021q-tag-never-reaches-tc-ingress-in-the-frame)). Only a second tag, or the tag under an 802.1ad outer tag, stays in the frame; it fails the ethertype check and is not claimed, as [§6](#frame-handling-per-mode) requires.
- `usid_ingress` claims a frame only when its tag, or its lack of one, is in the receiving interface's `transport_vlan_table` row, derived from the selected interfaces by `attach.SyncTransport` ([#1402](https://github.com/datum-cloud/galactic/issues/1402)).
- Tenant egress redirects to the interface its route uses (`EgressRouteTable.Register`, `PublicUplink.Set`, `internal/plumbing/ebpf/egressroutemap/egressroute.go:349`, `:667`). A route through a VLAN netdevice names that netdevice.
- XDP attach in native mode refuses an interface the kernel reports without native support (`checkNativeXDPSupport`, `internal/plumbing/ebpf/xdpattach/gate.go:78`).
- `main` has no tagged lab topology; `deploy/containerlab` builds untagged bonds.

Open feasibility questions. Each is assigned. Q1, Q3 and Q8 are settled, as each row says.

| ID  | Question                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Owner                                                                                                                      |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Q1  | Where do XDP hooks attach for a tagged side: the VLAN netdevice in generic mode, or the parent or members with the tag handled in the program? **Resolved:** on the VLAN netdevice, always in generic mode ([§5](#logical-interface-to-hook-targets)).                                                                                                                                                                                                                           | [#1401](https://github.com/datum-cloud/galactic/issues/1401), [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| Q2  | With receive offload on and off, where is the tag at each hook (packet data or metadata), and does `XDP_PASS` keep it so the kernel delivers to the VLAN netdevice?                                                                                                                                                                                                                                                                                                              | [#1401](https://github.com/datum-cloud/galactic/issues/1401)                                                               |
| Q3  | How does XDP isolate two VLANs sharing one parent when, with receive offload, XDP on the parent sees both untagged? **Resolved:** no Galactic XDP hook runs on a tagged side's parent. Each side's hook runs on its own VLAN netdevice, after the kernel matched the VLAN ID. The device-bound VLAN metadata kfunc was rejected: the kernel keeps device-bound programs out of program arrays, which the dispatcher and NAT tail calls need, and it has no generic-mode support. | [#1401](https://github.com/datum-cloud/galactic/issues/1401), [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| Q4  | Does an XDP redirect to a VLAN netdevice transmit in generic mode, and with the tag? Does `bpf_fib_lookup` return the VLAN netdevice for a route through it?                                                                                                                                                                                                                                                                                                                     | [#1401](https://github.com/datum-cloud/galactic/issues/1401)                                                               |
| Q5  | Does a tc `bpf_redirect` to a VLAN netdevice insert the tag on every parent type and offload setting?                                                                                                                                                                                                                                                                                                                                                                            | [#1401](https://github.com/datum-cloud/galactic/issues/1401)                                                               |
| Q6  | Same-node delivery: does a tagged packet handed up from `edge_lb` reach `usid_ingress` with its tag context intact?                                                                                                                                                                                                                                                                                                                                                              | [#1401](https://github.com/datum-cloud/galactic/issues/1401)                                                               |
| Q7  | The Worker branch rewrites `nat_vlan_egress` only when a pair is programmed. Is a VLAN netdevice created later picked up, and how fast? (Inferred from source, not observed.)                                                                                                                                                                                                                                                                                                    | [#1404](https://github.com/datum-cloud/galactic/issues/1404)                                                               |
| Q8  | Is an untagged side on the same parent as the other side's VLAN (a native VLAN plus a tagged VLAN on one trunk) supported? **Not supported:** the untagged side's XDP hook runs on that parent and sees the VLAN's frames as untagged whenever the tag is in skb metadata, so it cannot keep the other side's traffic out ([§6](#6-supported-topologies)).                                                                                                                       | [#1399](https://github.com/datum-cloud/galactic/issues/1399), [#1403](https://github.com/datum-cloud/galactic/issues/1403) |

[#1401](https://github.com/datum-cloud/galactic/issues/1401) answers Q1 to Q6 before [#1402](https://github.com/datum-cloud/galactic/issues/1402) and [#1403](https://github.com/datum-cloud/galactic/issues/1403) start. The [baseline report](../../archive/benchmarks/vlan-transport-baseline-2026-11-30.md#answers-to-the-contracts-questions) records the answers and labels each as probe-measured or source-inferred.
