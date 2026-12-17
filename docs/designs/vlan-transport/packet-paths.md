# Tagged and untagged transport packet paths

Status: **proposed worksheet** for the [transport contract](contract.md). It records today's code paths and the tag handling each must have. It is not observed evidence; [#1401](https://github.com/datum-cloud/galactic/issues/1401) measures each path, and the [acceptance matrix](acceptance.md) holds the pass conditions.

Source references are to `main` commit `c504549a` unless marked Worker, which is `integration/galactic-worker` commit `bfd69e9c`. Each field is marked:

- **Fact**: read from source at those commits;
- **Required**: what the contract requires, whatever the implementation;
- **Assumption**: expected kernel behaviour not yet observed, with the [contract question](contract.md#10-facts-assumptions-and-open-questions) that settles it.

Names follow the [contract's examples](contract.md#2-routed-public-adjacency): the public logical interface is `bondpub.101` (tagged) or `bondpub` (untagged), and the fabric logical interface is `bondfab.202` or `bondfab`.

## Main paths

### P1. Gateway ingress: external client to VIP

| Field                      | Value                                                                                                                                                                                                                                                           |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact: `edge_lb` (XDP, `internal/plumbing/ebpf/edgeprog/edgedsr.c:1298`) on the targets `edgeattach.ResolveTargets` returns for `GALACTIC_GATEWAY_PUBLIC_INTERFACE`: a bond's members, or the named interface, including a VLAN netdevice.                       |
| Packet representation      | Fact: classifies only Ethernet type IPv4 or IPv6 (`edgedsr.c:1306`). Assumption (Q1, Q2): with receive offload, native XDP on a member sees the frame untagged; without it, the tag is in packet data and the frame is not claimed.                             |
| FIB and neighbour context  | Fact: pushes the outer IPv6 header toward the backend's uSID and calls `bpf_fib_lookup` (`push_outer_header`, `edgedsr.c:743`). Required: the lookup resolves through the fabric logical interface.                                                             |
| Actual transmit interface  | Fact: `XDP_TX` when the lookup returns the ingress interface, otherwise `bpf_redirect` to the returned interface. Assumption (Q4): for a tagged fabric the lookup returns the VLAN netdevice, which native XDP cannot transmit on.                              |
| Tag removal, insertion     | Required: the public tag is gone and the fabric tag (tagged fabric) or none (untagged fabric) is on the wire.                                                                                                                                                   |
| Kernel-stack continuation  | Fact: with no neighbour entry (`BPF_FIB_LKUP_RET_NO_NEIGH`, `edgedsr.c:799`) the encapsulated packet goes to the kernel with `XDP_PASS` and is counted in `neigh_fallbacks`. Assumption (Q2): the kernel then sees it as received on the public VLAN netdevice. |
| Coverage                   | `main` and Worker (Worker changes `edgedsr.c` but adds no VLAN handling there).                                                                                                                                                                                 |

### P2. Same-node gateway delivery (`GALACTIC_GATEWAY_LOCAL_DELIVERY` on)

| Field                      | Value                                                                                                                                                                                                                                                  |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Ingress program, interface | Fact: `edge_lb` on the public targets, as P1. Then `usid_ingress` (tc, `internal/plumbing/ebpf/prog/usid.c:4223`) on the public interface and every member under it.                                                                                   |
| Packet representation      | Fact: `edge_lb` pushes the outer header and returns `XDP_PASS` without a FIB lookup for a backend whose uSID shares the node's Block and Node ID; the handoff is counted in `local_deliveries`. Assumption (Q6): the tag context survives the handoff. |
| FIB and neighbour context  | Fact: none in XDP. `usid_ingress` resolves the tenant attachment from its own maps.                                                                                                                                                                    |
| Actual transmit interface  | Fact: the tenant attachment's veth or tap.                                                                                                                                                                                                             |
| Tag removal, insertion     | Fact: `usid_ingress` calls `bpf_skb_vlan_pop` after decapsulation (`usid.c:4479`). Required: the tenant receives no tag.                                                                                                                               |
| Kernel-stack continuation  | Fact: the whole path crosses the kernel between the two programs; the reply follows P3 from the same node.                                                                                                                                             |
| Coverage                   | `main`. Required only when the flag is on ([contract §3](contract.md#3-same-node-gateway-delivery)).                                                                                                                                                   |

### P3. DSR return: backend to external client

| Field                      | Value                                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact: on the backend's node, `usid_egress` (tc, `usid.c:5870`) rewrites the source to the VIP and sends the reply unencapsulated. On an edge node it crosses, `edge_return` (XDP, `edgedsr.c:1464`) on the targets of `GALACTIC_GATEWAY_INTERNAL_INTERFACES`.                                                                                                                                                          |
| Packet representation      | Fact: `edge_return` classifies only Ethernet type IPv4 or IPv6 (`edgedsr.c:1472`). Assumption (Q1, Q2): as P1, for the fabric tag.                                                                                                                                                                                                                                                                                     |
| FIB and neighbour context  | Fact: on the backend's node, no FIB lookup: `bpf_redirect` to a live `public_uplink_table` row, picked per flow, that `srv6.ResolvePublicUplinks` (`internal/plumbing/srv6/egress.go`) fills from the interface `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` names, its VLAN netdevice when tagged, or else with one row per interface `attach.ResolveInterfaces` lists. On the edge node, `bpf_fib_lookup` toward the client. |
| Actual transmit interface  | Fact: backend node, the uplink row's interface; edge node, the interface the lookup returns. Assumption (Q4, Q5): with a tagged fabric the backend node's row names the VLAN netdevice, and the edge node's lookup returns the public VLAN netdevice.                                                                                                                                                                  |
| Tag removal, insertion     | Required: the fabric tag between backend and edge, then only the public tag, or none, toward the client.                                                                                                                                                                                                                                                                                                               |
| Kernel-stack continuation  | Fact: an edge node neighbour miss falls back to the kernel (`XDP_PASS`), as in P1.                                                                                                                                                                                                                                                                                                                                     |
| Coverage                   | `main` and Worker.                                                                                                                                                                                                                                                                                                                                                                                                     |

### P4. NAT66 and NAT64 outbound: tenant to internet

| Field                      | Value                                                                                                                                                                                                                                                                 |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact: `nat_ingress` (XDP, `internal/plumbing/ebpf/natprog/nat.c:3068`) on the targets of `GALACTIC_NAT_UPLINK_INTERFACES`, or auto-detected uplinks; bonds expand to members (`natattach.ResolveTargets`). The encapsulated tenant packet arrives on the fabric side. |
| Packet representation      | Fact: classifies only Ethernet type IPv4 or IPv6, then the outer IPv6 destination against the shard SID. Assumption (Q1, Q2): as P1, for the fabric tag.                                                                                                              |
| FIB and neighbour context  | Fact: strips the outer header, translates, then `bpf_fib_lookup` toward the internet destination.                                                                                                                                                                     |
| Actual transmit interface  | Fact: the interface the lookup returns. Required: the public logical interface. Assumption (Q4): for a tagged public side that is the VLAN netdevice.                                                                                                                 |
| Tag removal, insertion     | Required: the fabric tag removed, only the public tag, or none, added.                                                                                                                                                                                                |
| Kernel-stack continuation  | Fact: a neighbour miss (`nat.c:1174`) hands the translated packet to the kernel with `XDP_PASS`.                                                                                                                                                                      |
| Coverage                   | `main` and Worker (Worker adds the Local forward, W1).                                                                                                                                                                                                                |

### P5. NAT66 and NAT64 return: internet to tenant

| Field                      | Value                                                                                                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Ingress program, interface | Fact: `nat_ingress` dispatching to `nat66_return` or `nat64_return` on the same uplink targets. Required: the public side is among those targets, so returns arriving there are claimed.   |
| Packet representation      | Fact: matches the outer destination against the shard's public addresses. Assumption (Q1, Q2): as P1, for the public tag.                                                                  |
| FIB and neighbour context  | Fact: translates back, re-encapsulates toward the tenant's node (`reencap_to_tenant`) and resolves the next hop with `bpf_fib_lookup` through `push_outer_header` (`nat.c:1301`).          |
| Actual transmit interface  | Fact: the interface the lookup returns. Required: the fabric logical interface.                                                                                                            |
| Tag removal, insertion     | Required: the public tag removed, only the fabric tag, or none, added.                                                                                                                     |
| Kernel-stack continuation  | Fact: a neighbour miss hands the re-encapsulated packet to the kernel with `XDP_PASS`. Assumption (Q2): the kernel sees it on the public VLAN netdevice and routes it out the fabric side. |
| Coverage                   | `main` and Worker.                                                                                                                                                                         |

### P6. Tenant SRv6 ingress: fabric to tenant

| Field                      | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Ingress program, interface | Fact: `usid_ingress` (tc) on `attach.ResolveInterfaces` targets: the VLAN netdevice and, for a VLAN on a bond, the bond's members (`expandBondSlaves`, `internal/plumbing/ebpf/attach/interfaces.go:304`).                                                                                                                                                                                                                                                                           |
| Packet representation      | Measured ([baseline](../../archive/benchmarks/vlan-transport-baseline-2026-11-30.md#finding-a-single-8021q-tag-never-reaches-tc-ingress-in-the-frame)): the kernel moves a single 802.1Q tag into `skb->vlan_tci` before tc ingress on the parent or a bond member, whatever the offload settings, and removes it before the VLAN netdevice's hook. Only a second tag, or the tag under an 802.1ad outer tag, stays in packet data; it fails the ethertype check and is not claimed. |
| Claim                      | Fact: after the locator match, `usid_ingress` checks the frame's tag against `transport_vlan_table` for the receiving interface and leaves any other VLAN, an 802.1ad tag and a priority tag to the kernel. `attach.SyncTransport` writes the rows from the selected interfaces: a VLAN's parent and bond members accept its ID, everything else accepts untagged frames, and a missing row accepts untagged frames only.                                                            |
| FIB and neighbour context  | Fact: the tenant attachment comes from the datapath's maps; delivery to a neighbour uses `bpf_redirect_neigh`.                                                                                                                                                                                                                                                                                                                                                                       |
| Actual transmit interface  | Fact: the attachment's veth (`bpf_redirect_peer`) or tap (`bpf_redirect`).                                                                                                                                                                                                                                                                                                                                                                                                           |
| Tag removal, insertion     | Fact: `bpf_skb_vlan_pop` after decapsulation (`usid.c:4479`). Required: no tag reaches the tenant in any mode.                                                                                                                                                                                                                                                                                                                                                                       |
| Kernel-stack continuation  | Fact: unclaimed packets continue to the kernel unchanged.                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Coverage                   | `main` and Worker.                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

### P7. Tenant SRv6 egress: tenant to fabric

| Field                      | Value                                                                                                                                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact: `usid_egress` (tc, `usid.c:5870`) on the tenant attachment.                                                                                                                                 |
| Packet representation      | Fact: untagged tenant frame; encapsulated with an outer IPv6 header and the next hop's MAC addresses.                                                                                             |
| FIB and neighbour context  | Fact: no FIB lookup at packet time. `EgressRouteTable.Register` (`internal/plumbing/ebpf/egressroutemap/egressroute.go:349`) resolves the SID's route and neighbour when the route is registered. |
| Actual transmit interface  | Fact: `bpf_redirect` to the route's interface stored in the row. Assumption (Q5): for a tagged fabric that is the VLAN netdevice, and the kernel inserts the tag on transmit.                     |
| Tag removal, insertion     | Required: the fabric tag, or none, on the wire; never the public tag.                                                                                                                             |
| Kernel-stack continuation  | Fact: a destination with no row continues to the kernel (`TC_ACT_UNSPEC`), which routes it.                                                                                                       |
| Coverage                   | `main` and Worker.                                                                                                                                                                                |

### P8. Control plane on each side

| Field                      | Value                                                                                                                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact: BGP, ND, ARP and node management traffic are not claimed by `edge_lb`, `edge_return`, `nat_ingress` or `usid_ingress`. |
| Packet representation      | Required: received on the logical interface, tagged or untagged per side.                                                    |
| FIB and neighbour context  | Kernel.                                                                                                                      |
| Actual transmit interface  | Kernel, through the logical interface.                                                                                       |
| Tag removal, insertion     | Kernel VLAN netdevice.                                                                                                       |
| Kernel-stack continuation  | Entire path.                                                                                                                 |
| Coverage                   | `main` and Worker.                                                                                                           |

### P9. Unrelated trunk traffic

| Field                      | Value                                                                                                                                                                                    |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact: every Galactic program on a shared parent or member sees it first.                                                                                                                 |
| Packet representation      | Other VLAN IDs, priority-tagged, double-tagged, malformed, or untagged on a tagged side.                                                                                                 |
| FIB and neighbour context  | Not consulted by Galactic.                                                                                                                                                               |
| Actual transmit interface  | Required: whatever the kernel would choose without Galactic.                                                                                                                             |
| Tag removal, insertion     | Required: none by Galactic ([contract §6](contract.md#frame-handling-per-mode)). Assumption (Q3): with receive offload, XDP on a shared parent cannot see which VLAN a frame belongs to. |
| Kernel-stack continuation  | Required: unchanged.                                                                                                                                                                     |
| Coverage                   | `main` and Worker.                                                                                                                                                                       |

## Worker branch paths

These paths exist only on `integration/galactic-worker`. They are in scope because the contract must hold when [#1430](https://github.com/datum-cloud/galactic/issues/1430) lands.

### W1. Local NAT forward through a VLAN

| Field                      | Value                                                                                                                                                                                               |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact (Worker): the NAT program in native XDP on a Local pair's NAT end.                                                                                                                             |
| Packet representation      | Fact (Worker): untagged; the pair is untagged by the Worker contract.                                                                                                                               |
| FIB and neighbour context  | Fact (Worker): `bpf_fib_lookup` toward the destination; the egress may be a VLAN netdevice.                                                                                                         |
| Actual transmit interface  | Fact (Worker): `vlan_push_if_needed` (`nat.c:1388`) looks the egress up in `nat_vlan_egress` and, on a hit, moves it to the lower device.                                                           |
| Tag removal, insertion     | Fact (Worker): the program pushes the VLAN netdevice's tag itself. Required: only the public side's tag; an 802.1ad row must not be used ([contract §9](contract.md#9-main-and-the-worker-branch)). |
| Kernel-stack continuation  | Fact (Worker): `XDP_PASS` is not used here; the Worker contract records that it would bypass netfilter and break TCP after the handshake.                                                           |
| Coverage                   | Worker only.                                                                                                                                                                                        |

### W2. Local receive on a VLAN

| Field                      | Value                                                                                                                                                                                                          |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ingress program, interface | Fact (Worker): `local_rx` (tc) on each receiver `receiverDevices` returns (`internal/worker/local/kernel.go:695`): the VLANs above a dispatcher interface or its bond when any exist, otherwise the interface. |
| Packet representation      | Fact (Worker): reads metadata the XDP dispatcher left in `data_meta`; the tag is in skb metadata after the kernel's untag.                                                                                     |
| FIB and neighbour context  | Fact (Worker): `lt_rx` maps the receiving device to its reply device; a VLAN maps to itself.                                                                                                                   |
| Actual transmit interface  | Fact (Worker): `bpf_redirect_neigh` to the Local handoff.                                                                                                                                                      |
| Tag removal, insertion     | Required: no tag toward the tenant; replies leave through the receiving VLAN.                                                                                                                                  |
| Kernel-stack continuation  | Fact (Worker): a packet without dispatcher metadata continues to the kernel.                                                                                                                                   |
| Coverage                   | Worker only.                                                                                                                                                                                                   |

### W3. Local NAT return after generic XDP

| Field                      | Value                                                                                                                                                                                |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Ingress program, interface | Fact (Worker): `local_pair_rx` (tc) on the pair.                                                                                                                                     |
| Packet representation      | Fact (Worker): a generic-XDP redirect leaves the receiving VLAN's tag in `vlan_tci`; a native redirect does not.                                                                     |
| FIB and neighbour context  | Not used.                                                                                                                                                                            |
| Actual transmit interface  | Fact (Worker): the tenant tap.                                                                                                                                                       |
| Tag removal, insertion     | Fact (Worker): `bpf_skb_vlan_pop` (`internal/plumbing/ebpf/localprog/local.c:763`, [#1497](https://github.com/datum-cloud/galactic/pull/1497)). Required: no tag reaches the tenant. |
| Kernel-stack continuation  | None.                                                                                                                                                                                |
| Coverage                   | Worker only.                                                                                                                                                                         |

### W4. Handoff rig VLAN cells

The rig (`deploy/containerlab/scripts/handoff-rig.sh`, cells in `handoff-observe.sh`) uses VLAN ID 120 on a veth. Its cells cover native XDP refusing a VLAN netdevice, native XDP on the lower device with tc on the VLAN, generic XDP on the VLAN with a native peer push, and a generic redirect to a VLAN that the peer does not tag. They are **supporting evidence only**: veth parents are not qualified, and the rig uses one VLAN, not two sides. They inform Q1, Q3 and Q4.
