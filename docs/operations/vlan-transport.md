# Tagged and untagged transport

An edge node has two routed transport sides: the **public side** toward the external router, and the **fabric side** toward compute nodes, which carries SRv6. Each side runs untagged on a NIC or bond, or tagged with one 802.1Q VLAN on a VLAN netdevice. This guide covers setup, troubleshooting, reconfiguration and rollback. The [transport contract](../designs/vlan-transport/contract.md) defines the behavior; the [acceptance matrix](../designs/vlan-transport/acceptance.md) defines the checks.

> [!IMPORTANT]
> Only two configurations are lab-qualified, and none is qualified on hardware. Read the [support matrix](#support-matrix) before you configure a tagged side.

## Support matrix

The [lab acceptance report](../archive/benchmarks/vlan-transport-acceptance-2026-11-30.md) from [#1405](https://github.com/datum-cloud/galactic/issues/1405) ran cells C1 and C4 on veth members in 802.3ad bonds, in native XDP mode, with receive and transmit VLAN offload on, as the [lab scope](../designs/vlan-transport/acceptance.md#lab-scope-for-1405) sets out. After the final C4 retest, every row passes, is a recorded skip, or is the accepted throughput cost of row V09. Lab qualification is not hardware or production qualification. [#1406](https://github.com/datum-cloud/galactic/issues/1406) owns every gap below.

| Configuration                                                                    | Status                                                            | Notes                                                                                                                                                   |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C1: untagged public and fabric on 802.3ad bonds, native XDP, offload on          | Lab-qualified                                                     | Today's configuration and the baseline for C4                                                                                                           |
| C4: tagged public and fabric, different IDs on two bonds, native XDP, offload on | Lab-qualified                                                     | Tenant throughput was 64% to 75% of C1 and NAT 89% to 92%, with p99 latency 9% to 17% higher. This is the accepted cost of generic XDP on a tagged side |
| C2 (public tagged only) and C3 (fabric tagged only)                              | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Not run in the lab                                                                                                                                      |
| C5: two VLANs on one parent, one per side                                        | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Not run in the lab                                                                                                                                      |
| C6: VLANs on plain NICs                                                          | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Not run in the lab                                                                                                                                      |
| Active-backup bonds, tagged or untagged                                          | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Not run in the lab                                                                                                                                      |
| Generic host XDP mode, including every host with a `bnxt_en` NIC                 | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Not run in the lab                                                                                                                                      |
| Receive or transmit VLAN offload off                                             | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Not run in the lab                                                                                                                                      |
| Reconfiguration and recovery (acceptance rows V21 to V28), in every cell         | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | Recovery time is unmeasured; use the [restart procedure](#reconfiguration-and-rollback)                                                                 |
| Target NICs, offloads and performance on hardware                                | Gap, [#1406](https://github.com/datum-cloud/galactic/issues/1406) | No hardware run yet                                                                                                                                     |
| An untagged side on the parent of the other side's VLAN                          | Not supported                                                     | Galactic does not refuse it, so do not configure it ([contract §6](../designs/vlan-transport/contract.md#6-supported-topologies))                       |
| A VLAN on a bond member                                                          | Not supported                                                     | Refused as `parent_type_unsupported`                                                                                                                    |
| QinQ, 802.1ad or stacked VLANs                                                   | Not supported                                                     | Refused as `vlan_protocol_unsupported` or `stacked_vlan`                                                                                                |
| Bond modes other than 802.3ad and active-backup                                  | Not supported                                                     | Not in the contract and not advertised                                                                                                                  |

Rows the report records as skipped in C1 or C4 are not covered by the lab qualification either.

## Ownership

| Task                                                           | Owner                                      |
| -------------------------------------------------------------- | ------------------------------------------ |
| Create and persist the VLAN netdevice, and set its MTU         | Infrastructure provisioning                |
| Put each side's addresses on its logical interface             | Infrastructure provisioning                |
| Configure the external router and switch ports to match        | Infrastructure                             |
| Point each Galactic component at each side's logical interface | The component's deployment configuration   |
| Derive the mode, VLAN ID and parent from that interface        | Galactic, through netlink                  |
| Attach the tc and XDP hooks, and fill the per-VLAN maps        | The Galactic component that owns each hook |

Galactic creates no VLAN netdevice, and has no setting for a mode or a VLAN ID. A side is tagged when its setting names a VLAN netdevice, and untagged otherwise. If provisioning never created the VLAN netdevice and you name the parent instead, the side runs untagged without an error. Check the derived state after every change, as in [Read each side's state](#read-each-sides-state).

## Configure the sides

The examples use synthetic names. `bondpub` and `bondfab` are bonds, `bondpub.101` and `bondfab.202` are VLAN netdevices on them, and the nodes are `edge-a`, `edge-b` and `compute-a`.

### Settings

| Setting                                | Component          | What it names                                                                                                  |
| -------------------------------------- | ------------------ | -------------------------------------------------------------------------------------------------------------- |
| `GALACTIC_CNI_EBPF_INTERFACES`         | `galactic-cni`     | Every interface `usid_ingress` attaches to, both sides on an edge node. Unset, auto-detected                   |
| `GALACTIC_CNI_EBPF_INTERFACES_BY_NODE` | `galactic-cni`     | A node's own list, replacing `GALACTIC_CNI_EBPF_INTERFACES` on that node                                       |
| `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE`   | `galactic-cni`     | Which listed interface is the public side, for every node or per node. The rest of the list is the fabric side |
| `GALACTIC_GATEWAY_PUBLIC_INTERFACE`    | `galactic-gateway` | The public side, where `edge_lb` runs                                                                          |
| `GALACTIC_GATEWAY_INTERNAL_INTERFACES` | `galactic-gateway` | The fabric side, where `edge_return` runs                                                                      |
| `GALACTIC_NAT_UPLINK_INTERFACES`       | `galactic-nat`     | Every uplink the shard translates on, both sides. Unset, auto-detected                                         |
| `GALACTIC_XDP_MODE`                    | gateway and NAT    | The host XDP mode: `auto` (default), `native` or `generic`. A VLAN netdevice always runs generic               |

The [CNI environment reference](../cni/environment-variables.md#galactic_cni_ebpf_interfaces-and-galactic_cni_ebpf_filter_priority), [gateway configuration](../gateway/configuration.md) and [NAT configuration](../nat/configuration.md) describe each setting in full. On an edge node whose sides use different interfaces, name every interface of both sides. Auto-detection cannot tell public from fabric, and can also select a management interface that carries the IPv6 default route.

The gateway and NAT settings have no per-node form. Give the VLAN netdevices the same names on every node that shares a DaemonSet, or deploy a separate overlay for each group of nodes whose names differ. A VLAN netdevice can have any name, so a name that leaves out the ID, such as `vpub` for VLAN 101, lets you change the ID later without changing a setting.

### Untagged on both sides

```yaml
# galactic-gateway
- name: GALACTIC_GATEWAY_PUBLIC_INTERFACE
  value: bondpub
- name: GALACTIC_GATEWAY_INTERNAL_INTERFACES
  value: bondfab
# galactic-nat
- name: GALACTIC_NAT_UPLINK_INTERFACES
  value: bondpub,bondfab
# galactic-cni
- name: GALACTIC_CNI_EBPF_INTERFACES
  value: bondfab,bondpub
- name: GALACTIC_CNI_EBPF_PUBLIC_INTERFACE
  value: bondpub
```

This is C1. Where a node has one side, or both sides share one untagged interface, you can leave the gateway's internal interfaces, the NAT uplinks and the CNI list unset and let them auto-detect.

### Tagged with different public and fabric IDs

The same settings name the VLAN netdevices. This is C4:

```yaml
- name: GALACTIC_GATEWAY_PUBLIC_INTERFACE
  value: bondpub.101
- name: GALACTIC_GATEWAY_INTERNAL_INTERFACES
  value: bondfab.202
- name: GALACTIC_NAT_UPLINK_INTERFACES
  value: bondpub.101,bondfab.202
- name: GALACTIC_CNI_EBPF_INTERFACES
  value: bondfab.202,bondpub.101
- name: GALACTIC_CNI_EBPF_PUBLIC_INTERFACE
  value: bondpub.101
```

To tag one side only (C2 or C3), name the VLAN netdevice for that side and the bond for the other. Both are gaps today.

### Two VLANs on one parent

Each side has its own VLAN netdevice on the same bond, such as `bond0.101` public and `bond0.202` fabric. Name them as in the C4 example. This is C5, a gap today. Do not also run an untagged side on `bond0`: that topology is not supported.

### Per-node selection for galactic-cni

One `galactic-cni` DaemonSet runs on edge and compute nodes, where the same bond can play different sides. Give each node its own list and its own public side:

```yaml
# install-cni and credential-refresh containers
- name: GALACTIC_CNI_EBPF_INTERFACES_BY_NODE
  value: |
    edge-a=bondfab.202,bondpub.101
    edge-b=bondfab.202,bondpub.101
    compute-a=bondfab.202
- name: GALACTIC_CNI_EBPF_PUBLIC_INTERFACE
  value: |
    edge-a=bondpub.101
    edge-b=bondpub.101
```

Set both on the `install-cni` and `credential-refresh` containers. A node with no entry keeps `GALACTIC_CNI_EBPF_INTERFACES` or auto-detection. A compute node has only a fabric side, so it needs no public entry. A malformed value, or one set where the node name is unknown, stops `galactic-cni` from starting.

### External router and switch ports

Infrastructure configures the far end of each side. An example for the public side, with synthetic addresses:

```text
interface to-edge-a.101
  encapsulation dot1q 101
  ipv6 address 2001:db8:100::1/64
  ip address 192.0.2.1/24
router bgp 64500
  neighbor 2001:db8:100::a remote-as 64501
```

The edge node's `bondpub.101` then holds `2001:db8:100::a/64` and `192.0.2.10/24`. In untagged mode the router port has no `encapsulation` line, and the node uses `bondpub`. On the fabric side every switch port between edge and compute nodes carries VLAN 202 tagged. The VLAN is a routed segment boundary: never bridge it to the other side or translate it.

## Prerequisites

- **MTU.** A side's IP MTU is its logical interface's MTU. A tagged frame is 4 bytes longer than an untagged one at the same IP MTU, so the parent, its members and every switch port must carry IP MTU + 18 bytes. The kernel keeps a VLAN netdevice's MTU at or below its parent's. With [`GALACTIC_CNI_TCP_MSS_CLAMP`](../cni/environment-variables.md#galactic_cni_tcp_mss_clamp) at `auto`, `galactic-cni` sizes the MSS clamp from the smallest MTU of every interface it attaches to. See [contract §8](../designs/vlan-transport/contract.md#mtu-and-frame-capacity).
- **Offload.** Only receive and transmit VLAN offload on is lab-qualified. Check each parent and bond member with `ethtool -k <member> | grep vlan-offload`, which should show `rx-vlan-offload: on` and `tx-vlan-offload: on`.
- **XDP mode.** A tagged side's XDP hooks run in generic mode on its VLAN netdevice, whatever the host's mode. On a native host that costs throughput and latency, as the C4 row of the [support matrix](#support-matrix) shows. A host already in generic mode pays nothing extra, but generic host mode is not lab-qualified. See [VLAN netdevices always use generic mode](xdp-attach-mode.md#vlan-netdevices-always-use-generic-mode).
- **Hook placement.** XDP hooks go on the VLAN netdevice of a tagged side, and on the members of an untagged bond. `usid_ingress` goes on the VLAN netdevice and the bond's members, or on an untagged bond and its members.

### Cluster CNI interactions

These were observed with Cilium in the lab.

- **tcx ordering.** Cilium attaches its host program through tcx to each interface that holds an address, which is the VLAN netdevice on a tagged side. The kernel runs tcx programs before clsact filters, so where the kernel has tcx `galactic-cni` attaches `usid_ingress` as a tcx link at the head of the chain on every interface it selects, and keeps the clsact filter only on a kernel without tcx. If another program gets ahead of it, `galactic-cni` moves `usid_ingress` back to the head on its next reconcile. Until then `galactic-gateway` does not report `status.localDelivery`. A failed move logs `attach: usid_ingress tcx link is attached but could not be moved to the head of the chain`.
- **VLAN filter.** Cilium drops a VLAN's frames on a parent it manages until it adopts the new VLAN netdevice and reloads its programs. In the lab that took 12 to 25 seconds for a new VLAN on each side. Cilium counts those drops as `VLAN traffic disallowed by VLAN filter`. Wait for that counter to stop rising before you measure, or route traffic over, a new VLAN. Galactic's own hooks pass unrelated VLANs ([contract §6](../designs/vlan-transport/contract.md#frame-handling-per-mode)).

## Troubleshooting

### Read each side's state

Each component logs its derived sides at startup and every change after it:

| Log line                             | Level | When                                                                                                                                     |
| ------------------------------------ | ----- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `transport: resolved side`           | Info  | The first resolution. The `transport` group holds `side`, `interface`, `ifindex`, `mode`, `vlanID`, `parent`, `parentType` and `members` |
| `transport: side changed`            | Info  | A later change, with `reason`, `previous` and `transport`                                                                                |
| `transport: side failed validation`  | Error | A side broke a rule, with `side`, `interface` and `reason`                                                                               |
| `transport: could not resolve sides` | Warn  | A netlink failure that is not a rule. The next check retries                                                                             |

`galactic-cni` reports interfaces as side `unassigned` when `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` is unset, and `public` and `fabric` when it is set. `galactic-gateway` reports `public` and `fabric`. `galactic-nat` reports every uplink as `unassigned`, and names a bond, never its members.

The same state is in three metrics, exported by `galactic-cni` (port 9180), `galactic-gateway` (8081) and `galactic-nat` (9182):

| Metric                                         | Labels                                           | Meaning                                                                                                                              |
| ---------------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------ |
| `galactic_transport_side_info`                 | `side`, `interface`, `mode`, `vlan_id`, `parent` | Always 1 for each side the process resolves now. `vlan_id` and `parent` are empty when untagged                                      |
| `galactic_transport_side_changes_total`        | `side`, `reason`                                 | Changes between resolutions: `added`, `removed`, `recreated`, `mode_changed`, `vlan_id_changed`, `parent_changed`, `members_changed` |
| `galactic_transport_validation_failures_total` | `side`, `reason`                                 | Distinct refusals, by the rule in `reason`. A failure that persists is counted once                                                  |

Compare `galactic_transport_side_info` with what you intended. A side you meant to tag that shows `mode="untagged"` names the parent instead of the VLAN netdevice.

### Validation rules

Every component checks each side when it starts and again on every link or route change. A rule broken at startup stops the component from starting, and the error names the side, the interface and the rule. A rule broken later is logged and counted once. `galactic-gateway` and `galactic-nat` then report not ready through their `readiness` gRPC service and keep their current hooks. `galactic-cni` keeps its hooks and stays ready.

| Rule (`reason`)             | Cause                                                                                                   | Fix                                               |
| --------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `interface_not_found`       | The named interface does not exist                                                                      | Create it, or correct the name                    |
| `vlan_id_out_of_range`      | VLAN ID 0 or outside 1 to 4094                                                                          | Recreate the VLAN netdevice with a valid ID       |
| `vlan_protocol_unsupported` | An 802.1ad VLAN, or one whose attributes cannot be read                                                 | Use 802.1Q                                        |
| `parent_missing`            | The VLAN has no parent, or the parent cannot be found                                                   | Recreate the VLAN netdevice on an existing parent |
| `stacked_vlan`              | The VLAN's parent is itself a VLAN                                                                      | Put the VLAN on the NIC or bond                   |
| `parent_type_unsupported`   | The parent is not a NIC or bond, or is a bond member                                                    | Put the VLAN on the bond, not on its member       |
| `sides_overlap`             | Both sides resolve to one interface, two untagged sides share a member, or a NAT uplink is listed twice | Give each side its own logical interface          |
| `public_not_selected`       | `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` names an interface missing from the node's CNI list                | Add it to the list, or correct the name           |

`galactic-gateway` also logs `Edge gateway interfaces break the transport contract; reporting not ready` while a side breaks a rule, and `Edge gateway interfaces pass the transport contract again` when it clears.

### Attachment coverage and forwarding health

These are separate questions. A ready component has its hooks on every interface it selects. It can still drop or misroute traffic.

| Question                                   | Signals                                                                                                                                                      |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Is every selected interface covered?       | Gateway and NAT pod readiness; `galactic_nat_uplink_covered{interface}`; the gateway log `Edge gateway datapath is not attached to every resolved interface` |
| Does each side select the right interface? | `galactic_transport_side_info`, and the hook check in [Find stale hooks](#find-stale-hooks)                                                                  |
| Is traffic forwarded?                      | `galactic_edge_drops_total{reason}`, `galactic_edge_neigh_fallbacks_total`, `galactic_nat_packets_total`, `galactic_nat_drops_total{reason}`                 |
| Does the kernel drop redirected frames?    | `galactic_edge_redirect_xmit_drops_total{interface,reason}`, which counts drops after any XDP redirect on the node, NAT's included                           |
| Does `usid_ingress` skip tagged frames?    | The `unclaimed_packets` field of each interface's row, from `bpftool map dump pinned /sys/fs/bpf/galactic/transport_vlan_table`                              |

The [gateway](../observability/gateway.md) and [NAT](../observability/nat.md) metric references explain each counter. Frames that Cilium's VLAN filter drops appear in none of these.

### Find stale hooks

Run these from a [galactic-debug](../../containers/galactic-debug/README.md) node pod. For each interface the node uses, and for each parent and bond member under it:

```sh
ip -d link show dev bondpub.101
bpftool net show dev bondpub.101
tc filter show dev bondpub.101 ingress
```

- `ip -d link` shows the VLAN ID (`vlan protocol 802.1Q id 101`) and any XDP program, such as `prog/xdp ... name xdp_dispatch`, in mode `xdp` (native) or `xdpgeneric`.
- `bpftool net` lists the XDP, tc and tcx programs on the interface.
- `tc filter` shows `galactic_usid_ingress`, the clsact filter `galactic-cni` attaches on a kernel without tcx.

What to expect:

| Side              | Galactic XDP program                     | `usid_ingress` (tcx head link, or tc filter without tcx) |
| ----------------- | ---------------------------------------- | -------------------------------------------------------- |
| Tagged, on a bond | On the VLAN netdevice only, `xdpgeneric` | On the VLAN netdevice and each member                    |
| Tagged, on a NIC  | On the VLAN netdevice only, `xdpgeneric` | On the VLAN netdevice                                    |
| Untagged bond     | On each member, in the host's mode       | On the bond and each member                              |
| Untagged NIC      | On the NIC, in the host's mode           | On the NIC                                               |

A Galactic hook anywhere else is stale.

- **XDP.** `galactic-gateway` and `galactic-nat` take their roles off interfaces they no longer select, and detach the dispatcher where no role is left, once the new targets are covered ([XDP mode](xdp-attach-mode.md#interfaces-a-component-no-longer-selects)). `galactic-nat` with auto-detected uplinks does so only at its next restart. To remove a dispatcher by hand, follow [Detaching the dispatcher](xdp-attach-mode.md#detaching-the-dispatcher).
- **tc.** `galactic-cni` removes `usid_ingress` only from interfaces it attached in its current run, after a 60-second hold-down. It does not remove a hook a previous run left on an interface the new selection drops, such as the bond after a side moves to `bondpub.101`, or the NIC after a side moves to a VLAN on it. That hook still claims untagged SRv6 frames there. Remove it by hand. Removing its tcx link pin detaches the link:

  ```sh
  ls /host/sys/fs/bpf/galactic/links/usid_ingress/
  rm /host/sys/fs/bpf/galactic/links/usid_ingress/<netns-inode>_bondpub
  ```

  bpffs does not allow a dot in a pin name, so in the pin name each `.` in an interface name becomes `%2E` and each `%` becomes `%25`. For example, `bondpub.101` is pinned as `<netns-inode>_bondpub%2E101`.

  On a kernel without tcx, check that `galactic_usid_ingress` is the only filter at its priority (`GALACTIC_CNI_EBPF_FILTER_PRIORITY`, default 1), then delete it:

  ```sh
  tc filter show dev bondpub ingress
  tc filter del dev bondpub ingress pref 1
  ```

## Reconfiguration and rollback

Live migration without traffic loss is not supported. Each change below affects only the side it names, and the other side keeps forwarding. Recovery time is unmeasured until [#1406](https://github.com/datum-cloud/galactic/issues/1406) runs acceptance rows V21 to V28.

### Restarts each change needs

| Change on one side                                      | Steps                                                                                                                                                                                  | Interruption on that side                                             |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Change the VLAN ID                                      | 1. Change the external router. 2. Replace the VLAN netdevice. 3. Update the settings if the name changed. 4. Restart `galactic-cni`, `galactic-gateway` and `galactic-nat` on the node | From the netdevice's removal until the restarted components are ready |
| Change the parent                                       | As above, with the new parent                                                                                                                                                          | As above                                                              |
| Untagged to tagged, or tagged to untagged               | As above. The settings move between the parent and the VLAN netdevice                                                                                                                  | As above                                                              |
| Recreate the VLAN netdevice with the same ID and parent | Restart the same components                                                                                                                                                            | As above                                                              |
| Replace or lose a bond member                           | None. Hooks follow bond membership                                                                                                                                                     | Bounded by bond failover                                              |

Each component also follows a recreated netdevice with an unchanged name without a restart, and logs it as `recreated`. That path is not qualified, so restart anyway.

Between removing the old netdevice and the restart, expect these signals on the node: `interface_not_found` from `galactic-gateway` and `galactic-nat`, which report not ready; `galactic-cni` logs the same failure, stays ready and keeps the old interface's hook for its 60-second hold-down.

### Procedure for one node

1. Pick a canary node. Note its `galactic_transport_side_info` series, its BGP sessions on the side, and the forwarding counters in [Attachment coverage and forwarding health](#attachment-coverage-and-forwarding-health).
2. If the side carries production traffic, take the node out of service with your usual maintenance procedure.
3. Change the external router and switch ports for that node's side.
4. Have provisioning replace the netdevice and move the side's addresses onto the new logical interface.
5. Reset the BGP sessions on that side, at both ends. A session that survives the address move keeps its routes through the old interface, and traffic keeps leaving untagged. Check that the side's routes now name the new interface, for example with `ip -6 route show proto bgp`.
6. Update the settings. For `galactic-cni`, change only the node's entries in `GALACTIC_CNI_EBPF_INTERFACES_BY_NODE` and `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE`, so other nodes keep their values. The DaemonSet still restarts every node's pod, one at a time. For the gateway and NAT, see [Settings](#settings).
7. Restart the components on the node in this order, waiting for each pod to be ready:

   ```sh
   for app in galactic-cni galactic-gateway galactic-nat; do
     kubectl -n galactic-system delete pod -l app.kubernetes.io/name=$app \
       --field-selector spec.nodeName=edge-a
     kubectl -n galactic-system wait pod -l app.kubernetes.io/name=$app \
       --field-selector spec.nodeName=edge-a --for=condition=Ready --timeout=5m
   done
   ```

8. Check the result:
   - `galactic_transport_side_info` shows the intended mode, VLAN ID and parent for the side, and `galactic_transport_validation_failures_total` did not rise.
   - [Find stale hooks](#find-stale-hooks) shows hooks only where the table expects them. Remove any stale `galactic_usid_ingress` filter.
   - Frames on the side's link carry exactly the side's tag, or none when untagged. For example, run `tcpdump -nei <member> vlan` on a bond member.
   - The forwarding counters match the step 1 values for the same traffic.
9. Return the node's traffic, and watch it for one traffic peak before you change the next node.
10. Change the remaining nodes one at a time. Change compute nodes' fabric side with the edge nodes they share a fabric segment with, since both ends of a segment must use the same tag.

### Roll back

Roll a node back when any of these holds after a change:

- `galactic-gateway` or `galactic-nat` stays not ready, or `galactic_transport_validation_failures_total` rises;
- BGP sessions on the side do not re-establish, or its routes do not move to the new interface;
- a frame carries the other side's tag, or a tenant receives a tagged frame;
- `galactic_edge_drops_total`, `galactic_nat_drops_total` or `galactic_edge_redirect_xmit_drops_total` rise above the step 1 values for the same traffic;
- throughput or latency falls further than the C4 cost in the [support matrix](#support-matrix).

Rollback is the same procedure with the old values. To return a side to untagged:

1. Drain the node's traffic, as in step 2.
2. Remove the `encapsulation` line from the external router port, and untag the switch ports.
3. Have provisioning move the side's addresses back to the parent and delete the VLAN netdevice. Deleting it removes the hooks on it.
4. Reset the side's BGP sessions, and check its routes name the parent.
5. Point the settings back at the parent: the bond, or the NIC.
6. Restart `galactic-cni`, `galactic-gateway` and `galactic-nat` on the node, as in step 7.
7. Check as in step 8, then return the node's traffic.

`GALACTIC_XDP_MODE` is unrelated to tagging. Leave it as it was unless the [XDP mode rollback](xdp-attach-mode.md#rollback) applies.
