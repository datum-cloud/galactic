# Reserved routing table IDs

Galactic allocates Linux routing table IDs on each node from three ranges. The kernel does not reserve them, so nothing stops other software from using the same IDs. Give VRFs and routing tables that other agents or operators create IDs outside these ranges.

| Range                | Namespace           | Owner                                                            | Allocated by                                                     |
| -------------------- | ------------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------- |
| `1` to `0xEFFF`      | host                | Host VRFs, one per VPC with a workload or attachment on the node | `vrf.Add` (`internal/plumbing/vrf`)                              |
| `0xF000` to `0xFFFF` | host                | The ingress sidecar's return path, one table per Argument        | `galactic-cni` installer (`internal/installer/sidecarreturn.go`) |
| `0x10000` and above  | ingress sidecar pod | The ingress sidecar's per-VPC VRFs                               | `internal/ingresssidecar`                                        |

The kernel's own tables (`253` default, `254` main, `255` local) fall inside the first range and are never handed out.

The host VRF range keeps a table with its VPC on the node until nothing references it; see [VRF table IDs](../cni/architecture.md#vrf-table-ids).

## What the sidecar return path removes

The installer prunes stale return routes every few seconds. It removes only routes it installed:

- Routes with protocol `251`, in `0xF000` to `0xFFFF` or in a host VRF table.
- In `0xF000` to `0xFFFF` only, routes from releases before v0.12.0, which installed them with no protocol. These are IPv6 `/128` unicast routes out one device, with no gateway, reported as `proto boot`, in a table that no VRF device is bound to.

It leaves every other route alone, including the kernel's `proto kernel` routes and any route in a table a VRF is bound to. Each pass that removes routes logs `Removed stale sidecar return routes` at Info with the count and the routes.

A bare table (one no VRF is bound to) in `0xF000` to `0xFFFF` that holds an unmarked `/128` device route looks like a pre-v0.12.0 return route, and the prune removes it. Keep such routes out of that range.
