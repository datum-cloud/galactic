# Routing

See [scraping and component ports](README.md#where-the-metrics-come-from) and [shipped alerts](alerts.md).

Two planes: FRR (`fabric-router`) carries the underlay to the upstream
routers, and GoBGP (`galactic-router`) carries tenant EVPN/VPN routes.

### Underlay — `frr_*`

Exported by the `frr-exporter` sidecar with the `bgp`, `bgp6`,
`bgp.advertised-prefixes` and `bfd` collectors on; OSPF is off. BFD
sessions exist only for peers whose transport names a BFD profile (see
[fabric routing](../fabric-routing/topology.md)).

| Metric                                           | Use                                                                                          |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| `frr_bgp_peer_state`                             | `0` down, `1` established, `2` administratively down; labels include `peer`, `afi`, `safi`   |
| `frr_bgp_peer_uptime_seconds`                    | Resets on every session drop, so `resets()` counts flaps                                     |
| `frr_bgp_peer_prefixes_received_count_total`     | Prefixes received per peer; a gauge despite the `_total` suffix                              |
| `frr_bgp_peer_prefixes_advertised_count_total`   | Prefixes advertised per peer                                                                 |
| `frr_bfd_peer_state`                             | `1` up, `0` down, per BFD session; only peers naming a BFD profile have one                  |
| `frr_bfd_peer_uptime`                            | Seconds since the BFD session came up; resets on every BFD drop                              |
| `frr_collector_up`                               | `0` means the exporter can't read FRR, so every other `frr_*` on that node is stale          |

```promql
# Session table for a dashboard
max by (node, peer, afi) (frr_bgp_peer_state)

# Flaps in the last 30m
resets(frr_bgp_peer_uptime_seconds{job="fabric-router"}[30m])

# Received prefixes halved while the session stays up
frr_bgp_peer_prefixes_received_count_total < 0.5 * (frr_bgp_peer_prefixes_received_count_total offset 1h)
  and frr_bgp_peer_state == 1
```

### Underlay config — `fabric_router_*`

| Metric                                            | Type      | Labels                   | Meaning                                                                                                                                                                              |
| ------------------------------------------------- | --------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `fabric_router_bgp_mapped_nexthop`                | gauge     | `peer`                   | `1` when a session from a global IPv6 address announces an IPv4-mapped next hop (`::ffff:<router-id>`); remote sites then lose their routes to this node's locators and NAT shards   |
| `fabric_router_bgp_mapped_nexthop_resets_total`   | counter   | `peer`                   | Hard resets the agent issued to clear a mapped next hop                                                                                                                              |
| `fabric_router_bgp_unbound_session`               | gauge     | `peer`                   | `1` when an established session to a directly connected peer is bound to no interface (FRR's non shared network, zero next hops); the session then accepts no routes from that peer |
| `fabric_router_bgp_unbound_session_resets_total`  | counter   | `peer`                   | Hard resets the agent issued to bind an unbound session                                                                                                                              |
| `fabric_router_bgp_uninstalled_routes`            | gauge     | `afi` (`ipv4`, `ipv6`)   | Prefixes zebra has a BGP route for but that have no kernel route from any protocol                                                                                                   |
| `fabric_router_connected_routes_missing`          | gauge     | `afi` (`ipv4`, `ipv6`)   | Global addresses on `lo` with no selected connected route in zebra, so `redistribute connected` does not announce them; detection only                                               |

The gauges refresh every 30s. A count the agent cannot read, because vtysh or
the netlink address listing fails, keeps its last value and the error is
logged. On a node routed through the API the agent
also exports `fabric_router_activations_total`,
`fabric_router_activation_duration_seconds`,
`fabric_router_staging_runs_total`, `fabric_router_writer_lock_wait_seconds`
and `fabric_router_boot_source`; see below.

### Fabric routing — `galactic_fabric_routing_*`

`fabric-router-controller`'s leader exports each FabricRouterDeployment's
source, epochs, heartbeat, conditions and staged candidate, each outstanding
FabricReleaseAuthorization, and each fabric router's compile result, read from
its cache at scrape time. The full list, with the node agent's activation
metrics, lives with the rest of the operator guide in
[fabric-routing/operations.md](../fabric-routing/operations.md#metrics-and-alerts).

### Tenant routing — `galactic_router_*`

| Metric                                     | Type    | Labels                            | Meaning                                                                                                                                                                                                                                             |
| ------------------------------------------ | ------- | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_router_route_install_failing`    | gauge   | `router` (namespace/name), `kind` | Routes with a known best path whose last kernel/datapath install failed. `kind="vrf"` is tenant VRF routes, `kind="plain"` routes with no route target (egress shards, VIPs). Above zero means part of a VPC or shard is unreachable from this node |
| `galactic_router_bmp_station_up`           | gauge   | `router`, `station`               | BMP session to the collector: `1` up, `0` down                                                                                                                                                                                                      |
| `galactic_router_ready`                    | gauge   | `router`                          | The BGPRouter's `Ready` condition as this node last wrote it: `1` True, `0` otherwise                                                                                                                                                               |
| `galactic_router_peer_established`         | gauge   | `router`, `peer`                  | BGP session to the peer: `1` Established, `0` any other state. Refreshed each reconcile (30s); `0` for every peer while the runtime is down; removed with the peer                                                                                  |
| `galactic_router_peer_session_drops_total` | counter | `router`, `peer`                  | Sessions that left Established, from GoBGP's peer events, so drops shorter than the 30s status poll are counted. Resets the runtime causes by deleting or updating a peer are not counted                                                           |

`galactic-router` also exposes the standard controller-runtime metrics
(`controller_runtime_reconcile_total`,
`controller_runtime_reconcile_errors_total`, `workqueue_*`) and Go process
metrics. `BGPPeer` status (`STATE=Established`), its events and the BMP
stream carry the detail behind the session metrics: the FSM state and the
disconnect reason.

#### Where to read session state

Which process reports a peer's session depends on what runs its router:

| Router                                          | Reported by           | Read it from                                                                                                              |
| ----------------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| GoBGP (a `BGPRouter` without `routerClassName`) | `galactic-router`     | `BGPPeer` status and `galactic_router_peer_established`, refreshed every 30s                                              |
| FRR (a `BGPRouter` with `routerClassName`)      | `fabric-config-agent` | `BGPPeer` status, read from FRR every 15s; `vtysh -c "show bgp summary"` and `frr_bgp_peer_state` show the same sessions |

Both set `status.sessionState` and the `Ready` condition the same way: `Ready`
is true only when the session is Established, and otherwise false with the FSM
state as the reason. An FRR peer with no status yet is one the agent could not
match to an FRR neighbor by address, for example a neighbor FRR names by
interface. The agent ends a pass that takes longer than 10s. A peer whose session FRR no
longer lists, or that stays unreadable for three reads in a row (about 45s),
goes to `Unknown` with `Ready` false, so a router never stays `Ready` on a
state the agent can no longer see. A fabric `BGPRouter` reports `status.peers` (total and established)
and a `Ready` condition from its peers' status, so it lags the agent by one
read. The `galactic_router_*` peer metrics cover GoBGP routers only; for FRR
routers use the `frr_*` metrics above.

```promql
sum by (node, kind) (galactic_router_route_install_failing) > 0
galactic_router_peer_established == 0
increase(galactic_router_peer_session_drops_total[15m]) >= 3
sum by (controller) (rate(controller_runtime_reconcile_errors_total{job=~"galactic-router.*"}[10m]))
```

### Private service routes — `galactic_service_route_*`

The node-local `ServiceRoutePolicy` controller in plain-mode
`galactic-router`, which programs attachment-scoped eBPF service paths.
The route reflector doesn't run it. Resource names are kept in logs, not
labels, so the series stay bounded.

| Metric                                              | Type      | Labels                                                         | Meaning                                                   |
| --------------------------------------------------- | --------- | -------------------------------------------------------------- | --------------------------------------------------------- |
| `galactic_service_route_reconciliations_total`      | counter   | `result` (`success`, `error`), `reason` (see below)            | `ServiceRoutePolicy` reconciliations                      |
| `galactic_service_route_reconcile_duration_seconds` | histogram | none                                                           | Time per reconcile (default buckets)                      |
| `galactic_service_route_route_operations_total`     | counter   | `operation` (`apply`, `remove`), `result` (`success`, `error`) | Datapath writes and removals                              |
| `galactic_service_route_programmed_routes`          | gauge     | none                                                           | Attachment-scoped service paths the controller now tracks |
| `galactic_service_route_unresolved_next_hops`       | gauge     | none                                                           | Tracked paths with no consumer next hop                   |
| `galactic_service_route_held_edge_grants`           | gauge     | none                                                           | Tracked edge paths whose grant the router withholds       |
| `galactic_service_route_producers`                  | gauge     | `state` (`Healthy`, `Unhealthy`, `Unknown`)                    | Producers of `Spread` endpoints this node probes          |

A failed reconcile's `reason` names the step that failed: `get_policy`,
`remove_deleted`, `get_endpoint`, `revoke_missing_endpoint`,
`producer_reports`, `list_attachments`, `conflict_lookup`,
`dependency_not_ready` (a SID the path needs isn't resolved yet), `compile`,
`refresh_maps`, `program`, `accept_status`, or `other` for any other failed
reconcile, such as a status update that failed while revoking a disabled,
invalid or conflicting policy. A successful one has reason `none`.

Most failures after the policy is read also publish this node's
acknowledgment of a translated policy as not ready until a retry succeeds,
so a burst here usually shows up as brief `NetworkPathNotReady` flips on the
network contexts that own those policies. The counts don't match those flips
one to one: an `accept_status` failure still acknowledges the policy as
programmed, and revoking a disabled, invalid or conflicting policy publishes
not ready without counting as a failure.

Datapath drops on these paths are the `service_route_*` reasons of
`galactic_usid_drops_total`.

A path has no consumer next hop when the consumer attachment's `PodSubnet` is
missing or of the other address family from the service, such as an IPv4
service reached through an attachment whose `PodSubnet` is IPv6. It then
forwards to the destination address, which IPv4 services and attachments with
several subnets cannot use. The router logs each such path with its
attachment, and `GalacticServiceRouteNextHopUnresolved` fires while any
persists for 15 minutes.

The router withholds an edge path's grant while the edge link's
`usid_service_egress` program is not one the node daemon recorded as
enforcing the edge source and public listener checks. That happens when the
router rolls out before the node daemon, or before the link is reattached.
The router logs one warning per link and the node's programming report still
reads programmed, so `galactic_service_route_held_edge_grants` is the signal:
it counts the held paths, and `GalacticServiceRouteEdgeGrantHeld` fires while
any persists for 15 minutes. Roll out the node daemon on that node and
reattach the link; the next repair grants it. See the
[private services rollout](../private-services/README.md).

```promql
sum by (node, operation) (rate(galactic_service_route_route_operations_total{result="error"}[10m])) > 0
```
