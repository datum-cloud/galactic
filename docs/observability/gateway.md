# Edge load balancer — `galactic_edge_*`

See [scraping and component ports](README.md#where-the-metrics-come-from) and [shipped alerts](alerts.md).

`galactic-gateway`'s XDP DSR load balancer on gateway-role edge nodes.
Every gateway node serves every VIP identically (anycast), so the same
series appear on each one. Direct server return keeps no per-flow state,
so there is no connection table to report. See
[ARCHITECTURE-GATEWAY.md](../gateway/architecture.md).

| Metric                                                  | Type    | Labels                              | Meaning                                                                                                                            |
| ------------------------------------------------------- | ------- | ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_edge_rule_packets_total`                      | counter | `proto`, `port`, `vip`, `vpc`       | Packets that matched the VIP, port and protocol, whatever happened to them next                                                    |
| `galactic_edge_rule_bytes_total`                        | counter | same                                | Bytes of those packets                                                                                                             |
| `galactic_edge_rule_dropped_packets_total`              | counter | same                                | Matched packets the datapath then dropped, such as for no backends. A subset of `rule_packets_total`                               |
| `galactic_edge_rule_backends`                           | gauge   | same                                | Backends registered for the VIP                                                                                                    |
| `galactic_edge_rule_seconds_since_last_packet`          | gauge   | same                                | Seconds since a packet last matched the VIP. Absent until the first one                                                            |
| `galactic_edge_return_packets_total`                    | counter | `proto`, `port`, `vip`, `vpc`       | Replies from the VIP, port and protocol that this node forwarded past the kernel (`edge_return`)                                   |
| `galactic_edge_return_bytes_total`                      | counter | same                                | Bytes of those replies                                                                                                             |
| `galactic_edge_return_dropped_packets_total`            | counter | same                                | Those replies that the datapath dropped. A subset of `return_packets_total`                                                        |
| `galactic_edge_drops_total`                             | counter | `reason`                            | Packets `edge_lb` and `edge_return` dropped, by reason                                                                             |
| `galactic_edge_neigh_fallbacks_total`                   | counter | none                                | Packets `edge_lb` and `edge_return` passed to the kernel to resolve the next hop. Not drops                                        |
| `galactic_edge_local_deliveries_total`                  | counter | none                                | Packets `edge_lb` handed to the kernel for a backend on its own node. Not counted as drops                                         |
| `galactic_edge_local_handoffs_total`                    | counter | none                                | Packets `edge_lb` handed to Worker's Local module for a backend on this node. Not counted as drops                                 |
| `galactic_edge_worker_session_up`                       | gauge   | none                                | 1 while the gateway holds a Galactic Worker session, 0 while it cannot open one. Absent without the Worker socket                  |
| `galactic_edge_local_handoff_ready`                     | gauge   | `attachment`, `reason`              | 1 for each backend attachment on this node whose Local handoff Worker reports ready, 0 otherwise. Absent without the Worker socket |
| `galactic_edge_local_table_errors_total`                | counter | none                                | Failed `edge_local_table` writes since the gateway started. Absent without the Worker socket                                       |
| `galactic_edge_family_withdrawn`                        | gauge   | `family` (`ipv6`, `ipv4`)           | 1 while the node withdraws the VIP family from BGP because its public path does not cover it, 0 otherwise                          |
| `galactic_edge_redirect_xmit_drops_total`               | counter | `interface`, `reason`               | Frames the kernel dropped after any XDP program redirected them, which no other counter shows                                      |
| `galactic_edge_control_plane_drops_total`               | counter | `rule`, `reason` (`quota_exceeded`) | Rule applications refused before they reached the datapath                                                                         |
| `galactic_edge_dispatch_lease_renewals_total`           | counter | `slot`, `result`                    | Renewals of the gateway's XDP dispatcher slot leases. Dispatch mode only                                                           |
| `galactic_edge_dispatch_lease_expiry_timestamp_seconds` | gauge   | `slot`                              | Unix time each lease, as last renewed, expires. Dispatch mode only                                                                 |

- `proto` is `tcp`, `udp`, or the protocol number for anything else.
- The return series use the rule series' key, attributing a reply by its
  source port alone. A reply from inside a UDP port range counts under the
  range's start port. A reply whose source port matches no listener, or that
  carries no ports (ICMP, a non-first IPv4 fragment), counts under
  `port="0"` of its protocol, so summing by `vip` gives every reply the VIP
  sourced. On the return series `proto` can also be `icmp`, `icmpv6`, or
  `other` for every protocol besides those four.
- `vpc` is empty until the process has applied a rule that owns the VIP,
  as after a restart before the first reconcile. A VIP address used by
  rules of more than one VPC has an empty `vpc` on its return series, since
  the return counters can't be split between them.
- The per-VIP counters survive re-registration, such as a reconcile that
  only changes the backend list. A listener's return series read zero, not
  absent, on a node with no compute tier behind it. Removing a listener
  removes its return series, though a reply in flight at that moment can
  bring it back until the address's last listener goes.
- `galactic_edge_drops_total` reasons: `empty_backend_list`,
  `no_encap_config`, `fib_no_neigh`, `fib_unreachable`, `fib_frag_needed`,
  `fib_lookup_failed`, `adjust_head_failed`, `no_egress_ifindex`,
  `redirect_failed`, `return_hop_limit`, `icmp_rate_limited`,
  `ipv4_fragment`, `icmp_error_truncated`, `icmp_error_no_listener`,
  `local_unavailable` (the selected backend is Local on this node but its
  handoff is not Ready; it is never encapsulated instead),
  `adjust_meta_failed`, plus `unknown_<n>` for an index the binary has no
  name for.
- `galactic_edge_local_handoff_ready`'s `reason` is `Ready`,
  `WorkerUnavailable` while the gateway has no Worker session, or Worker's
  reason for the first destination that is not ready. A backend at 0 has its
  flows through this gateway dropped (`local_unavailable`) and is reported
  `Unhealthy` with reason `LocalHandoffNotReady`. See
  [Local handoff](../gateway/architecture.md#local-handoff).
- `galactic_edge_family_withdrawn` at 1 matches the `NetworkGateway`'s
  `PublicPath` condition, `False` with reason `FamilyWithdrawn`, whose message
  says why.
- `fib_no_neigh` counts only ICMP errors the gateway sends. A load-balanced
  packet or a DSR reply whose next hop has no neighbor entry goes to the
  kernel, which resolves the neighbor and forwards it, and is counted in
  `galactic_edge_neigh_fallbacks_total` instead. That counter rises briefly
  after a link or node rejoins the fabric or a neighbor table is flushed.
  Steady growth means neighbor entries keep expiring or a next hop does not
  answer, and the kernel drops what it cannot resolve. The counter records
  the handoff, not delivery: these packets cross the node's netfilter
  FORWARD hook, unlike the XDP path, so a host firewall that drops forwarded
  traffic drops them too. A reply has no connection-tracking entry there, so
  a reply tracking judges invalid, such as a TCP SYN-ACK, is dropped by an
  invalid-state rule like kube-proxy's `KUBE-FORWARD`. A reply handed over
  this way still counts in `galactic_edge_return_packets_total`, though the
  kernel and not `edge_return` forwards it, and never in
  `galactic_edge_return_dropped_packets_total`.
- `galactic_edge_redirect_xmit_drops_total` counts frames the kernel dropped
  after an XDP program returned `XDP_REDIRECT`, which the program itself
  records as forwarded. `reason` is the stage and errno: `redirect_<errno>`
  for a frame the kernel could not queue to its target, such as
  `redirect_eopnotsupp` for an interface that cannot take XDP frames, and
  `xmit_<errno>` or `xmit_dropped` for frames the target's driver dropped
  when they were flushed to it. An interface cannot take XDP frames when its
  driver has no XDP transmit support, as with a bridge, dummy or tunnel
  device, or when it is a veth whose peer has neither an XDP program nor
  GRO. `interface` is the target, or its ifindex if the interface no longer
  exists. Only targets in the gateway's own network namespace are counted.
  The counters come from the kernel's `xdp_redirect_err` and
  `xdp_devmap_xmit` tracepoints, which name no owning program, so they count
  every XDP program that redirects into that namespace, including the egress
  translation shard, which exports the same count as
  [`galactic_nat_redirect_xmit_drops_total`](nat.md). The counter is absent
  on kernels whose tracepoint layout predates `map_type`, with the attach
  warning in the gateway log. Any
  growth means traffic is being lost: usually a route that sends forwarded
  traffic out of an interface the datapath cannot use, such as a management
  link. The series is absent if the gateway could not attach the tracepoints,
  which it logs at startup, and it resets when the gateway restarts.

The port also serves controller-runtime's metrics for the
`NetworkGateway`/`NetworkService` reconcilers.

```promql
# Requests per second per VIP and port
sum by (vpc, vip, port, proto) (rate(galactic_edge_rule_packets_total[5m]))

# VIPs with no backends
max by (vip, port, proto) (galactic_edge_rule_backends) == 0

# Drops by reason
sum by (node, reason) (rate(galactic_edge_drops_total[5m])) > 0

# Local backends whose handoff is not ready
max by (node, attachment, reason) (galactic_edge_local_handoff_ready) == 0

# VIP families withdrawn because the public path does not cover them
max by (node, family) (galactic_edge_family_withdrawn) == 1

# Rules refused by quota
sum by (node, rule) (increase(galactic_edge_control_plane_drops_total[1h])) > 0
```
