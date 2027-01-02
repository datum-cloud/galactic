# MASQUE connector — `galactic_connectip_*` and `galactic_masque_*`

See [scraping and component ports](README.md#where-the-metrics-come-from) and [the MASQUE service](../edge/masque-service.md#metrics).

`masque-provider` serves both families on `--health-listen`. `galactic_connectip_*` comes from the CONNECT-IP server (`internal/edge/connectip`) and covers each request and tunnel by transport. `galactic_masque_*` comes from the provider adapter (`internal/edge/masque`) and covers admission, route claims and whether admitted requests forward. With workload identity admission, `galactic_masque_workload_identity_*` comes from its follower (`internal/edge/masque/tokenauth`). The foundation's own view of the same attachments and routes is [`galactic_edge_foundation_*`](edge.md).

No label names a connector, principal, VPC, prefix, service, attachment or address. `transport` is `h3` (HTTP/3 over QUIC) or `h2` (HTTP/2 over TLS), and `http1` only for a request the server refuses as the wrong HTTP version. Every other label is one of the fixed values below. Find the request behind a series in the logs, as [the troubleshooting guide](../edge/troubleshooting.md#diagnose-a-masque-connector) shows.

## CONNECT-IP server

| Metric                                          | Type      | Labels                   | Meaning                                                                       |
| ----------------------------------------------- | --------- | ------------------------ | ----------------------------------------------------------------------------- |
| `galactic_connectip_requests_total`             | counter   | `transport`, `outcome`   | CONNECT-IP requests answered, by outcome                                      |
| `galactic_connectip_admission_duration_seconds` | histogram | `transport`              | Time spent waiting on the adapter's admission                                 |
| `galactic_connectip_connections`                | gauge     | `transport`              | Open QUIC (`h3`) or TCP (`h2`) connections                                    |
| `galactic_connectip_connections_rejected_total` | counter   | `transport`, `reason`    | Connections closed for exceeding a connection cap                             |
| `galactic_connectip_cap_refusals_total`         | counter   | `reason`                 | Requests refused because the whole server is at a cap                         |
| `galactic_connectip_admissions`                 | gauge     | `transport`              | Requests waiting on admission                                                 |
| `galactic_connectip_tunnels`                    | gauge     | `transport`              | Accepted requests proxying packets                                            |
| `galactic_connectip_tunnel_ends_total`          | counter   | `transport`, `cause`     | Accepted requests that ended, by cause                                        |
| `galactic_connectip_packets_total`              | counter   | `transport`, `direction` | Packets forwarded, after the packet policy                                    |
| `galactic_connectip_bytes_total`                | counter   | `transport`, `direction` | Bytes of IP packets forwarded                                                 |
| `galactic_connectip_packets_denied_total`       | counter   | `direction`, `reason`    | Packets the [packet policy](../edge/masque-provider.md#packet-policy) refused |

- `outcome`: `accepted`; `bad_request` (not a CONNECT-IP request for this server); `incompatible` (an unsupported `Galactic-Contract-Version`, 400); `unauthenticated` (401); `forbidden` (403); `limited` (a session, admission or path probe cap, or a workload session limit, 503); `unavailable` (server closing, or admission failed for another reason, 503); `release_pending` (the connector reconnected before the authority released its previous authorization, 503 with `Retry-After`); `token_in_use` (a live session holds the workload's token, or a key token was already used, 503 with `Retry-After`); `invalid_grant`; `expired` (the admission ended before the tunnel opened); `mtu` (the path cannot carry 1280 bytes, 503 with `error=galactic_path_mtu`); `mtu_backoff` (an HTTP/3 request refused without a probe because its credential's path failed one recently, also with `error=galactic_path_mtu`); `backend_unavailable` (the adapter would not open the packet path); `accept_failed`.
- Connection `reason`: `max_connections` or `max_connections_per_source`.
- Cap `reason`: `sessions`, `admissions` or `probes`. A refusal at one credential's own cap is not counted here, though its `outcome` is `limited` too.
- `cause`, first match wins: `lease_ended` (expiry, revocation, replacement or the adapter stopping forwarding); `server_closed`; `path_mtu` (the path toward the client no longer carries 1280 bytes); `slow_client` (a write toward the client stayed blocked for 5 s); `backend_error` (the device failed a read or write); `setup_failed` (address assignment or route advertisement failed); `client_closed`.
- `direction`: `to_vpc` or `to_client`.

## Provider adapter

| Metric                                         | Type      | Labels    | Meaning                                                                  |
| ---------------------------------------------- | --------- | --------- | ------------------------------------------------------------------------ |
| `galactic_masque_admissions_total`             | counter   | `outcome` | Admissions, by outcome                                                   |
| `galactic_masque_preparation_duration_seconds` | histogram | `outcome` | Time an admission spent preparing its attachment and route               |
| `galactic_masque_publication_duration_seconds` | histogram | `outcome` | Time from admission until the route is published, or the hold times out  |
| `galactic_masque_requests`                     | gauge     | `state`   | Open requests: `admitted`, `programmed` or `forwarding`                  |
| `galactic_masque_request_ends_total`           | counter   | `reason`  | Admitted requests that stopped forwarding, by reason                     |
| `galactic_masque_route_claims_total`           | counter   | `outcome` | Connector /96 route claims: `accepted`, `refused`, `failed` or `revoked` |
| `galactic_masque_device_drops_total`           | counter   | none      | Client packets dropped because the attachment's packet device was full   |
| `galactic_masque_lease_held`                   | gauge     | none      | 1 while the provider instance holds a valid lease                        |
| `galactic_masque_routes_finishing`             | gauge     | none      | Routes of ended workload sessions still being cleaned up                 |
| `galactic_masque_lease_losses_total`           | counter   | none      | Times the instance lost its lease, which ends every request              |
| `galactic_masque_retire_failures_total`        | counter   | none      | Grant retirements that failed                                            |

- Admission `outcome`: `admitted`; `unauthenticated`, `forbidden` or `authorizer_failed` from the authority; `release_pending` (the authority's `pending_release` refusal: the connector reconnected before its previous authorization was released); `limited` (a workload session limit is reached); `token_in_use` (a live session holds the workload's token, or the authority refused a used key token); `invalid_grant`; `no_lease`; `shutting_down`; `busy` (the connector already has a request being admitted); `attachment_failed` (core refused the attachment, or it was not programmed and served in time); `route_refused` (core refuses the /96 for good, such as a prefix conflict); `route_failed` (the claim was not accepted in time); `cancelled` (the client disconnected during admission); `path_mtu` (the request's path failed the 1280-byte probe, and the connector's open request kept forwarding); `probe_limited` (the server's path probe cap was full, and the connector's open request kept forwarding); `replace_failed` (the connector's previous request did not stop); `changed` (the lease, attachment or route changed, or the connector was revoked, during admission).
- Preparation `outcome`: `ready` (the attachment is programmed and the route accepted); `timed_out` (the 30 s `Config.Prepare` ran out); `failed` (core or galactic-edge refused, or another error); `cancelled` (the client disconnected, or the provider is shutting down). A request whose attachment and route are already in place records a near-zero `ready`. Compare the upper quantiles with client connect timeouts: a client that gives up sooner sees no answer at all.
- Publication `outcome`: `published` (core reported the route published while the request's first packets could be held); `timed_out` (it did not within `Config.Hold`, 1 second, and the packets were let go, as while the node's `galactic-router` is down). A request that ends first is not recorded.
- `state`: `forwarding` may carry a packet now. `programmed` has its attachment serving and its route claim accepted, but its packet path is not open, or its grant or lease ended. `admitted` is registered, but its attachment or route claim is no longer current.
- End `reason`: `closed` (the transport ended it); `grant_expired`, `grant_revoked`, `grant_changed`, `grant_invalid` (refresh results); `replaced` (a newer request of the same connector from another client, or from one that sent no client ID); `replaced_same_client` (a newer request carrying the same `Galactic-Client-Id`, as when a client moves from HTTP/2 back to HTTP/3); `revoked` (`Adapter.Revoke`); `lease_lost`; `route_moved`, `route_released`, `route_revoked` (core no longer accepts the claim); `attachment_gone`, `attachment_draining`, `attachment_unprogrammed`, `attachment_closed`.
- Route claim `revoked` counts an accepted claim that core stopped accepting. `refused` and `failed` count claims that never were. `failed` excludes a claim cancelled because the client disconnected.

```promql
# Refused CONNECT-IP requests by transport and outcome
sum by (transport, outcome) (rate(galactic_connectip_requests_total{outcome!="accepted"}[5m]))

# Admitted requests that do not forward
sum by (state) (galactic_masque_requests{state!="forwarding"})

# 95th percentile of edge setup time for new requests
histogram_quantile(0.95, sum by (le) (rate(galactic_masque_preparation_duration_seconds_bucket{outcome="ready"}[15m])))

# Why requests stopped forwarding in the last hour
sum by (reason) (increase(galactic_masque_request_ends_total[1h]))

# Same-client replacements per pod, next to its HTTP/2 tunnels. A genuine
# client replaces its own request only when it falls back to HTTP/2 or
# moves back to HTTP/3, so a sustained rate the HTTP/2 tunnels cannot
# explain suggests two holders of one connector's credential sharing a
# client ID. The "request ended" log names the connector.
sum by (pod) (rate(galactic_masque_request_ends_total{reason="replaced_same_client"}[15m]))
sum by (pod) (galactic_connectip_tunnels{transport="h2"})

# Throughput per transport and direction, for capacity runs
sum by (transport, direction) (rate(galactic_connectip_bytes_total[1m]))
```

## Workload identity admission

With `--workload-identity`, `masque-provider` follows the networks' configurations and pools ([workload identity admission](../edge/masque-service.md#workload-identity-admission)), and these report whether it can. Without the flag they stay at 0.

| Metric                                                           | Type    | Labels          | Meaning                                                                      |
| ---------------------------------------------------------------- | ------- | --------------- | ---------------------------------------------------------------------------- |
| `galactic_masque_workload_identity_synced`                       | gauge   | none            | 1 once the provider has listed both the pools and the configurations, else 0 |
| `galactic_masque_workload_identity_configured_networks`          | gauge   | none            | Networks that admit workloads by identity with a configuration in force      |
| `galactic_masque_workload_identity_list_errors_total`            | counter | `resource_kind` | Failed lists and watches, by `resource_kind`: `ConfigMap` or `EdgeService`   |
| `galactic_masque_workload_identity_configurations_refused_total` | counter | `reason`        | Configurations refused, by reason                                            |
| `galactic_masque_workload_identity_sessions_refused_total`       | counter | `reason`        | Workloads with a valid token refused for want of a place, by reason          |

- `reason` of a configuration: `invalid` (the configuration fails to load, or its name doesn't match its network); `network` (the network its pool grants refuses it, such as one for another VPC UID). Either way the last good configuration stays in force.
- `reason` of a session: `tenant_full` (the project is at `--max-workload-sessions-per-project`); `full` (the provider is at `--max-workload-sessions`); `connector_busy` (three sessions of the same workload are still open or ending).
- Until it is synced, the provider answers a request for a network it doesn't know yet as retryable, never as forbidden. A provider that stays at 0, or whose list errors keep growing, usually lacks read access: check that the `workload-identity` component is applied.

## Grant authority

`masque-authority serve` serves `galactic_masque_authority_*` on `--metrics-listen` (port 9188, plain HTTP), apart from its HTTPS listener. The `masque-authority` PodMonitor scrapes it. These counters explain a provider admission that ended as `authorizer_failed` without the authority's logs.

| Metric                                            | Type    | Labels            | Meaning                                                                     |
| ------------------------------------------------- | ------- | ----------------- | --------------------------------------------------------------------------- |
| `galactic_masque_authority_decisions_total`       | counter | `call`, `outcome` | Calls from provider pods, by call and outcome                               |
| `galactic_masque_authority_retirements_total`     | counter | `reason`          | Authorizations retired, by reason, each counted once                        |
| `galactic_masque_authority_ledger_refusals_total` | counter | `cell`, `reason`  | Connector allocations a ledger refused, by cell and reason                  |
| `galactic_masque_authority_ledger_fill_ratio`     | gauge   | `cell`            | Entries of the cell's fullest ledger, retired ones included, over the limit |

- `call`: `authorize`, `refresh` or `retire`. The label is not `endpoint`, which the collection pipeline reserves for the scrape port.
- `outcome`: `ok`; `unauthenticated` (401); `forbidden` (403); `invalid` (400). Every 503 names its cause: `pending_release` (the connector's previous authorization is not released yet); `token_in_use` (a key token that was already used, or was issued before the authority started); `grant_record_list_failed`; `grant_record_read_failed`; `vpc_read_failed`; `vpc_no_fabric_id` (the VPC has no fabric identifier yet); `ledger_read_failed`; `service_read_failed` (reading or listing the connector's EdgeServices); `service_invalid` (an issued EdgeService has no `validUntil`); `token_review_failed`; `write_failed` (creating, renewing or retiring an EdgeService); `unavailable_other`.
- `reason`: `superseded` (a new `authorize` of the same connector); `expired` (a `refresh` past the cutoff); `refused` (a `refresh` the authority refused); `ranges_in_use` (it was issued at the same moment as another service of the VPC carrying its assigned ranges); `grant_changed` (the grant record changed while the authorization was issued or renewed); `provider` (the provider's `retire`); and, from the sweep, `grant_record_deleted`, `grant_disabled_or_expired`, `credential_rotated` and `not_renewed`. Retiring an authorization that is already retired counts nothing.
- `cell`: the cell of the allocation, which is the authority's `--cell`. No ledger metric names a VPC; [`ledger show`](../edge/masque-authority.md#ledger-limit-and-recovery) and the key's status do.
- Ledger refusal `reason`: `full` (the ledger holds its 1,024 entries, retired ones included); `too_large` (the next entry would take the ledger over 256 KiB); `retired` (the connector's entry is retired); `missing` (the VPC has no ledger in the cell); `malformed` (the ledger does not decode, or names another VPC or cell); `forbidden` (the API server forbids the ledger read or write). Each is a cause of the key condition `AllocationFailed`. The key sync retries every 2 s, so a refused key adds one every 2 s. A passing API error counts nothing. `grant create` refuses in its own process, which nothing scrapes.
- `galactic_masque_authority_ledger_fill_ratio` is set at each key sync, every 2 s, from the ledgers of the authority's cell; 0 when the cell has none. A cell without the `MASQUEAuthorizedKey` API exports no value.

```promql
# Why the authority answered 503 in the last hour
sum by (call, outcome) (increase(galactic_masque_authority_decisions_total{outcome!~"ok|unauthenticated|forbidden|invalid"}[1h]))

# Retirements by reason
sum by (reason) (rate(galactic_masque_authority_retirements_total[5m]))

# Refused ledger allocations by cell and reason
sum by (cell, reason) (rate(galactic_masque_authority_ledger_refusals_total[5m]))
```

## Alerts

The `masque-provider` group in `config/monitoring/prometheusrule.yaml` alerts on these metrics, per provider pod, through the `masque-provider` PodMonitor. [Shipped alerts](alerts.md) gives each condition and [the troubleshooting guide](../edge/troubleshooting.md#alerts) the response.

- `GalacticMasqueRequestsFailing`: requests refused as `unavailable` or `backend_unavailable`, or tunnels ended by `backend_error` or `setup_failed`. It leaves `release_pending` and `incompatible` refusals out of both the failures and the total, as it does `bad_request`.
- `GalacticMasqueRouteClaimsFailing`: route claims `refused` or `failed`.
- `GalacticMasqueLeaseNotHeld` and `GalacticMasqueLeaseLost`: `galactic_masque_lease_held` and `galactic_masque_lease_losses_total`.
- `GalacticMasquePathMTUTooSmall`: requests refused with `mtu` and tunnels ended with `path_mtu`.
- `GalacticMasqueMetricsDown`: the scrape itself.

The `masque-authority` group alerts on the grant authority's ledgers, by cell:

- `GalacticMasqueLedgerFull`: allocations refused as `full` or `too_large` in every 5-minute window for 15 minutes.
- `GalacticMasqueLedgerNearlyFull`: `galactic_masque_authority_ledger_fill_ratio` at 0.9 or more for an hour.

Requests refused for the client's or grant's own reasons, `slow_client` and `queue_full` drops, `galactic_masque_device_drops_total` and `galactic_masque_retire_failures_total` alert nothing. None of them carries a connector label, so a rule cannot tell one misbehaving client from a provider fault. A failed grace retirement is retried and the grant lapses at its `validUntil`, so one failure harms nothing; a rule on a sustained rise can be added if the authority needs one.
