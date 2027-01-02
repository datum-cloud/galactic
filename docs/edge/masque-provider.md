# MASQUE provider adapter

`internal/edge/masque` connects a CONNECT-IP server (`internal/edge/connectip`) to a tenant VPC through the [provider contract](provider-contract.md). It implements `connectip.Admission` and `connectip.PacketBackend`, so every transport uses the same attachment, route and packet checks. [`cmd/masque-provider`](masque-service.md) runs it. The [grant authority](masque-authority.md) issues its grants, and `authority.Client` is its production `Authorizer`. The conformance fixture in `tests/edgeconformance/masqueprovider` runs the same service code with static test credentials, or with the grant authority when configured.

The adapter never touches host networking. galactic-edge programs and releases each attachment's host state, core accepts or refuses each route, and the adapter only writes what the contract assigns to a provider: its instance and Lease, its attachments and their `Ready` condition, and its route claims.

## Setup

The cell must run galactic-controller with `--edge` and the galactic-edge DaemonSet on the provider's node ([deployment](provider-contract.md)). The provider's node also needs a TUN device plugin (`config/galactic-edge/tun-device-plugin`). The VPC needs no workload on that node: galactic-edge creates the VPC's host VRF there when the attachment is its only user.

1. Register the provider: an `EdgeProvider` that lists contract version `v1alpha1`, `PacketAccess/v1` and `PrefixReachability/v1` for connectors, `SocketAccess/v1` and `PublicListener/v1` for its [public listener](masque-service.md#public-listener), and names the provider's ServiceAccount. An operator approves it with an `EdgeProviderApproval` of the same name (`config/masque/approval`). galactic-controller then binds the provider role and admission policy to that ServiceAccount.
2. Grant each connector an `EdgeService` in its VPC's namespace. The [grant authority](masque-authority.md) issues one per connector authorization. It grants `PacketAccess` and `PrefixReachability`, lists the connector's /96 in `prefixes`, and sets a `clientPool` outside every connector /96. A service that lacks `PrefixReachability` gets an attachment, but core refuses every route on it.
3. Run the provider pod as that ServiceAccount, with a pod-bound token, the downward-API pod name, namespace, UID and node name, a device-plugin TUN, and no host namespace, hostPath, `NET_ADMIN` or BPF access. `tests/edgeconformance/masqueprovider/deploy/` is a worked example.
4. With managed endpoints, give the certificate Secrets a namespace of their own that holds nothing else, pass it to the provider as `--certificate-namespace`, and grant the provider `get`, `list` and `watch` on Secrets there and no Secret rights anywhere else. See [certificates](masque-service.md#certificates).

The adapter's `Authorizer` turns a request's credential and VPC selector into a `Grant`: connector ID, VPC UID and base62 identifier, the `EdgeService` reference, the connector /96, the routes to advertise and an absolute deadline. Each `Authorize` call has 3 seconds (`Config.AuthorizeTimeout`), since an unauthenticated client can start one. A grant the adapter cannot use (wrong VPC, no service, not a masked IPv6 /96, already expired) is refused. The `Authorizer` also refreshes an open request's grant (`Refresh`) and retires a grant (`Retire`); see [Grant refresh and revocation](#grant-refresh-and-revocation).

## Readiness

The adapter registers its instance at start and admits nothing until it holds the instance's Lease. It prepares a connector on the connector's first request:

1. It requests the pod's attachment to the grant's service (`ea-<pod UID>-<service UID>`), requesting `PacketAccess` only, and verifies the stored object names this pod, instance, provider and service.
2. It waits until core admits the attachment for the grant's VPC on this node and galactic-edge reports it `Programmed` with a packet device. It then opens that device and sets `Ready=True` with reason `Serving`.
3. It claims the connector's route (`er-` and a hash of the VPC UID and /96) and waits until core accepts that claim for this attachment's UID and this Lease's incarnation and epoch.

The request is answered then, before the node has acted on the claim. Nothing the client sends is answered until the node has routed the prefix to this pod, so the adapter holds the first packets of each request, a connector's or a workload's, until core reports the route `Published` ([contract](provider-contract.md#readiness)). What comes behind the held packet waits in the transport: up to 32 datagrams on HTTP/3, which drops the rest, and on HTTP/2 as much as flow control allows, with the client's address requests and its close of the session. After 1 second (`Config.Hold`) the packets are forwarded all the same, as while the node's `galactic-router` is down, and the adapter logs it. `galactic_masque_publication_duration_seconds` records the wait. `Published` names no claim: on a route claimed again within moments of its release it can still speak of the claim before, and the first packets are then not held.

Only after these steps does the request get its packet path. The request waits up to 30 seconds for these steps (`Config.Prepare`), including any wait behind another request preparing the same attachment or route, and is answered 503 if they do not complete. It fails at once, also with 503, when core refuses the attachment, the attachment is draining, galactic-edge reports it not programmed with reason `HostVRFMissing` (galactic-edge could not create the VPC's host VRF on this node, and retries within a minute) or `MTUExceedsUnderlay`, its status names another VPC or node or no packet device, the device cannot be opened, or core refuses the route outright (for example `CapabilityNotGranted`, `PrefixNotGranted` or `PrefixConflict`). On a refusal after the device is known, the attachment reports `Ready=False` with reason `DataPlaneFailed`.

Every refusal names its cause for the client in a `Proxy-Status` header ([RFC 9209](https://www.rfc-editor.org/rfc/rfc9209)), and a temporary cause also carries `Retry-After`. For example, a request whose preparation runs out of time gets `Proxy-Status: galactic-connectip; error=destination_unavailable; details="edge path still being prepared"` and `Retry-After: 1`: galactic-edge keeps programming the attachment, and a retry finds it in place. A request refused by the authority gets the authority's reason, such as `details="authority: pending_release"`, with the authority's `Retry-After`. The details never name a connector, VPC, attachment or address. `galactic_masque_preparation_duration_seconds` records how long preparation takes ([MASQUE metrics](../observability/masque.md#provider-adapter)).

| Admission outcome                              | `details`                                                                    | `Retry-After`           |
| ---------------------------------------------- | ---------------------------------------------------------------------------- | ----------------------- |
| `unauthenticated`, `forbidden`                 | the authority's reason, or `credential not accepted` or `access not granted` | none                    |
| `authorizer_failed`                            | the authority's reason, or `authority unavailable`                           | the authority's, or 1 s |
| `release_pending`                              | `authority: pending_release`                                                 | the authority's         |
| `limited`                                      | which limit it is: the project's, or the gateway's                           | 30 s, or 5 s            |
| `token_in_use`                                 | `authority: token_in_use`, or `another session holds the token`              | the authority's, or 5 s |
| `no_lease`                                     | `provider instance not ready`                                                | 1 s                     |
| `shutting_down`                                | `provider shutting down`                                                     | 1 s                     |
| `busy`                                         | `another session of this connector is being prepared`                        | 2 s                     |
| `attachment_failed`, `route_failed`, timed out | `edge path still being prepared`                                             | 1 s                     |
| `attachment_failed`, refused                   | `edge attachment refused`                                                    | none                    |
| `route_failed`, not timed out                  | `connector route unavailable`                                                | 1 s                     |
| `route_refused`                                | `connector route refused`                                                    | none                    |
| `path_mtu`                                     | `path cannot carry the minimum inner MTU`                                    | none                    |
| `probe_limited`                                | `too many path probes in progress`                                           | 1 s                     |
| `replace_failed`                               | `previous session did not stop`                                              | 1 s                     |
| `changed`                                      | `admission interrupted`                                                      | 1 s                     |

The CONNECT-IP server's own refusals carry `Proxy-Status` too, naming the cap or check that refused, and a cap or closing server adds `Retry-After: 1`.

The `details` are free text for people. A client decides what to do from the status, `Retry-After` and the `error` parameter, which is always one of these:

| `error`                    | Status   | Refusal                                                                                                                |
| -------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------- |
| `http_request_error`       | 400, 404 | not a CONNECT-IP request for this server, or an unsupported contract version                                           |
| `http_request_denied`      | 401, 403 | credential not accepted, or access not granted                                                                         |
| `connection_limit_reached` | 503      | a session, admission or path probe cap; carries `Retry-After`                                                          |
| `destination_unavailable`  | 503      | every other refusal of admission or of the grant, with or without `Retry-After`                                        |
| `galactic_path_mtu`        | 503      | the HTTP/3 path cannot carry a 1280-byte inner packet ([Packet size](masque-service.md#packet-size)); no `Retry-After` |
| `proxy_internal_response`  | other    | any other status                                                                                                       |

`galactic_path_mtu` is Galactic's own error type, since RFC 9209 registers none for it. No other refusal uses it, so a client can tell a path too small for HTTP/3 apart from every other 503 without reading `details`.

### Contract version

A request may carry `Galactic-Contract-Version`, the Datum Connect contract version its client meets. The server supports versions `0.1`, `0.2` and `0.3`. Below version 1 each minor version is its own major version, so `0.3.1` is compatible with `0.3` and `0.4` with none of them. A request with an unsupported version, a malformed one, or more than one gets 400 with `Galactic-Contract-Versions: 0.1, 0.2, 0.3` and `Proxy-Status: galactic-connectip; error=http_request_error; details="unsupported contract version"`, before its credential is checked, and is counted as `incompatible`. A request without the header is served as before. The Datum Connect contract lets a provider refuse it, but generic RFC 9484 clients never send the header.

Connectors of one service share its attachment and device.

The route is the connector's whole /96, and it is the only route the connector gets. The client numbers addresses and longer subprefixes inside the /96 itself. The device delivers a packet for any address inside the /96 to that connector's request, so no subdivision needs its own route or allocation.

## Replacing a connector's request

A connector forwards through at most one request. A new request for a connector that already has one open, such as a reconnect or an HTTP/3 to HTTP/2 fallback, replaces it:

1. The new request is authorized and prepared as above while the open request keeps forwarding. When both name the same service, they share its attachment and route claim, so the claim is neither released nor written again.
2. The new request's path must carry a 1280-byte packet ([packet size](masque-service.md#packet-size)). Over HTTP/3, a request whose path fails this probe is answered 503 with `error=galactic_path_mtu`, counted under admission outcome `path_mtu`, and the open request keeps forwarding. This stops a client that fell back to HTTP/2 from losing its session each time it retries HTTP/3 over a path that cannot carry the probe. Its next HTTP/3 retries are refused at once for a growing interval, without a call to the authority ([packet size](masque-service.md#packet-size)). A probe refused because the server's probe cap is full counts as `probe_limited` and also leaves the open request forwarding.
3. The open request ends. Its packets stop at once, and its transport sends the client a `SESSION_END` and closes it: reason 3 when both requests carry the same `Galactic-Client-Id`, as when a client moves from HTTP/2 back to HTTP/3, and reason 1 otherwise ([Ending a session](masque-service.md#ending-a-session)).
4. The adapter waits up to 1 second for the old request to close: its packet I/O stopped, its device registration and any packets queued for it discarded, and its references dropped. Only then is the new request registered and given its packet path.
5. If the old request does not close within that second, the new request is answered 503 and the adapter retires the connector's grant through `Authorizer.Retire`, so neither request forwards.

A request arriving while another request for the same connector is being admitted is answered 503 with `Retry-After: 2` and can be retried. Each request carries a new `SessionInfo.ID`. A replaced request's late `Close` releases only its own references and never the claim its successor holds.

A replacement on another provider pod is not done by the adapter. The grant authority retires the old pod's service before granting the new one, and core then moves the route only after the old holder's gate is closed ([MASQUE connector design](../designs/masque/contract.md#cross-instance-replacement-and-stale-cleanup)).

## Forwarding

A request forwards a packet, in either direction, only while its instance Lease is held at the epoch it was admitted under and before the Lease's deadline, before its grant's deadline, and while the request is open. The adapter also checks each attachment and route it uses, when a watch of them reports a change and when an idle attachment's deletion deadline passes; it does not poll. While a watch is down it retries with backoff. It ends the requests on an attachment that is deleted, replaced, draining, no longer programmed or reprogrammed, and the requests on a route whose claim core no longer accepts, whose gate the node closed, or whose claim moved to another attachment. Losing the lease ends every request. A full device drops the packet and counts it instead of ending the request. These checks are in addition to the foundation's: galactic-edge closes a route's gate at the Lease deadline even if the provider stops.

## Packet policy

The CONNECT-IP proxy (`internal/edge/connectip`) checks every packet of a request against the request's grant before forwarding it in either direction. It applies the parsing profile in the [MASQUE connector design](../designs/masque/contract.md#interfaces-and-session-transitions):

- Only complete IPv6 packets pass. The payload length must match the packet, so jumbograms are refused.
- The proxy walks at most 8 extension headers and 256 extension header bytes. Hop-by-Hop must come first.
- A Routing header with segments left is refused, as is a Mobility, HIP or Shim6 header, or an experimental one.
- A fragment passes on its fixed header: the source and destination checks below apply to it, and the receiver reassembles it. The first fragment must hold the whole header chain, so a Routing header cannot hide in a later fragment, and a packet with two Fragment headers is `malformed`. A fragment never qualifies for the ICMPv6 error exception toward the client.
- A packet toward the gVPC must come from the connector's /96, ICMPv6 errors included, and go to an advertised route.
- A packet toward the client must go to the /96 and come from an advertised route. The one exception is an ICMPv6 error (types 1 to 4), such as Packet Too Big from a gVPC router, that quotes a packet sent from the /96 to a route.
- The Packet Too Big the proxy builds for a packet the tunnel cannot carry goes through the same checks as the client's own packets.

A grant that routes IPv4 is refused with 503, so the proxy never advertises IPv4. A route change at refresh ends the request ([Grant refresh and revocation](#grant-refresh-and-revocation)). gVPC traffic policy is enforced by the foundation on the attachment, not here.

`galactic_connectip_packets_denied_total{direction, reason}` counts every refused packet. `direction` is `to_vpc` or `to_client`. `reason` is one of these:

- `malformed`
- `ipv4_unsupported`
- `extension_headers`
- `routing_header`
- `source`
- `destination`
- `path_mtu`, a packet of at most 1280 bytes toward the client that the tunnel can no longer carry, or, once the HTTP/3 path loses such packets, one for each request it ends. The request ends, as [Packet size](masque-service.md#packet-size) describes
- `no_session`, a device packet for a /96 with no open request. The kernel's own multicast and link-local packets on the device are dropped without being counted
- `queue_full`, a device packet dropped because its request's queue toward the client already holds 128 packets or 256 KiB
- `slow_client`, a packet toward the client whose write stayed blocked for 5 seconds. The request ends, as the [service limits](masque-service.md#configuration) describe
- `hop_limit`, a packet toward the client whose hop limit would reach zero when the proxy decrements it (RFC 9484, Section 4.3)
- `too_large`, an HTTP/2 DATAGRAM capsule from the client over the 1500-byte packet limit

## Grant refresh and revocation

Every 5 seconds (`Config.Refresh`) the adapter calls `Authorizer.Refresh` for each open request, with a 2 second deadline. A refreshed grant with the same connector, VPC, service, /96, routes, authorization and credential revision moves the request's deadline. Any other answer has one of these results:

- Unauthenticated or forbidden: the connector's grant was revoked, retired or rotated, and only that connector's request ends.
- A changed grant: the request ends.
- Any other error, or an answer after the 2 second deadline: the request keeps the deadline it had and ends at it unless a later refresh succeeds.

`Adapter.Revoke(connector)` ends a connector's request at once, for an authority that notifies revocations. A request that ends because its grant was revoked, refused on refresh or expired tells its client with a `SESSION_END` of reason 2 ([Ending a session](masque-service.md#ending-a-session)). Neither path is the backstop. Each connector has its own `EdgeService`, and galactic-edge closes the connector's route gate at that service's `validUntil`, even while other connectors keep the shared instance's Lease renewing.

## Drain and shutdown

When core drains an attachment, after its service is deleted or its authority ends, the adapter ends that attachment's requests at its next check and serves no new request on it. Core deletes the attachment after the service's `drainSeconds`.

When a connector's last request ends, the adapter retires its grant (`Authorizer.Retire`) after `Config.RetireGrace`, 10 seconds by default (`--retire-grace`; negative retires at once, and 0 is rejected at startup), so a client that disconnects does not stay authorized until its grant lapses. A grant that no later request can take over, such as a bearer token's (`Grant.SingleRequest`), is retired as soon as its request ends. A new request of the connector, or an open request holding the same authorization, which the authority renews in place, stops the timer. If the new request holds another authorization, the old one is retired when that admission ends. A retirement the authority did not accept is retried after 1 s, 2 s, 4 s, 8 s and 8 s, and each failure counts in `galactic_masque_retire_failures_total`; after the last retry the grant lapses at its `validUntil`. If the pod dies inside the grace window, nothing retires its grants, and the authority's sweep or their `validUntil` ends them. `Shutdown` retires every grant still waiting out its grace. A reconnect whose `Authorize` answered with an authorization retired a moment earlier is refused with a retry hint, because the retirement would end it too. On shutdown, call `BeginShutdown`, stop the transports so every request ends, then call `Shutdown`; from `BeginShutdown` on, a retirement that fails is reported by `Shutdown`. While a newer request of the connector is being admitted, the grant waits for that admission, which retires it as the admission ends unless the request it registered holds the same authorization. `Shutdown` stops waiting for admissions 2 seconds before its deadline and retires every grant still waiting on one. Only when `Shutdown` starts with less time than that does such a grant lapse at its `validUntil` instead, and `Shutdown` reports it. Retiring the grants lets another pod admit the same connectors as soon as core releases them, rather than when the authority's sweep finds the grants unrenewed. `Shutdown` stops admitting, ends what is left, releases each route claim the adapter still holds, deletes its attachments and releases the instance Lease, and reports any retirement that failed. A replacement can therefore take nothing over while this pod still forwards. Shutdown is bounded by the caller's context; the service and the fixture give it 20 seconds.

## Cleanup

- When a connector's last request ends, the adapter releases that connector's route claim. Core deletes the route once its attachments are gone.
- A workload session's `/112` is not used again soon, and its network may always have another session, which keeps the attachment. So the adapter also deletes that session's route itself. It releases the claim as the session ends, waits until the watch of its routes reports that the node has recorded the closed gate of the last holder core accepted (`closedEpoch`), keeps the object 5 seconds longer so that the node and core can drop what they hold for it, and deletes it. A claim that core never accepted has no gate to wait for. A failed or unanswered release or delete is tried again, and while a watch is down the adapter looks every 5 seconds. `galactic_masque_routes_finishing` counts the routes still on their way, and the log line `ended session's route deleted` keeps their last claim.
- An attachment with no request for 30 seconds (`Config.Idle`) is deleted. A reconnect within that time, such as an HTTP/3 to HTTP/2 fallback, reuses it.
- Every attachment delete carries the attachment's UID as a precondition, and every route delete the route's UID and resource version, so a late delete never removes a replacement under the same name.
- Core holds a deleted attachment with its finalizer until the node reports `Released`. A new request for the same service waits for that before requesting a new attachment.
- A process that restarts in the same pod adopts the pod's attachments and reports them `Ready=False` until it serves them again on request. It deletes the unused ones once idle. It restores no forwarding permission from the previous process; each route is claimed again under the Lease it acquires. Once it holds that Lease, it releases and deletes the routes of the previous process's workload sessions that it found as it started.
- When the pod is deleted without shutdown, core reaps its instance, Lease, attachments and routes ([contract](provider-contract.md)).

`kubectl get edgeattachments,edgeroutes,leases -n <provider namespace>` shows what remains, and [troubleshooting](troubleshooting.md) explains each condition.

## Verification

- `go test ./internal/edge/masque/` runs the adapter's unit tests and, with `KUBEBUILDER_ASSETS` set, `TestAgainstCore`. That test runs the adapter as a provider pod's pod-bound identity against core's attachment and route controllers and the shipped RBAC and admission policies.
- `task verify:masque-conformance`, run from `deploy/containerlab`, runs the fixture in the lab. Its rows cover:
  - packet access, isolation and NAT egress
  - shared-attachment cancellation, maintenance and process restart
  - same-pod replacement
  - provider stall, agent stall and API partition, each measuring local cutoff and local withdrawal separately
  - partial setup, recreation and single-connector revocation
  - teardown

  Remote convergence is measured by `task verify:masque-service`, against the shipped service ([verification](masque-service.md#verification)).
