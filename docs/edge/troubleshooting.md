# Troubleshooting Galactic Edge

How to find where an edge attachment or route stopped, which objects are
involved, and who forwards a prefix now, from the conditions, Events and
metrics the foundation emits. The lifecycle itself is defined in
[the provider contract](provider-contract.md);
the metrics are listed in
[the metrics reference](../observability/edge.md#galactic-edge-foundation--galactic_edge_foundation_).

## Lifecycle stages

An attachment passes each stage in this order. Each stage has one writer of
its condition. Core is `galactic-controller --role=cell --edge`. The node is
`galactic-edge` on the attachment's node.

| Stage       | Object           | Condition, writer              | Warning Event (action), emitter     | State metric                                                |
| ----------- | ---------------- | ------------------------------ | ----------------------------------- | ----------------------------------------------------------- |
| Admission   | `EdgeAttachment` | `Admitted`, core               | `Admission`, `galactic-controller`  | `galactic_edge_foundation_attachments{state="Admission"}`   |
| Admission   | `EdgeService`    | `Admitted`, core               | `Admission`, `galactic-controller`  | none                                                        |
| Allocation  | `EdgeAttachment` | `Allocated`, core              | `Allocation`, `galactic-controller` | `galactic_edge_foundation_attachments{state="Allocation"}`  |
| Programming | `EdgeAttachment` | `Programmed`, node             | `Programming`, `galactic-edge`      | `galactic_edge_foundation_attachments{state="Programming"}` |
| Ready       | `EdgeAttachment` | `Ready`, provider              | none                                | `galactic_edge_foundation_attachments{state="Ready"}`       |
| Policy      | `EdgeService`    | `TrafficPolicyResolved`, core  | `Policy`, `galactic-controller`     | `galactic_edge_foundation_services{policy="Unresolved"}`    |
| Route       | `EdgeRoute`      | `Claimed` and `Accepted`, core | `Route`, `galactic-controller`      | `galactic_edge_foundation_routes`                           |
| Publication | `EdgeRoute`      | `Published`, core              | none                                | `galactic_edge_foundation_routes{state="Accepted"}`         |
| Ownership   | `EdgeRoute`      | `status.closedEpoch`, node     | `Ownership`, `galactic-edge`        | `galactic_edge_foundation_gate_closures_total`              |

An admitted attachment whose authority ends, because its service, pod,
instance or grant went away, gets `Draining` True and an `Admission` Event
that names the reason and the drain deadline. Core deletes it at that
deadline and holds it with its finalizer until its node reports `Released`.
If the node has not reported it 10 minutes after the deletion, core sets
`ReleaseStuck` True with reason `ReleaseTimedOut`, records one `Cleanup` Event
and counts the attachment in
`galactic_edge_foundation_release_stuck_attachments`. It keeps the attachment's
address allocation and finalizer until the node reports `Released` or is gone.
A `galactic-edge` that runs without `--worker-socket` on a node where Galactic
Worker owns the VPC's scope releases the attachment anyway. Its
`worker-owned-scopes` readiness check fails and names the flag, and
`galactic_edge_foundation_scopes_worker_owned` counts the scopes. The liveness
probe stays healthy, so the kubelet does not restart the agent, which keeps
renewing the gates of the scopes it serves. Run the agent with the flag to
clear the warning. Live attachments there report `Programmed` False with
reason `OwnershipUnavailable`.

Each failure records one Event when it starts, not one per retry, and adds
one to `galactic_edge_foundation_failures_total{stage, reason}`. A claim waiting to
fence the previous holder (`WaitingForFencing`, `IndexRebuilt`) is the
claim's normal path and records nothing. `IndexRebuilt` appears only when the
gVPC already has another attachment; a gVPC's first claim skips it (see the
prefix conflict rules in the provider contract).

## Correlation fields

Every foundation Event's note is the message, then ` | `, then these
fields as `key=value`, in this order, leaving out those that do not apply:

| Field               | Value                                                 |
| ------------------- | ----------------------------------------------------- |
| `provider`          | The `EdgeProvider`'s name                             |
| `service`           | The granting `EdgeService`, as `namespace/name`       |
| `serviceUID`        | The granting service's UID                            |
| `serviceGeneration` | The service generation core decided on                |
| `attachment`        | The `EdgeAttachment`, as `namespace/name`             |
| `attachmentUID`     | The attachment's UID                                  |
| `podUID`            | The provider pod's UID                                |
| `node`              | The node that programs the attachment or holds a gate |
| `route`             | The `EdgeRoute`, as `namespace/name`                  |
| `prefix`            | The route's prefix                                    |
| `epoch`             | The route's accepted claim epoch, or its pending one  |

The same attachment UID appears in core's and the node's Events, so one
query follows an attachment through every stage. No Event or metric carries
a credential: the foundation's objects hold none.

## Workflow

### 1. Find the attachment

```sh
kubectl get edgeattachments -A -o custom-columns=\
NS:.metadata.namespace,NAME:.metadata.name,UID:.metadata.uid,\
PROVIDER:.spec.providerRef.name,NODE:.status.nodeName,ADDRESS:.status.address
```

For a provider pod, its attachments carry its UID in `spec.podUID`.

### 2. Find the stage it stopped at

```sh
kubectl get edgeattachment -n NS NAME -o jsonpath=\
'{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

The first stage in the table above whose condition is not True is where it
stopped. Its reason and message say why. No `Admitted` condition at all
means core has not decided yet: check that `galactic-controller` runs with
`--edge`.

### 3. Read its Events

```sh
kubectl events -n NS --for edgeattachment/NAME
```

For everything about one attachment across services, routes and nodes,
match its UID in the notes:

```sh
kubectl get events -A -o json | jq -r --arg uid ATTACHMENT_UID '
  .items[] | select(.message | contains("attachmentUID=" + $uid))
  | [.eventTime // .lastTimestamp, .reportingComponent, .action, .reason, .message] | @tsv'
```

Events expire with the API server's event TTL, one hour by default. After
that the conditions and `galactic_edge_foundation_failures_total` remain.

### 4. Find who forwards a prefix

```sh
kubectl get edgeroutes -n NS -o custom-columns=\
NAME:.metadata.name,PREFIX:.spec.prefix,EPOCH:.status.accepted.epoch,\
ATTACHMENT:.status.accepted.attachment,NODE:.status.accepted.node,\
CLOSED:.status.closedEpoch,ACCEPTED:.status.conditions[?(@.type=="Accepted")].status
```

The accepted holder is `status.accepted`: its attachment, node and epoch.
It may forward only while `Accepted` is True and its epoch is above
`closedEpoch`, and on its node only until its gate's deadline. The VPC's
`EdgeRouteIndex`, named after the VPC's UID in the service's namespace,
lists every route core accepted there and any holder still being fenced:

```sh
kubectl get edgerouteindex -n SERVICE_NS VPC_UID -o yaml
```

### 5. Check the node

On the holder's node, `galactic_edge_foundation_gates{state}` counts open, expired
and closed gates, and `galactic_edge_foundation_gate_drops_total` counts packets
dropped for want of an open gate. Each gate the agent closes while open
records an `Ownership` Event on the route whose reason is the cause.

#### Node requirements

The agent creates a `PacketAccess` attachment's TUN device from its own
container, through the node's `/dev/net/tun`, which the DaemonSet mounts as a
`CharDevice` hostPath volume. The node needs:

- The kernel's `tun` driver, with its device node at `/dev/net/tun`. Without
  it the agent pod does not start, and its Events report the failed
  hostPath check for `/dev/net/tun`.
- A container runtime that lets unprivileged containers open character device
  `10:200`. runc allows it by default in every release except 1.2.0 to 1.2.3.
  A runtime that refuses it fails each `PacketAccess` attachment with
  `Programmed` False, reason `ProvisionFailed`, and a `hostattach: create TUN`
  message reporting the denied open.

The agent's `--mtu` must be no larger than the fabric uplink MTU less the
40-byte encapsulation header, the limit `galactic-cni` writes to
`encap_mtu_table`. A larger one fails every attachment on the node with
`Programmed` False, reason `MTUExceedsUnderlay`, and a message naming both
values. The [provider contract](provider-contract.md#attachment) gives the
bounds.

An attachment joins its gVPC's canonical host VRF on its node. When the gVPC
has no workload there, the agent creates the VRF, the node's `BGPVRFInstance`
for the gVPC and its `vrf_table` row first. If it cannot, the attachment
reports `Programmed` False, reason `HostVRFMissing`, with a message naming the
cause, and gets no host link. Causes include:

- The node's `BGPRouter` is missing or has no SRv6 locator or node ID.
- The agent cannot reach `/var/lib/cni/galactic-vrf`, the node lock
  directory it shares with the CNI, or lacks the RBAC to write
  `bgpvrfinstances`.
- The Argument space of the node's router is exhausted.

The agent retries on its next resync, within a minute. Until then a provider
that refuses on this reason, such as MASQUE, keeps refusing. The
[provider contract](provider-contract.md#provider-interface) explains the
rule.

An agent that exits at startup with `invalid argument "$(GALACTIC_EDGE_MTU)"
for "--mtu" flag` runs from an overlay that does not set the
`GALACTIC_EDGE_MTU` environment variable on the `galactic-edge` container.

## Telling failures apart

| What happened                 | Where it shows                                                                                                                                                          | What sets it apart                                                                                               |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Unauthorized request          | `Admission` Event on the attachment or service, or `Route` Event on a claim; reasons such as `UnknownProvider`, `VPCNotGranted`, `PrefixNotGranted`, `IdentityMismatch` | No address allocated, no host state, no gate. Fix the grant or provider, not the node                            |
| Unready attachment            | `Programming` Event and `Programmed` False on the attachment; or `Ready` False with no foundation Event                                                                 | `Programmed` False is the node's failure, its reason naming the step. `Ready` False is the provider's own report |
| Policy denial, configuration  | `Policy` Event on the service; `TrafficPolicyResolved` False                                                                                                            | The attachment is programmed but carries only neighbor discovery until the policy resolves                       |
| Policy denial, packets        | `galactic_cni_traffic_policy_fallback_packets_total` and `_rule_hits_total{action="deny"}` from `galactic-router`, labeled with the attachment                          | The policy resolved and is enforced; the traffic is not allowed by it                                            |
| Ownership expired             | `Ownership` Event with reason `Expired`                                                                                                                                 | The provider stopped renewing its instance lease, or the API server was out of reach                             |
| Grant ended                   | `Ownership` Event with reason `GrantCeiling`, or `AuthorityEnded`                                                                                                       | The grant's `validUntil` passed, or the grant, provider or attachment stopped authorizing the route              |
| Ownership revoked or released | `Route` Event (revocation) and `Ownership` Event with reason `Revoked`, or `Released`                                                                                   | Core revoked the claim, or the holder released it                                                                |
| Routing convergence           | Route `Accepted` True, `Published` False with `AttachmentNotProgrammed`, `VRFNotReady` or `AwaitingRouter`                                                              | Forwarding on the node is allowed; remote nodes have not learned the prefix yet                                  |

Forwarding cutoff, local route withdrawal and remote convergence are
separate events. An expired gate whose grant has also lapsed by the time the agent closes it
is reported as `GrantCeiling` or `AuthorityEnded`, not `Expired`, even when
the provider stopped renewing first. `Expired` alone means the grant was
still valid.

The datapath stops forwarding at the gate's deadline on
its own; the `Ownership` Event records when the agent observed and closed
the gate, at or after that. `galactic-router` withdraws the local
advertisement within its 250 ms gate poll. Remote convergence then depends
on the route reflectors and the hold time, which the contract's Timing
section bounds.

## Diagnose a MASQUE connector

The [MASQUE service](masque-service.md) adds per-request telemetry on top of the foundation's. Its metrics are in [the MASQUE metrics reference](../observability/masque.md). Two log lines of `masque-provider` name every identity of one request, and share its session ID:

- `request admitted` from the adapter: `session`, `connector`, `principal`, `serviceUID`, `attachment`, `attachmentUID`, `route`, `claimEpoch` and `instanceEpoch`.
- `CONNECT-IP request accepted` from the server: `transport`, `session`, `connector`, `vpc`, `prefix`, `attachment`, `claim` and `epoch`.

Their ends are `request ended` (with `endReason`) and `CONNECT-IP request ended` (with `cause` and `duration`). A refused request logs `CONNECT-IP request rejected` with `transport` and `outcome`, and `admission refused` with the adapter's `outcome`. The adapter logs a refusal as `unauthenticated` or `forbidden` at debug level only, since bad credentials are routine; the server's line and `galactic_masque_admissions_total` still record it. No log line or metric carries a credential or packet contents.

1. Find the connector's latest request:

   ```sh
   kubectl logs -n masque-system deploy/masque-provider | grep 'connector=<connector>'
   ```

2. If it was refused, the outcome says who refused it:

   | Outcome                         | Refused by                            | Next step                                                                                  |
   | ------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------ |
   | `unauthenticated`, `forbidden`  | The authority: the client's grant     | Check the connector's credential and VPC with the authority, not the node                  |
   | `limited`, `max_connections*`   | The server's limits                   | `galactic_connectip_tunnels`, `_admissions` and `_connections` against the configured caps |
   | `no_lease`, `shutting_down`     | The provider instance                 | `galactic_masque_lease_held`; the pod's readiness                                          |
   | `attachment_failed`             | Core or the node: the attachment      | Steps 1 to 3 of [the workflow](#workflow) with the attachment the adapter logged           |
   | `route_refused`, `route_failed` | Core: the connector's /96 route claim | [Find who forwards the prefix](#4-find-who-forwards-a-prefix) and read the route's Events  |
   | `mtu`                           | The path                              | The client's path cannot carry a 1280-byte inner packet over HTTP/3; HTTP/2 can            |

3. If it was admitted but does not forward, `galactic_masque_requests` says how far it got. `programmed` with `galactic_masque_lease_held` at 0 is a lost lease. `programmed` with the lease held is a grant past its deadline, or a packet path not yet open. `admitted` is an attachment or route claim no longer current; follow [the workflow](#workflow) with the logged `attachmentUID` and `route`. These states last only until the adapter's next check, at most a second, or one lease renewal attempt after a lost lease, when it ends the request; a scrape rarely catches them. Once the request has ended, step 4's end reasons name the same cause.

4. If it ended, read both end lines. The server's `cause` says what broke the tunnel and the adapter's `endReason` says why:

   | `cause`         | `endReason`                                                                   | Meaning                                                              |
   | --------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------- |
   | `lease_ended`   | `grant_expired`, `grant_revoked`, `grant_changed`, `grant_invalid`, `revoked` | The client's authority ended                                         |
   | `lease_ended`   | `replaced`                                                                    | Another client, or one with no client ID, took over the connector    |
   | `lease_ended`   | `replaced_same_client`                                                        | The same client reconnected, possibly over the other transport       |
   | `lease_ended`   | `lease_lost`                                                                  | The provider instance lost its Lease; every request on the pod ended |
   | `lease_ended`   | `route_revoked`, `route_moved`                                                | Core stopped accepting the /96 claim; see the route's `Route` Event  |
   | `lease_ended`   | `attachment_*`                                                                | The attachment was drained, deleted or reprogrammed                  |
   | `path_mtu`      | `closed`                                                                      | The client's path no longer carries a 1280-byte packet               |
   | `slow_client`   | `closed`                                                                      | The client stopped receiving for 5 seconds                           |
   | `backend_error` | `closed`                                                                      | The packet device failed a read or write                             |
   | `client_closed` | `closed`                                                                      | The client or its connection ended the request                       |

   A grant that expires because its refreshes fail, for example while the authority is out of reach, can end as `attachment_*` rather than `grant_expired`: core drains the attachment 2 s (MaxSkew) before the grant's deadline, which comes before the adapter's own end at the deadline. The `grant refresh failed; the request keeps its deadline` lines before the end tell it apart from a drain for another cause.

5. If it forwards but traffic is lost, check `galactic_connectip_packets_denied_total` for packet policy drops, `galactic_masque_device_drops_total` for a full device, and the traffic policy and route publication rows of [Telling failures apart](#telling-failures-apart) for the gVPC side.

## Alerts

`config/monitoring/` ships the PodMonitors for both components and the
`galactic-edge` alert group, listed in
[the metrics reference](../observability/alerts.md#shipped-alerts). They fire on what the
foundation itself stopped doing: attachments not programmed, services
without a resolvable policy, lost ownership scopes, failing cleanup, an
attachment MTU over the underlay's ceiling and unreachable metrics. A
refused admission is a tenant or provider decision and alerts nothing.

The `masque-provider` alert group fires on a MASQUE provider pod failing
requests on its own side. A request the client or its grant gets wrong
alerts nothing. Each alert names the pod; start from its logs as in
[Diagnose a MASQUE connector](#diagnose-a-masque-connector).

The `masque-authority` alert group fires on the grant authority's
allocation ledgers, by cell. Its metrics carry no VPC, so find the VPC from
the keys that report `AllocationFailed` and from `ledger show`.

### GalacticEdgeMTUExceedsUnderlay

The node's `--mtu` is larger than the largest packet the fabric underlay
carries once encapsulated, so the agent refuses every attachment there with
`Programmed` False, reason `MTUExceedsUnderlay`. The alert fires whether or
not the node has attachments yet. Compare the two values on the node:

```promql
galactic_edge_foundation_mtu_bytes{node="<node>"}
galactic_edge_foundation_encap_limit_bytes{node="<node>"}
```

- The MTU changed: an overlay's `GALACTIC_EDGE_MTU` was raised above the
  limit. Lower it to at most the uplink MTU less the 40-byte encapsulation
  header, as the [provider contract](provider-contract.md#attachment)
  requires.
- The limit fell: `galactic-cni` writes the limit from the uplink MTU, so a
  smaller uplink MTU, or a `galactic-cni` restart that wrote it for the
  first time, lowers it under an MTU that used to fit. Restore the uplink
  MTU or lower `GALACTIC_EDGE_MTU` to fit.

Attachments recover on the agent's next resync, within a minute of the two
values agreeing.

A limit the agent cannot read exports no limit series, so this alert stays
silent and `galactic_edge_foundation_node_collect_errors` counts the failed
read instead. An attachment on that node then fails with `DatapathFailed`.

### GalacticMasqueRequestsFailing

Over a quarter of the pod's requests fail on the provider's side. A server
that is closing also refuses with `unavailable`, so first check whether the
alert follows a rollout or restart of the pod. Otherwise find the stage
that refuses them:

```promql
sum by (outcome) (increase(galactic_masque_admissions_total{pod="<pod>"}[30m]))
```

- `authorizer_failed`: the pod cannot reach the grant authority, or it times out. Check the `masque-authority` pods and the provider's projected token.
- `incompatible` does not count toward this alert. It is a client on a contract version the provider does not support, refused with 400 before admission, so it never appears in `galactic_masque_admissions_total`.
- `release_pending` does not count toward this alert. It is a connector that reconnected before the authority released its previous authorization, which takes up to about 30 s. The provider answers 503 with `Retry-After`. A steady stream of them points to a client that reconnects in a loop, not to a provider fault.
- `limited` does not count toward this alert. A project, or the whole pod, is at its workload session limit: `galactic_masque_workload_identity_sessions_refused_total` tells which.
- `token_in_use` does not count toward this alert. A workload came back with the same token before its earlier session ended, which takes up to 25 seconds after its connection drops. A steady stream of them can be a second client using the same token. The grant authority gives the same outcome to a key token that was already used. A client that sends one token over HTTP/3 and then HTTP/2 causes one now and then, but a steady stream for one key can be a copied token.
- `attachment_failed`: follow [the workflow](#workflow) from the attachment in the `admission refused` log line.
- `route_refused`, `route_failed`: see [GalacticMasqueRouteClaimsFailing](#galacticmasquerouteclaimsfailing).
- `replace_failed`: the connector's previous request did not stop in time. Read that request's log lines by its session ID.
- `path_mtu` does not count toward this alert. The client's path cannot carry a 1280-byte packet, so the request is refused under the `mtu` request outcome and the connector's open request keeps forwarding. See [GalacticMasquePathMTUTooSmall](#galacticmasquepathmtutoosmall).

When admissions succeed, `galactic_connectip_tunnel_ends_total` with `cause` `backend_error` or `setup_failed` points at the packet device or address assignment. Read the `CONNECT-IP request ended` lines and check the node as in [step 5](#5-check-the-node).

### GalacticMasqueTurnsClientsAway

The whole pod is at one of its own caps, so it refuses whoever comes next
with 503 and `Retry-After: 1`. See which cap, and what fills it:

```promql
sum by (pod, reason) (increase(galactic_connectip_cap_refusals_total[30m]))
sum by (pod) (galactic_connectip_tunnels)
sum by (pod) (galactic_connectip_admissions)
```

- `sessions`: every place is taken. See [GalacticMasqueNearlyFull](#galacticmasquenearlyfull).
- `admissions` with few tunnels: a flood of requests, or an authority that answers slowly. Compare `galactic_connectip_requests_total` by `outcome`, and `galactic_connectip_admission_duration_seconds`.
- `probes`: many clients at once are having their path checked over HTTP/3, or wait for an answer that never comes.

### GalacticMasqueWorkloadsFull

The pod admits as many workloads as `--max-workload-sessions` allows and
refuses more, with 503 and `Retry-After`. Their tokens are not spent, so a
later try can succeed while the token is valid. See which limit refuses:

```promql
sum by (pod, reason) (increase(galactic_masque_workload_identity_sessions_refused_total[30m]))
```

- `full`: the pod's limit, over all projects. Add a pod. Before raising the limit, check that the pods are ready and share the load, and that [GalacticMasqueTurnsClientsAway](#galacticmasqueturnsclientsaway) and [GalacticMasqueNearlyFull](#galacticmasquenearlyfull) are quiet: workloads share the pod's 64 places with connectors.
- `tenant_full` does not fire this alert. One project is at `--max-workload-sessions-per-project`. That limit is checked first, so such a project never counts as `full`.
- `connector_busy` does not fire it either. A device has three sessions open or ending.

### GalacticMasqueNearlyFull

The pod has carried more than 48 requests for 15 minutes. It has places for
64, and a client that reconnects needs a second one until its old request
ends, up to 25 seconds after its network changed. Compare the pods:

```promql
sum by (pod) (galactic_connectip_tunnels{job="masque-provider"})
```

If they are all this full, add a pod. If one is, and another is nearly
empty, they were restarted: clients stay on the pod they reached. Workloads
spread out again as their tokens expire. Connectors stay until they
reconnect.

### GalacticMasqueUpdateWontFit

A rollout stops one provider pod at a time, and its clients move to the
others. Those would then have fewer than 16 of their 64 places free on
average, and might turn clients away. Workloads can meet their own limits
well before that, which this alert doesn't see. Add a pod before the next
rollout.

### GalacticMasqueRouteClaimsFailing

Core keeps refusing connector /96 claims (`refused`) or not accepting them
in time (`failed`). For a refusal, [find who forwards the
prefix](#4-find-who-forwards-a-prefix) named in the `admission refused`
line; another forwarder holds it. For a failure, check that the core
controller (`galactic-controller --role=cell --edge`) runs, and read the
route's Events with `kubectl describe edgeroutes -n masque-system`.

### GalacticMasqueLeaseNotHeld

The pod holds no instance Lease, so it admits nothing and is not ready.
Read its `lease` log lines for the error. Its Lease writes can be refused
by the provider's RBAC or the `galactic-edge-lease` admission policy, or
fail when the API server is unhealthy.

### GalacticMasqueLeaseLost

The pod keeps losing and reacquiring its Lease, ending every request each
time. Its `lease renewal failed` and `lease lost` lines give the error,
such as Lease writes the API server refused or timed out.

### GalacticMasquePathMTUTooSmall

The HTTP/3 path of many requests cannot carry a 1280-byte inner packet.
When it affects most clients, the cut is in front of the pod: check the
MTU of the load balancer, any tunnel and the node's uplink. Clients can
still connect over HTTP/2.

The alert counts probe failures only. A client whose probe failed is then
refused HTTP/3 for a growing interval without a probe, counted as
`mtu_backoff`, which the alert leaves out. Many `limited` refusals with
admission outcome `probe_limited` mean the probe cap is full of probes over
paths that do not answer.

### GalacticMasqueLedgerFull

A VPC's allocation ledger in the alert's cell is full, so the authority
refuses every key or connector of that VPC that needs a new /96. Keys and
connectors that already have an entry keep working. Find the refused keys:

```sh
kubectl get masqueauthorizedkeys -n masque-system -o json | jq -r '.items[]
  | select(any(.status.conditions[]?; .type == "Ready" and .reason == "AllocationFailed"))
  | "\(.metadata.name) \(.spec.vpcRef.namespace)/\(.spec.vpcRef.name)"'
```

Then run `masque-authority ledger show --vpc <namespace/name> --cell <cell>`
for each VPC listed, and follow
[A key reports AllocationFailed](masque-authority.md#a-key-reports-allocationfailed).
No entry is ever freed: the only recovery is a new ledger on fresh /80s,
which renumbers the VPC
([Ledger limit and recovery](masque-authority.md#ledger-limit-and-recovery)).

### GalacticMasqueLedgerNearlyFull

The fullest ledger in the alert's cell holds at least 90% of its entry
limit, counting retired entries. The alert names no VPC. List the ledgers
of the cell by size to find it:

```sh
kubectl get configmaps -n masque-system -l masque.galactic.datumapis.com/ledger=true -o json \
  | jq -r '.items[] | .data["ledger.json"] | fromjson
      | "\(.entries | length) \(.vpc.namespace)/\(.vpc.name) \(.cell)"' | sort -rn
```

`ledger show` tells entries that still serve a key or connector from
retired ones and from ones with neither a record nor a key. Look for churn
that takes entries: keys created anew rather than re-enabled, endpoints
renamed, or connectors retired and created again. Plan the
[recovery](masque-authority.md#ledger-limit-and-recovery) before the ledger
is full.

### GalacticMasqueMetricsDown

Prometheus cannot scrape the pod's `health` port (9188). Check that the
pod runs and that the `masque-provider` PodMonitor from
`config/monitoring/` is applied and can reach the `masque-system`
namespace.
