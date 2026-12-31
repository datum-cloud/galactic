# Backend health checks

A `NetworkService` balances flows over the backends its `backendSelector`
picks. A backend that resolves and advertises but has stopped serving keeps
its slots in the Maglev table, so every flow hashed to it fails. Health checks
take such a backend out of the table on every gateway node, and put it back
once it serves again.

Health checks are opt-in per service. A service without `spec.healthCheck`
is never probed. Its backends can still be reported `Unhealthy` with reason
`LocalHandoffNotReady` ([Local handoff not ready](#local-handoff-not-ready)).

## What stays the same

- **The edge datapath.** `edge_lb` stays stateless: a packet's backend comes
  from a fixed flow hash looked up in the Maglev table. Health changes only
  the backend list the control plane builds the table from. No eBPF program
  or map changes.
- **Table determinism.** Every gateway node builds a rule's table from API
  objects alone. Health adds API objects to that input. It adds no probe
  result, timer or clock a gateway reads locally.

The one datapath change is on the backend's node, in the uSID program, so a
probe's reply reaches the prober (see [Reply path](#reply-path)).

## Who probes

`galactic-router` on the backend's own node probes the backend. It already
writes the backend's `ServiceVIPBinding`s, so it is already the one writer for
per-backend state.

- One prober per backend, however many gateway nodes there are.
- The probe never crosses the fabric, so a fabric fault shows up as a fabric
  fault, not as every backend failing at once.
- It works the same for a container (veth) and a VM (tap) backend: the probe
  reaches the guest's own TCP stack.

Gateway nodes do not probe. With DSR they never see a backend's replies, and
probes from each gateway node would give each node its own view, which breaks
table determinism.

## What the probe is

A TCP connect to `backendAddress` on the health check port, from the backend
node's root namespace, over the backend's own host-side interface
(`status.hostInterface` of its `VPCAttachment`, a veth or a tap enslaved to the
VPC's VRF). The socket is bound to that interface and to the interface's
link-local address.

- **Success** is a completed handshake within `timeoutSeconds`. The prober
  closes the connection at once and sends no data.
- **Cold starts.** A connection refusal is retried at most twice, 250 ms
  apart, within the same `timeoutSeconds` budget. All attempts produce one
  health observation; the next probe still waits the configured interval.
- **Failure** is a refusal after those attempts, another connection error,
  or no handshake within the timeout. Cancellation stops retries immediately.
- **Port.** The health check port defaults to `backendPort`, so the probe
  reaches the socket that serves the VIP. A UDP service must name a TCP port
  the backend listens on: a UDP send that does not fail proves nothing, and
  there is no reply a generic prober can expect. The API refuses a UDP service
  with a health check and no port.

### Reply path

The backend's node rewrites every packet the backend sends from
`backendAddress:backendPort` to come from the VIP, and sends it out the fabric
uplink, because that is how a DSR reply reaches its client. A probe's
SYN-ACK leaves from the same address and port, so without a carve-out it would
be rewritten and sent away, and no probe on `backendPort` could ever
succeed.

The uSID program (`usid_egress`) therefore hands a packet addressed to a
link-local destination to the kernel before the VIP rewrite and NPTv6, as it
already does after them. A DSR client is never link-local, and a link-local
packet never leaves the link, so neither rewrite has anything to do with it.
The probe's reply goes to the prober's link-local address on the same link
and never leaves the node.

The source is the link-local address rather than the attachment's gateway
address for this reason: a reply to the gateway address is an ordinary unicast
reply, and the datapath cannot tell it from a VIP reply without a lookup on
every packet.

### Traffic policy

A probe is tenant traffic on the private path, so interface traffic policy
applies to it like any other packet the host sends to the backend. Where
policy is enforced, the backend's ingress policy must allow TCP from
`fe80::/10` to the health check port on the `Private` path, and its egress
policy the replies to `fe80::/10`. Without that, every probe fails and the
all-unhealthy rule below keeps the backends in the table.

## Where the result lives

On each of the backend's `ServiceVIPBinding`s, in `status.health`, written
only by `galactic-router` on the backend's node:

| Field                | Meaning                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------- |
| `state`              | `Healthy`, `Unhealthy` or `Unknown`: the damped decision, not the last probe                |
| `reason`             | `ProbeSucceeded`, `ProbeFailed`, `Pending`, `ProbeUnavailable` or `LocalHandoffNotReady`    |
| `message`            | The last probe error, or the gateway's report for `LocalHandoffNotReady`, when there is one |
| `attachmentUID`      | The `VPCAttachment` incarnation the decision is about                                       |
| `port`               | The port that was probed                                                                    |
| `lastTransitionTime` | When `state` last changed                                                                   |
| `lastProbeTime`      | When the last probe finished; set only for `FailClosed` services                            |

A backend has one binding per VIP family it serves, and each carries the same
decision. A gateway reads a family's decision from that family's binding.

The router writes `status.health` only when the decision changes, with a merge
patch of that field alone, so it never rewrites the `Bound` condition the same
process sets. For a `FailClosed` service, `lastProbeTime` also changes after
every probe, so the write volume is one patch per binding per probe interval;
otherwise it is one patch per binding per transition.

The `Bound` condition is written the same way: only when it changes, with a
merge patch of the fields the binding reconciler owns. Neither write carries a
`resourceVersion`, so the two never conflict, and an update that changes only
the status does not trigger another reconcile of the binding or its peers.

### Identity

A decision applies only to the backend it was made for. A gateway ignores
`status.health`, treating it as `Unknown`, unless:

- the binding is the current generated binding for the rule and backend, the
  same check the IPv4 VIP gate makes today;
- `attachmentUID` is the UID of the `VPCAttachment` that holds the address now;
- `port` is the rule's current health check port.

So a recreated attachment that reuses an address, or a port change, starts from
`Unknown`.

### States

| State       | Reason                 | When                                                                  | In the table |
| ----------- | ---------------------- | --------------------------------------------------------------------- | ------------ |
| `Unknown`   | `Pending`              | Too few probes since the backend, or its health check, appeared       | Yes          |
| `Healthy`   | `ProbeSucceeded`       | `healthyThreshold` consecutive successes                              | Yes          |
| `Unhealthy` | `ProbeFailed`          | `unhealthyThreshold` consecutive failures                             | No           |
| `Unknown`   | `ProbeUnavailable`     | `unhealthyThreshold` consecutive probes that could not run            | Yes          |
| `Unhealthy` | `LocalHandoffNotReady` | The gateway on the backend's node reports its Local handoff not ready | No           |

A probe cannot run when the backend's host-side interface, or its link-local
address, is missing on the node, or when the dial fails with an error that
describes the node: `EADDRNOTAVAIL` (the link-local address is still tentative
during duplicate address detection), `ENETUNREACH` or `ENODEV`. A refusal, a
reset, a timeout or `EHOSTUNREACH` is a backend failure: a powered-off or
crashed guest fails neighbour discovery and reports `EHOSTUNREACH`, so it
must count against the backend. `FailClosed` differs: it loads only a current
`Healthy` result, so once `unhealthyThreshold` probes in a row cannot run, the
backend is left out until they can.

Unhealthy goes back to `Unknown` (`ProbeUnavailable`) when probes cannot run
for `unhealthyThreshold` consecutive intervals, as when the interface goes
away. Fewer than that leave the decision as it is.

Only an observed failure takes a backend out. `Unknown` keeps it in, so
turning health checks on never shrinks a pool before the first probes finish,
and a prober that cannot run removes nothing.

## Local handoff not ready

A gateway that runs with Galactic Worker hands each backend on its own node to
the backend's TAP ([Local handoff](architecture.md#local-handoff)). While
Worker does not report that handoff ready, the gateway drops the flows it
selects for the backend and lists the backend's attachment in its
`NetworkGateway`'s `status.localBackends` with `ready: false`. Every gateway
must build the same table, so the backend has to leave every table for that
gateway's share of its flows to reach another backend.

`galactic-router` on that node watches the node's `NetworkGateway`s and
publishes `Unhealthy` with reason `LocalHandoffNotReady` on each of the
backend's bindings. The message names the gateway and its reason.

- **Without `spec.healthCheck`.** The decision is published anyway. No probe
  loop starts for it.
- **With `spec.healthCheck`.** The decision overrides a passing probe. The
  probe reaches the guest over its TAP, past the handoff, so it cannot see
  the handoff fail. The probe keeps running, and its own decision returns
  when the gateway reports the handoff ready again.
- **Identity.** The decision names the attachment only, not a port: a Local
  handoff serves every port of the attachment. A gateway still checks that
  the binding is the current generated binding and that `attachmentUID` is
  the attachment holding the address.
- **Gating.** Gateways leave the backend out of the Maglev table only while
  backend health filtering applies, that is while every `NetworkGateway`
  serving the service reports `backendHealthFiltering`. Otherwise the backend stays
  in every table, and the flows the gateway on its node selects for it are
  dropped there (`local_unavailable`).
- **Every backend unhealthy.** The [rules below](#every-backend-unhealthy)
  apply: with every backend of a family `Unhealthy`, a `FailOpen` rule keeps
  all of them, and a `FailClosed` rule is not loaded.

galactic-router needs `get`, `list` and `watch` on `networkgateways`
(`config/galactic-router/rbac.yaml`).

## Flap damping

The decision moves only after `unhealthyThreshold` consecutive failures or
`healthyThreshold` consecutive successes. A backend that alternates between
passing and failing never reaches either threshold, so it keeps its current
state. There is no other hold-down, and no slow start: a recovered backend gets
its full share of slots at once.

The prober publishes the decision. Gateways apply no recovery timer of their
own, so two gateways never disagree because their clocks or start times
differ.

## Every backend unhealthy

If every backend of a family is `Unhealthy`, the gateway keeps all of them in
the table and keeps advertising the VIP. An empty table drops every packet, and
a withdrawn VIP leaves clients with no route at all. Neither helps when the
cause is often the probe itself, such as a traffic policy that denies it. The
rule's status says so (see below), so the condition is visible.

## Partial failure and node faults

**Partial failure.** There is no panic threshold. The all-unhealthy fallback
above is the only floor: when most but not all backends of a family are
`Unhealthy`, the table holds the rest and they take every flow. A cause shared
by the backends, such as a traffic policy or a guest firewall that denies the
probe, can therefore leave one survivor carrying the load. This is accepted:
a threshold would keep backends in the table that the probe has seen fail. Watch
`galactic_healthprobe_probes_total` and the rule's status for it. `FailClosed`
applies the same way: it keeps the backends with a current `Healthy` result
and loads no rule when there are none.

**A guest that cannot be probed.** A guest firewall that drops the probe, or a
guest with IPv6 link-local addresses disabled, fails every probe, so the
backend goes `Unhealthy`. Allow the probe or enable link-local in the guest.
A backend whose host-side interface is missing is different: the probe cannot
run, and the decision goes to `Unknown`.

**Node loss.** A gateway ages out only `FailClosed` decisions: it treats a
`Healthy` result as expired once `lastProbeTime` is older than three times
`intervalSeconds + timeoutSeconds`, so a lost node's backends leave the table
within that time. `FailOpen` has no such clock. Its last decision stays until
the backend's binding or attachment goes away. When a Node object is deleted,
a sweep that also runs every five minutes deletes that node's bindings. A node
that is down but whose Node object still exists is never swept, so its
`FailOpen` backends stay in the table, even if the last decision was
`Healthy`, until the Node is deleted or the service moves to `FailClosed`.

**A stale `NetworkGateway`.** A `NetworkGateway` that does not report
`backendHealthFiltering`, because it was left behind by a gateway that was
rolled back, removed or lost, turns filtering off for every service whose VIP pool it holds, and for every
service in the namespace that is not a project service (see
[Mixed versions](#mixed-versions)). Nothing cleans it up. Delete the
object to turn filtering back on.

**Probe connections.** Each probe closes its connection with a reset
(`SO_LINGER` of 0) so the node keeps no `TIME_WAIT` sockets. A backend that logs
connections shows one reset per probe, so one every `intervalSeconds`.

## Metrics

`galactic-router` exports two counters on its metrics endpoint. They carry no
backend, service or node label.

| Metric                                   | Labels       | Counts                                                                      |
| ---------------------------------------- | ------------ | --------------------------------------------------------------------------- |
| `galactic_healthprobe_probes_total`      | `outcome`    | Finished probes: `success`, `failure` (no answer) or `unavailable` (no run) |
| `galactic_healthprobe_transitions_total` | `from`, `to` | Decisions that changed state, by the state left and the state entered       |

A rise in `unavailable` points at the node rather than the backends.

## Flow disruption

Damping limits how often the backend set changes. It does nothing for the cost
of a single change. Removing one of N backends reassigns the slots it held,
and Maglev also reassigns a few slots between the backends that stay. Every
connection whose slot changes breaks, because the datapath keeps no connection
state. Recovery is the inverse change and breaks the same share of
connections again, including those that moved off the backend while it was
out.

Measured on the gateway's 1021-slot table, worst case over which backend
leaves:

| Backends | Slots changed | Slots moved between remaining backends | 1/N    |
| -------- | ------------- | -------------------------------------- | ------ |
| 2        | 50.05%        | 0.00%                                  | 50.00% |
| 3        | 34.67%        | 1.27%                                  | 33.33% |
| 4        | 25.76%        | 0.78%                                  | 25.00% |
| 8        | 15.08%        | 2.55%                                  | 12.50% |
| 16       | 9.89%         | 3.62%                                  | 6.25%  |

## Consistency

The consistency domain is one service in one cluster: the gateway nodes
serving it. For a service in the gateway namespace that is every gateway there.
For a project service it is the gateways whose VIP pool holds its VIP
addresses, so gateways at several sites in one cluster, each with its own pool,
form one domain per site
([Gateways at several sites](configuration.md#gateways-at-several-sites)).
Each cluster's gateways read only their own cluster's objects. A backend in
another cluster is outside this design.

- **Decision version.** A gateway's input is the bindings' `status.health` as
  its informer cache holds them. Two gateways with the same cache contents
  build the same table.
- **Disagreement window.** After a decision changes, gateways disagree until
  each has seen the write and finished a pass: normally the watch latency plus
  one reconcile. The target is every gateway serving the service using the new
  table within 5 seconds of the write, measured in the lab.
- **Delayed watch, failed reconcile or partition.** A gateway that has not seen
  the write keeps its last table and converges when it does. There is no bound
  while a gateway is cut off from the API server.
- **Prober restart.** `galactic-router` resumes from each binding's persisted
  decision, so a restart changes no table. Only a backend whose identity no
  longer matches starts again from `Unknown`.
- **Prober down.** The last decision stays under `FailOpen`; `FailClosed` ages it out (see [Partial failure and node faults](#partial-failure-and-node-faults)). A backend that fails while its
  node's `galactic-router` is down stays in the table until the router
  returns.
- **Gateway restart.** A gateway rebuilds its table from the same objects and
  gets the same result.

### Mixed versions

A gateway that predates health checks would ignore `status.health` and keep
an unhealthy backend that the other gateways drop. To prevent that, a gateway
with `GALACTIC_GATEWAY_BACKEND_HEALTH` on reports
`status.backendHealthFiltering: true` on its own `NetworkGateway`, and applies
health to a service only while every `NetworkGateway` serving it reports it. An
older gateway never writes the field, and its status update removes it, so a
single gateway that does not filter, whether not yet upgraded, rolled back or
with the switch off, turns filtering off on every gateway serving the same
services. A gateway at another site, whose VIP pool holds none of a project
service's VIP addresses, does not turn it off for that service.

The rule's status says when filtering is off for this reason
(`HealthChecksNotApplied`).

### Adding a gateway

A new `NetworkGateway` has no status until its gateway's first status write,
so it does not report `backendHealthFiltering` yet. A gateway counts as
joining until that write sets its `Ready` condition. Every status write a
gateway makes sets `Ready`, whatever its version.

- **`FailClosed` services.** A joining gateway does not turn filtering off on
  the other gateways. They keep the rule loaded with the same health decisions
  and keep advertising its VIPs, so the join takes nothing down. The joining
  gateway counts itself as not filtering until its own `NetworkGateway`
  reports `backendHealthFiltering`, so it leaves the rule unloaded and
  advertises none of its VIPs until then. Its `<node>/Programmed` condition
  is `False` with reason `InvalidRule` meanwhile. Once it reports, it builds
  the rule from the same objects as the others, so every gateway has the same
  Maglev table.
- **`FailOpen` services and services without `failurePolicy`.** A joining
  gateway would serve the rule without health while it waits. To keep every
  table the same, it turns filtering off on all of them until it reports, as
  under [Mixed versions](#mixed-versions). The rule keeps serving over every
  backend meanwhile, with reason `HealthChecksNotApplied`.
- **A joining gateway that does not filter.** When its first status write
  lacks `backendHealthFiltering`, because it is an older gateway or has the
  switch off, it stops counting as joining and turns filtering off as usual,
  `FailClosed` services included.

While filtering is off on every gateway serving a `FailClosed` rule, no
gateway reports its IPv4 VIP loaded, so the backend nodes delete the rule's
IPv4 `ServiceVIPBinding`s and the health results they carry. When filtering
returns, the bindings are written again and probed from `Unknown`, so the
IPv4 VIP serves only after `healthyThreshold` successful probes, later than
the IPv6 VIPs.

## API

```yaml
spec:
  healthCheck:
    port: 8080             # optional for tcp (default: backendPort), required for udp
    intervalSeconds: 5     # 1-300
    timeoutSeconds: 2      # 1-60, at most intervalSeconds
    unhealthyThreshold: 3  # 1-10
    healthyThreshold: 3    # 1-10
```

With the defaults a dead backend leaves the table 10 to 15 seconds after it
stops answering, and returns 10 to 15 seconds after it answers again.

### Status

Per backend, `status.health` on each `ServiceVIPBinding`, as above.

Per rule, each gateway node's `<node>/Programmed` condition, which stays
`True` while the rule is loaded, takes one of these reasons:

| Reason                   | Meaning                                                                        |
| ------------------------ | ------------------------------------------------------------------------------ |
| `BackendsUnhealthy`      | Loaded without the unhealthy backends; the message names them                  |
| `NoHealthyBackends`      | Every backend is unhealthy, so all of them are kept                            |
| `HealthChecksNotApplied` | A gateway node serving the service does not apply health, so none of them does |

The rule-wide `BackendsReady` condition reports each of them as a backend
problem, as it reports `BackendsUnresolved`.

A rule with `failurePolicy: FailClosed` is not loaded while no backend has a
current `Healthy` result. Its `<node>/Programmed` condition is then `False`
with reason `NoHealthyBackends`, its VIPs are withdrawn, and the rule-wide
`Programmed` and `Ready` conditions carry the same reason.

Its IPv4 VIP is left out the same way, and `<node>/IPv4Served` reports
`NoHealthyBackends`. Each backend node writes a rule's IPv4 bindings only
while some gateway node reports the IPv4 VIP loaded, and those bindings carry
the health results, so `NoHealthyBackends` counts as loaded for that check
even though nothing is in the datapath. Without it the VIP would never get a
health result and never serve. The VIP is loaded and advertised once a
backend reports `Healthy`.

## Rollout and rollback

1. Install the CRDs that carry `spec.healthCheck`,
   `ServiceVIPBinding.status.health` and
   `NetworkGateway.status.backendHealthFiltering`.
2. Upgrade `galactic-cni` on every node, so the uSID program hands
   link-local replies to the kernel. Without it every probe on `backendPort`
   fails.
3. Upgrade `galactic-router` on every node. It probes only services with a
   health check, so this changes nothing yet.
4. Upgrade `galactic-gateway` on every gateway node, with
   `GALACTIC_GATEWAY_BACKEND_HEALTH=true` and a ClusterRole that grants
   `get`, `list` and `watch` on `servicevipbindings`. Filtering starts once
   the last one reports `backendHealthFiltering`.
5. Set `spec.healthCheck` on a service, and allow the probes in its traffic
   policy where policy is enforced.

To turn health checks off for one service, remove `spec.healthCheck`. The
routers clear `status.health` and stop probing, and the gateways put every
backend back.

To roll back, turn `GALACTIC_GATEWAY_BACKEND_HEALTH` off on any gateway, or
downgrade the gateways, first: the first gateway that stops reporting
`backendHealthFiltering` turns filtering off on all of them. Then downgrade the routers, then `galactic-cni`.
A router downgraded first drops `status.health` from its bindings on its next
status write, which returns its backends to the table. `galactic-cni`
downgraded while gateways still filter makes every probe on its node's
backends fail, and takes those backends out.
