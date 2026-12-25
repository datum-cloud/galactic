# VPC ingress sidecar configuration

`galactic-vrf` reconciles VPC ingress in the proxy pod's network namespace and
holds one Galactic Worker `socket` claim per VPC it serves
([contract](../worker/contract.md#envoy-and-the-galactic-vrf-sidecar)).
Explicit flags take precedence over their corresponding environment variables,
then compiled defaults. Node identity is an exception: when the resolved value
is empty, the legacy `NODE_NAME` is used even if `--node-name` was explicitly
set empty.
See [VPC ingress observability](../observability/vpc-ingress.md)
for its operation and metrics, and [logging](../observability/logging.md) for
shared logging options.

The `config/galactic-vrf` kustomize Component adds the sidecar to a Deployment
labelled `galactic.datumapis.com/galactic-vrf: enabled`. It sets the node name,
pod namespace, Worker mounts, ports and security context. The consumer supplies
the attachment selector. See its
[README](../../config/galactic-vrf/README.md).

| Flag                      | Environment                                | Default                                  | Meaning                                                                                                                                                               |
| ------------------------- | ------------------------------------------ | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--node-name`             | `GALACTIC_VRF_NODE_NAME`, then `NODE_NAME` | none                                     | Required. The node the pod runs on. The sidecar picks the proxy attachment whose `status.node` is this node, and resolves the node's BGPRouter.                                                             |
| `--pod-namespace`         | `GALACTIC_VRF_POD_NAMESPACE`               | none                                     | Required. The proxy pod's namespace, which holds its VPCAttachments.                                                                                                                                        |
| `--attachment-selector`   | `GALACTIC_VRF_ATTACHMENT_SELECTOR`         | none                                     | Required, and not empty. A label selector for the proxy's own VPCAttachments in the pod's namespace.                                                                                                        |
| `--namespace`             | `GALACTIC_VRF_NAMESPACE`                   | `galactic-system`                        | Namespace of the node's BGPRouter.                                                                                                                                                                          |
| `--worker-socket`         | `GALACTIC_VRF_WORKER_SOCKET`               | `/run/galactic-worker/worker.sock`       | The Worker's unix socket.                                                                                                                                                                                   |
| `--worker-token-file`     | `GALACTIC_VRF_WORKER_TOKEN_FILE`           | `/var/run/secrets/galactic-worker/token` | The projected ServiceAccount token, audience `galactic-worker`.                                                                                                                                             |
| `--metrics-port`          | `GALACTIC_VRF_METRICS_PORT`                | `9182`                                   | Metrics listener port, 1–65535.                                                                                                                                                                             |
| `--health-port`           | `GALACTIC_VRF_HEALTH_PORT`                 | `9183`                                   | Port for `/healthz` and `/readyz`. The sidecar turns ready once each VPC's claim is configured or refused and, with in-pod encapsulation, its routes are applied, and stays ready. See [below](#readiness). |
| `--teardown-grace-period` | `GALACTIC_VRF_TEARDOWN_GRACE_PERIOD`       | `30s`                                    | Grace before removing undesired routes and VRFs; must be positive.                                                                                                                                          |
| `--sweep-interval`        | `GALACTIC_VRF_SWEEP_INTERVAL`              | `5s`                                     | Interval for checking pending teardowns and for syncing claims; positive and no greater than the grace period. The claim sync also runs on each Worker status change.                                       |
| `--api-socket`            | `GALACTIC_VRF_API_SOCKET`                  | empty                                    | Absolute path of a unix socket to dial the Kubernetes API through. Empty uses the in-cluster address. See [below](#api-through-a-local-socket).                                                             |
| `--ready-without-api`     | `GALACTIC_VRF_READY_WITHOUT_API`           | `false`                                  | Report ready when started while the API is unreachable. See [below](#when-the-kubernetes-api-is-unreachable).                                                                                               |
| `--in-pod-encapsulation`  | `GALACTIC_VRF_IN_POD_ENCAPSULATION`        | `false`                                  | Encapsulate traffic to backends on other nodes inside the pod. See [in-pod encapsulation](#in-pod-encapsulation).                                                                                           |

### Readiness

`/readyz` decides whether the proxy pod takes traffic, and the proxy serves
every VPC. So it reports on the node and the proxy, not on a single VPC:

- A new pod turns ready once its API lists have synced, its Worker session is
  open, and each VPC's claim is configured in the pod or refused by Worker. So
  requests to a VPC whose claim Worker accepted work from the moment the pod is
  ready. A claim that is neither holds the pod for 30 seconds only.
- A new pod is not ready while something on the node or in the proxy stops
  every claim: Worker does not answer, Worker does not offer `local.socket`, or
  the proxy's previous pod still holds a claim. A Worker that refuses every
  claim with `Resyncing` holds the pod for 5 minutes at most. A proxy that
  serves no VPC needs only the Worker session.
- With in-pod encapsulation, a new pod is also not ready, under the `datapath`
  check, until the startup seed has finished, every route it wants is applied,
  and this node's SRv6 source address is registered. After a node reboot the
  sidecar can start before the eBPF maps exist, and the check holds the pod
  until they do. `/readyz` names the missing step. The hold ends after 5
  minutes, so one route that cannot apply does not keep the node's proxy out
  of service for every VPC. The sidecar then logs what was missing, and the
  pending-route and node source metrics keep reporting it. With
  `--ready-without-api`, the check passes while the sidecar has had no
  Kubernetes API since it started, and `worker-claims` alone decides. Without
  it, a sidecar that restarts during an outage and has a record of
  [claims in place](#when-the-kubernetes-api-is-unreachable) waits for the
  hold limit before it is ready.
- Once ready, the pod stays ready until its container restarts. A Worker outage
  or a refused claim does not change what is programmed: the backends of the
  claim's last accepted generation keep serving.

For a container that restarts while the Kubernetes API is down, the sidecar
[records](#when-the-kubernetes-api-is-unreachable) how many claims are in
place. A claim that Worker never accepted does not count, and one that Worker
only refuses to change does. One that Worker has yet to reconcile does not
count until it has.

Claims that fail are in
[`worker_claims`](../observability/vpc-ingress.md), not in `/readyz`. Alert on
that metric, and check it after a rollout.

EndpointSlices supply the desired backends. The sidecar writes no BGPVRFInstance
or BGPAdvertisement: Worker writes the VRF instance for any VPC with claims and
publishes the advertisement for each claim's addresses. The gateway prefix
(`--gateway-prefix`) and gateway address derivation are gone. NSO creates the
proxy's per-VPC VPCAttachment, with the gateway address in
`spec.interface.addresses`.

## In-pod encapsulation

By default (`--in-pod-encapsulation=false`) the sidecar sends every
connection over the routed link Worker gives each claim, into the VPC's VRF on
the host, where the host's datapath encapsulates traffic to a backend on
another node. For each claim the sidecar creates the VPC's VRF in the pod
(its table from the sidecar range, starting at `0x10000`), enslaves the
link's pod end to it, assigns the gateway address, and installs one default
route, through the pod end to the host end's link-local address, with the
gateway as its source and protocol `0x47`. It replaces any other default route
in that table and removes the per-backend `/128` routes of protocol `0x47`.
EndpointSlices give only the claims' destinations: the route Store, its
startup inventory and sweep, and the node source address lookup do not run.

At startup the sidecar removes, once, the in-pod encapsulation an earlier
sidecar left: the `ivs<table>` and `ivp<table>` veth pairs, the main-table
redirect routes and kernel seg6 routes into a sidecar VRF, and every row in
the sidecar's key range of the node's shared `vrf_table`,
`ifindex_vrf_table`, `egress_route_table` and `tp_iface_table` maps. Host
rows are never touched. A failure, such as maps it cannot open, is logged and
startup continues.

The prune removes every in-pod encapsulation row on the node, not only this
pod's. Before turning in-pod encapsulation off on one sidecar, switch every
sidecar on that node together. The Component's rollout (`maxSurge: 0`)
replaces one proxy pod per node at a time.

`--in-pod-encapsulation=true` keeps the earlier datapath: the sidecar watches
EndpointSlices, creates each VPC's VRF with a default route into an in-pod
SRv6 encapsulation (`usid_egress` on the `ivs<table>`/`ivp<table>` veth pair),
and routes only Local backends over the routed link. Use it only on nodes
whose primary CNI forwards SRv6 packets a pod encapsulated; a CNI that checks
a pod's source address, such as Cilium, drops them. The setting is slated for
removal, together with the in-pod datapath.

Neither setting runs without Galactic Worker. In both, the claim runner holds
the Worker claims, `/readyz` reports them, and Worker writes the VPC's
BGPVRFInstance and the return-path BGPAdvertisement, which the sidecar no
longer writes. In-pod encapsulation is not a fallback for a node without
Worker: keep the previous sidecar release there
([Worker operations](../worker/operations.md#roll-out-ingress-sidecars-separately)).

With in-pod encapsulation off, the sidecar does not serve its startup, sweep,
datapath and node source metrics
([VPC ingress observability](../observability/vpc-ingress.md)); readiness and
the `worker_*` claim metrics report its state. The prune removes every
in-pod encapsulation row in the node's shared maps, not only this pod's, so
every sidecar on a node must run with the same setting.

## API through a local socket

By default the sidecar reaches the Kubernetes API at the in-cluster address, so
its pod needs network access to the API server. A pod's network policy applies
to every container in it, so Envoy gets the same access.

Set `--api-socket` to a unix socket mounted into the pod, served by a per-node
proxy, and the pod can drop API access. The sidecar dials every API connection
through the socket and changes nothing else: it keeps the in-cluster host, CA,
TLS server name and its ServiceAccount token. The proxy must forward bytes to
the API server unchanged. It must not terminate TLS or add credentials. The API
server still authenticates the sidecar's own ServiceAccount, so its RBAC is
unchanged. The sidecar ignores `HTTPS_PROXY` and similar variables for API
traffic while the socket is set, since the socket already leads to the API
server.

The socket need not exist when the sidecar starts. Client-go retries, and the
connection succeeds once the proxy is serving.

## When the Kubernetes API is unreachable

The sidecar keeps running and retrying for as long as the API is unreachable.
It removes no VRF, route or Worker claim because of it, and stays live. A
sidecar that was ready stays ready. Backends that appear, move or go meanwhile
are not seen until the API is back; the sidecar then lists everything again and
removes what is gone, after the usual teardown grace period where one applies.
`api_connected` and an error in the log report the outage
([metrics](../observability/vpc-ingress.md#kubernetes-api-connection)).

A sidecar that starts during an outage has nothing to program from. The VPC
routes of a new pod do not exist yet, so its requests to VPC backends would
fail while its other traffic would not. `--ready-without-api` chooses what the
pod does then:

- `false`, the default: `/readyz` fails until the pod is [ready](#readiness).
  The pod takes no traffic, other proxies serve it, and a rollout stops at this
  pod. If every proxy of a site starts during the outage, none of them takes
  traffic.
- `true`: `/readyz` passes once the Worker session is open, and keeps passing,
  so the pod serves everything except VPC backends. A rollout carries on
  through the outage and can leave every proxy without VPC routes. Without
  Worker the pod is not ready, as with `false`.

Without a readiness probe on the sidecar container, a pod behaves as with
`true`.

Once ready, a sidecar records [claims in place](#readiness) in the alias of the
pod's loopback link. The record lasts as long as the pod's network namespace,
so a new pod or a rebooted node starts without one. When the container restarts
during an outage, `/readyz` passes, whatever the flag, if Worker reports that
many claims ready with their links configured in this pod. A proxy that serves
no VPC backend recorded none, so it is ready as soon as the sidecar reaches
Worker. That covers a crash. After `SIGTERM`, as when a liveness probe restarts
it, the sidecar has released its claims, so unless it had none it is not ready
until the API is back.

A sidecar that gets `SIGTERM` before its first lists have loaded releases
nothing. The claims are then an earlier container's, and the next container
needs them to be ready before the API is back. A replacement pod does not wait
for their lease to expire: Worker gives it the claims once the old pod is gone.

The sidecar still exits with an error when waiting cannot help: when its first
lists have not loaded after 2 minutes of the API answering, for example with a
missing RBAC rule, a missing CRD, a failed TLS handshake or an endpoint that
does not speak TLS. Time without an answer does not count, and neither does time
in which more of a list than before is arriving.
