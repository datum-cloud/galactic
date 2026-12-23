# VPC ingress — `galactic_ingress_sidecar_*`

See [scraping and component ports](README.md#where-the-metrics-come-from) and [shipped alerts](alerts.md).

`galactic-vrf` installs per-VPC VRF devices and per-pod seg6 egress routes on
ingress nodes. It runs in the ingress proxy's pod, so each sidecar exports its
own copy of these.

Most of the metrics below describe the sidecar's in-pod encapsulation, which
runs only with `--in-pod-encapsulation`
([configuration](../vrf/configuration.md)). Without it, the default since
[#1487](https://github.com/datum-cloud/galactic/issues/1487), the sidecar does
not serve the startup, sweep, datapath and node source metrics, and its
Worker claims are reported by the `worker_*` metrics instead.

| Metric                                                | Type      | Labels | Meaning                                                                                                                                              |
| ----------------------------------------------------- | --------- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_vrf_active`                 | gauge     | none   | VRF devices the store tracks as installed, including those draining. Store state, not a kernel check                                                 |
| `galactic_ingress_sidecar_route_active`               | gauge     | none   | Installed route claims, one per EndpointSlice, including draining ones. Claims sharing a prefix share one kernel route                               |
| `galactic_ingress_sidecar_vrf_teardown_pending`       | gauge     | none   | VRFs past their last route at the last sweep: within their grace period, or whose removal failed                                                     |
| `galactic_ingress_sidecar_route_teardown_pending`     | gauge     | none   | Route claims whose EndpointSlice is gone at the last sweep: within their grace period, or whose removal failed                                       |
| `galactic_ingress_sidecar_reconcile_errors_total`     | counter   | `kind` | Backend errors: `ensure_vrf`, `ensure_route`, `remove_vrf`, `remove_route`, `reapply_vrf`, `reapply_route`, `prune_datapath`. No attempt denominator |
| `galactic_ingress_sidecar_reconcile_duration_seconds` | histogram | none   | Each desired-state update, including waiting for the store's lock (default buckets). Not sweeps                                                      |
| `galactic_ingress_sidecar_reapply_total`              | counter   | none   | Reapply passes: after a datapath reload, after this sidecar's rows went missing, and retries of a failed pass. Not unique reloads                    |

`route_active` does not measure an apply backlog: a route stays counted as
installed while a later update to it is still unapplied.

### Startup and sweep

A sidecar serves `/metrics` from the moment it starts, before its startup has
finished and whether or not its sweep is still running, so `up` and the
gauges above cannot tell a working sidecar from a stuck one. Startup runs
three stages in order: list the selected EndpointSlices and apply them
(`seed`, retried until the list succeeds), adopt existing host state
(`inventory`), and remove an earlier pod's rows from the shared eBPF maps
(`prune`, skipped after a failed inventory). The sweep starts after the first
inventory attempt either way. A failed inventory is retried before each sweep
until it succeeds, and the prune runs once it does: on a node that has just
booted, the inventory fails until galactic-cni pins the shared eBPF maps. The
prune is not retried.

| Metric                                                            | Type      | Labels            | Meaning                                                                                                                                                     |
| ----------------------------------------------------------------- | --------- | ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_startup_stage_status`                   | gauge     | `stage`, `status` | 1 for each stage's current status, 0 for its others. `stage`: `seed`, `inventory`, `prune`. `status`: `pending`, `running`, `complete`, `failed`, `skipped` |
| `galactic_ingress_sidecar_startup_attempts_total`                 | counter   | `stage`, `result` | Completed stage attempts, `result` `success` or `error`. The prune is not retried                                                                           |
| `galactic_ingress_sidecar_startup_complete`                       | gauge     | none              | 1 once the seed succeeded, inventory and prune were handled, and the sweep started. A failed inventory or prune still reports 1                             |
| `galactic_ingress_sidecar_sweep_last_completed_timestamp_seconds` | gauge     | none              | Unix time the last sweep finished, whatever its operations' results; 0 before the first                                                                     |
| `galactic_ingress_sidecar_sweep_duration_seconds`                 | histogram | none              | Each sweep, including waiting for the store's lock (1ms to 120s). One overrunning its interval absorbs the ticks it missed                                  |
| `galactic_ingress_sidecar_sweep_interval_seconds`                 | gauge     | none              | Configured time between sweeps                                                                                                                              |
| `galactic_ingress_sidecar_teardown_grace_seconds`                 | gauge     | none              | Configured grace period, applied to a route and then, in turn, to its VRF                                                                                   |
| `galactic_ingress_sidecar_pruned_rows_total`                      | counter   | none              | Shared eBPF map rows the startup prune removed, including any removed before it failed                                                                      |

`startup_complete` is the startup procedure, not readiness: it says nothing
about whether routes are installed or traffic flows, and a degraded start
stays visible in `startup_stage_status`. These add 43 series per sidecar,
fixed: no label carries a VPC, route or error.

```promql
sum by (node, kind) (rate(galactic_ingress_sidecar_reconcile_errors_total[10m])) > 0
histogram_quantile(0.99, sum by (le, node) (rate(galactic_ingress_sidecar_reconcile_duration_seconds_bucket[5m])))

# Teardown backlog that never drains
min_over_time(galactic_ingress_sidecar_vrf_teardown_pending[1h]) > 0

# Startup still not complete two minutes after the sidecar process started.
# instance and job pick the sidecar's own process, not another container's.
galactic_ingress_sidecar_startup_complete == 0
  and on (instance, job) (time() - process_start_time_seconds > 120)

# A stage that ended badly: the inventory is still failing, or the prune failed
# or was skipped
galactic_ingress_sidecar_startup_stage_status{status=~"failed|skipped"} == 1

# Sweep stalled: the last sweep finished more than three intervals ago.
(galactic_ingress_sidecar_sweep_last_completed_timestamp_seconds > 0)
  and (time() - galactic_ingress_sidecar_sweep_last_completed_timestamp_seconds
    > 3 * galactic_ingress_sidecar_sweep_interval_seconds)

# Never swept: startup completed but no sweep has finished. The first sweep is
# due one interval after startup, so alert with a "for" well beyond three
# intervals.
galactic_ingress_sidecar_startup_complete == 1
  and galactic_ingress_sidecar_sweep_last_completed_timestamp_seconds == 0

histogram_quantile(0.99, sum by (le, namespace, pod) (rate(galactic_ingress_sidecar_sweep_duration_seconds_bucket[10m])))
```

### Convergence

How far a sidecar's host state is from what its EndpointSlices ask for. A
claim is one selected, ready EndpointSlice's route; claims sharing a prefix
share one kernel route.

| Metric                                                                  | Type      | Labels                | Meaning                                                                                                                                        |
| ----------------------------------------------------------------------- | --------- | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_route_claims_desired`                         | gauge     | none                  | Claims the sidecar wants installed, including any whose install failed                                                                         |
| `galactic_ingress_sidecar_route_claims_apply_pending`                   | gauge     | none                  | Desired claims whose latest update is not applied, whether or not an earlier version of the route is installed                                 |
| `galactic_ingress_sidecar_route_apply_oldest_pending_timestamp_seconds` | gauge     | none                  | Unix time the longest-pending claim stopped being applied; 0 when none is pending                                                              |
| `galactic_ingress_sidecar_teardown_overdue`                             | gauge     | `resource`            | Routes or VRFs (`route`, `vrf`) whose own grace period ran out but whose removal has not completed, as of the last sweep                       |
| `galactic_ingress_sidecar_operations_total`                             | counter   | `operation`, `result` | Completed backend operations: `ensure_vrf`, `ensure_route`, `remove_vrf`, `remove_route`, `reapply_vrf`, `reapply_route`; `success` or `error` |
| `galactic_ingress_sidecar_route_apply_delay_seconds`                    | histogram | none                  | Time from a claim becoming pending, when its slice is first observed or updated, to that update applying, across failed attempts and retries   |

- A claim's pending age starts when it first fails to apply after being
  applied or created, and survives failed retries and newer updates of the
  same claim: the route has been unapplied since then. It clears when the
  claim applies or stops being desired; a claim reactivated during its grace
  period starts a new age.
- The claim counts and the oldest pending time are exact after every update
  and sweep, at a constant cost per update however large the backlog.
- `teardown_overdue` counts only removals that failed after their own grace
  period. Draining within the grace period is normal and shows only in the
  `*_teardown_pending` gauges. A route's and then its VRF's grace periods run
  one after the other. It is set at each sweep, so a claim reactivated after a
  failed removal still counts until the next one: alert on it with a `for`
  of at least one sweep interval.
- A reapply that fails after a datapath reload leaves the claim applied as
  far as these gauges know; it shows in
  `operations_total{operation=~"reapply_.*",result="error"}`.
- `operations_total{result="error"}` counts the same failures as
  `reconcile_errors_total` for those six kinds, each failure once. Never add
  the two. `reconcile_errors_total` alone also counts `prune_datapath`.
- `route_apply_delay_seconds` records a claim's update at the moment it
  applies, so it keeps the history the oldest-pending gauge loses once a
  backlog drains between scrapes. It times only updates that matter: a new
  slice, one recreated under the same name, one reactivated during its grace
  period, or a changed VPC, prefix or SID. Reconciles that change nothing,
  such as resyncs, are not timed. A sidecar restart times each slice once,
  near zero unless the shared eBPF datapath is not loaded yet. A claim withdrawn before it applies is not recorded. Its buckets run
  from 50 ms to 10 min.
- These add 33 fixed series per sidecar: 17, plus 16 for the histogram.

```promql
# Apply backlog: how long the oldest claim has been unapplied. 0 means none.
time() - galactic_ingress_sidecar_route_apply_oldest_pending_timestamp_seconds
  and galactic_ingress_sidecar_route_apply_oldest_pending_timestamp_seconds > 0

# Teardown stuck past its grace period
galactic_ingress_sidecar_teardown_overdue > 0

# Backend error ratio by operation; absent, not zero, when nothing ran
sum by (namespace, pod, operation) (rate(galactic_ingress_sidecar_operations_total{result="error"}[5m]))
  / sum by (namespace, pod, operation) (rate(galactic_ingress_sidecar_operations_total[5m]))

# Slowest applies over the last 15 minutes, by sidecar
histogram_quantile(0.99, sum by (le, namespace, pod) (rate(galactic_ingress_sidecar_route_apply_delay_seconds_bucket[15m])))
```

#### Splitting a slow first install

When a replacement backend stays unreachable from an edge after its
EndpointSlice exists, two signals split the wait on that edge:

- `endpoint_slice_observe_delay_seconds` (see
  [EndpointSlice inputs](#endpointslice-inputs)) covers the time from the
  slice's creation in this cluster to this sidecar seeing it ready. That is
  projection lag, a late SID annotation, or watch lag.
- `route_apply_delay_seconds` covers the time from this sidecar seeing it to
  the route being applied.

For one slice, set the sidecar's [log level](logging.md) to `debug`. The
first apply for each slice then logs `applied route for new EndpointSlice`.
That includes a slice recreated under the same name, as a replaced pod's is,
even when its predecessor's route is still installed. The log line carries
the slice key, `vpc`, `prefix`, `sliceCreated`, `observed`, `installed`,
`sinceCreated` and `sinceObserved`. If both delays are short on the edge
serving the requests, look past this sidecar: at the request path and at
which edge received it.

### EndpointSlice inputs

The selected EndpointSlices a sidecar reads, whether or not they have a
route. A selected slice carries the tenant label. It is `ready` once it parses
into a route, `waiting_sid` while its node's SID annotation has not appeared
(normal for a freshly published slice), and `invalid` when it cannot be
parsed, for a malformed tenant identifier, SID or address, or a non-IPv6
address type. Parsing reads only the first endpoint's first address.

| Metric                                                          | Type      | Labels             | Meaning                                                                                                    |
| --------------------------------------------------------------- | --------- | ------------------ | ---------------------------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_endpoint_slices`                      | gauge     | `state`            | Selected slices by `state`: `ready`, `waiting_sid`, `invalid`                                              |
| `galactic_ingress_sidecar_endpoint_slice_evaluations_total`     | counter   | `source`, `result` | Evaluations by `source` (`seed`, `watch`) and `result` (`ready`, `waiting_sid`, `invalid`, `not_selected`) |
| `galactic_ingress_sidecar_endpoint_slice_observe_delay_seconds` | histogram | none               | Time from a slice's `creationTimestamp` to the watch first seeing it `ready`                               |

- A slice that turns `invalid` keeps any route it had: the sidecar keeps the
  last good desired state rather than tearing the route down. A successful
  reconcile therefore does not mean the slice was usable.
- The startup seed and the watch evaluate slices concurrently. Once the watch
  has seen a slice during a seed, the seed's result for it counts as an
  evaluation but does not set its state, so a list taken earlier can neither
  overwrite a newer update nor bring back a deleted slice.
- The state is eventually consistent: a watch observation read from a
  lagging cache can briefly hold older data than the seed's list, until the
  slice's next event.
- One entry per selected slice is kept, removed when the reconciler finds the
  slice deleted or without the tenant label. The watch currently drops an
  update that only removes the label, so a deselected slice keeps its last
  state here, and its route, until it is deleted or the sidecar restarts.
- `endpoint_slice_observe_delay_seconds` times each slice once: at its first
  `ready` observation by the watch, counting a SID annotation that arrives
  late. It skips slices created before the sidecar started, which the watch's
  initial list delivers, and slices without a `creationTimestamp`. A slice
  deleted and recreated under the same name is timed again, by its new UID,
  even when the two events reach the sidecar as one. A slice created during
  the sidecar's own startup is timed when the watch first delivers it, so
  its delay includes that startup.
  `creationTimestamp` has whole seconds and comes from the API server's clock,
  so expect up to a second of error plus any clock skew. A negative delay
  counts as zero.
- These add 27 fixed series per sidecar: 11, plus 16 for the histogram.

```promql
# Slices that cannot be parsed, and slices still waiting for their SID
galactic_ingress_sidecar_endpoint_slices{state=~"invalid|waiting_sid"} > 0
```

### Datapath checks

Every sweep reads the shared eBPF datapath's generation and, when it has not
changed, reads this sidecar's rows back from the two registration maps
(`vrf_table`, `ifindex_vrf_table`). A changed generation, missing rows, or a
pass that left something unapplied makes it reapply every tracked VRF and
route. These checks do not cover every route, the TC attachment or the
routed link of a Worker claim, so `ok` here is not full
datapath health.

| Metric                                                                     | Type    | Labels             | Meaning                                                                                                                                   |
| -------------------------------------------------------------------------- | ------- | ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_datapath_checks_total`                           | counter | `check`, `result`  | Completed checks: `generation` (`ok`, `error`) and `registration_rows` (`ok`, `missing`, `error`)                                         |
| `galactic_ingress_sidecar_datapath_check_status`                           | gauge   | `check`, `status`  | 1 for each check's latest status, 0 for its others: `unknown` (not read yet, or an `ok` not re-read this sweep), `ok`, `missing`, `error` |
| `galactic_ingress_sidecar_datapath_check_last_completed_timestamp_seconds` | gauge   | `check`            | Unix time each check last completed, whatever its result; 0 before the first                                                              |
| `galactic_ingress_sidecar_datapath_reapply_total`                          | counter | `reason`, `result` | Reapply passes by `reason` (`generation_changed`, `rows_missing`, `retry`) and `result` (`success` when every reapply succeeded, `error`) |
| `galactic_ingress_sidecar_datapath_reapply_pending`                        | gauge   | none               | 1 while a pass left something unapplied, until a later one succeeds                                                                       |

- A failed read is `error`, not `ok`: the state is unknown. Repair stays
  conservative and does not reapply on a failed read; the next successful
  read decides.
- The rows are read only while the generation is unchanged and no retry is
  due, and only when there is a VRF to read back. On any other sweep, and
  after a reapply rewrote them, a last `ok` becomes `unknown`; a `missing` or
  `error` stays until a read replaces it, so a problem never turns into an
  unverified healthy result. Its timestamp shows when the rows were last read.
- A pass's reason is `generation_changed` whenever the generation moved, even
  if a retry was also due; otherwise `rows_missing` when this sweep found rows
  gone, otherwise `retry`. `reapply_total` keeps counting every pass, of any
  reason. These add 22 fixed series per sidecar.

```promql
# A check that failed or found rows missing
galactic_ingress_sidecar_datapath_check_status{status=~"missing|error"} == 1

# A check that completed before but not in the last three sweeps (15s at the
# default 5s sweep interval)
(galactic_ingress_sidecar_datapath_check_last_completed_timestamp_seconds > 0)
  and (time() - galactic_ingress_sidecar_datapath_check_last_completed_timestamp_seconds > 15)

# Reapply churn by reason
sum by (namespace, pod, reason) (increase(galactic_ingress_sidecar_datapath_reapply_total[10m]))
```

### Node source address

`node_src_addr_table` holds this node's SRv6 source address, which
`usid_egress` stamps on every packet it encapsulates. Until it holds one,
encapsulation fails open and nothing is counted. While any VRF is installed,
each sweep reads the table, writes the address resolved from this node's
`BGPRouter` when the table is unset or holds another, and reads the write
back.

| Metric                                                                        | Type    | Labels   | Meaning                                                                                 |
| ----------------------------------------------------------------------------- | ------- | -------- | --------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_node_source_address_status`                         | gauge   | `status` | 1 for the last check's result: `unknown`, `unconfigured`, `ok`, `unresolved` or `error` |
| `galactic_ingress_sidecar_node_source_address_last_checked_timestamp_seconds` | gauge   | none     | Unix time of the last sweep that checked the table; 0 before the first                  |
| `galactic_ingress_sidecar_node_source_address_repairs_total`                  | counter | none     | Sweeps that found the table unset or holding another address and wrote this node's      |

- `unknown` means no VRF has been installed since the sidecar started, so
  nothing has checked. Sweeps check only while a VRF is installed, so after
  the last one is removed the status and timestamp keep their last values;
  alert on the timestamp's age only where VRFs are installed.
- `unconfigured` means the sidecar has no node name, so it cannot resolve the
  address. `unresolved` means this node's `BGPRouter` has no SRv6 locator and
  node ID yet, and the table was left as it was.
- `error` covers a failed read or write, and a write that did not read back.
  The status and timestamp are read from one snapshot.
- The repair count includes a sweep that sets the address after a restart,
  when it could not be resolved as the VRF was created. A count that keeps
  rising means something keeps changing the table: a datapath reload,
  another writer, or galactic-cni writing an address that disagrees with this
  node's `BGPRouter` as the sidecar reads it. These add 7 fixed series per
  sidecar.

```promql
# Encapsulation failing open: the source address is not set
max_over_time(galactic_ingress_sidecar_node_source_address_status{status=~"unresolved|error"}[10m]) == 1
```

### Kubernetes API connection

Whether the sidecar can see backend changes. While it cannot, installed VRFs
and routes keep forwarding and nothing is removed
([behaviour](../vrf/configuration.md#when-the-kubernetes-api-is-unreachable)).
Served in both modes.

| Metric                                                        | Type  | Labels | Meaning                                                                                               |
| ------------------------------------------------------------- | ----- | ------ | ----------------------------------------------------------------------------------------------------- |
| `galactic_ingress_sidecar_api_connected`                      | gauge | none   | 1 while the sidecar can read what it watches, else 0. Checked every 15 s                              |
| `galactic_ingress_sidecar_api_last_success_timestamp_seconds` | gauge | none   | Unix time of the last successful check; 0 before the first                                            |
| `galactic_ingress_sidecar_api_synced`                         | gauge | none   | 1 once the sidecar has loaded its inputs since it started. Until then it programs no new VRF or route |

- `api_connected` is 0 both when the API is unreachable and when it refuses the
  sidecar, as with missing RBAC. The log line `cannot read the Kubernetes API`
  carries the error and `unreachable`, which is `false` for a refusal. It
  repeats every 5 minutes, and `the Kubernetes API is back` ends it.
- `api_synced` 0 matters more than `api_connected` 0: that pod has none of the
  VPC routes a previous pod had.

```promql
# Backend changes not seen for 10 minutes
max_over_time(galactic_ingress_sidecar_api_connected[10m]) == 0

# Running without having loaded any backend: VPC traffic through this proxy fails
max_over_time(galactic_ingress_sidecar_api_synced[5m]) == 0
```

### Worker claims

The sidecar holds one `socket` claim per VPC with Galactic Worker on its node.
A VPC has a claim when the proxy has an attachment in it and the VPC has at
least one backend. These series show whether Worker serves each claim and how
it resolved the backends. See the
[contract](../worker/contract.md#envoy-and-the-galactic-vrf-sidecar).

| Metric                                                   | Type    | Labels                          | Meaning                                                                                                                                                      |
| -------------------------------------------------------- | ------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `galactic_ingress_sidecar_worker_connected`              | gauge   | none                            | 1 while a Worker session is open, else 0                                                                                                                     |
| `galactic_ingress_sidecar_worker_capability`             | gauge   | `capability`, `state`, `reason` | 1 for each capability Worker reported at the start of the session. `state` is `available` or `unavailable`; `reason` is Worker's, such as `ModuleNotRunning` |
| `galactic_ingress_sidecar_worker_claims`                 | gauge   | `state`, `reason`               | Claims by `state`: `ready`, `pending`, `refused` or `unconfigured`, with Worker's `reason`                                                                   |
| `galactic_ingress_sidecar_worker_destinations`           | gauge   | `mode`                          | Backends by how Worker resolved them: `local`, `fabric` or `unresolved`                                                                                      |
| `galactic_ingress_sidecar_worker_claim_operations_total` | counter | `operation`, `outcome`          | Claim calls by `operation` (`request`, `update`, `release`) and `outcome`: `success`, or the reason Worker gave for refusing the call                        |

- `refused` with `ClaimHeldByAnotherPod` is expected while the proxy's
  previous pod runs. The old sidecar releases its claims on `SIGTERM`, so it
  clears at once on a normal replacement; otherwise it clears when the old pod
  is gone. The sidecar retries each sweep, and a new pod is not ready meanwhile.
- `unconfigured` with `PodEndNotConfigured` means Worker created the routed
  link but the sidecar has not configured its pod end yet. `VRFMissing` means
  the VPC's VRF is not there.
- The sidecar needs `local.socket`, and `fabric.srv6` for backends on other
  nodes. Check `worker_capability` for an `unavailable` state first.
- `unresolved` backends get no route until Worker resolves them.
- `refused` on a claim that served before leaves its last accepted backends
  serving; changes to that VPC's backends wait until Worker accepts them.
- `/readyz` (port 9183) does not follow these metrics. A new pod waits until each
  VPC's claim is configured or refused, for 30 seconds at most, and then
  [stays ready](../vrf/configuration.md#readiness). So a claim that fails shows
  here only: check this metric during a rollout.

```promql
# A claim refused or not yet configured for more than 5 minutes
sum by (namespace, pod, state, reason) (
  min_over_time(galactic_ingress_sidecar_worker_claims{state=~"refused|unconfigured"}[5m])) > 0

# No Worker session
galactic_ingress_sidecar_worker_connected == 0

# Backends Worker could not resolve
galactic_ingress_sidecar_worker_destinations{mode="unresolved"} > 0
```

### Backend EndpointSlice repair — `galactic_endpointslice_repair_*`

`galactic-cni` recreates the per-pod EndpointSlice of any Running pod on its
node, or on a virtual kubelet Node it hosts, that has a galactic IPv6
attachment but no slice, every 5 minutes (see
[conflist-reference.md](../cni/conflist-reference.md#endpointslice-publish-http-ingress-backend-discovery)).
The HTTP ingress sidecar finds a VPC backend only through that slice, so each
recreated slice is a pod whose HTTP ingress was down until the pass.

| Metric                                          | Type    | Labels | Meaning                                                                                                                                             |
| ----------------------------------------------- | ------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_endpointslice_repair_restored_total`  | counter | none   | Missing EndpointSlices the repair recreated                                                                                                         |
| `galactic_endpointslice_repair_superseded_pods` | gauge   | none   | Running pods whose NetworkAttachmentDefinition names a VPC attachment this node holds no host link for, as of the last pass that examined every pod |
| `galactic_endpointslice_repair_failures_total`  | counter | none   | Passes that could not list the node's pods or virtual kubelet Nodes, or read or create an EndpointSlice                                             |

A pod the pass cannot resolve (no NetworkAttachmentDefinition, `BGPRouter` or
`BGPVRFInstance`) is logged and retried on the next pass, not counted as a
failure.

A superseded pod's current `VPCAttachment` stays unprogrammed until the pod is
attached again; the `galactic-cni` log names each one (see
[conflist-reference.md](../cni/conflist-reference.md#endpointslice-publish-http-ingress-backend-discovery)).

```promql
# Slices going missing on a node: something removed them while their pods ran
increase(galactic_endpointslice_repair_restored_total[1h]) > 0

# Pods running on an attachment the control plane has replaced. A sandbox
# being recreated misses its host link for one pass, so require two.
max by (node) (min_over_time(galactic_endpointslice_repair_superseded_pods[10m])) > 0
```
