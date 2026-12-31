# CNI Environment Variables & Runtime Configuration

Node-local settings for the `galactic-cni` DaemonSet — everything an
**operator** tunes without touching a `NetworkAttachmentDefinition`. For the
per-attachment conflist fields a **developer** sets when authoring a NAD, see
[Conflist Field Reference](conflist-reference.md) instead. Start at
[docs/cni/README.md](README.md) if you landed here directly.

> Last verified: 2026-08-27 against the current working tree of
> `internal/cni/`, `internal/cnitap/`, `internal/cnibgp/`,
> `internal/installer/installer.go`, `internal/config/cni.go`,
> `internal/config/ipam.go`, `internal/hostconf/`, and
> `internal/plumbing/ebpf/attach/`.

There is no `--node-name` or similar CLI flag on any plugin's own invocation.
Instead, each binary's own `parseConf()` resolves node-level settings on every
ADD/DEL/CHECK/STATUS call, reading (in order) the CNI config JSON, environment
variables, and a `HostConf` block parsed out of the conflist at `--conf-file`
(default `/etc/cni/net.d/10-galactic.conflist` — this is the one *static*,
node-level conflist every binary shares; not the per-attachment `plugins[]`
conflist described in the [Conflist Field Reference](conflist-reference.md)).
`HostConf` is written by the `galactic-cni init` subcommand
(`internal/installer.Bootstrap`) — `galactic-cni` is a separate installer
binary, never itself a CNI plugin, whose `init`/`run` subcommands run as the
CNI DaemonSet's init and long-running containers respectively — see
[docs/agents/ARCHITECTURE-CNI.md](../cni/architecture.md#known-constraints)
for how the DaemonSet stages it.

`galactic-ipam` and `galactic-route` have no Kubernetes dependency at all, so
they resolve only `LogFile`/`LogLevel` from `HostConf` — never `NodeName` or
`Kubeconfig`, and never fall back to the Kubernetes API.

## `HostConf` fields (written into the conflist by `galactic-cni init`)

| Field                 | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NodeName`            | The Kubernetes node name the installer bootstrapped on.                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `Kubeconfig`          | Path to the kubeconfig `Bootstrap`/`Run` maintain (`/var/lib/galactic/kubeconfig` by default).                                                                                                                                                                                                                                                                                                                                                                                                        |
| `Namespace`           | Kubernetes namespace for BGP CRDs (`galactic-system` by default).                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `LogFile`             | Path the plugin logs to (`/var/log/galactic/galactic-cni.log` by default, shared across every binary in the chain).                                                                                                                                                                                                                                                                                                                                                                                   |
| `LogLevel`            | Verbosity of plugin logging: `debug`, `info`, `warn`, or `error` (`info` by default). See [Log verbosity](#log-verbosity) below.                                                                                                                                                                                                                                                                                                                                                                      |
| `EgressShardSIDs`     | Comma-separated list of every live `galactic-nat` shard's `Status.ShardSID`, resolved once by `galactic-cni init` from `GALACTIC_CNI_EGRESS_SHARD_SIDS` and written here so a per-pod CNI invocation can read it. See [`GALACTIC_CNI_EGRESS_SHARD_SIDS`](#galactic_cni_egress_shard_sids) below.                                                                                                                                                                                                      |
| `NAT64Prefix`         | Comma-separated fabric-wide NAT64 `/96` prefixes, each giving a tenant VRF an egress route toward the same shard, resolved once by `galactic-cni init` from `GALACTIC_CNI_NAT64_PREFIX`. A single prefix is a one-entry list. Empty means this fabric has no NAT64. Each must be one the shards translate for and DNS64 synthesizes into.                                                                                                                                                             |
| `EBPFInterfaces`      | Comma-separated interface list the eBPF uSID datapath attaches its ingress hook to, written first by `galactic-cni init` (env override or auto-detection) for the same reason as `EgressShardSIDs`, then rewritten by `galactic-cni run` each time the datapath's attached set changes, so a link that only carries fabric routes after BGP converges is accepted without a restart. See [`GALACTIC_CNI_EBPF_INTERFACES`](#galactic_cni_ebpf_interfaces-and-galactic_cni_ebpf_filter_priority) below. |
| `EBPFPublicInterface` | This node's public interface, one of `EBPFInterfaces`, as `galactic-cni init` resolved it from `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE`: a bare name, or empty when none is named. Written for the same reason as `EgressShardSIDs`: the per-pod `galactic-bgp` picks the DSR reply's uplink from it. See [`GALACTIC_CNI_EBPF_PUBLIC_INTERFACE`](#galactic_cni_ebpf_interfaces-and-galactic_cni_ebpf_filter_priority) below.                                                                              |
| `DANDir`              | Directory the tap master plugin writes a sandbox's Directly Attachable Network file to (`/run/kata-containers/dans-rs` by default). Only the location is node-level; whether an attachment gets a file is the `dan` field in its own CNI config. See [`GALACTIC_CNI_DAN_DIR`](#galactic_cni_dan_dir) below.                                                                                                                                                                                           |

## Resolution precedence

| Setting               | Precedence (highest first)                                                                                                                                                                                                       | Default (if nothing resolves)        | Resolved by                                     |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | ----------------------------------------------- |
| Node name             | `GALACTIC_CNI_NODE_NAME` env → `NODE_NAME` env → `HostConf.NodeName` → auto-detect via the Kubernetes API (`detectNodeNameFromAPI`: lists Nodes, matches local interface addresses against `status.addresses[].type=InternalIP`) | _(error: "node name is required")_   | `galactic-veth`, `galactic-tap`, `galactic-bgp` |
| Kubeconfig            | `GALACTIC_CNI_KUBECONFIG` env → `HostConf.Kubeconfig` → (if still unresolved) `GALACTIC_CNI_KUBERNETES_CONFIG` env (legacy alias) → `HostConf.Kubeconfig`                                                                        | `/var/lib/galactic/kubeconfig`       | `galactic-veth`, `galactic-tap`, `galactic-bgp` |
| Namespace             | `namespace` field in the CNI config JSON → `GALACTIC_CNI_NAMESPACE` env → `HostConf.Namespace`                                                                                                                                   | `galactic-system`                    | `galactic-veth`, `galactic-tap`, `galactic-bgp` |
| Log file              | `GALACTIC_CNI_LOG_FILE` env → `HostConf.LogFile`                                                                                                                                                                                 | `/var/log/galactic/galactic-cni.log` | every binary in the chain                       |
| Log level             | `GALACTIC_CNI_LOG_LEVEL` env → `HostConf.LogLevel`                                                                                                                                                                               | `info`                               | every binary in the chain                       |
| Egress shard SIDs     | this node's `GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE` entry, else `GALACTIC_CNI_EGRESS_SHARD_SIDS` env (`galactic-cni init`/`run` only) → `HostConf.EgressShardSIDs`                                                              | _(empty: no shard configured)_       | `galactic-cni init`, `galactic-bgp`             |
| NAT64 prefix          | this node's `GALACTIC_CNI_NAT64_PREFIX_BY_NODE` entry, else `GALACTIC_CNI_NAT64_PREFIX` env (`galactic-cni init`/`run` only) → `HostConf.NAT64Prefix`                                                                            | _(empty: no NAT64)_                  | `galactic-cni init`, `galactic-bgp`             |
| eBPF interfaces       | `GALACTIC_CNI_EBPF_INTERFACES` env → `HostConf.EBPFInterfaces` (bridged back into the env var for `galactic-bgp`'s own process, see below) → auto-detect (interface(s) carrying the default IPv6 route)                          | _(auto-detected)_                    | `galactic-cni init`/`run`, `galactic-bgp`       |
| eBPF public interface | `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` env, this node's entry or the bare name (`galactic-cni init`/`run` only) → `HostConf.EBPFPublicInterface` (bridged into the env var for `galactic-bgp`)                                     | _(empty: no public side)_            | `galactic-cni init`/`run`, `galactic-bgp`       |
| DAN directory         | `GALACTIC_CNI_DAN_DIR` env → `HostConf.DANDir`                                                                                                                                                                                   | `/run/kata-containers/dans-rs`       | `galactic-cni init`, `galactic-tap`             |
| eBPF filter priority  | `GALACTIC_CNI_EBPF_FILTER_PRIORITY` env (plain `os.Getenv`, no `HostConf`/conflist tier)                                                                                                                                         | `1`                                  | `galactic-cni init`/`run`                       |
| Fabric MTU limits     | `GALACTIC_CNI_TCP_MSS_CLAMP` env (plain `os.Getenv`, no `HostConf`/conflist tier)                                                                                                                                                | `auto`                               | `galactic-cni run`                              |
| SRv6 source filter    | `GALACTIC_CNI_SRV6_*` env (plain `os.Getenv`, `galactic-cni run` only)                                                                                                                                                           | `off`                                | `galactic-cni run`                              |

`GALACTIC_CNI_*` env var names are shared as-is across every binary that
resolves node-level settings — there's no per-binary prefix for these, since
they're the same physical node's settings regardless of which chain binary
reads them (unlike `GALACTIC_IPAM_ENABLE_LOCAL_IPAM` below, which is a
domain-specific knob belonging entirely to `galactic-ipam`).

The resolved node name is re-exported as the `NODE_NAME` process environment
variable and the resolved kubeconfig as `KUBECONFIG` (`galactic-veth`/
`galactic-tap`/`galactic-bgp` only), since other code in those packages
reads those directly. Auto-detection exists to tolerate environments (e.g.
Kind-based e2e) where the conflist's hostPath mount isn't populated yet.

## Log verbosity

Each binary's own `setupLogging()` builds a JSON `slog` handler at the
resolved level. Since every CNI invocation is a fresh, short-lived process,
this level is re-resolved on every ADD/DEL/CHECK/STATUS call, in every
binary — there's no persistent daemon to reconfigure at runtime, and every
binary shares the same log file by default so a single chain invocation's
log lines interleave in call order.

| Level            | What's logged                                                                                                                                                                                                                                              |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `debug`          | Everything: per-resource milestones (VRF/interface/route/IPAM ready, BGP CRDs applied, kernel-level operations) in addition to `info` and above. Use this when troubleshooting a specific ADD/DEL failure.                                                 |
| `info` (default) | One line per operation marking start and outcome (`ADD: starting` / `ADD: BGP state published`, `DEL: starting` / `DEL: skipping shared resource cleanup`, `CHECK: starting` / `CHECK: passed`/`failed`, `STATUS: ready`), plus all `warn`/`error` events. |
| `warn`           | Recoverable anomalies only: stale-state repairs, k8s API retries.                                                                                                                                                                                          |
| `error`          | Failures only.                                                                                                                                                                                                                                             |

An unrecognized `log_level` value does not fail the CNI operation — it logs a
warning and falls back to `info`.

## `GALACTIC_CNI_EBPF_INTERFACES` and `GALACTIC_CNI_EBPF_FILTER_PRIORITY`

Both configure the eBPF uSID datapath's TC-BPF ingress hook
(`internal/plumbing/ebpf/attach`), not IPAM/BGP — related to, but distinct
from, [#458](https://github.com/datum-cloud/galactic/issues/458)'s proposal
to promote `GALACTIC_CNI_EBPF_INTERFACES` to a per-node `BGPRouter.spec`
field; as of this writing it is still env-only.

- **`GALACTIC_CNI_EBPF_INTERFACES`** — comma-separated list of interface
  names (whitespace trimmed, duplicates/empties removed) to attach the
  ingress hook to. When set, `attach.ResolveInterfaces` uses this list
  directly and skips auto-detection entirely. A value that yields no
  names, such as one made only of commas or only of whitespace, is an
  error rather than a request to auto-detect. When unset or empty, the
  interface(s) carrying the default IPv6 route or a BGP-learned route are
  auto-detected, counting every nexthop of a multipath (ECMP) route. Either
  way, any resolved interface that is itself a Linux bonding master is
  expanded to include its slave interfaces, since ingress classification
  happens on the slaves, not the master. This is the explicit override
  for multi-homed nodes where auto-detection is ambiguous — see
  [#456](https://github.com/datum-cloud/galactic/pull/456)/[#457](https://github.com/datum-cloud/galactic/pull/457)
  for the auto-detect/bond-slave-expansion fixes that made it a should-have
  rather than a must-have on every cluster.

  This one is not resolved through the plain env-var-only precedence used
  above: `galactic-cni init` (`Bootstrap`) resolves it once, in its own
  real pod environment, and writes the result into `HostConf.EBPFInterfaces`
  in the static per-node conflist. A per-pod `galactic-bgp` invocation never
  sees the env var directly (a CNI plugin's exec environment carries none
  of the DaemonSet pod's env) — it reads `HostConf.EBPFInterfaces` instead
  and bridges it back into `GALACTIC_CNI_EBPF_INTERFACES` on its own process
  before calling `attach.ResolveInterfaces`/the `srv6` package's node-address
  resolution, so both paths converge on the same interface list. An
  operator who sets the env var directly on a CNI plugin's own exec
  environment (not just the DaemonSet container's) is never overridden.

  **Type:** comma-separated string · **Default:** _(auto-detected)_

- **`GALACTIC_CNI_EBPF_INTERFACES_BY_NODE`** gives individual nodes their
  own `GALACTIC_CNI_EBPF_INTERFACES` list, so one cluster-wide DaemonSet can
  name a tagged transport side on a node where the same interface plays a
  different side elsewhere. Entries are separated by semicolons or newlines,
  each `node=iface[,iface...]`:

  ```yaml
  - name: GALACTIC_CNI_EBPF_INTERFACES_BY_NODE
    value: |
      edge-a=bond0.101
      compute-b=bond0
  ```

  `galactic-cni init` and `run` match the entry against `NODE_NAME` (or
  `GALACTIC_CNI_NODE_NAME`), so set the variable on both the `install-cni`
  and `credential-refresh` containers; the shipped DaemonSet gives both
  `NODE_NAME`. A listed node's entry replaces `GALACTIC_CNI_EBPF_INTERFACES`
  before anything resolves it, so the conflist carries the node's own list.
  Other nodes keep the cluster-wide value or auto-detection. A malformed
  value, a node listed twice, or a value set where the node name is unknown
  fails startup.

  **Type:** string · **Default:** _(unset)_

- **`GALACTIC_CNI_EBPF_PUBLIC_INTERFACE`**
  names which selected interface is the node's public side, the one a DSR
  backend's reply leaves through. A bare name applies to every node, and
  `node=iface` entries, separated by semicolons or newlines, set it for one
  node and override the bare name there:

  ```yaml
  - name: GALACTIC_CNI_EBPF_PUBLIC_INTERFACE
    value: |
      edge-a=bond0.101
      edge-b=bond0.102
  ```

  It names the logical interface only. As for every side
  ([contract §4](../designs/vlan-transport/contract.md#4-selecting-the-mode)),
  `galactic-cni` derives the mode, VLAN ID and parent from it through
  netlink; there is no setting for either. The interface must be in the
  node's `GALACTIC_CNI_EBPF_INTERFACES` list (after any
  `GALACTIC_CNI_EBPF_INTERFACES_BY_NODE` entry), and the other listed
  interfaces are then the fabric side. `galactic-cni run` refuses to start
  when the named interface is not selected (`public_not_selected`) or
  overlaps a fabric interface (`sides_overlap`), and reports the sides in its
  startup log and in `galactic_transport_side_info{side="public"}`.

  With a public side named, DSR replies leave only through it, with its tag
  when it is a VLAN, and wait for its neighbor rather than fall back to the
  fabric. Private-service tunnel packets keep to the fabric through
  `fabric_uplink_table`, and are dropped while no fabric uplink has carrier
  and a neighbor. Unset, or on a node with no entry and no bare name, every
  selected interface is unassigned and replies spread across every uplink
  with carrier and a neighbor. Set it on both the `install-cni` and
  `credential-refresh` containers, like the per-node list.

  **Type:** string · **Default:** _(unset)_

- **`GALACTIC_CNI_EBPF_FILTER_PRIORITY`** — overrides the `tc` priority the
  ingress filter attaches at. Cilium also runs its own tc/bpf programs on
  the same native-device ingress hook, and the default has not been
  validated against every Cilium version/datapath mode for a collision;
  override if a deployment's Cilium install needs this filter at a
  different priority to run in the intended order relative to Cilium's
  own. An invalid (non-`uint16`) value logs a warning and falls back to
  the default rather than failing.

  **Type:** `uint16` · **Default:** `1` (highest/lowest-numbered priority
  `tc` allows)

### Transport checks on the selected interfaces

`galactic-cni run` checks every selected interface, however it was chosen,
against the [transport contract](../designs/vlan-transport/contract.md#validation)
before it attaches. It refuses to start on a named interface that does not
exist, a VLAN with ID 0, an 802.1ad VLAN, a VLAN stacked on another VLAN, or
a VLAN whose parent is missing, is a bond member, or is not a NIC or bond.

While running, it re-checks on every health check (every 10 seconds) and on
every change to the attached set. A failure then is reported once until it
changes or clears, and does not detach anything.

| Signal                                         | What it shows                                                                       |
| ---------------------------------------------- | ----------------------------------------------------------------------------------- |
| `galactic_transport_side_info`                 | Each selected interface's derived mode, VLAN ID and parent, always 1                |
| `galactic_transport_side_changes_total`        | Changes since the last check, such as `recreated` or `members_changed`, by `reason` |
| `galactic_transport_validation_failures_total` | Distinct refusals, by the contract rule in `reason`                                 |

The log lines `transport: resolved side` and `transport: side changed` carry
the same state, with each interface's members.

## `GALACTIC_CNI_TCP_MSS_CLAMP`

Sets the fabric MTU the uSID datapath sizes tenant traffic to. A tenant
packet travels inside a 40-byte outer IPv6 header with no SRH, so it can be
at most the uplink MTU minus 40, and nothing on the path fragments a bigger
one. The setting drives two limits:

- **TCP MSS clamp.** A tenant interface at the uplink's own MTU advertises
  an MSS sized for the full MTU. The clamp lowers the MSS in each SYN and
  SYN-ACK so both ends size their segments to fit.
- **Largest packet.** Any other packet over the uplink MTU minus 40 gets an
  ICMPv6 Packet Too Big, or an ICMPv4 Fragmentation Needed for an IPv4
  tenant with DF set, from the tenant's own gateway. The sender's path MTU
  discovery then lowers its packets to fit. An IPv4 packet without DF is
  dropped, since the datapath does not fragment.

At a 1500-byte fabric the limits are 1400 for IPv6 tenants and 1420 for
IPv4 tenants, and the largest packet is 1460 for both. The IPv6 MSS also
covers NAT64: a 1400-byte segment is a 1440-byte IPv4 packet, which is 1500
bytes again once the egress shard translates it to IPv6 and re-encapsulates
it.

| Value             | Effect                                                                                                                                                                             |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auto` (or unset) | Size both limits from the smallest MTU of the interfaces the datapath attaches to (`GALACTIC_CNI_EBPF_INTERFACES`, or auto-detected).                                              |
| `off`             | No clamping, and no Packet Too Big: an oversized packet is dropped by the uplink, uncounted.                                                                                       |
| a number          | The fabric MTU to size against, for a path whose real MTU is below what the interfaces report, such as a VLAN tag carried inside a 1500-byte link. Must be between 1280 and 65535. |

`galactic-cni run` writes both limits when the datapath loads and
re-checks them every 10 seconds, so an uplink MTU change is followed
without a restart. An invalid value, or an MTU that cannot be read, is
logged and leaves the limits as they were. On a node that never resolved
one, both are off. Each node publishes:

| Metric                                            | Meaning                                                                                                                                                                                                                      |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `galactic_usid_tcp_mss_clamp_limit_bytes{family}` | The MSS limit per tenant family.                                                                                                                                                                                             |
| `galactic_usid_tcp_mss_clamp_syns_total{result}`  | What the clamp did to each SYN.                                                                                                                                                                                              |
| `galactic_usid_pmtu_limit_bytes`                  | The largest packet encapsulated.                                                                                                                                                                                             |
| `galactic_usid_pmtu_packets_total{result}`        | What happened to each packet over it: `too_big_sent_ipv6` and `frag_needed_sent_ipv4` sent an error. The `*_sent_inbound_*` results count errors for packets too big for a tenant's interface. Every other result sent none. |

Both limits apply only to traffic that is encapsulated. The clamp also
covers a DSR backend's SYN-ACK leaving through the public uplink.
Traffic between two pods on the same node keeps its full size.

The error comes from the gateway IPAM gave the attachment. An attachment
with no gateway in a family, such as a tap guest that manages its own
addressing, has its oversized packets in that family dropped and counted
as `no_gateway`. Errors are limited to 1,000 a second per CPU, with bursts
of 100; refusals are counted as `rate_limited`.

  **Type:** `auto`, `off`, or an MTU · **Default:** `auto`

## SRv6 ingress source filter

Controls the uSID datapath's SRv6 ingress source filter: a node accepts SRv6 traffic for its tenant networks only from sources inside a fabric peer's locator, and only on the uplinks its route to that peer uses. `galactic-cni run` builds the allow-list from the fabric routes installed by underlay BGP in the main table or by `galactic-router` in its plain-route table and keeps it current. Static and other routes never become allowed sources. Read only by that container, with no conflist tier.

| Variable                               | Values                        | Default  | Effect                                                                                                                                                                                                                  |
| -------------------------------------- | ----------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GALACTIC_CNI_SRV6_SOURCE_FILTER`      | `off`, `audit`, `enforce`     | `off`    | `off` leaves traffic untouched and starts no reconciler. `audit` counts and records sources it would reject. `enforce` drops them.                                                                                      |
| `GALACTIC_CNI_SRV6_DOMAIN_PREFIXES`    | comma-separated IPv6 prefixes | _(none)_ | The prefixes fabric locators are allocated from. Only routes inside them, and at least a /64, become allowed sources. Required unless `off`.                                                                            |
| `GALACTIC_CNI_SRV6_SOURCE_BINDING`     | `strict`, `loose`             | `strict` | `strict` accepts a source only on the uplinks this node's route to it uses. `loose` accepts a known source on any uplink.                                                                                               |
| `GALACTIC_CNI_SRV6_SOURCE_ALLOW_EXTRA` | comma-separated IPv6 prefixes | _(none)_ | Extra sources allowed on any uplink, for senders with no route in the main table.                                                                                                                                       |
| `GALACTIC_CNI_SRV6_FABRIC_NEXTHOPS`    | comma-separated IPv6 prefixes | _(none)_ | Addresses of the fabric's BGP peers as route gateways: link and transit addresses, `fe80::/10` for unnumbered sessions. When set, a route counts only through a hop to one of them on an uplink. Required for `enforce`. Unset skips the check, which only `audit` allows. |

- An invalid value, `audit`/`enforce` without domain prefixes, or `enforce` without fabric next hops, logs an error, writes `off` and reports the `srv6-source-filter` health service as not serving. The filter is never enforced on a configuration it could not read. `galactic_cni_src_filter_configured_mode` still reports the mode the setting names, so `GalacticSrcFilterModeMismatch` fires after 10 minutes.
- If writing `off` fails, the mode an earlier run left in the pinned map stays in force. `galactic-cni` retries the write with backoff until it succeeds, and meanwhile reports the health service as not serving and `galactic_cni_src_filter_disable_failing` as 1, which `GalacticSrcFilterOffFailing` alerts on after 5 minutes.
- The filter lets every packet through until the first complete sync, and a sync that cannot read routes, or finds no fabric route at all, keeps the previous allow-list rather than clearing it.
- A protocol 250 plain route contributes its uplinks only when its prefix has no overlap with a specific main-table route. This respects the kernel's preference for the underlay and avoids granting fallback interfaces for partially shadowed prefixes.
- Roll out with `audit` first and watch `galactic_usid_src_filter_packets_total{result=~"deny_.*"}` before switching to `enforce`. Debug logging lists the most-denied sources every minute.

| Metric                                    | Type    | Meaning                                                                                        |
| ----------------------------------------- | ------- | ---------------------------------------------------------------------------------------------- |
| `galactic_usid_src_filter_packets_total`  | counter | Decisions by `result`: `checked`, `allowed`, `deny_prefix`, `deny_iface`, `bypass_unpopulated` |
| `galactic_usid_src_filter_entries`        | gauge   | Allowed source prefixes                                                                        |
| `galactic_usid_src_filter_mode`           | gauge   | 0 off, 1 audit, 2 enforce                                                                      |
| `galactic_usid_src_filter_populated`      | gauge   | 1 once the allow-list reflects a complete sync                                                 |
| `galactic_usid_src_filter_denied_sources` | gauge   | Distinct denied source /64s recorded for triage                                                |
| `galactic_cni_src_filter_disable_failing` | gauge   | 1 while `off` cannot be written to the map, so an earlier run's mode stays in force            |
| `galactic_cni_src_filter_configured_mode` | gauge   | Mode the setting names, valid or not: 0 off, 1 audit, 2 enforce, -1 unparsable                 |

## Tenant source-block check

Controls the uSID datapath's check of each workload's own IPv6 source address against the block its attachment owns, so a workload cannot send from another workload's addresses. `galactic-cni run` writes every attachment's block into the datapath and keeps it current. Read only by that container, with no conflist tier. See [the check's design](architecture.md#tenant-source-block-check).

| Variable                           | Values                    | Default | Effect                                                                                                                                       |
| ---------------------------------- | ------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `GALACTIC_CNI_TENANT_SOURCE_CHECK` | `off`, `audit`, `enforce` | `off`   | `off` checks no ordinary attachment. `audit` counts and records a source outside the attachment's block but delivers it. `enforce` drops it. |

- An unknown value stops `galactic-cni run` at startup. An unset or empty value is `off`.
- With `audit` or `enforce`, a check that cannot run stops `galactic-cni run`: no Kubernetes client, a `BGPAdvertisement` watch that cannot start, or a reconciler that cannot be built. A daemon that carried on would forward every workload unchecked. With `off` these only log, and `galactic_usid_tenant_src_running` reads 0.
- An attachment that holds a dedicated-egress rule is always checked in `enforce` mode, whatever this says, and so is every other eligible attachment of its VPC on the node, because a rule's exit block is shared by them. That holds only on the node the rule's holder attachment is placed on: the exit entries match traffic leaving that node, so the VPC's attachments on other nodes keep the global mode and its audit-first rollout. It holds while an `EgressExitRule` names the VPC, and after the holder goes or the rule is deleted for the hold described next, so deleting or recreating the holder never loosens its neighbours. When the last rule naming a VPC goes, or is pointed at another VPC, the VPC stays in enforce mode for 1 h 7 min (the shard's 2 min rebind grace, the 1 h longest drain limit and a 5 min margin), because the shard removes and drains the rule's entries after the rule is gone and the table that holds them belongs to the shard's process, which `galactic-cni` cannot read. A shard that stays down longer than that leaves entries in the table, and the VPC's attachments return to the global mode while they still match them. The end of the hold is the one thing `galactic-cni` waits for on a timer, since nothing reports it. The hold lives in the process, so on its first pass after a start `galactic-cni` starts the full hold again for every VPC with an enforced row that no rule names; a restart therefore at most doubles the time a VPC stays enforced after its last rule. An attachment holds a rule when an `EgressExitRule` names it, through its VPC and `VPCAttachment`, whether or not a shard has applied the rule. `galactic-cni run` watches the rules and the attachments, and a rule appearing or going runs a pass. Until it has read the rules once it still runs its passes, but makes no row looser: an existing row keeps its enforce flag, and a row with none follows the global mode unless another row of its VPC on the node is already enforced, which shows a rule is in effect, so a restart never drops a row it should hold and a cluster with no rules does not enforce anything. After setting a row to `enforce` it writes `galactic.datum.net/source-check-eligible: "enforced"` on the attachment's advertisement (`"true"` otherwise), which is what a shard requires before it programs a rule. A new attachment of an enforced VPC on the node does not wait for that pass: `galactic-bgp` writes its row with the enforce flag when a sibling attachment of the VPC is already enforced, before it attaches the egress program and before it publishes the advertisement, and the advertisement is created already marked enforced, so the attachment is checked from its first packet and a shard has nothing to wait for. If `galactic-bgp` cannot write the row, it logs a warning and the node daemon's pass writes it, counted in `galactic_usid_tenant_src_late_rows_total`; `galactic-bgp` also logs when it publishes an advertisement unmarked because no sibling of the VPC is enforced. While the advertisement is unmarked the shard keeps the entries a rule already holds for its rebind grace, drops them when the grace ends, and does not program a rule that holds none. The daemon's pass never removes a row it did not read at the start of that pass, so a row written while it runs survives. An older `galactic-cni` rewrites that value to `"true"` on its first pass, so a rollback cannot leave attachments reading enforced.
- A rule holder keeps the row it had when its attachment turns not eligible for a moment, as a `BGPAdvertisement` not yet written or two blocks seen at once do. Only the interface going removes the row, since a missing row would deliver the workload's traffic unchecked.
- The block is the single IPv6 prefix on the attachment's `BGPAdvertisement`. A guest that manages its own addresses is never covered, whatever its advertisement carries. A new, changed or removed block, and a host interface that appears or goes, run one pass within a second, from a watch on advertisements and on attachment interfaces. A changed block overwrites its row, so the attachment is never without one. Rows are written before the mode is set, so a switch to `enforce` finds every row in place.
- The advertisement watch covers every `BGPAdvertisement` in the namespace, because advertisements carry no node label to select on. A prefix on an advertisement that does not parse is logged once and ignored.
- The GC tick also runs a pass, to restore rows a recreated map lost. No event reports that, so a map recreated empty has a gap of up to five minutes (`ebpfGCSweepInterval`) before its rows return, except at startup, which runs a pass at once.
- Only IPv6 packets from `usid_egress` are checked. An attachment the check cannot cover has no row and its traffic is delivered and counted as `bypass_unpopulated`. Those are attachments whose guest manages its own addresses (`self_managed_addresses`), IPv4-only attachments (`no_ipv6_block`) and attachments advertising more than one IPv6 block (`multiple_ipv6_blocks`).
- Each advertisement carries `galactic.datum.net/source-check-eligible` (`true` or `false`) and, when `false`, `galactic.datum.net/source-check-ineligible-reason`. Whatever programs a dedicated-egress rule for an attachment must refuse it unless the first reads `true`.
- The advertisement watch, the eligibility annotations and the metrics run in every `galactic-cni` pod, even with the mode `off`. The image needs the `watch` verb on `bgpadvertisements` that the new `galactic-cni` ClusterRole adds, so apply the ClusterRole before the new image.
- Roll out with `audit` and watch `galactic_usid_tenant_src_packets_total{result="deny_block"}` before switching to `enforce`.

| Metric                                             | Type    | Meaning                                                                                                                |
| -------------------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------- |
| `galactic_usid_tenant_src_packets_total`           | counter | Decisions by `result`: `checked`, `allowed`, `deny_block`, `dropped`, `bypass_unpopulated`, `exempt_local`             |
| `galactic_usid_tenant_src_mode`                    | gauge   | Global mode in the datapath: 0 off, 1 audit, 2 enforce                                                                 |
| `galactic_usid_tenant_src_configured_mode`         | gauge   | Mode `galactic-cni` is configured with, reported even when the check is not running                                    |
| `galactic_usid_tenant_src_running`                 | gauge   | 1 while the control plane runs, 0 when it is configured but not running (mode `off` only)                              |
| `galactic_usid_tenant_src_entries`                 | gauge   | Attachments with a block row                                                                                           |
| `galactic_usid_tenant_src_enforced_entries`        | gauge   | Rows that carry the enforce flag                                                                                       |
| `galactic_usid_tenant_src_attachment_mode`         | gauge   | Mode applied to one attachment, by `vpc` and `vpc_attachment`: 0, 1 or 2. An attachment the check cannot cover reads 0 |
| `galactic_usid_tenant_src_ineligible_attachments`  | gauge   | Attachments the check cannot cover, by `reason`: `self_managed_addresses`, `no_ipv6_block`, `multiple_ipv6_blocks`     |
| `galactic_usid_tenant_src_rule_holders_ineligible` | gauge   | Attachments that hold an exit rule and are not eligible now                                                            |
| `galactic_usid_tenant_src_late_rows_total`         | counter | Enforced rows the daemon wrote that `galactic-bgp` should have written first                                           |
| `galactic_usid_tenant_src_denied_sources`          | gauge   | Distinct denied (interface, source) pairs recorded for triage                                                          |

## `GALACTIC_CNI_EGRESS_SHARD_SIDS`

Comma-separated list of the `galactic-nat` shards' `Status.ShardSID`s this
node's tenant VRFs egress through —
`internal/plumbing/srv6.EgressDefaultRouteAdd` installs a VRF's default
egress route toward the first one that resolves, at CNI ADD, in ordered mode. It is
operator-supplied since no single Kubernetes CRD is visible across this
multi-cluster fabric's separate clusters/API servers the way BGP itself is.
Shards run on edge nodes; set this per site to that site's own edge shards,
in preference order, with no other site's as a fallback, so a site's egress
never hairpins through another site's edge (the containerlab lab's
`resources/galactic-cni/<site>/egress-shards-patch.yaml`). Nothing in the
cluster derives it yet.

Resolved the same way as `GALACTIC_CNI_EBPF_INTERFACES` above: `galactic-cni
init` reads it once from its own pod env and writes it into
`HostConf.EgressShardSIDs`; `galactic-bgp` (invoked per-pod, not a
long-lived process with configurable env) reads it from there. Unset or
empty means no shard configured yet — a VRF gets no default egress route,
the same behavior as before this mechanism existed, not an error.

Each entry names a shard's Block, Node-ID and Function. Whatever **Argument**
it carries is a placeholder: it identifies no tenant and never could, one
configured value being shared by every VRF on every node. Each attachment's
CNI ADD rewrites that Argument to its own VRFID before installing the route
(`internal/plumbing/ebpf/attachreg`'s `ShardSIDsForTenant`), which is what lets a shard tell
two tenants on one node apart — see
[#538](https://github.com/datum-cloud/galactic/issues/538). An entry that is
not a well-formed uFMT 48+16 address fails the ADD there rather than being
passed through unchanged.

Because the destination therefore differs per tenant, a shard advertises its
SID's covering `/64` rather than a host route; see
`EgressShardReconciler.shardAdvertisementPrefixes`.

In hashed egress mode (`GALACTIC_CNI_EGRESS_MODE=hashed`, below) this list
does not decide placement. The cluster's `EgressShard`s do, and the list is
read only to move VRFs back onto it when switching to ordered mode.

**Type:** comma-separated string · **Default:** _(empty — no shard
configured)_

## `GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE`

Gives individual nodes their own `GALACTIC_CNI_EGRESS_SHARD_SIDS` list, so
one DaemonSet can put each combined node's own shard first (local-first
ordering). Entries are separated by semicolons or newlines, each
`node=sid[,sid...]`, the syntax of `GALACTIC_CNI_EBPF_INTERFACES_BY_NODE`:

```yaml
- name: GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE
  value: |
    edge-a=2001:db8:ff01:2002:e001::,2001:db8:ff01:2003:e001::
    edge-b=2001:db8:ff01:2003:e001::,2001:db8:ff01:2002:e001::
```

`galactic-cni init` matches the entry against its node name and writes it
into `HostConf.EgressShardSIDs` in place of the shared list, so CNI ADD and
`galactic-cni run` read the node's own order. A node without an entry keeps
the shared list. A malformed value, a node listed twice, an entry with no
SIDs, a SID that does not parse, or a value set where the node name is
unknown fails `init`. Set it on the `install-cni` init container, beside
`GALACTIC_CNI_EGRESS_SHARD_SIDS`. See
[Per-node shard order](../nat/configuration.md#per-node-shard-order).

**Type:** string · **Default:** _(unset)_

## `GALACTIC_CNI_NAT64_PREFIX_BY_NODE`

Gives individual nodes their own `GALACTIC_CNI_NAT64_PREFIX` list, for a cell
whose sites translate different NAT64 prefixes. Entries are separated by
semicolons or newlines, each `node=prefix[,prefix...]`, the syntax of
`GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE`:

```yaml
- name: GALACTIC_CNI_NAT64_PREFIX_BY_NODE
  value: |
    site-b-node-1=2001:db8:b:4000::/96
    site-b-node-2=2001:db8:b:4000::/96
```

`galactic-cni init` matches the entry against its node name and writes it into
`HostConf.NAT64Prefix` in place of the cell-wide list, so the node builds its
translation classes from it. A node without an entry keeps the cell-wide list.
A malformed value, a node listed twice, an entry with no prefixes, a prefix
that is not an IPv6 `/96`, or a value set where the node name is unknown fails
`init`. Set it on the `install-cni` init container, beside
`GALACTIC_CNI_NAT64_PREFIX`. See
[Per-node NAT64 prefixes](../nat/configuration.md#per-node-nat64-prefixes).

**Type:** string · **Default:** _(unset)_

## `GALACTIC_CNI_EGRESS_MODE`

How tenant VRFs reach the cluster's egress shards. Read by `galactic-cni run`
(the `credential-refresh` container) only; CNI ADD follows whatever group it
has written into the pinned datapath maps.

- `ordered` sends each VRF to the first shard in
  `GALACTIC_CNI_EGRESS_SHARD_SIDS` that resolves. The rest stand by.
- `hashed` spreads tenants across every healthy `EgressShard` in the
  cluster: `usid_egress` picks a shard per tenant address from a Maglev table
  every compute node builds identically. See
  [Active/active egress](../nat/configuration.md#active-active-egress).

A value other than these stops the container at startup, and so does
`hashed` with more than three entries in `GALACTIC_CNI_NAT64_PREFIX`: there
is one shard group for NAT66 and one for each NAT64 prefix, four in all.

**Type:** `ordered` or `hashed` · **Default:** `ordered`

## `GALACTIC_CNI_EGRESS_HASH`

What hashed mode hashes. `source` keeps every connection from one tenant
address on one shard, and so on one public address. `flow` hashes the
5-tuple, which spreads one heavy address over every shard but shows it to the
internet from several public addresses. Read by `galactic-cni run` only.

**Type:** `source` or `flow` · **Default:** `source`

## `GALACTIC_CNI_EGRESS_PIN_IDLE`

How long hashed mode keeps a tenant address on the shard its first packet
went to, after its last packet, as a Go duration. Adding or draining a shard
then leaves established sessions where they are. A tenant that keeps sending
keeps its pin, and so keeps a draining shard in use, for as long as it
sends. A zero duration (`0`, `0s` or `0m`) turns pins off, and with it any
way for a drain to preserve sessions. Pins are per compute node, at most
65536. Read by `galactic-cni run` only.

**Type:** duration (zero, or at least `1s`) · **Default:** `2h4m`, the egress
shard's established-TCP idle timeout

## `GALACTIC_CNI_EGRESS_DEDICATED_DRAIN`

No longer used. Dedicated egress places a ruled workload on its node's own NAT
shard, and a draining shard keeps its rules, so there is no drain hold to
set. Nothing reads the variable, so a deployment that still sets it keeps
starting and the value has no effect. See
[Dedicated egress placement](../nat/active-active.md#dedicated-egress-placement).

**Type:** duration (at least `1s`, at most `1h`) · **Default:** `5m` (ignored)

## `GALACTIC_CNI_EGRESS_PREFER_LOCAL`

Whether hashed mode sends every new tenant address of a VPC with a ready local
NAT shard to that shard, instead of giving it one Maglev share. Applies only
to VPCs with an `egress_local_shard` row. While the local shard is draining,
not ready, a held NAT64 standby or not a member of the class's group, those
tenants hash across the remote shards; a live pin still wins. See
[Preferring the local shard](../nat/active-active.md#preferring-the-local-shard).
Read by `galactic-cni run` only.

**Type:** boolean (`true` or `false`, as Go's `strconv.ParseBool` reads it) ·
**Default:** `false`

## `GALACTIC_CNI_EGRESS_POOL_MIN_ACTIVE`

The fewest active egress shards the cluster should have. Exported as
`galactic_cni_egress_pool_min_active` for `GalacticEgressPoolBelowMinimum`
to compare against; it does not change forwarding. Read by `galactic-cni run`
only.

**Type:** non-negative integer · **Default:** `1`

## `GALACTIC_CNI_TRAFFIC_POLICY`

The node's interface traffic policy mode. `off` loads the policy programs but
decides nothing, so the datapath forwards as before. `audit` decides and
counts every packet against its interface's policy but forwards as before.
`enforce` drops what policy denies. In `audit` and `enforce` a new interface's
host side stays down until `galactic-bgp` has attached and verified every
enforcement program, and CNI ADD fails if the kernel failed the traffic policy
preflight or the node has no SRv6 locator. Read by `galactic-cni run`, which
writes it where the datapath and the CNI plugins read it. See the
[design](../designs/interface-traffic-policy.md#rollout).

**Type:** `off`, `audit` or `enforce` · **Default:** `off`

## `GALACTIC_CNI_POLICY_MARK`

The skb mark `usid_ingress` sets on a packet whose ingress policy it already
decided and delivers through the host interface (a tap, or a neighbor not yet
resolved), so `tp_deliver` passes it without deciding it twice. `tp_deliver`
honors it only on a packet received on an interface Galactic does not manage,
so a host-originated packet carrying it is still decided. It must not
collide with a mark another component on the node uses, such as the primary
CNI's or kube-proxy's; check the node's netfilter and routing rules before
changing it. `0` disables it, which counts such packets twice. Read by
`galactic-cni run` only.

**Type:** integer, decimal or `0x` hex · **Default:** `0x0de10000`

## `GALACTIC_CNI_TRAFFIC_POLICY_KERNEL_CHECK`

`false` skips the traffic policy preflight's kernel version check, which
otherwise requires Linux 6.8 or later for the deferred freeing of replaced
inner maps that snapshot publication relies on. Set it only for an older
distribution kernel that carries that fix. Read by `galactic-cni run` only.

**Type:** boolean · **Default:** `true`

## `GALACTIC_CNI_DAN_DIR`

Directory the tap master plugin writes a sandbox's Directly Attachable
Network (DAN) file to. A Kata runtime-rs shim reads that file and adopts
the tap galactic already created for the attachment, instead of discovering
a network of its own.

Set it only for a node whose shim is configured to read somewhere other
than the default. The Go shim's directory, `/run/kata-containers/dans`, is
refused: that shim hard-errors on the host tap device this plugin writes,
with no fallback, which would stop every sandbox on the node from starting.

Node-level because it describes where that node's shim reads. Whether an
attachment gets a file at all is the `dan` field in its own CNI config, no
file being written for an attachment that does not ask for one.

**Type:** string (filesystem path) · **Default:**
`/run/kata-containers/dans-rs`

## `GALACTIC_CNI_KUBERNETES_CONFIG`

Legacy alias for `GALACTIC_CNI_KUBECONFIG`. Consulted only if
`GALACTIC_CNI_KUBECONFIG` (env or conflist) leaves `Kubeconfig` still equal
to the compiled-in default (`/var/lib/galactic/kubeconfig`); prefer
`GALACTIC_CNI_KUBECONFIG` in new configuration.

**Type:** string (filesystem path) · **Default:** `/var/lib/galactic/kubeconfig`

## `GALACTIC_IPAM_ENABLE_LOCAL_IPAM`

Read only by `galactic-ipam` (`internal/config/ipam.go`) — renamed from the
historical `GALACTIC_CNI_ENABLE_LOCAL_IPAM`, which no longer exists at all.
The old name could manufacture an `"ipam"` block out of thin air even when
the master plugin's own config had none; the new one can't; it only fills
in a default IPv6 pool CIDR when an `"ipam"` block is present but specifies
neither `static_ip` nor a subnet:

| Parameter     | Default                                  |
| ------------- | ---------------------------------------- |
| Pool CIDR     | `fd00:10:ff01::/64`                      |
| Subnet length | `/96`                                    |
| Gateway       | First usable address in the pool (`::1`) |

Whether IPAM runs at all is decided **solely** by whether `"ipam"` is present
in the master plugin's own stanza — no environment variable, on either side
of this rename, can trigger or suppress that decision. See
[IPAM Fields](conflist-reference.md#ipam-fields) in the Conflist Field
Reference and `internal/cniipam`'s package doc comment for the full explicit
contract.

**Type:** bool
**Default:** `false`
