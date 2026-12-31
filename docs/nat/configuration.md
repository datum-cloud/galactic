# Egress translation configuration

`galactic-nat` provides sharded stateful NAT66 and NAT64. Use [deployment](deployment.md) for installation and verification, [active/active egress](active-active.md) for hashed shard selection, and [the rollout checklist](active-active-rollout.md) for qualification and rollback. [Dedicated egress addresses](dedicated-egress.md) is the operator guide for per-workload exit addresses.

## `galactic-nat` configuration (`internal/config/nat.go`)

`galactic-nat` supports configuration via environment variables, CLI
flags, or a combination of both (CLI flags take precedence), with the
`GALACTIC_NAT` env prefix — the same three-tier precedence pattern
`galactic-router` and `galactic-gateway` use (see
[docs/router/configuration.md](../router/configuration.md)).

Logging takes `--log-level` (`LOG_LEVEL`), without the `GALACTIC_NAT` prefix and the standard `--zap-*` flags; see [Logging](../observability/logging.md).

| Option                | Environment Variable               | CLI Flag                  | Default                                  | Required |
| --------------------- | ---------------------------------- | ------------------------- | ---------------------------------------- | -------- |
| Node name             | `GALACTIC_NAT_NODE_NAME`           | `--node-name`             | —                                        | Yes      |
| Uplink interfaces     | `GALACTIC_NAT_UPLINK_INTERFACES`   | `--nat-uplink-interfaces` | auto-detected                            | No       |
| XDP attach mode       | `GALACTIC_NAT_XDP_ATTACH`          | `--nat-xdp-attach`        | `direct`                                 | No       |
| XDP native or generic | `GALACTIC_XDP_MODE`                | `--xdp-mode`              | `auto`                                   | No       |
| Datapath enabled      | `GALACTIC_NAT_DATAPATH_ENABLED`    | `--nat-datapath-enabled`  | `true`                                   | No       |
| SRv6 source filter    | `GALACTIC_NAT_SRV6_SOURCE_FILTER`  | —                         | `off`                                    | No       |
| Echo responder        | `GALACTIC_NAT_ECHO_RESPONDER`      | `--nat-echo-responder`    | `false`                                  | No       |
| Exit session budget   | `GALACTIC_NAT_EXIT_SESSION_BUDGET` | —                         | `4096`                                   | No       |
| Exit drain limit      | `GALACTIC_NAT_EXIT_DRAIN_LIMIT`    | —                         | `5m`                                     | No       |
| Exit hold drain       | `GALACTIC_NAT_EXIT_HOLD_DRAIN`     | —                         | `5m`                                     | No       |
| Node egress mode      | `GALACTIC_NAT_NODE_EGRESS_MODE`    | —                         | `ordered`                                | No       |
| Originate exit prefixes | `GALACTIC_NAT_ORIGINATE_EXIT_PREFIXES` | —                  | `false`                                  | No       |
| Procfs sysctl root    | `GALACTIC_NAT_PROC_SYS_PATH`       | `--nat-proc-sys-path`     | `/proc/sys`                              | No       |
| Worker socket         | `GALACTIC_NAT_WORKER_SOCKET`       | `--worker-socket`         | empty (off)                              | No       |
| Worker token          | `GALACTIC_NAT_WORKER_TOKEN_FILE`   | `--worker-token-file`     | `/var/run/secrets/galactic-worker/token` | No       |
| Metrics port          | `GALACTIC_NAT_METRICS_PORT`        | `--metrics-port`          | `9182`                                   | No       |
| gRPC health port      | `GALACTIC_NAT_GRPC_HEALTH_PORT`    | `--grpc-health-port`      | `5182`                                   | No       |

`config/galactic-nat/base/daemonset.yaml` leaves `GALACTIC_NAT_XDP_ATTACH`
at the binary's default, `direct`. `dispatch` is the mode to move to: it is
what lets a shard restart without bouncing its uplinks, and what lets it share
them with `galactic-gateway`, which runs from the same dispatcher by default.

That is the whole process configuration. The shard's identity — its SID,
masquerade addresses and NAT64 prefix — is not process configuration: it
comes from the spec of the `EgressShard` targeting this node (see
[below](#egressshard-crd-galacticdatumapiscomv1alpha1)). The process attaches
its datapath at startup with no identity and programs one on reconcile, so a
node without an `EgressShard` runs attached but claims no packet rather than
crash-looping.

`9182`/`5182` are chosen to avoid every other `hostNetwork: true` galactic
process already running on an edge node (`fabric-router`'s `179`, `9342` and
`9343`, `galactic-router`'s `9179`/`5179`, `galactic-cni`'s `9180`/`5180`,
`galactic-gateway`'s `8081`/`5181`).

### Option details

**`--nat-uplink-interfaces` / `GALACTIC_NAT_UPLINK_INTERFACES`**
Comma-separated override for this shard's fabric-facing uplink interfaces —
`internal/plumbing/ebpf/natprog`'s XDP program attaches to every one of
them. Unset, they are auto-detected with the same derivation
`galactic-cni`'s SRv6 datapath uses: every interface carrying the IPv6
default route or a BGP-learned route, skipping tunnels, VRF slaves and
loopback (`attach.DetectUplinks`). Either way a bonding master resolves to
its slaves, never to itself, since native XDP on a master is unreliable
(`natattach.ResolveUplinks`).

A tagged (802.1Q) uplink is named by its VLAN netdevice, such as `bond0.101`.
The XDP program runs on that VLAN netdevice in generic mode, whatever
`GALACTIC_XDP_MODE` selects for the rest of the host, and a translated packet
routed through it leaves through the VLAN's parent with exactly that uplink's
tag. See the
[XDP attach mode guide](../operations/xdp-attach-mode.md#vlan-netdevices-always-use-generic-mode).

Every uplink, named or detected, is checked against the
[transport contract](../designs/vlan-transport/contract.md#validation) before
its bond is expanded or anything is attached. `galactic-nat` refuses to start
on an uplink that does not exist, a VLAN with ID 0, an 802.1ad VLAN, a VLAN
stacked on another VLAN, a VLAN whose parent is missing, is a bond member or
is not a NIC or bond, or an uplink named twice (`sides_overlap`). The error
and the log name the interface and the rule. The shard re-checks on every link
or route change; a failure then turns readiness off, keeps the current
attachments, and is logged once until it changes or clears.

The shard reports each uplink as the interface it was given, such as `bond0`,
never as the bond's members, in `galactic_transport_side_info` and the
`transport: resolved side` log line. Refusals are counted in
`galactic_transport_validation_failures_total` by rule.

Set it on a node where detection is ambiguous — typically one whose
management NIC carries the IPv6 default route, as Kind's `eth0` does in the
containerlab lab. Detection would attach there too.

> **Name every fabric uplink, not just the primary.** The datapath claims
> a packet only on an interface its program is attached to. An
> SRv6-encapsulated tenant packet arriving on an uplink with no program
> reaches no translation at all and is forwarded untranslated and
> uncounted. A shard covers only the uplinks it resolves, so an uplink the
> override leaves out is one its `Ready` condition and every counter it
> exports never see. On a
> multi-homed shard node, naming one uplink therefore makes the shard role
> last only as long as that uplink does.

A bonding master can be named in place of its members. It is expanded to
its slaves at startup and the program attached to each of them, never to
the master itself, the same way `galactic-gateway` treats a bonded public
interface. As with the gateway, the program is attached in the host's XDP
mode, generic on a host with a `bnxt_en` NIC and native elsewhere (see
[XDP attach mode](../operations/xdp-attach-mode.md)). In native mode every resolved
interface is checked for native XDP support before any is touched. In either
mode the slaves are attached one at a time, each waited back into its LACP
aggregate before the next, so a NIC whose driver drops carrier to attach an
XDP program bounces one
member of the bond at a time rather than all of them at once. A slave that
does not rejoin within 45 seconds fails the shard's startup with the
remaining slaves left untouched. Neither guard helps a bond with `miimon`
at 0, which never notices a bounced slave coming back.

The startup attach is all-or-nothing: a shard that cannot attach to every
interface it resolves at startup fails to start, rather than coming up
with a hole in its coverage. A shard that resolves no uplink at all, with
auto-detection on a node that has not learned a fabric route yet, waits
for one instead, within the startup probe's window.

After startup the shard keeps its uplinks current. Every netlink link or
route change, and every 30 seconds without one, resolves them again, and
an uplink that appears — routing converging over a second link, a bond
gaining or replacing a member — is attached through the same checks, one
at a time. A bond member that is the only one carrying traffic is not
attached until a sibling is, since the bounce would take the bond down. An
uplink that stops resolving keeps its program for as long as the interface
exists, because detaching bounces the link just as attaching does. While
any resolved uplink lacks the program, the `EgressShard`'s `Ready`
condition reads `False` with reason `UplinksMissing`, naming them, and the
pod's `readiness` gRPC health service, which the readinessProbe checks,
reports not serving. Liveness is unaffected, so the pod is not restarted.

In dispatch mode the shard attaches nothing of its own, so the uplinks are
used for the forwarding sysctls and to check coverage. An uplink
whose traffic does not reach the shard's program is reported missing the
same way.

**`--xdp-mode` / `GALACTIC_XDP_MODE`**
Whether every XDP attachment on the host runs in native or generic mode:
`auto` (the default) decides from the host's NIC drivers, and `native` or
`generic` forces that mode. It has no `GALACTIC_NAT` prefix: `galactic-gateway`
reads the same name, and both must resolve the same mode on a host. A shard
that resolves a different mode from a live `galactic-gateway` on the same host
fails at startup. Any other value fails validation. See
[Forcing a mode](../operations/xdp-attach-mode.md#forcing-a-mode).

**`--nat-xdp-attach` / `GALACTIC_NAT_XDP_ATTACH`**
How the datapath reaches its uplinks' XDP hook: `direct` or `dispatch`. The
retired `chain` is read as `dispatch`, with a warning. Any other value fails
validation at startup. A node that ran `chain` upgrades the gateway and the
shard together: a shard on this release cannot share an uplink with a gateway
that still holds the hook directly, and reports those uplinks missing until
the gateway joins the dispatcher.

- **`direct`** (the binary's default) attaches `nat_ingress` to every
  resolved uplink in the host's XDP mode, as described above. The attachment
  is not pinned, so it detaches when the process exits, and every restart
  bounces each uplink, once on the detach and again on the attach. On a
  node where an earlier `dispatch`-mode shard left the node's XDP
  dispatcher on the uplinks, direct mode detaches it
  first, if no other datapath's slot is live there. If one is, direct mode
  fails to start and names the uplink, since detaching the dispatcher would
  cut that datapath's traffic. Only the uplinks resolved at startup are
  released: an uplink found later that still carries the dispatcher is
  reported missing until you
  [detach the dispatcher](../operations/xdp-attach-mode.md#detaching-the-dispatcher)
  from that uplink.
- **`dispatch`** puts the node's shared XDP dispatcher on every resolved
  uplink and runs `nat_ingress` from the dispatcher's egress slot. The
  dispatcher is one small root program, `xdp_dispatch`, that holds the hook
  for every datapath on the node and hands each packet to the slots its
  interface's roles allow: the gateway's load balancer and return program,
  then the shard. Its state is pinned under `/sys/fs/bpf/galactic-xdp`: the
  maps and root under `v1/`, one link per interface under `links/`.

  Because the links are pinned, the root stays attached when the shard's
  process exits. The next process swaps its program into the slot, which the
  kernel does atomically, so a restart neither bounces an uplink nor misses a
  packet. The shard renews its slot's lease every 10s; a slot whose lease is
  more than 120s old is skipped, so a shard that was removed, or that has been
  down that long, stops claiming packets instead of translating with state
  nothing maintains.

  Nothing in dispatch mode is all-or-nothing. An uplink the dispatcher cannot
  hold yet, because another XDP program is attached there, the driver has no
  native XDP in native mode, or attaching would take a bond down, is reported
  missing and
  retried on the next link or route change. The first attach to each bond
  member, and the wait for it to rejoin its bond, run under a node-wide lock,
  so two datapaths sharing the dispatcher never bounce two members of one bond
  at once.

  The dispatcher attaches in the host's XDP mode. A pinned link left in the
  other mode, such as a native link on a host that now selects generic mode,
  counts as uncovered until it is migrated, one bond member at a time under
  the same lock, keeping every slot, lease and role.

  A restarted shard takes its role, and the dispatcher where no other
  datapath uses it, off every interface it no longer selects. See
  [interfaces a component no longer selects](../operations/xdp-attach-mode.md#interfaces-a-component-no-longer-selects).

  The dispatcher stays attached after the shard is removed from a node.
  [Detach it](../operations/xdp-attach-mode.md#detaching-the-dispatcher)
  before rolling back to an image that predates dispatch mode, which would
  otherwise fail to attach with `EBUSY`.
**`--nat-datapath-enabled` / `GALACTIC_NAT_DATAPATH_ENABLED`**
Whether the shard runs its datapath. On by default. Off, the process stays
up and its pod ready, but it attaches nothing, empties its dispatcher slot if
an earlier process filled one, and keeps the node's `EgressShard`
unprogrammed: `Ready` and `Programmed` both read `False` with reason
`DatapathDisabled`, no identity is published, and its `BGPAdvertisement` is
withdrawn, so the fabric stops sending egress traffic to the node. Any other
datapath on the node, and the dispatcher itself, are left alone. Turning it
back on takes a pod restart, which in dispatch mode bounces nothing.

**`--nat-echo-responder` / `GALACTIC_NAT_ECHO_RESPONDER`**
Whether the shard answers an ICMP or ICMPv6 Echo Request addressed to one of
its own masquerade addresses. Off by default, and set explicitly to `false` in
`config/galactic-nat/base/daemonset.yaml`: the datapath drops such a request
and counts it as `icmp_unsolicited`. Turn it on to check from the internet that
a masquerade address reaches its shard — the reply comes from the datapath on
that shard, so an answer proves the underlay delivers the address there.

Replies come out of a token bucket per CPU (see Known constraints); a refused
reply counts as `icmp_rate_limited`. The setting is written into the datapath
whenever the shard programs its identity, so changing it takes a pod restart
and nothing else.

**`--nat-proc-sys-path` / `GALACTIC_NAT_PROC_SYS_PATH`**
The procfs root the datapath writes its forwarding sysctls under:
`net.ipv6.conf.<iface>.forwarding` and `net.ipv6.conf.all.forwarding`, plus
the IPv4 ones once the shard serves NAT64. `bpf_fib_lookup` refuses every
lookup on an interface with forwarding off, so a sysctl that does not read
`1` after the write stops the shard at startup, and leaves an uplink found
later uncovered until it does. A pod that is not privileged gets `/proc/sys`
read-only, so `config/galactic-nat/base/daemonset.yaml` mounts the host's
`/proc/sys/net` at `/host/proc/sys/net` and sets this to `/host/proc/sys`. A
node where something else already turned forwarding on passes with the
default too. SELinux policy on an enforcing node can still refuse the write,
and the shard then says so at startup.

**`GALACTIC_NAT_EXIT_SESSION_BUDGET`**, **`GALACTIC_NAT_EXIT_DRAIN_LIMIT`**
Environment-only settings for dedicated egress sessions. The datapath keeps
the sessions of a workload that holds an exit rule in a table of their own,
which never evicts. It holds 65536 sessions, two rows each. The budget is the
number of those sessions one rule may hold open; a rule at its budget refuses
new dedicated sessions and counts them, and no other rule's sessions and no
shared session is touched. It must be between 1 and 32768, half the table. `ExitTables.Put`
refuses a rule that takes the budgets of all rules together past the
table's 65536 sessions, so a rule under its budget is never refused by the full
table because of its neighbours; `exit_table_full` is therefore not expected
while the control plane keeps to this, and is counted apart from
`exit_budget` if it ever happens. The refusal is an error that the dedicated egress
controller reports in a rule's status. The drain limit is the longest a removed exit prefix may keep
claiming its replies, a Go duration between `1s` and `1h`. Zero, or a value
above the maximum, is refused at startup. The NAT64 and NAT66 paths translate dedicated
flows (see below).

**`GALACTIC_NAT_EXIT_HOLD_DRAIN`** is no longer used by dedicated egress. A draining shard keeps its rules and advertises their prefixes with no hold, so nothing waits on this value. The shard still publishes it as `status.drainHold`, and a value of zero or above `1h` is refused at startup. See [active/active egress](active-active.md#dedicated-egress-placement).

**`GALACTIC_NAT_ORIGINATE_EXIT_PREFIXES`**, when `true`, has the shard write, for each dedicated exit prefix it serves, a `Discard` `BGPStaticRoute` and a unicast `BGPAdvertisement` on the node's fabric router, and update or delete them on the same events as the rule's EVPN advertisement. The fabric router applies them only when a fabric release promotes a revision that contains them, so the border changes on the next release, not when the rule does. It defaults to `false`, and while it is off the shard removes any such objects it wrote. The shard's role needs `bgpstaticroutes` (see `config/galactic-nat/rbac.yaml`). What stays yours, such as the border export policy, is in [dedicated egress](dedicated-egress.md#let-the-shard-originate-the-route).

**`GALACTIC_NAT_NODE_EGRESS_MODE`** is the egress mode of `galactic-cni` on the same node, `ordered` (the default) or `hashed`. It must match `GALACTIC_CNI_EGRESS_MODE` there. A node in hashed mode places no dedicated egress workload on its shard, so a shard set to `hashed` holds no dedicated rule: it removes the entries of every rule, advertises nothing for them, and for a workload on its node reports `Applied` and `PlacementPinned` False with reason `HashedEgressMode` on the rule. Any other value is refused at startup. The two settings are not checked against each other. A shard left at `ordered` on a hashed-mode node programs and advertises the rule while the node writes no row, so flows that the hash sends to that shard use the dedicated addresses and the rest use shared egress. A shard set to `hashed` on an ordered-mode node holds nothing, and the node reports a gap. See [dedicated egress](dedicated-egress.md#placement).

Dedicated egress rules name a tenant the way the datapath's session key does,
by `encap_src` and `tenant_arg`, together with the workload's private block.
`encap_src` is the tenant's source SID: the worker node's address with the
VPC's Argument written into it, so it is one address per VPC per node, and two
VPCs on one node can hold the same block. `tenant_arg` depends on how the packet
arrives. Over the fabric it is read from the outer destination, which is the
shard's own SID, so it is the shard's constant. On a pair's NAT end, which
carries a bare packet from a workload on the shard's own node, it is the VPC's
Argument. The NAT64 and NAT66 paths read both from the packet they already parse and
look the rule up with them. A rule holds a set of such entries and `Put` replaces the whole set at once,
with rollback if a write fails: one entry for each private block of the
workload, for each `tenant_arg` its packets carry, on each node it runs on. A
workload whose packets can arrive both ways therefore needs two entries for each
block, one with the shard's `tenant_arg` and one with the VPC's, both with the
same `encap_src`. A move to another node is two calls: a set holding the old and
the new entries, then one holding only the new, so both nodes resolve until the
old entries are removed. An entry another rule holds for the same tenant is a
conflict. A rule's exit prefixes must not overlap another rule's, and must not
contain the shard's own shared addresses, mapped IPv4 ones included. `Put` also
deletes expired draining entries that overlap the new prefixes, since an expired
host entry would win the longest match over a live subnet that covers it.

A workload that holds a rule selects its IPv4 exit address with the low 32 bits
of its private source address, and does nothing else. A NAT64 flow whose
selected address is one of the rule's live prefixes leaves from that address,
with its session in the dedicated table, and replies addressed to it are claimed
and translated back. Any other flow of the workload, such as DNS or package
updates, leaves from the shared address as before. The `fallback_shared` exit
counter counts those packets one by one, not once per flow. An address of the
rule that another rule holds is never selected. A prefix that is draining, a
rule that is not in effect and a rule with no budget take no new flow, but a
flow that is already open keeps its dedicated address, outbound as well as
inbound, so it does not break; only a new flow falls back to the shared
address. A flow that was already open on the shared address when a rule or a
prefix arrived stays on it, so it does not break: a flow with no dedicated
session is looked up once in the shared table before it takes a dedicated
address. At its deadline a draining prefix is absent to the flow selection and
to the reply claim alike, and every flow on it falls back. An exit prefix that
contains an address of the node, one of `ExitTables.Reserved`, is refused, since
the dispatcher claims every packet for an exit address and would cut off
traffic to the node; `LocalAddrs` lists the node's own addresses for it. `ExitRule.Suspended` lists prefixes of
the allow-list that an operator has cut off. `Put` writes each as an entry of
its own with the suspended flag, inside the wider live prefix of the same rule,
and does not take it for an overlap; a rewrite of the rule keeps it until the
rule stops listing it. A suspended prefix is never drained. Suspending an
address releases its dedicated sessions: the `Put` that first lists it deletes
both rows of each and gives the rule their places back, so they stop counting
against the budget and the workload's other addresses can open flows. Lifting
the suspension, with the prefix around it live, deletes the entry. When the
prefix around it is removed, the entry stays suspended and goes with that prefix
at its deadline, so removing the prefix never brings the address back; a
removal with no drain takes it at once. A flow that
selects a suspended address, and any packet addressed to it, including a reply
on an open session, is dropped and counted as `exit_suspended`. `Counts` reports
suspended entries apart from live and draining ones, and `LookupExit` reports
the flag. A Fragmentation Needed about a dedicated flow comes from the
flow's own exit address. A ping to an exit address is not answered. A
dedicated session's two rows share one expiry and each packet in either
direction moves it, so a sweep never removes half of a live session. A
dedicated flow whose destination has all its candidate ports held is refused
and counted as `nat64_pat_exhausted`, and no other destination is affected. An
ICMPv6 error that a workload sends about a dedicated NAT64 flow, such as a Packet
Too Big, is translated like one about a shared flow, but leaves from the flow's
exit address and quotes the dedicated session's port. It is translated only when
the error's destination is the peer whose packet it quotes, and not for an
address that is suspended.

A flow of a workload that holds a rule leaves from the exit address its
source selects, in the IPv6 path. A rule names up to 16 IPv6 bases, each a /96
(`IPv6Bases`, written to `nat_exit_bases` before the rule's blocks). The exit
address is a base's top 96 bits with the low 32 bits of the workload's private
source address, and the first base whose address falls in one of the rule's
exit prefixes wins. A flow that no base serves leaves from the shared address
and is counted in `fallback_shared`, the same as a draining prefix, which takes no new
flow. A flow that is already open keeps its address whatever the rule says
afterwards: a base ahead of it gaining an allowed prefix, its base being
replaced while the prefix drains, or the rule leaving effect does not move it,
and only a new flow takes the first allowed base. A flow open on the shared
address when the rule or the prefix arrived stays on it, as for IPv4. A reply
is delivered only to the workload of the rule that holds the exit address now,
so after a prefix moves to another rule the old sessions' replies are dropped.
The suspended marker, written by the shard control loop once it lands, makes
a suspended address drop a new flow that selects it and the replies to its
open sessions, counted as `exit_suspended` and `suspended`. It drops the flow
even when a later base could serve the workload, since the first allowed
address is the workload's address. Suspending an address releases its IPv6
sessions as it does IPv4 ones, and a suspended entry with a deadline stops
dropping at it. Exit prefixes must not contain an address the host owns: the
dispatcher claims every packet for an exit address, and a rule whose prefix
covers one of `ExitTables.Reserved` is refused for IPv6 as for IPv4. A change
to a rule's `IPv6Bases` is written in place and is not atomic with the exit
entries: until the write finishes a new flow may select by the old list, and
open flows are not affected. A reply is claimed at ingress by its destination,
the shared address or any live or draining exit address, and a reply to an
exit address with no session is dropped as `nat66_no_return_conn`; a ping to an
exit address is not answered. A Packet Too Big about a dedicated flow, whether
the shard sends it or a tenant does, comes from the flow's own exit address. An
error a workload sends about an IPv6 dedicated flow goes through the check a
reply gets: it is refused as untranslatable when the address is suspended, past
its deadline or held by another rule. A
dedicated session takes a place against its rule's budget; a flow refused for
the budget or a full table, or finding every candidate port to its destination
held, is dropped and counted as `exit_budget`, `exit_table_full` or
`nat66_pat_exhausted`, and leaves other rules and the shared table alone.

The datapath frees an expired session row only when its key comes back, so a
rule with short flows on new source ports would stay at its budget. The control
plane runs `ExitTables.ReapSessions` periodically: it deletes expired rows and
gives each rule the places of the forward rows it removed, never below zero. A
place the datapath takes in the same instant can be lost, a few places for a
few microseconds; `Remove` resets the count.

**`GALACTIC_NAT_SRV6_SOURCE_FILTER`**
The datapath's SRv6 source filter mode: `off`, `audit` or `enforce`.
Environment-only. Before a tenant's encapsulated packet reaches either
forward leg, the filter checks its outer source:

- It must be a well-formed tenant SID: Function End.DT46, a non-zero
  Argument and zero padding. The reply is re-encapsulated toward exactly
  that address, so nothing that fails this could have been answered.
- Once the allow-list is populated, it must fall inside an allowed fabric
  prefix and arrive on an uplink that prefix is bound to. Until then these
  two checks are bypassed and counted as such.

| Mode      | Behaviour                                                                 |
| --------- | ------------------------------------------------------------------------- |
| `off`     | No check; the datapath behaves exactly as without the filter.             |
| `audit`   | Every decision is counted and denied sources are recorded; nothing drops. |
| `enforce` | Packets whose source fails a check are dropped.                           |

`galactic-nat` numbers the resolved startup uplinks into slots in order, for allow-list entries to
bind to. Nothing populates the allow-list yet, so today `audit` and
`enforce` apply only the structural check. Decisions are exported as
`galactic_nat_srv6_source_filter_decisions_total{decision}`, with
`galactic_nat_srv6_source_filter_populated{mode}` and
`galactic_nat_srv6_source_filter_allow_entries` alongside. Roll out with
`audit` first and move to `enforce` once the denials are understood.

**`--worker-socket` / `GALACTIC_NAT_WORKER_SOCKET`**
Galactic Worker's socket, normally `/run/galactic-worker/worker.sock`. When
set, the shard serves the tenants on its own node through each VPC's
service-internal veth pair instead of only over the fabric
([Worker contract](../worker/contract.md#local-handoffs)):

1. It finds this node's `EgressShard` once the datapath is programmed with it,
   and the VPCs with a `VPCAttachment` on this node.
2. For each VPC it asks Worker for a `local.veth_pair` claim whose attachment
   and one destination are that `EgressShard`.
3. For each pair Worker reports, it attaches `nat_ingress` native to the
   pair's NAT end, whatever mode the uplinks use, with a bpf link pinned under
   `/sys/fs/bpf/galactic-nat/links`, and writes `nat_local_pair` and
   `nat_local_return`. The VPC's sessions are keyed by the tenant SID Worker
   reports, the node's source SID completed with the VPC's Argument, so the
   one session table serves both the pairs and the uplinks.
4. A reply for such a session goes back into its pair unencapsulated; every
   other reply is encapsulated toward its tenant's node as before.

A translated packet leaves the pair's NAT end through a native
`XDP_REDIRECT` to an uplink. Before every claim pass, which runs at least
every 5 seconds, the shard reads each uplink's XDP features from the kernel.
For a VLAN uplink it reads the lower device, where `nat.c` sends tagged
frames. While any of them does not accept native redirects, the shard
releases every claim and requests none, so this node's tenants keep reaching
a shard over the fabric. `galactic_nat_local_handoff_ready` is then 0 for
every VPC with reason `EgressXDPTransmitUnsupported`, and the log names the
uplink. A veth uplink accepts native redirects only while its peer runs an
XDP program or has GRO on. When the kernel cannot report an uplink's
features, the shard logs a warning and claims its pairs anyway.

Empty, the default, leaves all of this off. The shard then claims no pair and
behaves exactly as without Worker. The pinned links and rows survive a
restart, so a pair keeps translating while the process is down; the next
process prunes the ones whose claim it no longer holds once every claim has
reported. A process that starts with this empty, or with the datapath
disabled, removes every pinned link under `links` and every row of
`nat_local_pair`, `nat_local_return` and `nat_vlan_egress` at startup, so its
pairs stop translating at once rather than when Worker withdraws their
claims. Before uninstalling galactic-nat from a node that used Worker, restart
it once with this empty, or remove `/sys/fs/bpf/galactic-nat/links/local-*`
and the pinned maps under `/sys/fs/bpf/galactic-nat` by hand.
`galactic_nat_worker_session_up`, `galactic_nat_worker_capability_available`,
`galactic_nat_local_handoff_ready` and `galactic_nat_local_packets_total`
report the integration's state.

**`--worker-token-file` / `GALACTIC_NAT_WORKER_TOKEN_FILE`**
The projected ServiceAccount token, audience `galactic-worker`, the shard
presents to Worker.

### Capabilities and host requirements

`galactic-nat` runs `hostNetwork: true` and needs:

| Capability  | Why                                                                                                                                                                                                                                                                     |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NET_ADMIN` | netlink XDP attach                                                                                                                                                                                                                                                      |
| `BPF`       | eBPF program/map creation                                                                                                                                                                                                                                               |
| `PERFMON`   | the verifier only allows pointer+scalar arithmetic on packet data (the SNAT/un-SNAT and NAT64 header rewrites) when the loading process is `perfmon_capable()`, even running as root, and attaching the raw tracepoints behind `galactic_nat_redirect_xmit_drops_total` |

It also needs a real bpffs already mounted at `/sys/fs/bpf` on the host
(`type: Directory`, not `DirectoryOrCreate` — a missing mount must fail
loudly, not silently pin maps to a plain directory). Every map is pinned
under `/sys/fs/bpf/galactic-nat`. In dispatch mode it also pins the node's
XDP dispatcher under `/sys/fs/bpf/galactic-xdp`, which the same `/sys/fs/bpf`
mount covers.

## `EgressShard` CRD (`galactic.datumapis.com/v1alpha1`)

One object per shard node, in the `galactic-system` namespace. The spec
assigns the shard's identity; the `galactic-nat` process on the target node
programs its datapath from it and reports what it is actually programmed
with in status.

| Field                              | Required | Type     | Description                                                                                            |
| ---------------------------------- | -------- | -------- | ------------------------------------------------------------------------------------------------------ |
| `spec.targetRef.name`              | Yes      | `string` | Kubernetes node name this shard's `galactic-nat` process runs on.                                      |
| `spec.shardSID`                    | No       | `string` | This shard's SRv6 uSID. Write-once.                                                                    |
| `spec.shardAddressIPv6`            | No       | `string` | IPv6 masquerade source. Setting it enables NAT66. Write-once.                                          |
| `spec.shardAddressIPv4`            | No       | `string` | IPv4 masquerade source. Setting it, with `nat64Prefix`, enables NAT64. Write-once.                     |
| `spec.nat64Prefix`                 | No       | `string` | The fabric-wide `/96` this shard translates to IPv4. Set together with `shardAddressIPv4`. Write-once. |
| `spec.translateWellKnownPrefix`    | No       | `bool`   | Also translate the RFC 6052 Well-Known Prefix `64:ff9b::/96`. Requires `nat64Prefix`. Mutable.         |
| `spec.disableDedicatedEgress`      | No       | `bool`   | Turn dedicated egress off on this shard without a restart. Mutable. See below.                         |
| `status.shardSID`                  | —        | `string` | The SID the datapath is programmed with.                                                               |
| `status.shardAddressIPv6`          | —        | `string` | The IPv6 masquerade source the datapath is programmed with. Empty means no NAT66.                      |
| `status.shardAddressIPv4`          | —        | `string` | The IPv4 masquerade source the datapath is programmed with. Empty means no NAT64.                      |
| `status.nat64Prefix`               | —        | `string` | The `/96` the datapath is programmed to translate.                                                     |
| `status.translatesWellKnownPrefix` | —        | `bool`   | Whether the datapath is programmed to translate `64:ff9b::/96` too.                                    |
| `status.conditions`                | —        | —        | `Ready` (datapath on every uplink) and `Programmed` (datapath translating with the spec's identity).   |

Every identity field except `translateWellKnownPrefix` is optional and
write-once. A shard can exist before its identity is assigned, and gains it
later with a spec update; once assigned, a value cannot change or be
cleared, because the datapath claims return traffic by exact match on it and
a change strands every established flow. A shard holding the wrong identity is deleted and recreated instead.

The datapath needs a SID and at least one family before it translates
anything:

| `Programmed` reason   | Meaning                                                                                                                      |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `AddressesProgrammed` | The datapath translates with the identity the spec assigns.                                                                  |
| `AddressUnassigned`   | The spec assigns no SID, or no masquerade address for either family. The datapath is cleared and claims nothing.             |
| `LocatorConflict`     | The SID's Block and Node-ID equal a `BGPRouter`'s. The datapath is cleared and claims nothing. The message names the router. |
| `ProgrammingFailed`   | The datapath rejected the identity, for example a NAT64 prefix that is not a `/96`. The message says why.                    |
| `ShardConflict`       | More than one `EgressShard` targets this node. None is programmed until only one does.                                       |

`EgressShardReconciler` (running inside that node's own `galactic-nat` pod)
publishes one `BGPAdvertisement` per shard, built from status rather than
spec so the fabric only learns an identity the node actually translates
with: the SID's covering `/64` and `shardAddressIPv6` as a `/128`, in the
same RT-less, no-`VRFID`/`Function` shape `NetworkGatewayReconciler` uses
for its own VIP advertisements. Every other node in the mesh learns a real
kernel route to both. Deleting the shard, or leaving it with no usable
identity, clears the datapath and withdraws the advertisement.

> **Node-ID collision hazard.** The datapath's `locator_matches` check
> (`internal/plumbing/ebpf/natprog/nat.c`) only compares the top 64
> bits (Block + Node-ID) of a packet's outer destination against
> `shardSID`. A shard reusing a `BGPRouter`'s `srv6Locator` and `nodeID`
> would capture that router's tenant ingress before `usid_ingress` ever
> gets to it, so `EgressShardReconciler` checks the SID against every
> `BGPRouter` in the cluster and refuses one that matches, with
> `Programmed=False` reason `LocatorConflict`. Reserve a distinct Node-ID
> on the shard's locator for this purpose alone — see
> `deploy/containerlab/resources/galactic-nat/dfw/egressshard.yaml` for
> the exact encoding the lab uses.

`shardAddressIPv6` must be unique per shard: a flow's reply is routed back
to the correct shard by ordinary unicast routing on this address alone, with
no hashing on the return path — two shards sharing an address would make
replies undeliverable or misdelivered.

`shardAddressIPv4` is deliberately **not** advertised. A NAT64 reply
arrives from the IPv4 internet rather than across this fabric, so a
`BGPAdvertisement` into the EVPN mesh would not make it reachable by the
party that needs to reach it — the underlay or an upstream announcement
has to attract that address to the node. Publishing it in status is what
makes that prerequisite checkable rather than implicit; a shard whose
`shardAddressIPv4` is set but unreachable translates outbound traffic
correctly and never sees a single reply.

> **The underlay has to carry both masquerade addresses, and nothing in
> this repo puts them there.** The EVPN Type 5 path for
> `shardAddressIPv6` makes it reachable from other nodes on the fabric and
> from nowhere else — the plain-unicast underlay carries no EVPN, and a
> masqueraded flow's reply comes back from a host that is not on the
> fabric at all. Unless the underlay holds a route attracting each address
> to *this* node, that reply is forwarded on whatever default the first
> router holding no route for it has, and the flow is one-way while every
> forward-path counter stays green (#549).
>
> Origination has to come from the shard's own node, not from an
> aggregate elsewhere: the address must reach the node whose datapath
> holds that flow's connection state. The lab does it by having each
> shard node — an edge node — originate its own two addresses (a `/64`
> and a `/32`) through its `fabric-router`, along with its SID's covering
> `/64` — see
> `deploy/containerlab/resources/fabric-router/dfw/frr.conf.dfw-worker2`,
> and `task -d deploy/containerlab verify:nat-return-route` for the check
> that proves it. Where those addresses come from in the first place is
> #409.

`nat64Prefix` has to agree with DNS64 synthesis: a shard translating for a
different prefix than the resolver hands out is a blackhole with no symptom
on either side.

A shard translates only to globally reachable IPv4 destinations, whatever
the prefix. An address under `nat64Prefix` that embeds a special-purpose
IPv4 address the IANA registry marks not globally reachable (RFC 6890:
private, shared, loopback, link-local, documentation, benchmarking and
the like), or a multicast or reserved one, is dropped and counted as
`nat64_non_global_dest`, the rule RFC 6052 section 3.1 sets for the
Well-Known Prefix.

`translateWellKnownPrefix: true` translates `64:ff9b::/96` alongside
`nat64Prefix`, to the same `shardAddressIPv4`, so tenants whose resolver is
a public DNS64 service reach IPv4-only destinations. A reply returns from
the address the tenant sent to, under whichever prefix it used. An ICMPv4
error about a Well-Known Prefix flow from a non-global router is dropped as
`icmp_untranslatable`, since RFC 6052 forbids synthesizing that source.
Toggling it reprograms the running shard. Turning it off sends every
`64:ff9b::/96` packet, open flows included, down the NAT66 path, which
blackholes destinations tenants already resolved until their DNS TTLs
expire. Tenants reach the prefix only once
`GALACTIC_CNI_NAT64_PREFIX` lists it alongside the NSP (see
[below](#shard-membership-galactic-cni-side)).

Example:

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: EgressShard
metadata:
  name: dfw-worker2-egress
  namespace: galactic-system
spec:
  targetRef:
    kind: Node
    name: dfw-worker2
  shardSID: "2001:db8:ff01:2002:e001::"
  shardAddressIPv6: "2001:db8:9966:1::1"
  shardAddressIPv4: "192.0.2.1"
  nat64Prefix: "2001:db8:64::/96"
  translateWellKnownPrefix: true
```

### RBAC

`config/galactic-nat/rbac.yaml` grants the `galactic-nat`
ServiceAccount exactly: `get`/`list`/`watch`/`update`/`patch` on
`egressshards` (+`/status`), full CRUD on `bgpadvertisements`, and
read-only `get`/`list`/`watch` on `bgprouters` and `vpcattachments`
(read only with `--worker-socket` set) — nothing more. It
deliberately does **not** grant `networkegresspolicies`; that CRD belongs
to an earlier, superseded design this sharded egress tier replaced.

## Shard membership (`galactic-cni` side)

A tenant's compute node needs to know which shard SIDs to install its own
tenant VRFs' egress routes toward — in practice its own site's edge shards, and the NAT64 prefix to
install a route toward IPv4 reachability. Both are separate from anything
on the shard nodes themselves.

| Option               | Environment Variable                     | Set on                                            | Default                                        | Required |
| -------------------- | ---------------------------------------- | ------------------------------------------------- | ---------------------------------------------- | -------- |
| Live shard SID list  | `GALACTIC_CNI_EGRESS_SHARD_SIDS`         | `galactic-cni`'s `install-cni` **init** container | _(empty — no shard configured)_                | No       |
| Per-node shard order | `GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE` | `galactic-cni`'s `install-cni` **init** container | _(unset — every node uses the shared list)_    | No       |
| Per-node NAT64 list  | `GALACTIC_CNI_NAT64_PREFIX_BY_NODE`      | `galactic-cni`'s `install-cni` **init** container | _(unset — every node uses the cell-wide list)_ | No       |
| NAT64 prefixes       | `GALACTIC_CNI_NAT64_PREFIX`              | `galactic-cni`'s `install-cni` **init** container | _(empty — no NAT64)_                           | No       |

One SID per shard covers both address families, so enabling NAT64 adds no
entry to the SID list — only the prefixes.

`GALACTIC_CNI_NAT64_PREFIX` is a comma-separated list of IPv6 `/96`
prefixes, for example `2001:db8:64::/96,64:ff9b::/96` to serve a
Network-Specific Prefix alongside the RFC 6052 Well-Known Prefix that public
DNS64 resolvers synthesize into. A single prefix is a one-entry list. An
entry that does not parse, is not IPv6, is not a `/96`, or repeats another
fails every attachment ADD. Each prefix must be one the shards translate and
one DNS64 synthesizes into; any disagreement is a blackhole rather than an
error. Setting it gives each tenant VRF a more-specific route per prefix
alongside the `::/0` default. Both point at the same shard SID, so the second route
exists to make the prefix reachable where no default route covers it — a
fabric may offer NAT64 without NAT66, and then there is no default for that
traffic to fall into.

`GALACTIC_CNI_NAT64_PREFIX` is one value for the whole cell, so it can name
only prefixes every node's shard translates. A cell whose sites translate
different prefixes sets it to one site's prefixes and gives the nodes of every
other site their own list with
[`GALACTIC_CNI_NAT64_PREFIX_BY_NODE`](#per-node-nat64-prefixes).

`GALACTIC_CNI_EGRESS_SHARD_SIDS` is a comma-separated list of every live
shard's `status.shardSID`, resolved with env > conflist > default
precedence by `internal/config.CNIConfig`, written into the static
conflist by `internal/installer.Bootstrap`, and read back by
`internal/cnibgp` on every CNI ADD. An empty value means "no NAT66
configured for this fabric" — not an error; pods simply get no egress
default route toward any shard.

Set it per site, to that site's own edge shards only. The first SID that
resolves at CNI ADD wins, so the list is ordered: the first entry is the
active shard and any later one is taken only by an attachment made while the
earlier ones cannot be resolved. With no other site's shard in the list, a
site whose shards are all unreachable fails the attachment instead of
sending its egress out through another site's edge. In hashed mode
([Active/active egress](#active-active-egress)) the cluster's `EgressShard`s
decide placement instead, and this list only matters when switching back.
Example (containerlab
lab, dfw's two edge shards; sjc and iad list their single edge shard):

```yaml
- name: GALACTIC_CNI_EGRESS_SHARD_SIDS
  value: "2001:db8:ff01:2002:e001::,2001:db8:ff01:2003:e001::"
```

### Per-node shard order

Ordered mode takes the first usable shard in the list, and every node reads
the same list. A node that runs a shard of its own uses it first only when
that shard comes first ([Local NAT shards](../worker/contract.md#local-nat-shards)),
so local-first ordering needs a different order on each such node.
`GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE` gives a node its own list, in the
syntax of `GALACTIC_CNI_EBPF_INTERFACES_BY_NODE`: entries separated by
semicolons or newlines, each `node=sid[,sid...]`. A listed node's entry
replaces `GALACTIC_CNI_EGRESS_SHARD_SIDS` in its conflist; a node without an
entry keeps the shared list. For two combined nodes that each run a shard:

```yaml
- name: GALACTIC_CNI_EGRESS_SHARD_SIDS
  value: "2001:db8:ff01:2002:e001::,2001:db8:ff01:2003:e001::"
- name: GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE
  value: |
    edge-a=2001:db8:ff01:2002:e001::,2001:db8:ff01:2003:e001::
    edge-b=2001:db8:ff01:2003:e001::,2001:db8:ff01:2002:e001::
```

Each node's tenants use their own shard, fall back to the other while it is
down, and return when it recovers. A new attachment takes the node's own
shard from its first ADD when the shard comes first and the VPC has its
`egress_local_shard` row, which the Worker writes once the VPC's pair is
serving. Without the row, ADD skips the node's own shard, which no uplink
route reaches, and takes the next shard that resolves. When none resolves and
the list names the node's own programmed shard, ADD succeeds and points the
VPC at that shard ahead of the row, because the Worker writes the row only
after the VPC's first attachment exists. NAT egress from the VPC is dropped
until then, and stays dropped if the node runs no Worker or its allowlist does
not give `galactic-nat` `egressShardClaims`. Compute nodes without an entry
use the shared list. `galactic-cni init` matches entries against `NODE_NAME` and
fails on an entry without `=`, an empty node name, a node listed twice, an
entry with no SIDs or a SID that does not parse. Hashed mode reads neither
list for placement.

### Per-node NAT64 prefixes

A node routes one translation class per prefix in its NAT64 list, and
dedicated egress places a workload on the node's own shard only when that
shard translates every one of them
([Dedicated egress](dedicated-egress.md)). In a cell where each site's shards
translate their own prefix, a node that takes the cell-wide list routes another
site's prefix, its shard is refused, and every dedicated placement on the node
is a gap. `GALACTIC_CNI_NAT64_PREFIX_BY_NODE` gives a node its own list, in the
syntax of `GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE`: entries separated by
semicolons or newlines, each `node=prefix[,prefix...]`. A listed node's entry
replaces `GALACTIC_CNI_NAT64_PREFIX` in its conflist; a node without an entry
keeps the cell-wide list. For a site A whose shards translate
`2001:db8:a:4000::/96` and a site B whose shards translate
`2001:db8:b:4000::/96`:

```yaml
- name: GALACTIC_CNI_NAT64_PREFIX
  value: "2001:db8:a:4000::/96"
- name: GALACTIC_CNI_NAT64_PREFIX_BY_NODE
  value: |
    site-b-node-1=2001:db8:b:4000::/96
    site-b-node-2=2001:db8:b:4000::/96
```

`galactic-cni init` matches entries against `NODE_NAME` and fails on an entry
without `=`, an empty node name, a node listed twice, an entry with no
prefixes, or a prefix that is not an IPv6 `/96`. The list takes effect when the
node's `galactic-cni` pod restarts. The shard's `spec.nat64Prefix` is immutable,
so change the node's list, not the shard's prefix.

When a node routes a class its own shard does not translate, `galactic-cni`
sets the shard's `NodeClassesServed` condition False with reason
`ClassNotServed`, naming the class, and every dedicated-egress rule with a
workload on that node reads `PlacementPinned` False with reason `PlacementGap`.
When dedicated egress stops applying on the node, for example because it runs
hashed egress mode, `galactic-cni` withdraws the gap: the condition becomes
Unknown with reason `NotApplicable`.

All `galactic-cni` pods share one ServiceAccount, so RBAC alone would let any
node patch any shard's status. The `galactic-cni-shard-status`
ValidatingAdmissionPolicy in `config/galactic-cni/status-policy.yaml` holds a
node to the shard that targets the Node its token is bound to, and to that
shard's `NodeClassesServed` condition: any other status field or condition must
be unchanged. It needs Kubernetes 1.32 or later, where bound tokens carry the
node name, and refuses a token that does not.

**Must be set on the init container specifically, not the long-running
`credential-refresh` container** — env vars don't propagate across
containers in the same pod, and only the init container runs
`internal/installer.Bootstrap`, which is what actually writes this value
into the conflist that per-pod CNI invocations read.

**Rollout note:** deploy shard nodes, and confirm their `BGPAdvertisement`
is actually present in the mesh, *before* any tenant pod that needs
egress is scheduled — `internal/plumbing/srv6.EgressDefaultRouteAdd`
(called from a pod's own CNI ADD) fails outright if none of the
configured shard SIDs are yet resolvable and none is the node's own shard.

## Dedicated egress rules

Each shard programs the `EgressExitRule` resources that select it. A rule names a workload by namespace, VPC and `VPCAttachment`. The shard resolves it to the attachment's current private block, its VPC Argument and the source SID of the attachment's node, writes the rule's entries as one unit and reports what it did on the rule. The loop runs when a rule, an attachment, an advertisement, a router or the shard itself changes; it has no polling loop. Rules, attachments, advertisements and routers are read through the manager's informers, so the role grants `list` and `watch` on `egressexitrules` and `vpcattachments`, `patch` only on `egressexitrules/status`, and `create` and `patch` on `events` in the `events.k8s.io` group, which the event recorder uses. Each shard writes the rule's status with a server-side apply of only its own `status.shards` entry and the conditions it derives, under a field manager named for the shard, so shards writing one rule never conflict. Any live shard removes the entries of shards that no longer exist.

A rule is applied when all of the following hold, and its per-shard entry in `status.shards` says which one fails when it is not applied.

- The shard's `EgressShard` labels match the rule's `shardSelector`. A shard that stops matching removes the rule's entries and its own status entry.
- The attachment exists, names the VPC the rule names (`AttachmentInVPC`), and has a block, a VRF identifier and a router (`WorkloadResolved`).
- The source check is enforced, not just possible. The attachment's advertisement carries `galactic.datum.net/source-check-eligible: "enforced"`; `galactic-cni` writes that value only after the attachment's row is set to `enforce`, and `"true"` (eligible, not enforced) otherwise. The value shares the eligible annotation on purpose: an older `galactic-cni` started by a rollback writes `"true"` over it on its first pass, so the mark cannot outlive the version that keeps it true. The exit block is shared by every attachment of the VPC on the node, so every other attachment of that VPC on that node must read enforced too, and `galactic-cni` enforces all of them while any rule names the VPC, whether or not the rule's own attachment still exists. The other attachments are found through the `BGPAdvertisement`s of the same VRF on the same router, which are the attachments on this node; a self-managed guest attached here has one like any other. An attachment with no advertisement there, whether still pending, stopped or placed on another node, is not on the node and does not affect the rule; the pass after its advertisement appears judges it. A new attachment of the VPC on the node, as a scale-up or rolling update adds next to a working rule, is marked by the plugin before anyone sees it: `galactic-bgp` writes its source-check row with the enforce flag, then attaches the egress program, and only then publishes its advertisement already carrying the enforced value, so the rule and the sessions it carries stay applied with no wait. A peer marked anything but enforced, `false` or `true` without enforced, refuses the rule at once. A peer whose advertisement has no mark at all can only come from a `galactic-bgp` that predates this ordering, or from one that could not write the row (it logs a warning, and `galactic_usid_tenant_src_late_rows_total` counts it): it has 30 seconds from the first pass that saw it unmarked, and a rule already holding entries keeps them, with the sessions they carry, until it is marked. That allowance exists so a rollout or a rollback of `galactic-cni` in either order with the shard does not cut dedicated sessions; rolling `galactic-cni` out first is recommended, not required. One still unmarked after 30 seconds refuses the rule. Otherwise the rule is refused with `SourceCheckNotEnforced` and a warning event, naming the attachments that are not. No annotation at all means not examined yet and is a refusal, except that a rule already holding entries keeps them for the rebind grace, since a recreated attachment's advertisement has none until `galactic-cni` adds them. An explicit `false`, or `"true"` without enforced, is refused at once. The peer check runs on every pass, the rebind grace included: the grace covers a missing or recreated holder, never an unenforced neighbour, whose presence drops the entries at once.
- No older rule holds an overlapping IPv4 or IPv6 prefix, in any VPC. Age is the creation time, then the namespace and name, so every shard picks the same winner. The newer rule reports `Conflicting` and programs nothing.
- The shard serves every family the rule uses, that is, it has a masquerade address for it (`FamilyNotServed`). The condition `PlacementPinned` is false while a selecting shard cannot serve a family; such a shard holds none of the rule's entries, so a workload placed on it gets ordinary shared egress for that family. A node places a workload only on its own shard, and that shard must also hold the rule: `Applied` true, or counts of entries it still serves, which a shard whose update was refused keeps reporting. `RulesSynced` is not part of that test.
- The table accepts the write. A refusal because the budgets of all rules would pass the session table is reported as `BudgetExceeded`, an address another rule still drains as `AddressInUse`, a prefix over a node address as `PrefixCoversNodeAddress`, and any other failure as `WriteFailed`. Each emits one warning event per rule and reason, not one per retry. A failed write keeps the previous entries and is retried with a backoff.

Each workload block is written twice, with the shard's own tenant argument for packets that arrive over the fabric and with the VPC's Argument for packets that arrive on a pair's NAT end, both under the same `encap_src`. A suspended prefix is written as an entry of the rule that carries the suspended flag, nested in the wider live prefix, so a flow that selects it is refused. The table releases the sessions of a suspended address and keeps the suspended entry through its parent prefix's drain. A prefix that covers an address configured on the node, or one of the shard's own masquerade addresses, is refused by the table; the rule is then reported as not applied with `PrefixCoversNodeAddress` and a warning event, and nothing of it is programmed until the prefix no longer covers such an address.

Changes are applied without a gap. In one pass, every removal runs first (rules that no longer apply), then the writes, those that only release addresses before those that take more, so a rule edited to take an address a newer, now conflicting rule held gets it in the same pass. New entries are written before stale ones go. A prefix removed from the allow-list is marked draining for `GALACTIC_NAT_EXIT_DRAIN_LIMIT` and deleted at that deadline. A rule that no longer applies and a deleted rule are removed at once. When a workload is replaced and its attachment is missing for a moment, the rule keeps its entries for two minutes (`RebindGrace` in its status) and rebinds to the new block when the attachment returns, with the exit addresses unchanged. After the grace the entries are removed.

Each shard reports `RulesSynced` on its `EgressShard`: `False` until its first pass has processed every rule, and `True` after. It never changes `Ready`, so a shard that is still syncing keeps serving shared egress.

Each prefix applied, drained, removed or suspended emits an event on the rule, `ExitAddressApplied`, `ExitAddressDraining`, `ExitAddressRemoved` or `ExitAddressSuspended`, with the tenant, the rule and the prefixes in its message. One event lists every prefix of a change. The recorder folds events of one object, reason and action into a series that keeps only the first note, so the action carries a short digest of the whole sorted prefix list (`Applied-1a2b3c4d`) and every different change is its own event. A note is cut at the API limit of 1024 bytes at a whole prefix and ends with a count of the rest; the log has the full list and the digest.

While the workload is not resolved, the rebind grace keeps the previous entries. The removals and suspensions of the rule's spec are still applied to them; prefixes added to the spec wait for the workload. A refused update, for the budget or a node address, keeps the previous entries, and what tightens the rule is still written to them: prefixes the spec removed drain and suspensions of the same generation are flagged. Node addresses added later inside a programmed prefix are noticed on the next write of the rule, not when they appear.

The shard has five timers, each for something no event reports: the retry backoff after a failed pass (one second doubling to one minute, one pending retry at a time), the rebind grace deadline, the drain deadline of a removed prefix (read from the clock after the table write, and tried again a few times if the table is not yet ready to reap), a 30 second sweep that calls `ExitTables.ReapSessions`, and a 250 millisecond debounce that folds a burst of events into one pass. When the process restarts over maps that outlived it, the first pass adopts each held rule by the prefixes it holds and removes the rest.

### Turning dedicated egress off on a shard

`spec.disableDedicatedEgress` is the feature's gate and its rollback path. It defaults to false, so a shard serves dedicated egress until an operator sets it. It is read from the `EgressShard`, which every pass already watches, so changing it needs no restart and no polling.

```sh
kubectl patch egressshard <name> -n galactic-system --type=merge -p '{"spec":{"disableDedicatedEgress":true}}'
```

While it is true, the shard:

- deletes its exit `BGPAdvertisement`s in the first step of the pass, so the routes are withdrawn at once and do not age out of their lease;
- removes every rule's entries from the exit tables at once, the removal a rule gets when it stops selecting the shard. Dedicated lookups then match nothing and the workload's flows leave from the shared address;
- releases its entry in every rule's `status.shards`, so it is no longer a holder of the rule, and is left out of the shards a rule waits on for `Applied`;
- is no candidate for a ruled workload. Nodes read the same field, so they release the workload and send it from the shared address; and
- keeps serving shared egress, and `Ready` and `RulesSynced` do not change.

Open dedicated sessions are cut, not drained. The table cannot drain a rule down to nothing, and the workload's blocks go at once under any drain, so the flows change source address immediately and the peers reset them; a drain would only claim replies to sessions that no longer exist. The bounded drain, `GALACTIC_NAT_EXIT_DRAIN_LIMIT`, still applies to a prefix removed from a rule. A drain does not hold a ruled workload, so no step avoids the reset. Each removed rule raises an `ExitAddressRemoved` event.

Before you set or clear the gate on any shard, check that the `DedicatedEgress` condition is present on every `EgressShard`. The gate is safe only once every shard runs this version: nodes honour the field at once, while an older shard ignores it, keeps its entries and preferred route, and receives the replies of flows that have already moved, on a shard with no sessions for them. This matters most during a rollback.

Setting the field back to false writes the entries again and the advertisements follow, with no restart. Workloads return to the local shard as soon as it reports the rule `Applied`, which cuts their sessions a second time, so a roll-forward needs the same care as the rollback. When every shard that selects a rule has the gate off, the rule reports `Applied` False with reason `DisabledByGate`, so it reads as turned off and not as never evaluated. A shard restarted while the gate is off removes the entries it adopts from the maps on its first pass.

The gate is reported by the `DedicatedEgress` condition on the `EgressShard` (`True` with reason `Enabled`, or `False` with reason `DisabledByGate`) and by `galactic_nat_dedicated_egress_enabled` (1 while on, 0 while off). The condition never changes `Ready`.

## Session table

Every session is two rows in `nat_conn_table`, a 65536-entry LRU hash: a
forward row keyed by the tenant's tuple and a reverse row keyed by the peer's
tuple against the masquerade address and port. A session expires once it has
gone idle for its protocol's timeout, compile-time constants in `nat.c`:

| Session                          | Idle timeout | Basis                                                                 |
| -------------------------------- | ------------ | --------------------------------------------------------------------- |
| UDP                              | 2 min        | RFC 4787 REQ-5 floor (RFC 6146 `UDP_MIN`)                             |
| UDP to port 53                   | 30 s         | RFC 4787 REQ-5a; one query and answer, retried within a few seconds   |
| TCP, peer has answered           | 2 h 4 min    | RFC 5382 REQ-5 (RFC 6146 `TCP_EST`)                                   |
| TCP, unanswered or after FIN/RST | 4 min        | RFC 5382 REQ-5 (RFC 6146 `TCP_TRANS`)                                 |
| ICMP Echo                        | 60 s         | RFC 5508 REQ-2 (RFC 6146 `ICMP_TIMEOUT`)                              |

- **Refresh.** A translated packet in either direction refreshes the session.
  ICMP errors neither refresh it nor reach an expired one.
- **Expiry without a sweeper.** Nothing walks the table. A reply to an expired
  session drops as `no_return_conn`, the tenant's next packet claims a fresh
  port, and a port claim that collides with an expired session releases both
  its rows and takes the port. Expired rows hold table capacity until then,
  so `galactic_nat_conns` counts them and `galactic_nat_sessions` does not.
- **A full table is normal.** On any steadily used shard, expired rows fill
  `nat_conn_table` toward its capacity and stay there, because nothing
  removes them early. Only evicting a live session is harmful, and the LRU
  does that only once rows turn over faster than the longest timeout,
  2 h 4 min. `galactic_nat_conn_table_oldest_row_age_seconds` shows how
  fast rows turn over; see the alert under [Verifying](#verifying).
- **Split sessions.** The LRU evicts rows one at a time. A forward row whose
  reverse row is gone is replaced on its next packet; a reverse row whose
  forward row is gone keeps translating replies, and the flow's next packet
  adopts it.
- **Upgrade.** A restart reuses the pinned table and keeps every session. A
  release that changes the row layout recreates it instead, so that one
  restart drops every session on the shard.

## Known constraints

Verified against the current working tree as of this writing — worth
knowing before you rely on this component in production:

- **Ordered mode is active/standby.** With the default
  `GALACTIC_CNI_EGRESS_MODE=ordered`, every tenant VRF uses the first
  resolvable SID of `GALACTIC_CNI_EGRESS_SHARD_SIDS`, and every other shard
  stands by. `galactic-cni run` re-checks the choice every 30 seconds and
  moves a VRF to an earlier shard that becomes reachable, or off one that
  stops being reachable, which strands that VRF's sessions. Hashed mode
  ([above](#active-active-egress)) spreads tenants across every shard.
- **Hashed mode cannot balance one heavy tenant address** under the default
  `source` hash: all of its connections use one shard. A metro with a few
  large tenants and N shards balances unevenly. `flow` mode fixes that at
  the cost of a single public address per tenant address.
- **Session state is not shared between shards.** A session belongs to one
  shard and dies with it. In hashed mode a failure costs only that shard's
  sessions.
- **Hashed placement balances addresses, not bytes, and is per node.** A few
  heavy tenants make shard load uneven however many addresses each carries,
  and the same tenant address on two compute nodes can land on two shards,
  since the hash includes each node's own VRF table ID.
- **A busy tenant can keep a draining shard busy indefinitely.** Its pin is
  refreshed by every packet, so it never moves while it keeps sending. Pins
  are bounded (65536 per compute node) and local to that node.
- **Fragments are not translated end to end.** The shard drops fragmented
  IPv4 replies (`nat64_v4_fragment`), and hashed mode's fragment handling only
  keeps a datagram's fragments on one shard; it adds no translation support.
- **No mechanism announces a shard's public address to the actual
  internet border.** `Status.ShardAddress` is reachable fabric-wide via
  BGP/EVPN, but nothing in this repo redistributes it out to a real
  internet-facing edge — only a hardcoded, single-address FRR
  configuration exists, in the containerlab lab only. A production
  deployment needs its own redistribution/border design for this.
- **IPv4 is out of scope.** `nat.c` rejects non-IPv6 inner packets
  outright; there is no IPv4 masquerade path.
- **Source filtering is structural only until its allow-list is
  populated.** `GALACTIC_NAT_SRV6_SOURCE_FILTER` checks that an
  encapsulated packet's source is a well-formed tenant SID; the fabric-peer
  allow-list and uplink binding it also supports are not yet populated by
  anything in this repo. The filter is `off` by default.
- **A shard node's netfilter rules never see tenant egress.** Both
  directions are claimed in XDP and leave from the driver, so nothing a
  shard translates traverses `PREROUTING`, `FORWARD`, or connection
  tracking. That is deliberate and not adjustable: the return leg is
  re-encapsulated before netfilter runs and cannot be made visible without
  giving up the SRv6 encapsulation it exists to perform, and a forward leg
  visible on its own left conntrack holding every TCP flow in `SYN_SENT`
  and the node dropping the tenant's own ACK as `INVALID`
  ([#565](https://github.com/datum-cloud/galactic/issues/565)). The costs
  are real: no host firewall or accounting applies to this traffic, the
  routing is a `bpf_fib_lookup` against the main table rather than the
  kernel's full output path — so `ip rule` policy routing is not consulted
  — and the only ICMP error generated on the shard's behalf is the one the
  datapath builds itself, for a reply too big for the fabric (see below).
  The one exception is a return packet whose next hop toward the tenant
  node has no neighbor entry: it goes to the kernel encapsulated, so the
  kernel resolves the neighbor, and that packet does cross `PREROUTING`,
  `FORWARD` and connection tracking (as an IPv6-in-IPv6 flow, not the
  tenant's) and is routed by the kernel's full path, `ip rule` included.
  A strict IPv6 reverse-path filter on the uplink (`ip6tables -m rpfilter`,
  an nftables `fib saddr . iif oif missing drop` rule, firewalld's
  `IPv6_rpfilter`) drops these, since their source is the shard's own SID;
  shard nodes must not run one. See `galactic_nat_neigh_fallbacks_total` in
  [the NAT metrics](../observability/nat.md).
  Each of the rest surfaces as a named drop counter instead; a tenant
  packet whose hop limit expires at the shard, for one, is dropped as
  `hop_limit_exceeded` with no Time Exceeded, so traceroute shows the
  shard's hop as `*`.
- **ICMP sessions share the session table with TCP and UDP.** Echo
  sessions take rows from the same 65536-entry LRU `nat_conn_table`, so a
  burst of tenant pings to many destinations can evict live TCP and UDP
  sessions. Eviction looks like `nat66_no_return_conn` or
  `nat64_no_return_conn` rising in step with ICMP traffic rather than with
  any routing change — check
  `galactic_nat_conn_table_oldest_row_age_seconds` against the 7440 s TCP
  timeout when that happens. The table is shared deliberately, not by
  omission; the datapath's `nat_conn_table` comment gives the reasoning.
- **The ICMP rate limit is per CPU, not per shard or per peer.** Every
  reply the echo responder sends, and every Packet Too Big or Fragmentation
  Needed the shard sends a sender, comes out of a token bucket of 1000
  messages a second with a burst of 100, one bucket per CPU, compile-time
  constants in `nat.c`. The limit for a whole shard is that rate times the
  number of CPUs receiving traffic, so it grows with the uplinks' RSS
  queue count rather than being one number. One peer that drains a CPU's
  bucket also suppresses replies to every other peer hashed to that CPU
  until it refills. `icmp_rate_limited` counts each refusal; a per-peer or
  global limiter is the follow-up if that counter shows either problem.
- **Translated ICMP errors have their own per-VM limit.** An error the shard
  translates and passes on, in either direction and over IPv6 or IPv4, comes out
  of a token bucket of 100 errors a second with a burst of 50, one bucket per
  VM (tenant address and node) and direction, and one copy per CPU, compile-time
  constants in `nat.c`. One VM that reaches its limit loses only its own
  errors, and ordinary Path MTU discovery stays far below it. The buckets live
  in an LRU map, so idle VMs make room for active ones.
  `icmp_xlate_rate_limited` counts each refusal.
- **A shard's identity is entirely operator-chosen.** Nothing in this repo
  allocates `spec.shardSID` or the masquerade addresses. A SID colliding
  with a `BGPRouter`'s Block and Node-ID is refused (see the "Node-ID
  collision hazard" callout above), but a collision with any other uSID
  identity, one no `BGPRouter` carries, is not detected.
- **One NIC receive queue on a `bnxt_en` uplink can stall.** The queue
  drops a steady share of its packets while the CPU sits idle, and every
  flow hashed to it fails on each retry: tenant egress times out per flow,
  and a BGP session on that queue expires its hold timer
  ([#673](https://github.com/datum-cloud/galactic/issues/673)). It has only
  been seen on `bnxt_en` uplinks with this datapath attached, never on
  fabric links, which carry no XDP program. The trigger is not known. The
  NIC drops the packets before the datapath runs, so
  `galactic_nat_drops_total` stays flat; the signal is one queue standing out
  in `galactic_nat_uplink_rx_queue_discards_total`, and
  `GalacticNatUplinkRxQueueStalled` (`config/monitoring/`) alerts on it.
  `galactic_nat_uplink_queue_driver_stat_total` shows the ring's other
  counters, transmit among them, and `galactic_nat_uplink_info` its driver,
  firmware and kernel versions, the data needed to find the cause. To
  clear it, confirm the uplink's bond partner is up and carrying traffic, then
  bounce the affected member (`ip link set <member> down; ip link set
  <member> up`). The bond partner carries traffic meanwhile, and the queue's
  discards stop at once. Nothing bounces it automatically.
- **The dispatcher outlives the shard.** In dispatch mode the root stays on
  the uplinks after the shard is removed, passing every packet once the
  slot's lease lapses.
  [Detach it](../operations/xdp-attach-mode.md#detaching-the-dispatcher) by hand.
- **In ordered mode the CNI's shard list is a second copy of every shard
  SID.** `GALACTIC_CNI_EGRESS_SHARD_SIDS` is set by hand and is not derived
  from `EgressShard` status, so the two can disagree. Hashed mode reads the
  `EgressShard`s instead, and uses the list only to move VRFs back when
  switching to ordered mode.

<a id="active-active-egress"></a>
<a id="activeactive-egress"></a>

## Active/active egress

Shard selection, class isolation, pinning, draining and publication are described in [active/active egress](active-active.md).

<a id="prerequisites"></a>

See [Prerequisites](active-active.md#prerequisites).

<a id="how-a-shard-is-chosen"></a>

See [How a shard is chosen](active-active.md#how-a-shard-is-chosen).

<a id="draining-and-removing-a-shard"></a>

See [Draining and removing a shard](active-active.md#draining-and-removing-a-shard).

<a id="when-nothing-is-reachable"></a>

See [When nothing is reachable](active-active.md#when-nothing-is-reachable).

<a id="how-the-groups-are-published"></a>

See [How the groups are published](active-active.md#how-the-groups-are-published).

<a id="changing-the-nat64-prefix-list"></a>

See [Changing the NAT64 prefix list](active-active.md#changing-the-nat64-prefix-list).

<a id="turning-it-on-and-off"></a>

See [Turning it on and off](active-active.md#turning-it-on-and-off).

<a id="observability"></a>

See [Observability](active-active.md#observability).


<a id="placement"></a>
<a id="verifying"></a>

See [deployment and verification](deployment.md).
