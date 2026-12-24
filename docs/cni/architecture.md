# CNI attach chain architecture

This page describes the component boundaries and invariants. Use [configuration](configuration.md) for settings and [the documentation index](../README.md) for deployment and development guides.

## Overview

When a pod or VM is attached to a VPC, a chain of CNI plugins creates the
required kernel state (VRF, veth pair or tap device, host-side routes) and
writes a `BGPAdvertisement` CRD. `galactic-router` (see
[ARCHITECTURE-ROUTER.md](../router/architecture.md)) watches that CRD and
injects the EVPN path into the node-local GoBGP server. `galactic-bgp` also
publishes a per-pod `discoveryv1.EndpointSlice` (when the attachment has an
IPv6 address to carry) — the mechanism the HTTP-ingress extension server
discovers VPC backends through; see
the EndpointSlice publication path in `internal/cnibgp`
and [docs/cni/conflist-reference.md](../cni/conflist-reference.md)'s
"EndpointSlice publish" section.

The CNI attach side is a **chain of small binaries**, not one monolithic
plugin: a master plugin (`galactic-veth` for containers, `galactic-tap` for
VM workloads) creates the VRF and host-side interface; an optional
`galactic-route` installs static termination routes; `galactic-bgp` publishes
the BGP/SRv6/eBPF state. IPAM is delegated to a separate `galactic-ipam`
binary via the standard CNI IPAM delegation protocol, not chained. None of
these five binaries are ever installed by hand: `galactic-cni`, a sixth
binary that is never itself a CNI plugin (no NAD ever names it in a `"type"`
field), stages the other five (plus `host-device`) onto the
host from its own `init`/`run` DaemonSet containers. All six ship in the
same `ghcr.io/datum-cloud/galactic-cni` image.

VPC and VPCAttachment CRDs are defined in `api/cloud/v1alpha1` and
reconciled through the NSO cell manager. `galactic-controller --role=cell`
projects BGP programming status; see [controller ownership](../controller/README.md#responsibilities). The CNI receives their
pre-populated identifiers and acts on them.

### SRv6 SID encoding

Galactic carries tenant traffic between nodes in IPv6 encapsulation whose outer
destination address is one SRv6 SID. This section is the reference for that
encoding. Other pages and the API field descriptions link here.

**Layout.** Every SID uses the uSID-style 48-bit block and 16-bit node layout,
defined in `internal/plumbing/ebpf/uformat`. Block and Node-ID together are the
node's /64 locator.

| Bits   | Field    | Width | Value                                                              |
| ------ | -------- | ----- | ------------------------------------------------------------------ |
| 1-48   | Block    | 48    | The /48 `BGPRouter.spec.srv6Locator`                               |
| 49-64  | Node-ID  | 16    | `BGPRouter.spec.nodeID`, 0x0001-0xDFFF                             |
| 65-68  | Function | 4     | 0xE for End.DT46; 0xF is reserved for a future End.DT2             |
| 69-80  | Argument | 12    | The VRF handle: the VPC's `BGPVRFInstance.spec.vrfID`, 0x001-0xFFF |
| 81-96  | Slot     | 16    | Zero, except on a gateway-to-backend SID                           |
| 97-128 | Padding  | 32    | Zero                                                               |

**Headend.** In RFC 8986 terms the headend behavior is H.Encaps.Red with a
one-segment list. The encapsulating node prepends one outer IPv6 header whose
destination is the SID, with Next Header 41 for an IPv6 tenant packet or 4 for
an IPv4 one. Reduced encapsulation of a single segment carries no Segment
Routing Header (SRH). A private service route puts Galactic's service tunnel
header between the two, with Next Header 253; see
[private service routes](../private-services/README.md).

**Flow label.** The outer header carries a nonzero flow label taken from the
inner flow (RFC 6438), and its traffic class is 0. Every packet between two
nodes has the same outer addresses, and the outer Next Header has no ports, so
the label is the only outer field that tells flows apart. `usid_egress` and the
service tunnel use the low 20 bits of the kernel's flow-dissector hash of the
inner packet's headers, after clearing the skb's stored hash so the label
depends on nothing else. For IPv4, and IPv6 with a zero flow label, the hash
covers addresses, protocol and ports, or addresses and protocol when there are
no ports. For IPv6 with a nonzero flow label it covers addresses, protocol and
that label, not the ports. A Linux socket derives its IPv6 label from
`sk_txhash`, which TCP re-randomizes after a retransmission timeout, so such a
flow's outer label changes when its inner one does. That is the path change
the sender asked for, and it happens only after a timeout, so it does not
reorder a flow in steady state. `galactic-gateway` (`flow_label` in
`edgedsr.c`) and the NAT shard's return leg (`flow_label` in `nat.c`) hash the
inner 5-tuple themselves, or addresses and protocol without ports, and keep one
label per flow.

Spreading node-to-node traffic over parallel links needs a hash that includes
the flow label. Configure fabric switches and routers to hash the IPv6 flow
label for ECMP and LAG member selection. Linux bonding can't do this: no
`xmit_hash_policy` reads the flow label, and `layer3+4` sees only the two node
addresses. `encap3+4` hashes the inner flow of Next Header 41 and 4, but not of
the service tunnel (253).

**Transit.** Fabric routers forward on the destination address with ordinary
IPv6 longest-prefix match toward the node's locator. No router on the path
reads, shifts or rewrites the SID.

**Endpoint.** The endpoint behavior is End.DT46. `usid_ingress`
(`internal/plumbing/ebpf/prog/usid.c`) reads Block, Node-ID, Function and
Argument at their fixed offsets from the unmodified destination, removes the
outer header, and looks the inner packet up in the Linux VRF the Argument
names. A destination outside this node's locator passes through untouched.
Once Function and Argument match, the outer Next Header must be 41 or 4, or
253 followed by a valid service tunnel header. Any other value, an SRH (43)
included, is dropped and counted as an unexpected next header.

**Galactic-specific fields.** No other SRv6 implementation interprets these two
fields:

- **Argument** is a per-node VRF handle, not a VPC identifier. Each node
  allocates its own, and the node's `vrf_table` maps it to a Linux VRF.
- **Slot** names the backend of a load-balanced VIP that `galactic-gateway`
  chose. The backend node keys its `vip_xlat_table` lookup on it, so several
  backends of one VIP can share a node. Every SID a node advertises has Slot
  zero.

**Not RFC 9800 compression.** The layout borrows the uSID block and node widths
of RFC 9800, but Galactic does none of its compressed-SID processing. A packet
carries one SID and no SID list, so there is no REPLACE-CSID. No node shifts the
destination to expose a following SID, so there is no NEXT-CSID. Multi-hop
steering and SRH processing are not supported.

Each attachment endpoint is assigned a /128 SID in this layout. There is no
companion-operator-injected `srv6_sid` NAD/config
field: `galactic-bgp` (`internal/cnibgp/bgp.go`'s `registerEBPFDatapath`,
which calls `internal/plumbing/ebpf/attachreg`'s `RegisterDatapath`)
derives the uSID `Block` from the node's `BGPRouter.spec.srv6Locator` via
`uformat.Block`, and registers `locator_table`/`function_table`/`vrf_table`
entries keyed on that `Block` plus this attachment's `Argument` (its
`BGPVRFInstance`'s VRFID) in the eBPF uSID datapath's pinned maps
(`internal/plumbing/ebpf/usidmap`) — no kernel seg6local route is installed
per attachment anymore; the TC-BPF program (`internal/plumbing/ebpf/prog/usid.c`)
is the only ingress/decap path (see Known Constraints below for the cutover
history). If the router lacks either `srv6Locator` or `nodeID`, eBPF
registration is skipped entirely for that attachment (`registerEBPFDatapath`
returns `registered=false`, not an error).

CNI ADD initially writes an attachment's rows and this node's own
`locator_table`, `function_table` and `node_src_addr_table` rows, and the
first writer of its `public_uplink_table` rows, so a map recreated empty by a
layout change or a lost pin would otherwise stay empty until every workload
re-attaches.
`galactic-cni run` rebuilds every missing row
(`internal/gc/datapath_repair.go`'s `RepairAttachmentDatapath`, through the
same `attachreg` helpers ADD uses), always off the daemon's main loop: once
right after the datapath loads, retried while a pass fails or finds
attachments whose `BGPRouter` or `BGPVRFInstance` has not appeared yet (the
latter for up to ten minutes), and again on every eBPF GC tick. It finds
attachments by their host interface name and VRF master, takes the routing
table and egress kind from the kernel, the guest prefixes from the pod-subnet
routes out that interface and from the attachment's `BGPAdvertisement`, the
gateways from its own addresses, and the Block and Argument from the
`BGPRouter` and `BGPVRFInstance`. The advertisement is needed because the
master plugin routes a family's guest prefix only when that family has a
gateway, while ADD registers it either way (#806). It only writes a
row that is missing, and never one under the ingress sidecar's Block. The
legacy sidecar return path's tables are excluded by their reserved table ID range, since the
sidecar's own `vrf_table` rows that also mark them may be among the rows lost. A VPC's shared `vrf_table` and `vpc_attribution_table` rows are
rebuilt from its lowest-ifindex attachment, while ADD leaves whichever
attachment registered last, so those two may differ from before the loss;
delivery reads the per-interface `ifindex_egress_kind_table` row, which is
exact. Once no egress shard resolves, a pass skips the remaining VRFs' shard
routes rather than wait out each one's neighbor solicitation.

The ingress sidecar (`galactic-vrf`) writes rows into the same maps from its
pod's network namespace, each in a key range no host writer reaches: `vrf_table`
under `uformat.BlockIngressSidecar`, `ifindex_vrf_table` at or above
`ifindexvrfmap.SidecarIfindexBase`, `egress_route_table` for tables at or
above `vrf.SidecarTableIDBase`, and `infra` rows in `tp_iface_table` for its
veth peers, at the same ifindexes as their `ifindex_vrf_table` rows. It leaves
them in place when it exits, so a restarted container keeps serving, and the
host's GC, repair and traffic policy startup passes never touch them. Its
periodic sweep reads its rows back, the traffic policy row included, and
rewrites them when one is missing. A new sidecar removes, at startup, every
sidecar row its own VRFs do not account for
(`internal/plumbing/ebpf/sidecarmap`, #773), which is how a deleted pod's rows
go. Galactic Worker programs the return path of a sidecar's `socket` claim
([contract](../worker/contract.md#envoy-and-the-galactic-vrf-sidecar)).
The installer maintains the host return path for live legacy sidecars during
[rollout and rollback](../worker/operations.md#roll-out-ingress-sidecars-separately).
Until the next sidecar on the node starts, a deleted pod's pod-side rows stay
in the shared maps. They are inert meanwhile. Because the startup prune can take a live sidecar's rows when two
sidecar pods overlap on a node, every sidecar reads its own `vrf_table` and
`ifindex_vrf_table` rows back on each sweep and reapplies its VRFs and routes
when any are missing, the same reapply a datapath reload triggers.
While any VRF is installed, each sweep also reads `node_src_addr_table` and
restores this node's source address when it is unset or wrong, since only a
new VRF otherwise writes it.
A restarted sidecar container finds the routes its pod already installed by
their redirect routes in the pod's own main table, which no other pod can
write, and reads each one's SID from `egress_route_table`. An entry in that
map with no redirect route in the pod may belong to an overlapping sibling
pod, so the sidecar logs it and leaves it in place.

`galactic-router`'s own reconciler independently derives the *same* SID value
from the same inputs (`srv6.ComputeSID`, `internal/plumbing/srv6/usid.go`,
called from `internal/reconcile/reconcile.go`) for the BGP control-plane
side — see [ARCHITECTURE-ROUTER.md](../router/architecture.md) for that half.
The CNI side and the router side compute the same bit layout via separate
code paths (`uformat` is the single source of truth both build on), by
design — see `internal/plumbing/ebpf/doc.go`.

All nodes in the same VPC derive the same BGP Route Target by truncating the
48-bit hex VPC identifier to its low 32 bits (`uint32(v)`), formatted as
`ASN:NN`, enabling automatic cross-node path import without explicit RT
configuration. The RT is also used as the `BGPVRFInstance`'s Route
Distinguisher and import/export Route Target.

### SRv6 ingress source filter

`usid_ingress` can check each claimed packet's outer source before any tenant
delivery. The check runs only after the destination matches `locator_table`,
so traffic not addressed to this node's locator (BGP, BFD, everything else)
never reaches it. The source must match an allowed prefix, and unless that
entry accepts any interface, the packet must arrive on an uplink whose slot bit
is set in the entry's mask.

- `off` (the default, and what a never-written config reads as) is a single
  array read with no other effect. `audit` counts and records rejections but
  still delivers. `enforce` drops them.
- Until the control plane marks the allow-list populated, every packet passes
  and is counted as a bypass, so the filter cannot drop traffic before its
  first complete sync.
- All state lives in new maps, so upgrading never trips the loader's
  incompatible-pin recreation of the existing uSID maps.
- `internal/plumbing/ebpf/srcfiltermap` is the typed read/write API over these
  maps, with an in-memory fake for tests.

| Map                       | Type              | Holds                                                                                |
|---------------------------|-------------------|--------------------------------------------------------------------------------------|
| `src_allow_table`         | LPM trie (4096)   | Allowed outer source prefixes, each with an uplink bitmask and an any-interface flag |
| `uplink_slot_table`       | Hash (64)         | Uplink ifindex to its bit (0-31) in the bitmask                                      |
| `src_filter_config_table` | Array (1)         | Mode (`off`/`audit`/`enforce`), populated flag, generation                           |
| `src_filter_stats`        | Per-CPU array (8) | Checked, allowed, denied by prefix, denied by interface, bypassed before first sync  |
| `src_filter_denied`       | LRU hash (1024)   | Denied source /64s with count, last interface, last reason and time, for triage      |

#### Control plane

`galactic-cni run` (the DaemonSet's long-running `credential-refresh`
container) owns the allow-list through `internal/srcfilter`. It is started only
when `GALACTIC_CNI_SRV6_SOURCE_FILTER` is `audit` or `enforce`; with `off`, or
an invalid configuration, the container writes mode `off` and starts nothing.

- **Inputs.** Main-table IPv6 routes that forward and were installed by the
  fabric's own routing: protocol `bgp` (FRR's underlay). The filter also considers
  protocol 250 gateway and shard routes from the router's dedicated plain-route
  table when their prefix does not overlap a specific main-table route.
  Static, boot, kernel and other routes never count. Eligible prefixes lie
  inside a configured SR domain, are at least a /64, and exclude this
  node's own locator from its `BGPRouter`.
- **Fabric next hop.** When `GALACTIC_CNI_SRV6_FABRIC_NEXTHOPS` is set, only
  hops whose gateway lies inside it and that leave through an uplink count,
  and a route with no such hop is left out. Kernel routes carry the resolved,
  directly connected gateway even for recursive or iBGP routes, so the list
  names peer link and transit addresses (and `fe80::/10` for unnumbered
  sessions), not loopbacks. The peer set lives in the underlay's own
  configuration, which galactic does not read, so this is operator-supplied.
  `enforce` requires it, and a configuration without it is invalid. `audit`
  allows it unset, which skips the check, so operators can watch denials
  before they pick the list.
- **Interface binding.** An entry's mask is the union of the slots of every
  hop's link, a bond master or a VLAN on a bond counting as the bond's slaves.
  Uplinks are what `attach.ResolveInterfaces` returns, each keeping its slot
  for as long as it exists (at most 32). Loose binding, or a hop whose link is
  unknown, accepts the entry on any interface. Static extra sources always do.
- **Apply.** Uplink slots first, then new and changed entries, then removals,
  then the config with `populated` set and the generation bumped. `populated`
  is set only after a pass with no error, and the configured mode is written
  as soon as the reconciler starts.
- **Failure.** A pass that cannot read routes, links, uplinks or the node's
  locator, or that finds no fabric route at all, changes nothing, so the last
  allow-list stays in force. The outcome is reported on the
  `srv6-source-filter` gRPC health service, which no probe checks.
- **Turning off.** Mode `off`, an invalid configuration, or a reconciler that
  cannot start writes mode `off` to the map. If that write fails, an `audit` or
  `enforce` mode a previous run wrote stays in force, so the container retries
  it with backoff (1 s, doubling to 60 s) until it lands. While it fails, the
  health service reports `NOT_SERVING` and
  `galactic_cni_src_filter_disable_failing` reads 1, which
  `GalacticSrcFilterOffFailing` alerts on.
- **Mode mismatch.** `galactic_cni_src_filter_configured_mode` reports the
  mode the setting names, before the rest is validated.
  `GalacticSrcFilterModeMismatch` fires when it differs from
  `galactic_usid_src_filter_mode` for 10 minutes, or when anything but off
  is configured, including an unparsable mode, and the mode in force cannot
  be read. This catches a filter left
  off by an invalid configuration.
- **Triggers.** Startup, every debounced re-evaluation of the attach watch loop
  (`Watcher.Reevaluated`), and a 60 s resync that keeps running if the watch
  loop dies. The resync also logs the most-denied sources at debug level.
- **Reuse.** The reconciler writes through the `srcfilter.Target` interface;
  `USIDTarget` adapts `srcfiltermap`. `SlotAssigner` lets a datapath that owns
  its own uplink slots (`KeepSlots`) reuse it unchanged.

---

## Data flow

The [ADD and DEL sequences](cni-cmd-sequence.md) describe attachment; the [GC sequences](gc-cmd-sequence.md) describe the independent router and installer cleanup loops. The installer owns BPF program loading and the chain registers per-attachment state.


## Key Design Decisions

- **USID per endpoint, computed independently on both the CNI and BGP-control-plane sides.** Each (VPC, VPCAttachment) pair is assigned a unique /128 USID from the owning `BGPRouter`'s `srv6Locator` + `nodeID` plus this attachment's VRFID — there is no config-supplied SID field. `galactic-bgp` registers the eBPF uSID datapath's map entries for it (`internal/cnibgp/bgp.go`'s `registerEBPFDatapath`); `galactic-router` independently derives the same value for the BGP Prefix-SID path attribute (see [ARCHITECTURE-ROUTER.md](../router/architecture.md)). See [SRv6 SID encoding](#srv6-sid-encoding) above. VPC identity is not encoded in the SID itself — VPC scoping comes from the BGPVRFInstance's route target instead.
- **Base62 interface names.** Kernel interface names use the format `G{9-char-vpc-base62}{3-char-att-base62}{suffix}` (suffix: `V` = VRF, `H` = host veth/tap, `G` = guest veth pre-move), fitting in the 15-character kernel limit. The hex form is used for BGP route targets; base62 for kernel interfaces.
- **VRF/route-target model via BGPVRFInstance.** `galactic-bgp` creates a `BGPVRFInstance` (RouteDistinguisher + import/export Route Targets, all set to the derived RT) before the `BGPAdvertisement`; `galactic-router`'s GoBGP runtime applies VRFs before originating EVPN paths.
- **An attachment without IPAM still gets a `BGPAdvertisement`.** When the attachment's config has no `ipam` block, such as a tap whose guest manages its own addressing, `galactic-bgp` writes the advertisement with empty `spec.prefixes` and the `galactic.datum.net/no-addressing: "true"` annotation, and clears the annotation once an ADD carries an allocation. The router originates nothing for it, but the object still records the attachment's containers and node: the cell controller projects the `VPCAttachment`'s node and `Programmed` condition from it, CNI CHECK requires it, and `galactic-router`'s GC reclaims a dead container's host link through its netns annotations. The `BGPAdvertisement` CRD therefore admits an empty advertisement only when it is EVPN and sets `vrfID`, which every advertisement `galactic-bgp` writes does.
- **Every VRF table ends in an unreachable default, per family.** `vrf.Add` installs `unreachable default` for IPv4 and IPv6 at metric `4278198272` (`vrf.UnreachableDefaultMetric`, the value the kernel's VRF documentation recommends), on every call, not only when it creates the VRF. Without it, a lookup that misses in the VRF's table falls through the rules after the l3mdev rule to the main table, and the host routes a tenant packet the eBPF datapath didn't claim out its own default interface with the tenant's source address. The high metric means any real default in the table, such as the ingress sidecar's, still wins. Route sweepers must leave it alone: `hostgw` only removes unicast routes on the attachment's own device, and the installer's sidecar-return prune only touches routes it marked `proto 251`, plus, in its own `0xF000` range, the unmarked `/128` device routes older releases installed in tables with no VRF bound (see [Reserved routing table IDs](../operations/routing-table-ids.md)). Each has a test pinning that.
- **TCP MSS is clamped in the datapath, not by the tenant or the fabric MTU.** A tenant packet crosses the fabric inside a 40-byte outer IPv6 header with no SRH, so a tenant interface at the uplink's own MTU advertises an MSS the path cannot carry, and nothing on the path fragments or reports an oversized segment. `clamp_tcp_mss` in `usid.c` lowers the MSS of every SYN and SYN-ACK at three points: `usid_egress` just before it encapsulates, `usid_egress`'s DSR reply redirect (the client's segments reach the backend encapsulated by the gateway), and `usid_ingress` just after it decapsulates (the only place a SYN-ACK returning through an egress shard can be clamped, since the shard does not). The limits are per tenant family, 1400 for IPv6 and 1420 for IPv4 at a 1500-byte fabric, and the IPv6 value also covers NAT64. `galactic-cni run` sizes them from the smallest uplink MTU (`internal/plumbing/ebpf/mssclamp`) into `mss_clamp_table`, overridable with `GALACTIC_CNI_TCP_MSS_CLAMP` (see [docs/cni/environment-variables.md](../cni/environment-variables.md#galactic_cni_tcp_mss_clamp)). The map and its counters (`mss_clamp_stats`, sized with spare slots) are new maps rather than new fields or `drop_reasons` slots, because changing an existing pinned map's layout makes `attach.Load` recreate that map empty, and the rows only CNI ADD writes do not come back until each attachment is re-added. `clamp_tcp_mss` is a global BPF function, verified once on its own, and walks at most 16 options: past about 20 steps the verifier's cost jumps from thousands of instructions to over its 1M limit. `usid_verifier_cost_test.go` fails if either program's verifier cost passes 16,000 instructions.

- **Tenant egress supports ordered and hashed shard selection.** Ordered mode uses the first resolvable configured shard. Hashed mode publishes immutable Maglev snapshots per translation class and pins tenant addresses to compatible shards. The installer owns membership; CNI ADD and repair register class-specific group routes. Empty classes stay fail-closed and class IDs are not reused until old routes are retired. See [active/active egress](../nat/active-active.md) for the publication protocol, class compatibility, concurrency fences and rollback, and [staging acceptance](../nat/active-active-rollout.md) before enabling it.

- **Only egress shard selection treats a default-route match as unreachable.** Every `egress_route_table` writer resolves a SID's next hop from the kernel at write time, and every one refuses a route that leaves through a link the datapath isn't attached to, such as a management NIC. The writers differ on a default route over an SRv6 uplink. Shard selection refuses it: ordered installs (`srv6.EgressPrefixRouteAddTo`), hashed group membership (`resolveShards`) and the Refresh sweep's shard reselection. A shard is reached over the local fabric, which advertises its SID as a specific route, so a default-only match means the route was withdrawn and the shard is down. A remote node's SID accepts it (`egressroutemap.AllowDefaultRoute`): `galactic-router`'s EVPN VRF installs (`srv6.RouteEgressAddECMP`, `srv6.RouteEgressAdd`), the Worker fabric datapath, and Refresh's re-resolution of entries not bound to a shard. That node's EVPN session withdraws its routes when it goes down, and a site that peers eBGP with its own upstreams instead of joining the underlay mesh reaches other sites only through an Internet aggregate, which a receiving node matches with its default route. The choice is made per call, because `galactic-cni` and `galactic-router` resolve both kinds of SID in one process. The ingress sidecar still accepts default routes for its whole process (`egressroutemap.AcceptDefaultRoute`), because its pod namespace never holds fabric routes (#1853).

- **A packet too big for the fabric gets an ICMP error from the datapath, not a silent drop at the uplink.** `usid_egress` calls `send_too_big` after the MSS clamp and before it encapsulates. A packet longer than `encap_mtu_table`'s limit (the uplink MTU less 40, so 1460 at a 1500-byte fabric) is rewritten in place into an ICMPv6 Packet Too Big, or an ICMPv4 Fragmentation Needed for an IPv4 tenant with DF set, and redirected back out the interface it arrived on. The error carries the limit, comes from the attachment's own IPAM gateway (`tenant_gw_table`, keyed by host-side ifindex and written by `galactic-bgp` at ADD, removed by `galactic-veth`/`galactic-tap` at DEL), and quotes the packet's first 68 bytes with NPTv6 undone, so the tenant's path MTU discovery matches it to the socket that sent it. A GSO packet is judged by its segment length. No error is sent for an IPv4 packet without DF, for an ICMP error, past a per-CPU token bucket of 1,000 a second with a burst of 100 (`pmtu_icmp_bucket`), or for an attachment with no gateway in that family; those are dropped and counted as `fib_frag_needed`. Each outcome is counted in `pmtu_stats`, exported as `galactic_usid_pmtu_packets_total{result}`, and the limit as `galactic_usid_pmtu_limit_bytes`. The same `mssclamp.Reconciler` writes `encap_mtu_table` and `mss_clamp_table` from one `GALACTIC_CNI_TCP_MSS_CLAMP` setting, so the two cannot disagree. A pod's or guest's TCP and UDP packets usually arrive `CHECKSUM_PARTIAL`, which no BPF helper can clear, and a device without checksum offload (a tap whose guest did not negotiate it) would finish that checksum into the middle of the error. So the error is laid out with room pushed at the front until the kernel's checksum spot (the original transport header plus 16 for TCP, 6 otherwise) lands on a trailing slot word, with a pad word chosen so the sum the kernel writes there equals what is already there. `usid_pmtu_tap_test.go` checks this against the kernel through a `virtio_net_hdr` tap, with offload on and off.
- **Per-VRF traffic is counted in each direction in its own per-CPU map, not in `vrf_value`.** `vrf_traffic_counters` is a `BPF_MAP_TYPE_PERCPU_HASH` keyed like `vrf_table` (Block<<12|Argument, so one VPC per node) holding packets, tenant bytes and claimed drops for `ingress` and `egress`. Per CPU, because the hot path then increments its own copy with no atomic and no shared cache line; a new map, because changing `vrf_value`'s layout would make `attach.Load` recreate `vrf_table` empty. The datapath only looks rows up: `VRFTable.Register` creates a VRF's row with `BPF_NOEXIST`, so registering again never resets it, `Unregister` removes it, and `Reconcile` ends with `SyncTraffic`, which creates rows for VRFs that predate the map and removes orphans, re-checking `vrf_table` before each delete and again after it, so a VRF registered while it runs keeps its row. `galactic-cni run` also calls `SyncTraffic` once the datapath loads, so an upgraded node counts from its first packet rather than its first 5-minute GC sweep. Every writer of `vrf_table` rows (CNI ADD, the datapath repair, the GC sweep, the ingress sidecar) goes through `VRFTable`, so none needs code of its own. Inbound counts at `usid_ingress`'s two redirects (warm FIB and `bpf_redirect_neigh`). Outbound counts at `usid_egress`'s encapsulating redirect, which covers egress shards, and its VIP reply redirect, and at the service path's redirects, remote ones inside `service_remote_encap` because its caller cannot tell a forwarded packet from a Packet Too Big. Same-node traffic between two attachments never reaches `usid_ingress`: the sender's `usid_egress` matches the receiver's local pass-through entry and hands the packet to the kernel, so that hit counts once in each direction on the shared VPC row, except a destination equal to the sender's own `tenant_gw_table` gateway. Bytes are the tenant packet's own length in both directions, unlike `vrf_value.bytes`, which counts the whole frame at step 6 and stays for `galactic_usid_vrf_bytes_total` and make-before-break checks. Exported as `galactic_usid_vrf_{forwarded_packets,forwarded_bytes,dropped_packets}_total{direction}`; see [docs/metrics.md](../observability/vpc-dataplane.md#traffic). The gateway check reads the destination from `service_fib_scratch` itself rather than taking a pointer to it: passed a map-value pointer as a subprogram argument, `usid_egress`'s verifier cost went past the kernel's 1M-instruction limit.
- **An uplink that drops out of auto-detection keeps `usid_ingress` for 60 seconds.** `attach.Watch` re-resolves the uplink set on every netlink link or route event, and an uplink found only through BGP-learned routes leaves that set whenever FRR withdraws them, which it does for every restart (#778). Detaching on the first miss dropped SRv6 traffic still arriving on that uplink until FRR re-learned the routes. An attached interface whose link still exists now keeps its hook, and its place in the published uplink list, until it has been missing for `detachHoldDown`. Watch re-evaluates on its own when the hold-down ends, so an uplink that really stops carrying fabric routes is still detached. A deleted link is dropped at once. A held uplink also stays a valid egress link: `attach.UplinkIndexes` accepts the attached set as well as the resolved one, so an egress shard routed over it is not marked dead while its routes are reinstalled (#1570). When the last uplink loses its routes, so that auto-detection finds none at all, the attached set goes through the same hold-down and is detached when it ends.
- **`usid_ingress` runs first in the tcx chain of each interface it attaches to.** The kernel runs a hook's tcx programs before its clsact filters, and a cluster CNI such as Cilium attaches its host program (`cil_from_netdev`) through tcx and returns `TC_ACT_OK` for traffic that is not its own, which ends the chain. Where the kernel has tcx, `attach.Attach` and `attach.Watch` therefore attach `usid_ingress` as a tcx link at the head of the chain, pinned under `/sys/fs/bpf/galactic/links/usid_ingress`, and `attach.Detach` removes it; a kernel without tcx keeps the classic clsact filter. Traffic it does not claim returns `TC_ACT_UNSPEC`, which tcx takes as "next", so later programs still see it. This matters on a tagged public side: `edge_lb`'s same-node hand-up is classified only on the public VLAN netdevice, where a CNI program ahead of `usid_ingress` left it to be discarded at the node's own locator (#1556). `attach.IngressAttachedTo`, which `galactic-gateway` asks before it reports `status.localDelivery`, fails while another program runs ahead of `usid_ingress`. `TestVLANTransport_SameNodeExchange` (`internal/plumbing/ebpf/edgeattach`) runs real UDP and TCP exchanges through such a node with a tcx stand-in for the CNI.
- **`usid_ingress` claims only its side's transport VLAN.** For a VLAN on a bond, `usid_ingress` also runs on the bond's members, and there the kernel has already moved any single 802.1Q tag into `skb->vlan_tci`, so the hook sees every VLAN of the bond. After the locator match, it looks up the receiving ifindex in `transport_vlan_table`, a 4096-bit set of accepted VLAN IDs with bit 0 for untagged, and leaves any other tag, an 802.1ad tag or a priority tag to the kernel, counting it in the row's `unclaimed_packets`. A missing row accepts untagged frames only. `attach.SyncTransport` derives the rows from the selected interfaces' netlink state, with no setting of its own: a selected VLAN netdevice accepts untagged frames, because the kernel removed its tag; its parent and the parent's bond members accept its ID; any other selected interface and its members accept untagged frames. Two VLANs on one parent give the union. `attach.Start` writes the rows before it attaches and fails readiness if it cannot, and `attach.Watch` rewrites them before every re-attach, keeping each row's counter and leaving a held interface's row alone. A selected VLAN that fails validation (802.1ad, an ID outside 1 to 4094, or stacked on another VLAN) loses its rows, so its parent and members fall back to untagged only. The map is new and holds nothing worth keeping, so a layout change only recreates it. The tag is still popped after decapsulation, so no transit tag reaches a tenant. See the [transport contract](../designs/vlan-transport/contract.md).
- **CRD-driven config, no sidecar gRPC.** `galactic-bgp` writes `BGPVRFInstance`/`BGPAdvertisement` CRDs directly via a bare controller-runtime client; `galactic-router`'s reconciler picks them up. No in-node gRPC calls between any of the CNI-chain binaries and `galactic-router`.
- **DEL is intentionally minimal everywhere in the CNI chain; GC reclaims shared state asynchronously.** Every binary's own `cmdDel` only cleans up what it itself created *and* is safe to release immediately per-container: IPAM deallocation via `galactic-ipam`'s own on-disk marker file; guest-netns flush/host-device DEL in `galactic-veth`; and, in both `galactic-veth`/`galactic-tap`, deleting this attachment's own host/guest veth pair or tap device outright, since that interface is private to one attachment and no sibling pod/VM can ever depend on it. `galactic-bgp` removes its container's entries from this node's `BGPAdvertisement` and deletes it once no container it records is alive, so a replacement whose ADD ran first keeps it. None of them delete the VRF, routes, the eBPF `vrf_table` entry, or the `BGPVRFInstance` — those are keyed by `(vpc, node)` and shared by every attachment on the VPC and node. `galactic-router`'s GC controller (see [ARCHITECTURE-ROUTER.md](../router/architecture.md)) reclaims orphaned CRDs and stale kernel VRFs once no live container still references them; the installer separately sweeps stale eBPF VRF entries — see [docs/cni/gc-cmd-sequence.md](../cni/gc-cmd-sequence.md) for why the host veth/tap interface is reclaimed only with a dead attachment's `BGPAdvertisement`, when its DEL never removed it.
- **A DSR backend's node translates the VIP, and its replies leave out the fabric uplink unencapsulated.** `galactic-gateway` carries a client's packet unmodified inside the outer IPv6 header, with Next Header 41 for an IPv6 client and 4 for an IPv4 one, to the backend node's End.DT46 uSID with the backend's slot in bits 81–96. Workloads are IPv6 only, so every backend is IPv6. For an IPv6 client, `usid_ingress` decapsulates the packet and, before the VRF FIB lookup, looks up `vip_xlat_table`'s ingress row by (Block, Argument, slot, protocol, destination address, destination port) and rewrites the destination to the backend's address and port, leaving the client's source alone. On the way back, `usid_egress` (TC ingress of the backend's host-side veth or tap, the same code for both kinds) looks up the egress row by the reply's source address and port, rewrites the source to the VIP, clamps a SYN-ACK's MSS to the IPv6 limit, and redirects the frame unencapsulated to one of the node's fabric uplink neighbors from `public_uplink_table`, skipping NPTv6 and `egress_route_table` entirely: that table's `::/0` and IPv4 entries would encapsulate the reply toward a NAT shard, which would translate an already correctly addressed reply. The reply is then ordinary routed traffic with the VIP as its source; where the compute node's uplink neighbor is an edge node, as in the containerlab topology, that node's `edge_return` forwards it because its source is in `vip_addr_table` (see [ARCHITECTURE-GATEWAY.md](../gateway/packet-paths.md#return-path-edgedsrc-program-edge_return)). Where an uplink's neighbor is the hosting provider's ToR/VRRP gateway, the replies hashed to its row go straight to the provider and no edge forwards them; `edge_return` applies only to the flows of a row whose neighbor is an edge. An egress shard never claims it: `nat_ingress` takes only its own SID and masquerade addresses as destinations. Until `public_uplink_table` is written the reply falls through to the ordinary egress path. A packet to a multicast or link-local destination never takes this path: `usid_egress` hands it to the kernel before the VIP lookup and NPTv6, as well as `egress_route_table`, since a VIP's client is never link-local. A host-side TCP probe of the backend's bound port, sourced from the host interface's link-local address, gets its reply that way (see [the backend health design](../gateway/backend-health.md#reply-path)). The rows are used for IPv4 frames too (`srv6.ResolvePublicUplinks`). When `GALACTIC_CNI_EBPF_PUBLIC_INTERFACE` names the node's public side, the only row is that interface's router, on its VLAN netdevice when the side is tagged, so the kernel adds the side's own tag on transmit; there is no fall back to the fabric. Otherwise the table holds one row per eBPF interface, in `attach.ResolveInterfaces` order and up to 8: the interface's router, its IPv6 default gateway or only resolved neighbor. A row is live while its interface has carrier and a resolved router, and down otherwise. While any interface resolves through an IPv6 default route, an interface whose router is only its sole neighbor gets a down row: on a private segment found through BGP-learned routes that neighbor is another node, not a router. `usid_egress` picks a row per flow: the kernel's flow hash selects one of `public_uplink_slot_table`'s 64 slots, which `galactic-cni` assigns to the live rows by rendezvous hashing, so every packet of a flow takes one uplink, replies spread across all live uplinks whichever gateway node took the request, and a row going down moves only its own flows. A private-service tunnel packet, which is SRv6 and must stay on the fabric, leaves toward `fabric_uplink_table` instead (`srv6.ResolveFabricUplink`: with a public side named, the first eBPF interface outside it that has carrier and a resolved router; otherwise the first live public row), and falls back to `public_uplink_table` while that row is empty. When a public side is named and no fabric uplink has carrier and a neighbor, the row says so and the tunnel packet is dropped rather than sent out the public side. `galactic-cni run` re-resolves the rows on every link change and IPv6 neighbor change (`installer.watchPublicUplink`, debounced 250 ms) and on every datapath repair pass (`attachreg.FillNode`), and rewrites each row that differs, and the fabric row when it differs. A pass that resolves no uplink keeps the rows it has, except that a node with a public side marks its fabric row unusable when no fabric uplink has carrier and a neighbor. `task verify:gateway-node-loss` in `deploy/containerlab/` takes one of `dfw-worker`'s two edge nodes off the fabric and checks the VIP still serves through the other.

- **An IPv4 VIP reaches its IPv6 backend through stateless translation (RFC 7915).** `vip_siit_ingress` runs on a decapsulated IPv4 TCP or UDP packet whose outer destination carries a backend slot (only `galactic-gateway`'s do; every other IPv4 packet skips it and is delivered as before). It looks up the ingress row keyed on the IPv4-mapped destination (`::ffff:a.b.c.d`) and, on a hit, rewrites the packet into IPv6 with `bpf_skb_change_proto`: the source is the RFC 6052 well-known prefix plus the client's address, so 192.0.2.10 arrives as `64:ff9b::c000:20a`; the destination and destination port are the row's backend; the traffic class is the TOS, the hop limit the TTL less one (the translator forwards as a router, RFC 7915 §4.1), the flow label 0, and the payload length the IPv4 total length less the header. IPv4 options are dropped. The packet then takes the IPv6 path to the backend, skipping the IPv6 VIP lookup and NPTv6. On the way back, `vip_siit_egress` runs first on every IPv6 TCP or UDP packet with no extension header whose destination is in `64:ff9b::/96`, a check `usid_egress` makes through the packet pointer so other IPv6 traffic pays no helper call, and looks up an *egress-translated* row (direction 2) by the reply's source address and port. A hit becomes an IPv4 packet from the VIP and VIP port to the embedded client address, with TTL the hop limit less one, TOS from the traffic class, no options, ID 0 and Don't Fragment set, and a computed header checksum. It then leaves through the IPv4 VIP-reply path: its SYN-ACK is clamped to the IPv4 MSS limit less 20 bytes, since the client's segments cross the fabric as IPv4 inside the gateway's 40-byte header but reach the backend's link 20 bytes larger as IPv6, where the ingress FIB lookup drops one that no longer fits and answers it with a Fragmentation Needed; it is then redirected to the uplink neighbor. A reply to `64:ff9b::/96` that matches no row is ordinary NAT64 egress and goes on unchanged. Because the egress-translated row has its own direction and is looked up only for `64:ff9b::/96` destinations, one backend socket can serve an IPv4 VIP and an IPv6 VIP. Both directions fix the L4 checksum incrementally for the pseudo-header (`bpf_csum_diff` over the old and new addresses, passed to `bpf_l4_csum_replace` with `BPF_F_PSEUDO_HDR`, which keeps a `CHECKSUM_PARTIAL` packet right) and for the port. The new header is stored with `BPF_F_RECOMPUTE_CSUM`, which keeps a `CHECKSUM_COMPLETE` sum right. A translated UDP checksum that comes to zero is sent as `0xFFFF`. Three cases are dropped and counted. An IPv4 UDP datagram with no checksum is `vip_udp_no_checksum`: computing one means summing the whole payload, which the verifier budget and the loader's missing `CAP_PERFMON` rule out, and RFC 7915 lets a stateless translator refuse it. An IPv4 fragment to a backend slot is `vip_ipv4_fragment`: the gateway never sends one, and a later fragment has no ports to find its row by. A packet whose TTL or hop limit is 1 or less is `vip_ttl_exceeded`. An ingress row whose value is an IPv4-mapped address, an IPv4 backend written by a router that predates translation, is `vip_ipv4_backend`: delivering the packet untranslated would lose it at an IPv6-only workload with nothing counted, so such a skew fails closed. A translation that fails partway is `vip_xlat_failed`. These are slots 42–46, so `drop_reasons` grew, and `attach.Load` recreates that map alone on upgrade and on a downgrade past it, restarting its counters. The IPv6 paths skip an IPv4-mapped address, so an IPv6 packet can never take an IPv4 VIP's row. An IPv4 VIP's rows exist only while a gateway reports the rule's IPv4 VIP loaded, since `galactic-router` writes its bindings only then. Both translations are global BPF functions, verified once each. See [ARCHITECTURE-ROUTER.md](../router/architecture.md) for the map's layout and lifecycle, and `usid_vipxlat4_test.go` for the kernel tests.
- **`galactic-cni`'s install DaemonSet is a Go installer, not a shell script.** See Known Constraints below.

---

- **Interface traffic policy is decided at each egress exit, and is off unless a node turns it on.** `usid_egress` and `usid_service_egress` call `tp_capture` at their top, before any NPTv6 or VIP rewrite, which parses the packet with `bpf_skb_load_bytes` into the per-CPU `tp_scratch`; every exit that hands the packet on then calls `tp_decide` with the forwarding path that exit implies (a shard group sentinel or a route whose SID's locator is in `tp_nat_locator_table` is PublicNAT, the VIP reply redirect PublicService, everything else Private). `tp_decide` walks the interface's snapshot in `tp_binding_table` (a `HASH_OF_MAPS` keyed by ifindex and direction) with `bpf_for_each_map_elem` and counts exactly one outcome. Both return at once while `tp_state.mode` is off, the default, so the datapath forwards as before. Entries carry precomputed masks: a prefix compare that branched on the length cost the verifier about 13,000 instructions. The maps are written through `internal/plumbing/ebpf/tpmap`, whose kernel tests hold the datapath to the Go evaluator in `internal/trafficpolicy`. Toward the workload, `usid_ingress` decides after decapsulation and before any of its three delivery helpers, with the path read from the outer header (a private service tunnel is Private, a gateway slot PublicService, an outer source in `tp_nat_locator_table` PublicNAT), and marks what it sends through the host interface so `tp_deliver`, a new program on every managed interface's tc egress, does not decide it twice; `tp_deliver` decides everything else the host transmits to the interface as Private. While the mode is on, the master plugins leave a new host side down and `galactic-bgp` brings it up only after writing the interface's `tp_iface_table` row with a fresh policy token and reading both hooks' programs back; CNI DEL removes the row, its addresses, fallback counters and bindings; the ingress sidecar's peers, and the gateway pod interfaces its return path delivers to, are `infra` rows that are never evaluated. See [the design](../designs/interface-traffic-policy.md).

### Tenant source-block check

`usid_egress` can check the IPv6 source of each packet a workload sends against
the block its attachment owns. The outer-source filter above protects the fabric
side. This check protects the tenant side, so a workload cannot send from
another workload's block. It runs on traffic entering at the attachment's
host-side interface, after the `ifindex_vrf_table` lookup and the edge gate and
before any rewrite, so it sees the workload's own source. Traffic that takes
`usid_service_egress` is not covered.

- `off` (the default, and what a never-written config reads as) checks nothing.
  `audit` counts and records a source outside the block but delivers it.
  `enforce` drops it.
- A row's enforce flag checks that attachment in enforce mode whatever the
  global mode is, off included. The effective mode is the larger of the two. A
  workload that holds an exit rule is always checked this way.
- The lookup is `tenant_block_table`, keyed by the attachment's host-side
  ifindex. An attachment with no row, or a row whose prefix length is zero or
  above 128, is delivered and counted as a bypass, so the order in which rows
  are written cannot drop traffic. The flag on a row that is not a block has no
  effect.
- A link-local (`fe80::/10`) or unspecified source is exempt, and counted as
  such, only for neighbor discovery (ICMPv6 types 133 to 136 with hop limit
  255), which includes duplicate address detection, or toward a multicast or
  link-local destination. To any other destination, a global or NAT64 one
  included, it is checked like every other source.
- Only IPv6 packets are examined.
- `galactic-cni run` populates the lookup and sets the mode and flag. The block
  is the single IPv6 prefix on the attachment's `BGPAdvertisement`; the mode is
  `GALACTIC_CNI_TENANT_SOURCE_CHECK` (see
  [the setting](environment-variables.md#tenant-source-block-check)). An
  attachment that holds a dedicated-egress rule gets the enforce flag. A watch
  on advertisements and on attachment interfaces runs a pass on each change.
  A pass writes new and changed rows before it removes stale ones, and sets
  the mode last. `galactic-bgp` writes a new attachment's row itself, with the
  enforce flag, before it attaches the egress program, when a sibling of its
  VPC on the node is already enforced. A rule holder that turns not eligible for a moment keeps its
  row until its interface goes.
- An attachment with no single IPv6 block has no row, so the check does not
  cover it: a guest that manages its own addresses, an IPv4-only attachment, or
  an advertisement with more than one IPv6 block. `galactic-cni` marks its
  advertisement `galactic.datum.net/source-check-eligible: "false"` with a
  reason, and a dedicated-egress rule must be refused for it.
- All state lives in new maps, so upgrading never recreates an existing pin.
- `tenant_src_denied` keeps the last reason of each source. The only denial
  reason is a source outside the block, so it is always `deny_block`.

| Map                       | Type              | Holds                                                                                 |
|---------------------------|-------------------|---------------------------------------------------------------------------------------|
| `tenant_block_table`      | Hash (16384)      | Host-side ifindex to the block the attachment owns (address, prefix length, flags)    |
| `tenant_src_config_table` | Array (1)         | Mode (`off`/`audit`/`enforce`), generation                                            |
| `tenant_src_stats`        | Per-CPU array (8) | Checked, allowed, denied (outside the block), dropped, bypassed, exempt               |
| `tenant_src_denied`       | LRU hash (1024)   | Denied sources by interface and address, with count, last reason and time, for triage |

### Host link repair

A host link, the tap or the host end of a veth, must stay enslaved to its VPC's VRF. One with no master routes its guest's traffic in the main table, outside the VPC. Three rules keep it there, and a fourth removes a tap no attachment owns any more:

- **The VRF is created and the host link enslaved under one lock.** The tap and veth ADDs call `vrf.EnsureAndEnslave`, which holds the node's VRF lock (`/var/lib/cni/galactic-vrf`) from creating or reusing the VRF until the link is enslaved. `galactic-edge` creates a VPC's VRF through `nodevpc.Ensure` (`vrf.Add`) when an edge attachment is the VPC's only user on the node, and enslaves its host link under the same lock. `galactic-router`'s GC deletes a VRF only through `vrf.DeleteIfUnused`, which checks under the same lock that nothing is enslaved to it, and keeps the VPC's `BGPVRFInstance`, and its SID Argument, while anything is. See [gc-cmd-sequence.md](gc-cmd-sequence.md).
- **SID Arguments are allocated under a node lock.** `galactic-bgp` allocates, writes and checks a VPC's Argument under `argument.lock` in the same directory, so two first ADDs on one node never take the same value. See [cni-cmd-sequence.md](cni-cmd-sequence.md#notes-on-add).
- **`galactic-cni` re-enslaves a link that lost its master anyway.** Every 30 seconds, and once at start, `credential-refresh` runs `hostgw.ReenslaveMasterlessHostLinks` under the VRF lock. For each Galactic host link with no master whose VPC's VRF exists, it records the link's addresses, the static routes through it in that VRF's table and its permanent neighbors, enslaves it, and restores them, since enslaving cycles an up link and drops them. The kernel recreates the connected and local routes of each address in the VRF's table. An up link stays up and a down one, such as a link quarantined for traffic policy, stays down. A link whose VPC has no VRF is logged and counted but left alone, because creating the VRF is ADD's job. `galactic_cni_host_links_masterless` and `galactic_cni_host_link_reenslaved_total` report the pass, `GalacticHostLinkMasterless` fires on a link left masterless for 10 minutes, and the datapath repair logs and counts masterless links separately from the interfaces it skips (see [host link repair](../observability/vpc-dataplane.md#host-link-repair)).
- **`galactic-cni` removes a tap that outlived its attachment.** A tap whose DEL never ran and whose `BGPAdvertisement` is gone is no longer seen by `galactic-router`'s GC. On its 5-minute eBPF GC tick, `galactic-cni` removes a stamped tenant tap, including one whose host-only stamp names no owner, that no file descriptor holds, whose identity no `BGPAdvertisement` on this node carries, and that either another node's `BGPAdvertisement` carries (the workload moved there) or no `VPCAttachment` carries, once two ticks in a row find it unchanged, together with its ifindex-keyed eBPF rows. `galactic_cni_stale_taps_pending` and `galactic_cni_stale_taps_reclaimed_total` report it. See [gc-cmd-sequence.md](gc-cmd-sequence.md).

The repair restores only what the link still carries when it runs. A VRF deletion flushes the VRF's table and cycles the link, which drops its IPv6 gateway address and its pod-subnet routes. Those come back with the attachment's next ADD, which carries the IPAM result the repair does not have.

### VRF table IDs

`vrf_table` rows, `egress_route_table` rows and `galactic-router`'s route installs are all keyed by a VRF's routing table ID, and they outlive the VRF that owned it. A table ID therefore stays with its VPC on a node until nothing references it (#1270):

- **Table IDs are reserved per VPC.** `vrf.EnsureAndEnslave` and `vrf.Add` record each host VRF's table in `tables.json`, beside the VRF lock and changed only under it. A VRF recreated on the node gets its reserved table back, and a new VPC is given the lowest table that neither a VRF nor a reservation holds. A missing or unreadable file is rebuilt from the VRFs that exist, so a node needs no migration. The ingress sidecar reserves in its own range and releases its reservation when it deletes its VRF.
- **GC releases a reservation once nothing references it.** On each eBPF GC tick, after the `vrf_table` sweep, `galactic-cni` takes the VRF lock and releases the reservation of every host VRF whose interface is gone, whose VPC no live `BGPVRFInstance` names, and whose table no `vrf_table` row maps to, once it has stayed that way for two minutes. The wait outlasts `galactic-router`'s 30-second reconcile, which keeps a deleted VPC's route targets mapped to its table until it runs. It removes the table's `egress_route_table` rows first. The same pass removes the `egress_route_table` rows of any host-range table no VRF and no reservation holds.
- **Each holder follows the kernel's table.** The `vrf_table` sweep rewrites a row whose table ID is not its kernel VRF's, keeping the egress kind ADD wrote. `galactic-router` re-reads each applied VRF's table from one VRF listing per reconcile; when the table changed, it re-applies the VRF and withdraws its routes from the old table, removing only entries that still point at the SIDs it installed. A VRF that is only absent keeps its table, which its reservation holds for it.

With reservations in place, the last two do not act in normal operation. They correct a VRF deleted outside Galactic, or a node whose reservation file was lost.

## Known Constraints

- **No binary's `cmdDel` tears down shared kernel/CRD state.** By design (see Key Design Decisions above) — cleanup of the VRF, routes, the eBPF `vrf_table` entry, and BGP CRDs is deferred to `galactic-router`'s asynchronous GC controller, not performed synchronously in any chain binary's `cmdDel`. The per-attachment host veth/tap interface is the one exception: it is private, not shared, so `cmdDel` deletes it directly instead of deferring it.
- **`internal/plumbing/vrf`'s tests run only as root, and `internal/cni/route` has no unit tests.** `vrf` requires `CAP_NET_ADMIN` and a real kernel, so its tests skip in an unprivileged `task test:unit`; `route` (wrapped by `internal/cniroute`, which does have its own tests) was never backfilled with tests of its own when the CNI plugin-chain split moved its caller out of `internal/cni`. `internal/plumbing/intf` is fully unit-testable (pure functions only). Kernel-path coverage otherwise comes from the e2e suite (`task test:e2e`).
- **The e2e suite doesn't cover `galactic-route` or `galactic-bgp`.** `TestCNITapInterface` (`tests/e2e/e2e_test.go`) only drives `galactic-tap`'s own ADD — verifying BGP/SRv6/eBPF publish end-to-end would need a `BGPRouter` CRD fixture and additional RBAC the test doesn't set up. This gap predates the CNI plugin-chain split too: the monolithic `galactic-cni` this replaced was never e2e-verified past its own CNI result shape either.
- **`galactic-cni`'s install DaemonSet is a Go installer, not a shell script.** `config/galactic-cni/configmap.yaml`/`install.sh` were deleted; `config/galactic-cni/daemonset.yaml` now runs `hostNetwork: true` with an `install-cni` init container (`command: ["/galactic-cni", "init"]`, calling `installer.Bootstrap`) and a `credential-refresh` main container (`command: ["/galactic-cni", "run"]`, calling `installer.Run`), both on the same image (see the component Dockerfile and `.github/workflows/publish.yaml`). `Bootstrap` writes every binary in the CNI chain to `/opt/cni/bin`, the static conflist to `/etc/cni/net.d/10-galactic.conflist`, and `ca.crt`/kubeconfig to `/var/lib/galactic` (chosen over `/etc/galactic` specifically so it lands under `/var`, the one path immutable-root distros like Talos allow hostPath writes to without a host-level `extraMounts` entry); `Run` refreshes the kubeconfig token every 300s and rotates the CNI log once it exceeds 10MB. `/opt/cni/bin` is fixed by the CNI/kubelet plugin-discovery convention and can't be relocated by this DaemonSet alone — on Talos it needs its own `extraMounts` entry in the machine config if it isn't writable by default. The `run` container also serves gRPC health checks on port `5180` (`livenessProbe`/`readinessProbe` in the DaemonSet spec), and `config/galactic-cni/rbac.yaml` grants `get` on `nodes` for `Bootstrap`'s node-identity check, and `list` for the EndpointSlice repair's lookup of the virtual kubelet Nodes this node hosts.
- **A DSR reply on an IPv4 VIP needs IPv4 routing past the backend node.** The reply leaves the node unencapsulated, so the uplink neighbor and every hop to the client must route IPv4 and reach the client, as the containerlab lab's dual-stack underlay does; a fabric that carries only IPv6 between the compute tier and the edge cannot return it. A gateway node in front of the backend forwards it only while it loads IPv4 VIPs (`GALACTIC_GATEWAY_IPV4_VIPS`), since that is what puts the VIP in its `vip_addr_table`. Only a TCP or UDP reply with no extension header, or an ICMPv6 error about one (below), is translated. Packets with an extension header and IPv6 fragments, sent to `64:ff9b::/96`, leave through NAT64 egress from the backend's own address, so the client never receives them as VIP traffic; a backend's IPv6 stack fragments only a reply bigger than its path MTU. A VIP therefore serves only replies that fit unfragmented, which TCP's MSS clamp keeps true and a large UDP reply does not. A translated reply has Don't Fragment set, and an ICMPv4 Fragmentation Needed it draws goes to the VIP, not back to the backend, which never learns of it. The workload must accept sources in `64:ff9b::/96` and route replies to them through its default route, and interface traffic policy, which runs on the translated packet, must allow those sources: an IPv4 CIDR or `ipFamily: IPv4` rule never matches an IPv4 VIP's clients. A `galactic-router` from `main` with the native IPv4 path writes IPv4 rows with an IPv4 backend and reports them Bound; beside this datapath with IPv4 VIPs switched on, its traffic is dropped as `vip_ipv4_backend`, so backend nodes roll `galactic-cni` and `galactic-router` together before the switch goes on.
- **A decapsulated packet too big for its tenant interface is answered with an ICMP error.** When `usid_ingress`'s FIB lookup returns `BPF_FIB_LKUP_RET_FRAG_NEEDED`, the program looks the destination up again at the bare header's length to learn the interface, runs every check a delivered packet gets (edge gate, interface traffic policy), counts `DROP_REASON_FIB_FRAG_NEEDED`, and rewrites the packet in place into an ICMPv6 Packet Too Big, or an ICMPv4 Fragmentation Needed for IPv4 with DF, carrying the interface's MTU, from the packet's destination to its sender (`send_too_big_inbound`, built by the same `pmtu_build` as `send_too_big`, under the same rate limit). With NPTv6, the quote's destination is put back to the public address the sender used. The error enters the tenant interface's host side (`BPF_F_INGRESS`) as though the tenant had sent it, so `usid_egress` sends it back as it would the tenant's own traffic: an error about a VIP flow is translated to come from the VIP and leaves through the public uplink (below), and any other is routed and encapsulated toward the sender. Keeping the VIP translation in `usid_egress` keeps `listener_icmp_error` out of `usid_ingress`'s call chain, whose stack and verifier cost have no room for it, and `pmtu_build` keeps its buffers in the per-CPU `pmtu_scratch` map for the same reason. Outcomes are the `*_sent_inbound_*` results of `galactic_usid_pmtu_packets_total`. A service tunnel's packet still gets no error, and an error about a NAT shard's return traffic is translated by the shard. A NAT return packet too big for its tenant is answered by `local_pair_rx` on the same node or by this path from another node, and either way the shard receives the error as a tenant's own: it finds the flow's row from the quoted packet, rewrites the source and the quoted destination to the public address and port, and sends it to the internet host, as an ICMPv4 Fragmentation Needed with the MTU less 20 for an IPv4 host (`nat66_tenant_icmp_error`, `nat64_tenant_icmp_error`). An error about a flow the shard has no row for is dropped and counted as `icmp_untranslatable`. The sending direction, a tenant packet too big to encapsulate, gets an error too (see Key Design Decisions above, #641). `send_too_big`'s offload layout assumes Linux's `csum_start` for a TCP or UDP packet is its transport header right after the IP header; an IPv6 packet with extension headers before a partially checksummed transport header, or an SCTP packet whose CRC32c is offloaded, could have its error corrupted by a device without checksum offload. The edge gateway's own XDP program still sends no error for its FIB lookup; see [ARCHITECTURE-GATEWAY.md](../gateway/architecture.md#health-and-failures).
- **A backend's ICMPv6 error about a VIP flow comes from the VIP.** `usid_egress` passes an ICMPv6 Destination Unreachable, Packet Too Big, Time Exceeded or Parameter Problem from any tenant link to `listener_icmp_error`, which an Edge public listener's errors already took. When the quoted packet matches a VIP binding's egress row and the error comes from the address it quotes as destination, the error is translated to come from the VIP, quoting the VIP and its port (ICMPv4 for an IPv4 VIP), and leaves through the public uplink as a VIP reply does. Any other error goes on unchanged.

---

## Testing

Run `task test:unit` for pure logic and controller tests, `task test:unit-root` for privileged kernel paths, and `task test:e2e` for the Kind lifecycle tests. The full pre-PR pipeline is `task ci`. Unprivileged passes do not prove kernel paths that were skipped.
