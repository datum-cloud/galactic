# Galactic VPC Lab Deployment

Three Kind clusters (dfw, iad, sjc) connected over an SRv6 transit mesh. The transit
(underlay) network is dual-stack: every transit link and loopback carries both an IPv4 and
an IPv6 address, and each link runs one BGP session per address family. Each cluster runs
FRR as a node routing daemon (hostNetwork DaemonSet) to peer with the transit layer via
eBGP over those numbered links. galactic-router runs alongside FRR on the workers to distribute EVPN routes
over iBGP to the single route reflector, `iad-worker3`.

The SRv6 data plane itself is IPv6-only and unchanged — tenant IPv4 (`ns20`, `ns40`) rides
inside SRv6 encapsulation and never reaches the IPv4 underlay FIB. IPv4 on the transit
exists so the underlay is reachable over both families (loopback-to-loopback), not to carry
tenant traffic.

## Topology

```
   dfw-worker ═╦═╗                              ╔═ sjc-worker
     (compute) ║ ║                              ║   (compute)
                ▼ ▼                            ▼
        dfw-worker2 ═bond1═ tr1 ───────── tr2 ═bond1═ sjc-worker2
        dfw-worker3 ═bond2═  │ ╲          ╱ │              (edge)
             (edge)          │  tr3 ─ tr4   │
                             │ ╱         ╲  │ ─eth4─ remote-host
                            (mesh)      (mesh)           (nginx)
                       tr3 ═bond1═ iad-worker2 ◀═ iad-worker  (compute)
                                      (edge)   ◀─ iad-worker3 (EVPN RR)

   ═  two-member LACP bond        ─  single link
```

`dfw-worker4`, dfw's second compute node, is wired exactly like `dfw-worker`
and left out of the drawing: one bond to each of dfw's edge nodes, landing on
each edge node's `bond2`.

Only edge nodes touch the transit. Each holds the eBGP session to its site's
transit router, and every other worker in the site sits behind it, reaching
the fabric over an iBGP session to that edge node — compute nodes and the
route reflector have no transit uplink and no eBGP session anywhere.

`dfw-worker` and `dfw-worker4` are **dual-homed**, one bond to each of dfw's
two edge nodes, so losing an edge node takes neither of the site's compute
nodes off the fabric with it. sjc and iad have a single edge node each and nothing to dual-home to. The
two bonds are equal paths — see the BGP design below.

### Bonded links

Every link that carries a datapath is an 802.3ad (LACP) bond of two veths: each
edge node's transit uplink, and each compute node's uplink to its edge node.
Edge uplinks are commonly bonds, and each datapath resolves a bond to its
members before attaching — the XDP dispatcher `galactic-nat` and
`galactic-gateway` run from attaches to the members only, `galactic-cni` attaches TC to the master and its members —
so the lab presents bonds to exercise those code paths rather than leaving them
to be found out in production. The route reflector's link, the `remote-host`
link and the transit mesh stay single links: nothing attaches to them.

- **Both ends run `group_files/common/mkbond.sh`** — the Kind nodes from
  `gvpc.clab.yaml`'s `exec`, the transit routers from
  `node_files/tr*/startup.sh` — so the two ends of an aggregate share one
  definition: `mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy
  layer3+4`. `miimon` must stay non-zero: with it at 0 a member that bounces
  while an XDP program attaches never comes back.
- **Addresses live on the bond**, never a member. On the Kind nodes the names
  are uniform per role, which is what lets one cluster-wide `galactic-cni`
  DaemonSet name the same interfaces on every node in a site:
  - `bond0` is the node's first uplink: the transit uplink on an edge node,
    the uplink to the site's first edge node on a compute node.
  - `bond1` is an edge node's compute-facing link, and on `dfw-worker` and
    `dfw-worker4` the uplink to the second edge node.
  - `bond2` exists only on dfw's edge nodes: the link to `dfw-worker4`. Each
    datapath list that names it is set for those nodes alone, since a list
    naming an interface a node lacks fails to attach there.

  On the transit routers the bonds are `bond1`/`bond2`, per edge node faced.
- **A bond's members go to one peer.** LACP aggregates links between two
  systems, so each dfw compute node's dual-homing is two bonds with ECMP across them,
  not one bond split across two edge nodes, which would need MLAG or EVPN
  multihoming.
- **The original link keeps its interface number** and the second member takes
  the next free one, so `eth1` is still the transit-facing member on every edge
  node. The table below lists the members.

| Node          | Bond    | Members     | Peer                       |
| ------------- | ------- | ----------- | -------------------------- |
| dfw-worker    | bond0   | eth1 eth3   | dfw-worker2 bond1          |
| dfw-worker    | bond1   | eth2 eth4   | dfw-worker3 bond1          |
| dfw-worker2   | bond0   | eth1 eth3   | tr1 bond1 (eth1 eth6)      |
| dfw-worker2   | bond1   | eth2 eth4   | dfw-worker bond0           |
| dfw-worker2   | bond2   | eth5 eth6   | dfw-worker4 bond0          |
| dfw-worker3   | bond0   | eth1 eth3   | tr1 bond2 (eth5 eth7)      |
| dfw-worker3   | bond1   | eth2 eth4   | dfw-worker bond1           |
| dfw-worker3   | bond2   | eth5 eth6   | dfw-worker4 bond1          |
| dfw-worker4   | bond0   | eth1 eth3   | dfw-worker2 bond2          |
| dfw-worker4   | bond1   | eth2 eth4   | dfw-worker3 bond2          |
| sjc-worker    | bond0   | eth1 eth2   | sjc-worker2 bond1          |
| sjc-worker2   | bond0   | eth1 eth3   | tr2 bond1 (eth1 eth5)      |
| sjc-worker2   | bond1   | eth2 eth4   | sjc-worker bond0           |
| iad-worker    | bond0   | eth1 eth2   | iad-worker2 bond1          |
| iad-worker2   | bond0   | eth1 eth4   | tr3 bond1 (eth4 eth5)      |
| iad-worker2   | bond1   | eth2 eth5   | iad-worker bond0           |

`task verify:bonds` (part of `task verify`) checks every member on both ends is
collecting and distributing in its bond's active aggregator. `task
verify:bond-failover` takes each member down in turn and checks the BGP session
over the bond holds and the loopback behind it stays reachable; it is not part
of `task verify`, since it deliberately takes links down.

The veth members make this a test of the attach *plumbing*, not of the hardware
behaviour it guards against. A veth never drops carrier when a native XDP
program attaches, and always reports native XDP support, so the shard's
per-member attach never has to wait for a member to rejoin its aggregate. A NIC whose driver bounces the link, or lacks native XDP entirely, can
only be tested on real hardware.

Every worker's role comes from its labels alone — Kind's sequential names
(`<cluster>-worker`, `-worker2`, `-worker3`, `-worker4`) are used as-is, with no renaming
step. `remote-host` is the one node outside every cluster: a plain nginx host
hanging off `tr4`, the transit router with no site attached.

### Node roles

| Node                  | Kind            | Role                                                                             |
| --------------------- | --------------- | -------------------------------------------------------------------------------- |
| `dfw-control-plane`   | ext-container   | Kind control-plane; runs Cilium, Multus                                          |
| `dfw-worker`          | ext-container   | compute: FRR PE, galactic-router PE, galactic-cni                                |
| `dfw-worker2`         | ext-container   | edge: FRR PE, galactic-router PE, galactic-cni, egress shard, galactic-gateway   |
| `dfw-worker3`         | ext-container   | edge: dfw's second edge node, same components as `dfw-worker2`                   |
| `dfw-worker4`         | ext-container   | compute: dfw's second compute node, same components as `dfw-worker`; tainted     |
| `sjc-control-plane`   | ext-container   | Kind control-plane; runs Cilium, Multus                                          |
| `sjc-worker`          | ext-container   | compute: FRR PE, galactic-router PE, galactic-cni                                |
| `sjc-worker2`         | ext-container   | edge: FRR PE, galactic-router PE, galactic-cni, egress shard, galactic-gateway   |
| `iad-control-plane`   | ext-container   | Kind control-plane; runs Cilium, Multus                                          |
| `iad-worker`          | ext-container   | compute: FRR PE, galactic-router PE, galactic-cni                                |
| `iad-worker2`         | ext-container   | edge: FRR PE, galactic-router PE, galactic-cni, egress shard, galactic-gateway   |
| `iad-worker3`         | ext-container   | EVPN route reflector for all three clusters; FRR PE only                         |
| `tr1`–`tr4`           | linux (FRR)     | iBGP full mesh, AS 65100                                                         |
| `remote-host`         | linux (nginx)   | off-fabric host on `tr4`; runs no Galactic component, no BGP; VIP client         |

Every edge node is tainted (`galactic.datumapis.com/nat=enabled:NoSchedule`) and so is the
route reflector (`galactic.datumapis.com/galactic=control:NoSchedule`): no tenant pods land
on either, only DaemonSets with a blanket toleration. Edge nodes run `galactic-cni` and
plain-mode `galactic-router` as their own independent DaemonSets, exactly like compute
nodes, plus `galactic-nat`, the egress shard, and `galactic-gateway`, the VIP load balancer
(one DaemonSet per node, `galactic-gateway-<node>`). Both run from the node's XDP dispatcher
(`GALACTIC_NAT_XDP_ATTACH=dispatch`; the gateway's default), each in its own slot, so either
can restart without detaching the other. Each site has its own VIP `/64`
(`2001:db8:6060:1::/64` for dfw, `:2::` for sjc, `:3::` for iad) and IPv4 VIP `/26`
(`198.51.100.0/26`, `.64/26`, `.128/26`), originated only by that site's edge nodes and
served by two IPv6-only `ns60` backends on the site's compute node, which the site's
`NetworkService`s select by label through their `VPCAttachment`s. The compute node
translates the IPv4 VIP's flows to IPv6 for them.
Compute nodes run no shard: each egresses through its own site's edge shards only. The
reflector runs neither `galactic-cni` nor a shard — its
`galactic=control` label is mutually exclusive with the `galactic=router` value that pulls
those in, which is why the reflector needs a worker of its own (see
[docs/node-labels.md](../../docs/operations/node-labels.md)).

veth's native `XDP_TX`/`XDP_REDIRECT` fast path does not deliver a frame to the peer
interface's normal receive stack at all unless the peer *also* runs an XDP program, and
both legs of a shard, and both of the gateway's programs, leave from the driver via XDP. A real edge node's uplinks are
physical NICs, where this veth-specific behavior doesn't apply, so the lab works around it
rather than changing the datapath: `task deploy:lab-xdp-passthrough` loads a trivial
pass-through XDP program on every transit port facing an edge node (where a translated
packet or a backend's VIP reply leaves), and `task deploy:lab-xdp-passthrough-compute` on
the compute-node bond members a shard redirects un-translated replies onto and `edge_lb`
redirects VIP traffic onto (`node_files/common/xdp-passthrough.c`),
both already wired into `task deploy`. The compute half runs after `deploy:cni`: loaded
before Cilium, `ip` mounts a private bpffs on `/sys/fs/bpf` and Cilium then refuses to
start on that node.

The NAT/default-egress gap (no tenant VRF had any route out at
all) is now closed: `task deploy:galactic-nat` stands up the sharded NAT egress tier with one
shard per edge node — two in dfw, one each in sjc and iad (`resources/galactic-nat/`) — and
every CNI ADD now installs a default route toward its own site's shards' advertised SIDs
(`internal/plumbing/srv6.EgressDefaultRouteAdd`, `internal/cnibgp`) — see
`resources/galactic-nat/README.md` for the full mechanism. `remote-host` is what that
egress path now has to reach: nginx on `2001:db8:1:40::2` and `11.1.40.2`, outside every
cluster, advertised into the fabric by `tr4` on the host's behalf.

`dfw`, `iad`, and `sjc` are the three Kind cluster names — not separate ContainerLab
topology nodes. Each cluster's `control-plane`/`worker` nodes above are its members.

### BGP design

```
underlay (FRR fabric, IPv6 + IPv4 unicast)
  edge nodes only     ──eBGP──▶  their own site's TR (AS 65100)
    dfw-worker2 ══ tr1:bond1    dfw-worker3 ══ tr1:bond2
    sjc-worker2 ══ tr2:bond1    iad-worker2 ══ tr3:bond1

  everything else     ──iBGP──▶  its own site's edge node (AS 65000)
    dfw-worker  ──▶ dfw-worker2     sjc-worker  ──▶ sjc-worker2
    dfw-worker4 ──▶ dfw-worker2     iad-worker  ──▶ iad-worker2
    (each dfw compute node also     iad-worker3 ──▶ iad-worker2
     ──▶ dfw-worker3)

overlay (galactic-router, l2vpn/evpn)
  dfw-worker, dfw-worker2, dfw-worker3, dfw-worker4  ─┐
  sjc-worker, sjc-worker2                            ─┼─iBGP─▶  iad-worker3 (AS 65000 RR)
  iad-worker, iad-worker2                            ─┘
```

- All clusters use a single AS (65000) for both the FRR fabric and the galactic-router tenant.
- The transit mesh carries IPv6 unicast (SRv6 locator prefixes and loopbacks) via iBGP within AS 65100.
- Every transit link runs **two** BGP sessions, one per address family: the existing IPv6 session
  (unnumbered `interface` peers inside the TR mesh, numbered global addresses toward the workers)
  plus a numbered IPv4 session. One session per family rather than one multiprotocol session with
  extended next-hop (RFC 8950) keeps `show bgp ipv4 unicast summary` readable and avoids relying on
  IPv4-over-IPv6-next-hop resolution in the kernel FIB.
- The IPv4 address family carries per-node `/32` loopbacks only. There is no IPv4 counterpart to the
  SRv6 locator block, and the numbered link subnets are never redistributed — so a ping between
  underlay nodes must be sourced from a loopback (`task verify:underlay` does this).
- Each site's first **compute** node (`<site>-worker`) originates that site's covering SRv6 locator `2001:db8:ff0X::/48` and its `fc00:0:X::/48` loopback pool; its edge nodes originate their own `/128` peering loopback and their egress shard's `/64`. dfw's edge nodes, which run Galactic Edge, also originate their tenant-delivery `/64` (`0x1002`, `0x1003`), since an edge attachment receives its VPC's traffic there and the site `/48` would otherwise send it to the compute node. dfw's second compute node, `dfw-worker4`, originates its own delivery `/64` (`0x1004`) and its `fc00:0:d::/48` pool, not the site `/48`. Every other per-node `/64` in [Node-ID allocation](#node-id-allocation) is reachable only via the one site aggregate.
- **Known gap:** the addressing plan's `fabric.md` calls for per-node `/64` origination instead of one site-wide `/48`. The lab keeps the `/48` on each site's first compute node. A second compute node avoids the anycast ambiguity that would cause by originating its own `/64`, which wins over the `/48` by length: `dfw-worker4` does this.
- `allowas-in 1` is configured on all cluster FRR instances so each site accepts prefixes that carry AS 65000 in the path — necessary because the transit reflects routes from one AS 65000 site to another.
- **Only edge nodes are transit-facing.** They alone hold eBGP sessions to AS 65100; a compute node or the route reflector has no link to a transit router and no eBGP session anywhere. Each site's edge node is its border router.
- Everything behind an edge node reaches the fabric over an iBGP session to it. The edge node sets `next-hop-self force` on those sessions (a path learned from the transit carries the transit router's own address as next hop, which the node behind it has no route to; `force` is required because plain `next-hop-self` is not applied to *reflected* paths — a route reflector preserves the originator's NEXT_HOP by design, RFC 4456 §10) and `route-reflector-client` (iBGP split horizon would otherwise stop it passing one client's prefixes to another — iad has two behind it).
- **Each dfw compute node's two uplinks are equal paths**, plain ECMP with no steering policy. The uSID decap hook attaches to both uplinks, each a bond, via `GALACTIC_CNI_EBPF_INTERFACES` (`bond0,bond1` in dfw, `bond0` elsewhere), so losing either edge node costs this node none of its fabric connectivity. Its egress leaves through dfw's edge shards, which run on the edge nodes themselves, so nothing here steers it toward either uplink. This used to be a primary/backup pair, from before the links were bonded — `dfw-worker` tagged what it advertised over `eth2` with community `65000:900`, `dfw-worker3` re-advertised that to `tr1` with `MED 100`, and `dfw-worker` set `local-preference 90` on what it learned over `eth2` — purely because `galactic-nat`, then running on this node, attached to one interface and traffic reaching `eth2` would have missed translation ([#545](https://github.com/datum-cloud/galactic/issues/545)). That policy went when the shard learned to attach to both, and the shard has since moved to the edge nodes.
- Edge and compute nodes exchange EVPN paths over iBGP **through the reflector**, never as direct sessions between them: `iad-worker3` is the lab's single route reflector and every galactic-router in all three clusters is a client of it. A node cannot be both a reflector and a compute/edge node, since `galactic=control` and `galactic=router` are two values of one label key.
- galactic-router runs with outbound-only mode (`listenPort=-1`) on every client; only the reflector listens, on port `1790`. All sessions are initiated outbound toward it.

## Addressing

Every underlay address below is dual-stack. The IPv4 loopbacks were chosen to match each
node's pre-existing `bgp router-id`, so router-id and loopback are the same value everywhere.

### Transit loopbacks

| Node   | IPv6 loopback     | IPv4 loopback       |
| ------ | ----------------- | ------------------- |
| tr1    | fc00:0:1::1/128   | 10.255.255.100/32   |
| tr2    | fc00:0:5::1/128   | 10.255.255.101/32   |
| tr3    | fc00:0:6::1/128   | 10.255.255.102/32   |
| tr4    | fc00:0:7::1/128   | 10.255.255.103/32   |

### Fabric (worker) loopbacks

| Node          | Role      | IPv6 loopback     | IPv4 loopback     |
| ------------- | --------- | ----------------- | ----------------- |
| iad-worker    | compute   | fc00:0:4::1/128   | 10.255.255.1/32   |
| dfw-worker    | compute   | fc00:0:2::1/128   | 10.255.255.2/32   |
| sjc-worker    | compute   | fc00:0:3::1/128   | 10.255.255.3/32   |
| iad-worker3   | EVPN RR   | fc00:0:8::1/128   | 10.255.255.4/32   |
| iad-worker2   | edge      | fc00:0:9::1/128   | 10.255.255.5/32   |
| dfw-worker2   | edge      | fc00:0:a::1/128   | 10.255.255.6/32   |
| dfw-worker3   | edge      | fc00:0:b::1/128   | 10.255.255.7/32   |
| sjc-worker2   | edge      | fc00:0:c::1/128   | 10.255.255.8/32   |
| dfw-worker4   | compute   | fc00:0:d::1/128   | 10.255.255.9/32   |

### TR–TR point-to-point links (numbered)

The host octet/hextet is the transit router's own index on both families, so `10.0.13.3`
and `2001:db8:0:13::3` are both tr3 on the tr1–tr3 link.

| Link      | IPv6 subnet          | IPv4 subnet    |
| --------- | -------------------- | -------------- |
| tr1–tr2   | 2001:db8:0:12::/64   | 10.0.12.0/24   |
| tr1–tr3   | 2001:db8:0:13::/64   | 10.0.13.0/24   |
| tr1–tr4   | 2001:db8:0:14::/64   | 10.0.14.0/24   |
| tr2–tr3   | 2001:db8:0:23::/64   | 10.0.23.0/24   |
| tr2–tr4   | 2001:db8:0:24::/64   | 10.0.24.0/24   |
| tr3–tr4   | 2001:db8:0:34::/64   | 10.0.34.0/24   |

### Edge uplinks (numbered, eBGP to the transit)

The TR takes `::1`/`.1` and the edge node `::2`/`.2`. The third hextet group encodes the
site (`1x` dfw, `2x` sjc, `3x` iad) and the node within it; the IPv4 third octet mirrors it
exactly. `remote-host` is not a worker and runs no BGP — `tr4` originates its subnets on
its behalf.

| Link                      | IPv6 subnet          | TR address         | Edge address       | IPv4 subnet    | TR address   | Edge address   |
| ------------------------- | -------------------- | ------------------ | ------------------ | -------------- | ------------ | -------------- |
| dfw-worker2 – tr1:bond1   | 2001:db8:1:11::/64   | 2001:db8:1:11::1   | 2001:db8:1:11::2   | 10.1.11.0/24   | 10.1.11.1    | 10.1.11.2      |
| dfw-worker3 – tr1:bond2   | 2001:db8:1:12::/64   | 2001:db8:1:12::1   | 2001:db8:1:12::2   | 10.1.12.0/24   | 10.1.12.1    | 10.1.12.2      |
| sjc-worker2 – tr2:bond1   | 2001:db8:1:21::/64   | 2001:db8:1:21::1   | 2001:db8:1:21::2   | 10.1.21.0/24   | 10.1.21.1    | 10.1.21.2      |
| iad-worker2 – tr3:bond1   | 2001:db8:1:32::/64   | 2001:db8:1:32::1   | 2001:db8:1:32::2   | 10.1.32.0/24   | 10.1.32.1    | 10.1.32.2      |
| remote-host – tr4:eth4    | 2001:db8:1:40::/64   | 2001:db8:1:40::1   | 2001:db8:1:40::2   | 11.1.40.0/24   | 11.1.40.1    | 11.1.40.2      |

`remote-host` also takes `2c0f:40::2/64` on the same link. fabric-api's public probe
policy refuses `2001:db8::/32`, so a Looking Glass ping or traceroute over IPv6 needs a
global destination, and this is it. `tr4` also originates `11.1.42.0/24` and `2c0f:42::/64`
and drops them without an ICMP error: a probe there is lost and a traceroute ends in silent
hops, keeping its routers busy for about 20 s (`verify:looking-glass` cancels, expires and
fails over such probes). None of these prefixes leave the lab.

### Site-internal links (numbered, iBGP to the site's edge node)

Same convention with the edge node in the router's seat: it takes `::1`/`.1`, the worker
behind it `::2`/`.2`.

| Link                             | IPv6 subnet          | Edge address       | Node address       | IPv4 subnet    | Edge address   | Node address   |
| -------------------------------- | -------------------- | ------------------ | ------------------ | -------------- | -------------- | -------------- |
| dfw-worker – dfw-worker2:bond1   | 2001:db8:1:10::/64   | 2001:db8:1:10::1   | 2001:db8:1:10::2   | 10.1.10.0/24   | 10.1.10.1      | 10.1.10.2      |
| dfw-worker – dfw-worker3:bond1   | 2001:db8:1:13::/64   | 2001:db8:1:13::1   | 2001:db8:1:13::2   | 10.1.13.0/24   | 10.1.13.1      | 10.1.13.2      |
| dfw-worker4 – dfw-worker2:bond2  | 2001:db8:1:14::/64   | 2001:db8:1:14::1   | 2001:db8:1:14::2   | 10.1.14.0/24   | 10.1.14.1      | 10.1.14.2      |
| dfw-worker4 – dfw-worker3:bond2  | 2001:db8:1:15::/64   | 2001:db8:1:15::1   | 2001:db8:1:15::2   | 10.1.15.0/24   | 10.1.15.1      | 10.1.15.2      |
| sjc-worker – sjc-worker2:bond1   | 2001:db8:1:20::/64   | 2001:db8:1:20::1   | 2001:db8:1:20::2   | 10.1.20.0/24   | 10.1.20.1      | 10.1.20.2      |
| iad-worker – iad-worker2:bond1   | 2001:db8:1:30::/64   | 2001:db8:1:30::1   | 2001:db8:1:30::2   | 10.1.30.0/24   | 10.1.30.1      | 10.1.30.2      |
| iad-worker3 – iad-worker2:eth3   | 2001:db8:1:31::/64   | 2001:db8:1:31::1   | 2001:db8:1:31::2   | 10.1.31.0/24   | 10.1.31.1      | 10.1.31.2      |

### Cluster SRv6 addressing

Each worker has a standalone blackhole route (no interface needed) covering its
whole `/64` uSID space — its `/48` Block plus its own Node-ID (`metric 2048`, lower
priority than any pod's seg6local route at metric 1024 — IPv6 FIB lookup is
longest-prefix-match first, so a real `/128` decap route always wins regardless of
metric). The blackhole prevents the default route from matching any USID this node
could compute before or without a matching seg6local route installed, for any current
or future VPC — not just the ones with a pod running today. Each worker's blackhole
is per-node, keyed to its own Node-ID hextet (the `/64` width is
`internal/plumbing/ebpf/uformat.go`'s `LocatorBits = BlockBits + NodeIDBits`), so it
covers exactly the SIDs that node can issue, not a neighbour's. The FRR fabric
DaemonSet advertises the node's locator into the transit mesh via a static Null0
route + BGP `network` statement.

#### Node-ID allocation

The 16-bit Node-ID is split into a 4-bit service selector (bits 49–52) and a
12-bit node index (bits 53–64), so one physical node can hold several datapath
identities without them colliding. The `/64` locator is the unit of ownership —
`locator_matches` (`internal/plumbing/ebpf/natprog/nat.c`) and `locator_table`
(`uformat.LocatorKey`) both key on Block + Node-ID and nothing below it — so a
node running both tenant delivery and an egress shard needs two Node-IDs, not
one. Sharing one would let `galactic-nat`'s XDP program claim that node's own
tenant ingress before the TC decap hook ever ran, silently.

| Service       | Node-ID range       | Identity                                                                                                                |
| ------------- | ------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `0x1`         | `0x1000`–`0x1FFF`   | Tenant delivery — every node's `BGPRouter`                                                                              |
| `0x2`         | `0x2000`–`0x2FFF`   | NAT egress shard (`EgressShard.spec.shardSID`)                                                                          |
| `0x3`         | `0x3000`–`0x3FFF`   | Edge gateway (`GALACTIC_GATEWAY_SRV6_ADDRESS`); unused in this lab, whose gateways derive their node's own `0x1` uSID   |
| `0x4`–`0xD`   | —                   | Unallocated                                                                                                             |

`0x0` is left reserved (it is the one short range, since Node-ID `0x0000` is
invalid), and `0xE`–`0xF` are the LIB — Function space, not Node-ID space. See
`uformat.go`'s `NodeIDMin`/`NodeIDMax`.

The node index is per site and stable across services: `*-worker` is `001`,
`*-worker2` is `002`, `*-worker3` is `003`, `dfw-worker4` is `004`.

| Node          | BGPRouter nodeID   | Shard SID                     |
| ------------- | ------------------ | ----------------------------- |
| dfw-worker    | 4097 (`0x1001`)    | —                             |
| dfw-worker2   | 4098 (`0x1002`)    | `2001:db8:ff01:2002:e001::`   |
| dfw-worker3   | 4099 (`0x1003`)    | `2001:db8:ff01:2003:e001::`   |
| dfw-worker4   | 4100 (`0x1004`)    | —                             |
| sjc-worker    | 4097 (`0x1001`)    | —                             |
| sjc-worker2   | 4098 (`0x1002`)    | `2001:db8:ff02:2002:e001::`   |
| iad-worker    | 4097 (`0x1001`)    | —                             |
| iad-worker2   | 4098 (`0x1002`)    | `2001:db8:ff03:2002:e001::`   |
| iad-worker3   | 4099 (`0x1003`)    | — (route reflector)           |

Each edge node therefore holds two identities in its site locator: delivery
(`0x1NNN`) and egress shard (`0x2NNN`). Its `frr.conf`
originates the shard's `/64` into the underlay, along with the shard's two
masquerade addresses (`2001:db8:9966:N::/64`, `192.0.2.N/32`), since only the
compute node originates the site's `/48`.

Each site's compute node owns the `/64` under its own delivery Node-ID inside the
site locator — a node's own block, never the site's full `/48` uSID Block, which
would create an anycast ambiguity the instant a second compute node joins a site.
The test VPC `ns10` (see [docs/tenants.md](docs/tenants.md)) gets a host address
within its node's block (illustrative only — the exact hextet depends on allocation
order; see docs/tenants.md's [SRv6 USID Argument allocation](docs/tenants.md#srv6-usid-argument-allocation)):

| Cluster   | Compute node   | FRR loopback      | Node locator block        | USID ns10                         |
| --------- | -------------- | ----------------- | ------------------------- | --------------------------------- |
| dfw       | dfw-worker     | fc00:0:2::1/128   | 2001:db8:ff01:1001::/64   | 2001:db8:ff01:1001:e001::/128     |
| dfw       | dfw-worker4    | fc00:0:d::1/128   | 2001:db8:ff01:1004::/64   | — (no ns10 guest)                 |
| sjc       | sjc-worker     | fc00:0:3::1/128   | 2001:db8:ff02:1001::/64   | 2001:db8:ff02:1001:e001::/128     |
| iad       | iad-worker     | fc00:0:4::1/128   | 2001:db8:ff03:1001::/64   | 2001:db8:ff03:1001:e001::/128     |

The `galactic-router address` column is no longer set explicitly in the
per-cluster Kustomize patches — `galactic-router` auto-detects it from `lo`
at startup (see `docs/router/configuration.md`), since it always matches the
FRR loopback address on the same host.

### Management network (fc00:10::/64)

| Node                | Address        |
| ------------------- | -------------- |
| dfw-control-plane   | fc00:10::102   |
| dfw-worker          | fc00:10::103   |
| dfw-worker2         | fc00:10::104   |
| dfw-worker3         | fc00:10::105   |
| dfw-worker4         | fc00:10::106   |
| iad-control-plane   | fc00:10::112   |
| iad-worker          | fc00:10::113   |
| iad-worker2         | fc00:10::114   |
| iad-worker3         | fc00:10::115   |
| sjc-control-plane   | fc00:10::122   |
| sjc-worker          | fc00:10::123   |
| sjc-worker2         | fc00:10::124   |

## Known limitations

- **Tenant egress is now round-trip on both families.** The forward half is
  proven end to end by `task verify:nat-datapath`: a tenant's traffic reaches
  `remote-host`, outside every cluster, masqueraded to the shard's own public
  address. A reply reaches the shard — each shard node (an edge node) has its
  `fabric-router` originate its own two masquerade addresses into the underlay, since the
  EVPN path `galactic-nat` advertises never leaves `galactic-router`'s iBGP
  mesh, and `verify:nat-return-route` is the check for that
  ([#549](https://github.com/datum-cloud/galactic/issues/549), fixed). The
  shard then returns the un-translated reply to the tenant's own node: the
  datapath stamps this node's own End.DT46 SID for the tenant's VRF, the same
  SID the attachment already advertises, so the reply rides the site locator
  every `fabric-router` originates and decapsulates like any other SRv6 packet
  ([#550](https://github.com/datum-cloud/galactic/issues/550), fixed). And a
  TCP session completes end to end because both directions now leave from the
  driver, so conntrack sees the reply
  ([#565](https://github.com/datum-cloud/galactic/issues/565), fixed);
  `verify:nat-datapath` is deliberately kept out of the `verify` chain.
- **A shard follows its uplinks.** Every shard here runs from the node's XDP
  dispatcher (`GALACTIC_NAT_XDP_ATTACH=dispatch`) on every member of the
  interfaces in `GALACTIC_NAT_UPLINK_INTERFACES` (`bond0,bond1`, set
  explicitly: auto-detection would also claim Kind's `eth0`, which carries
  each node's IPv6 default route). It resolves them again on every netlink
  link or route change and every 30 seconds; an uplink it cannot cover yet
  shows as `Ready=False` with reason `UplinksMissing` until it is.
- **The tenant egress route resolves its outgoing link once, at CNI ADD.**
  `srv6.EgressPrefixRouteAdd` stores the resolved `ifindex` in
  `egress_route_table`, and nothing re-resolves it when routing changes. A pod
  attached before its site's underlay has converged keeps sending egress
  traffic out whichever interface was correct at that moment — in practice
  `eth0`, the Kind management bridge — with no drop counter and no error.
  Re-attaching the workload (scale to 0, wait, scale back) rewrites it.
- Replacing a pod on an existing VPCAttachment races with its own teardown:
  the host veth is named per VPC/attachment rather than per container, so the
  replacement's ADD removes the veth the terminating pod still holds. Scale to
  0 and wait before scaling back rather than deleting a pod in place.

## Lab layout

```
deploy/containerlab/
├── gvpc.clab.yaml
├── Taskfile.yaml
├── containers/
│   └── kindest-node-galactic/   # Custom Kind node image (git/tcpdump, kubectl DooD wrapper)
├── resources/
│   ├── galactic-cni/            # galactic-cni installer DaemonSet + ConfigMap
│   ├── fabric-router/           # FRR DaemonSet per-site overlays (dfw, iad, sjc),
│   │                            #   one fabric-router.<nodename> ConfigMap per worker;
│   │                            #   routing only, with node activation on
│   ├── node-addresses/          # each fabric router node's interface addresses,
│   │                            #   applied by the host rather than FRR
│   ├── fabric-router-controller/ # the typed fabric routing controller, rollout and
│   │                            #   topology generator on
│   ├── fabric-topology/         # each site's FabricEndpoints and FabricTopology,
│   │                            #   applied by deploy:fabric-topology
│   ├── galactic-router/         # galactic-router DaemonSet + BGP CRs, compute and edge nodes
│   ├── galactic-control/iad/    # the EVPN route reflector + one BGPPeer per client
│   ├── bmp-collector/iad/       # the lab's one BMP collector, on the reflector's host network
│   ├── galactic-nat/            # egress shards per site, one per edge node (dfw has two)
│   ├── galactic-gateway/        # one gateway overlay per edge node, plus each site's
│   │                            #   ns60 NetworkServices (backends picked by selector)
│   ├── galactic-controller/     # traffic policy's cell controller, on the host network
│   └── tenants/                 # test VPCs — one shared base/ (Namespace + netshoot
│       ├── base/                 # Deployment), each tenant patching its namespace and
│       ├── ns10/                 # default-network annotation; per-site dirs hold each
│       ├── ns20/                 # site's NAD(s): ns10 (IPv6-only, 3-site), ns20
│       ├── ns30/                 # (dual-stack, 3-site), ns30 (IPv6-only, dfw only, 2
│       ├── ns40/                 # attachments), ns40 (IPv4-only, iad only, 2
│       │                          # attachments) — ns30/ns40's two attachments are each
│       │                          # their own NAD+Deployment (distinct vpcattachment,
│       │                          # same vpc), not one NAD scaled to replicas: 2 — see
│       │                          # docs/tenants.md for why.
│       ├── ns60/                 # the gateway's VIP backends, two per site on one node,
│       │                          # each with a fixed address and a VPCAttachment,
│       │                          # answering TCP and UDP on port 80
│       └── policies/             # the traffic policy sets tenants bind; each
│                                  # tenant's own policy/ binds every attachment
├── node_files/
│   ├── dfw/          config.yaml
│   ├── iad/          config.yaml
│   ├── sjc/          config.yaml
│   ├── tr1/          frr.conf  startup.sh
│   ├── tr2/          frr.conf  startup.sh
│   ├── tr3/          frr.conf  startup.sh
│   ├── tr4/          frr.conf  startup.sh
│   └── remote-host/  startup.sh
├── group_files/
│   ├── common/  hosts  vtysh.conf  startup-lib.sh
│   └── transit/ daemons
└── scripts/
    ├── host-setup.sh
    ├── lib.sh
    ├── deploy-system.sh
    ├── deploy-cni.sh
    ├── deploy-node-addresses.sh
    ├── deploy-fabric.sh
    ├── deploy-fabric-routing.sh
    ├── deploy-fabric-topology.sh
    ├── deploy-galactic-router.sh
    ├── deploy-traffic-policy.sh
    ├── deploy-tenant-policy.sh
    ├── deploy-ns.sh
    └── publish-attachments.sh
```

## Prerequisites

- ContainerLab >= 0.54
- Docker
- `kind` CLI
- `jq`
- Host kernel with SRv6 support

Deployment timings, registry prerequisites, reset limits and acceptance commands
are documented in [Lab lifecycle](docs/lifecycle.md).

## Quick start

```bash
cd deploy/containerlab
task deploy   # build all images, apply host sysctls, deploy lab end-to-end
```

### Generic XDP mode

The lab's veths select native XDP, so by default Galactic's programs never run
in generic mode here. `XDP_MODE` forces a mode on every edge node by setting
`GALACTIC_XDP_MODE` on every `galactic-nat` and `galactic-gateway` DaemonSet
(see [XDP attach mode](../../docs/operations/xdp-attach-mode.md#forcing-a-mode)):

```bash
task deploy XDP_MODE=generic          # deploy the lab in generic mode
task lab:xdp-mode XDP_MODE=generic    # switch a running lab
task verify:xdp-mode EXPECT=generic   # every Galactic attachment shows xdpgeneric
task lab:xdp-mode                     # back to the drivers' choice, native here
task verify:xdp-mode EXPECT=native
```

`lab:xdp-mode` sets the gateways and the shard in each site together, since
the two refuse to start beside each other in different modes, and dispatch
links migrate in place, bouncing each uplink once. `deploy:galactic-nat` and
`deploy:galactic-gateway` apply `XDP_MODE` too, and remove the variable when
it is unset, so pass the same value on a redeploy to stay in generic mode.

To tear down and start fresh:

```bash
task reset    # restore a compatible deploy checkpoint without rebuilding clusters
task destroy  # remove clusters and containers, retain verified image-only caches
task clean    # destroy + delete images, caches and lab artifacts
task deploy
```

## Tasks

| Task                             | Description                                                                                                                                 |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `build`                          | Build all container images (node, galactic-router, galactic-cni, frr, host)                                                                 |
| `build:node`                     | Build the custom `kindest/node:galactic` image                                                                                              |
| `build:galactic-router`          | Build the galactic-router container from Go source                                                                                          |
| `build:galactic-cni`             | Build the galactic-cni installer image                                                                                                      |
| `build:galactic-gateway`         | Build the galactic-gateway edge load balancer image                                                                                         |
| `build:frr`                      | Build the FRR container from Alpine edge                                                                                                    |
| `build:remote-host`              | Build the off-fabric nginx host image                                                                                                       |
| `build:galactic-controller`      | Build the galactic-controller image (traffic policy's cell role)                                                                            |
| `build:fabric-router-controller` | Build the fabric-router-controller image (typed fabric routing)                                                                             |
| `build:masque-service`           | Build the MASQUE CONNECT-IP service image (`containers/masque-provider`), tagged `masque-service:latest`                                    |
| `build:masque-authority`         | Build the MASQUE grant authority image (`containers/masque-authority`)                                                                      |
| `deploy`                         | Build images, apply host sysctls, and deploy the lab                                                                                        |
| `deploy:topology`                | Deploy the ContainerLab topology (transit routers)                                                                                          |
| `reset`                          | Restore a compatible deploy checkpoint without rebuilding images or clusters; see [lifecycle](docs/lifecycle.md)                            |
| `deploy:clusters`                | Create the three Kind clusters and export their kubeconfigs                                                                                 |
| `deploy:images`                  | Publish images to the local registry, then pull them into Kind                                                                              |
| `deploy:system`                  | Install BGP and VPC CRDs; apply the galactic-system namespace and shared RBAC¹                                                              |
| `deploy:cni`                     | Install Cilium and Multus, then the galactic-cni DaemonSet                                                                                  |
| `deploy:traffic-policy`          | Install the traffic policy CRDs and galactic-controller, and wait for its webhook (after `deploy:cert-manager`)                             |
| `deploy:node-addresses`          | Address every fabric router node's interfaces outside FRR, as a host-managed deployment does                                                |
| `deploy:fabric`                  | Apply FRR DaemonSets to all clusters                                                                                                        |
| `deploy:fabric-routing`          | Install fabric-router-controller and import every node's `frr.conf` into the typed API (each stays on its ConfigMap)                        |
| `deploy:fabric-topology`         | Generate each site's fabric peers from its `FabricTopology` instead of the imported ones (`SITES`, default sjc and iad)                     |
| `deploy:bmp-collector`           | Install the BMP collector on iad-worker3, where the route reflector streams to it                                                           |
| `deploy:galactic-router`         | Apply galactic-router DaemonSets and BGP CRs                                                                                                |
| `deploy:galactic-gateway`        | Install galactic-gateway on every edge node, with each site's VIP rules (after `deploy:scenarios`)                                          |
| `lab:xdp-mode`                   | Set every edge node's Galactic XDP attach mode to `XDP_MODE` (`generic`, `native`, or empty for the drivers' choice)                        |
| `deploy:scenarios`               | Deploy all VPC test scenarios                                                                                                               |
| `deploy:ns10`                    | Deploy ns10 test VPC (IPv6-only, fd20 ULA)                                                                                                  |
| `deploy:ns20`                    | Deploy ns20 test VPC (dual-stack, fd20 ULA + IPv4)                                                                                          |
| `deploy:ns30`                    | Deploy ns30 test VPC (dfw only, 2 pods)                                                                                                     |
| `deploy:ns40`                    | Deploy ns40 test VPC (iad only, 2 pods)                                                                                                     |
| `deploy:ns60`                    | Deploy ns60 test VPC (two VIP backends per site, on one node)                                                                               |
| `verify:fabric-metrics`          | Scrape every fabric-router's frr-exporter; fail on a failed collector or a session not Established                                          |
| `verify:fabric-routing`          | Move one site (`SITE`, default dfw) to the typed API and through a change, a failure and recovery, and an offline restart (not in `verify`) |
| `verify:bmp`                     | Check the route reflector and every fabric-router stream to the BMP collector, and that it agrees with each on every session's state        |
| `verify:underlay`                | Ping every underlay loopback from tr1 over both IPv4 and IPv6                                                                               |
| `verify:gateway`                 | Check every NetworkGateway is Ready, every NetworkService Accepted, every generated ServiceVIPBinding Bound                                 |
| `verify:gateway-ingress`         | TCP and UDP from the off-fabric host to each site's VIP, through every gateway node in turn                                                 |
| `verify:gateway-ingress-ipv4`    | IPv4 TCP and UDP to each site's IPv4 VIP through every gateway node, translated to the IPv6-only backends                                   |
| `verify:gateway-backend-health`  | Stops a dfw backend's listener; both gateways must drop it, keep it out across restarts, and take it back once it listens                   |
| `verify:gateway-node-loss`       | Take dfw-worker2's fabric links down: ingress through dfw-worker3 must pass, then through dfw-worker2 once restored (not in `verify`)       |
| `verify:xdp-mode`                | Check every Galactic XDP attachment on every edge node, and every pod's logged decision, is in `EXPECT` mode (not in `verify`)              |
| `verify:gateway-restart`         | Restart dfw-worker2's gateway and shard in turn while the other carries traffic (#710)                                                      |
| `verify:gateway-detach`          | Turn dfw-worker2's gateway datapath off: ingress through it must fail and through dfw-worker3 pass, then through it pass (not in `verify`)  |
| `verify:gateway-local`           | Local and Fabric VIP backends through each dfw gateway, then local_rx, TAP and public-path failures (needs a redeploy; not in `verify`)     |
| `verify:nat-datapath`            | Full egress round trip to the off-fabric host, IPv6 (NAT66) and IPv4 (NAT64)                                                                |
| `verify:nat-return-route`        | Prove a reply from outside the fabric reaches each shard's masquerade addresses                                                             |
| `verify:nat-local`               | Prove each site's tenants egress through that site's own edge shard                                                                         |
| `verify:nat-collision`           | Prove two tenants sharing a ULA on one node do not share a translation                                                                      |
| `verify:mss-clamp`               | Prove full-size TCP segments cross the fabric, out through NAT and across sites                                                             |
| `verify:pmtu`                    | Prove a packet too big for the fabric draws an ICMP error from its own node, between sites and through NAT                                  |
| `verify:nat-icmp`                | Prove ping, traceroute and path MTU discovery work through each site's egress shard                                                         |
| `verify:nat-active-active`       | Hashed egress on dfw: both shards carry tenants, a failure and a drain move only theirs                                                     |
| `verify:scenarios`               | Verify ping across all VPC test scenarios                                                                                                   |
| `verify:ns10`                    | Verify ns10 ping (IPv6-only, 3-site mesh)                                                                                                   |
| `verify:ns20`                    | Verify ns20 ping (dual-stack, 3-site mesh)                                                                                                  |
| `verify:ns30`                    | Verify ns30 ping (dfw only, 2 pods)                                                                                                         |
| `verify:ns40`                    | Verify ns40 ping (iad only, 2 pods)                                                                                                         |
| `verify:traffic-policy`          | Every binding installed; each path forwards what it grants and drops, and counts, what it does not                                          |
| `verify:masque-service`          | Run the shipped MASQUE service and grant authority against dfw's gVPC workloads (about 20 min; restarts dfw-worker2; not in `verify`)       |
| `verify:masque-listener`         | Reach the shipped MASQUE service through dfw's public listener from remote-host (needs gateway local delivery; not in `verify`)             |
| `verify:listener-failover`       | Prove the public listener's failover with two MASQUE instances on dfw (takes a dfw edge node off the fabric; not in `verify`)               |
| `verify:masque-endpoints`        | Serve two managed MASQUEEndpoint hostnames on two provider instances: certificates, grants, rotation and disable (not in `verify`)          |
| `deploy:looking-glass`           | Enable the Looking Glass service on dfw in the documented order (restarts dfw's FRR twice); issue its test certificates                     |
| `verify:looking-glass`           | Qualify the Looking Glass service on dfw with the independent client, with faults (about 45 min; not in `verify`)                           |
| `undeploy:looking-glass`         | Switch the Looking Glass service off on dfw and roll its enabling steps back (restarts dfw's FRR twice)                                     |
| `destroy`                        | Destroy the lab and remove all Kind clusters                                                                                                |
| `restart`                        | Full rebuild — destroy then redeploy                                                                                                        |
| `rebuild`                        | Full rebuild — clean (destroy + delete images/artifacts) then redeploy                                                                      |
| `inspect`                        | Show running nodes and management addresses                                                                                                 |
| `graph`                          | Generate a draw.io diagram for the topology                                                                                                 |
| `host-setup`                     | Apply required host sysctls (IPv6 forwarding, inotify limits)                                                                               |
| `clean`                          | Destroy lab, delete built images, and remove lab artifacts                                                                                  |
| `test`                           | Run all verification checks                                                                                                                 |

¹ Network CRDs come from the latest commit on `datum-cloud/network`'s `main`,
not the version `go.mod` requires. Set `NETWORK_REF=<branch>` to track a
different branch, or `NETWORK_SHA=<commit>` to pin one commit.

## Traffic policy

The lab enforces interface traffic policy (`GALACTIC_CNI_TRAFFIC_POLICY=enforce`
in `resources/galactic-cni/shared/`), while the shipped default is `off`. A
tenant interface therefore forwards nothing until galactic-router publishes
its bindings, so each `deploy:nsNN` task applies the tenant's policies and
bindings (`scripts/deploy-tenant-policy.sh`, from
`resources/tenants/<ns>/policy/`, or `policy/<site>/` where a site has
attachments the others lack), deploys its pods, then publishes every
attachment's status, including the host interface the bindings attach to
(`scripts/publish-attachments.sh`, which needs `jq` on the host). The policy
sets in `resources/tenants/policies/` grant each tenant only the paths its
checks use, so a new check that sends something new needs a grant too.
`task verify:traffic-policy` proves a grant and a denial on the Private,
PublicNAT and PublicService paths and the built-in default. See
[docs/traffic-policy/rollout.md](../../docs/traffic-policy/rollout.md).

## Verification

See [docs/verification.md](docs/verification.md) for transit fabric, FRR, and galactic-router
health checks, and [docs/tenants.md](docs/tenants.md) for deploying and verifying
the `ns10`/`ns20`/`ns30`/`ns40` test VPCs. [docs/baseline.md](docs/baseline.md)
covers the dedicated-placement baseline: the `ns80` fixture, its scripted packet
observations and pinned versions (`task baseline:twice`).

`task verify` (and its constituent `task verify:scenarios`) also pings every
VPC's pods end-to-end via `task verify:ns10`/`ns20`/`ns30`/`ns40` —
full site-pair mesh for the 3-site VPCs, both-direction pod-to-pod for the
single-site `ns30`/`ns40`. Run one on its own after redeploying a single
scenario, e.g. `task verify:ns30` after `task deploy:ns30`.

Quick smoke test:

```bash
task verify  # automated: bgp-transit, bgp-fabric, bgp-peers, srv6, evpn
```

### Edge attachment without a local workload

`task verify:edge-no-local-workload` runs rows 26 to 26d of the
[failure-test matrix](../../docs/edge/provider-contract.md#failure-test-matrix)
(`TestNoLocalWorkload` in `tests/edgeconformance`). It needs Galactic Edge on
dfw (`deploy:galactic-edge`) and the `ns10` scenario. It scales ns10's
`edge-client-3` on dfw-worker3 to zero, waits for galactic-router GC to remove
the VPC's `BGPVRFInstance` there, attaches a reference provider on that node,
and checks
the VPC's host VRF and `BGPVRFInstance` as a workload arrives and leaves, as
galactic-edge restarts and as the attachment is removed. GC keeps the host VRF
itself while ns10 has workloads on other nodes, so it stays throughout. It
restores
`edge-client-3` when it ends. Run it on its own: `verify:edge-conformance`
also places providers on dfw-worker3.

### MASQUE service

`task verify:masque-service` runs the shipped MASQUE CONNECT-IP service and
its grant authority against dfw's gVPC workloads (`TestMASQUEService` in
`tests/edgeconformance`). It needs Galactic Edge on dfw (`deploy:galactic-edge`),
the `ns10` and `ns20` scenarios, and both images on the nodes:

```bash
task build:masque-service build:masque-authority
task deploy:images   # or load just these two, as deploy:images does
task verify:masque-service
```

The suite applies `resources/masque-service/`, the lab overlays of
`config/masque`, after creating the service's TLS Secret from a CA it
generates. The overlays include both `components/cert-manager`, so
cert-manager (`deploy:cert-manager`) issues the authority's certificate and
the provider pod trusts its CA. The overlay approves the `masque`
EdgeProvider with `config/masque/approval`. The suite creates each VPC's ledger and the connectors' grants with `masque-authority ledger init` and
`grant create` run in the authority's pod, and removes everything in the
reverse order when it ends. The overlays differ from `config/masque` only
where the lab must:

- The images are `masque-service:latest` and `masque-authority:latest`, never
  pulled. `masque-provider:latest` stays the conformance fixture of
  `verify:masque-conformance`.
- The provider pod runs on dfw-worker2 and clients send `:authority`
  `masque.dfw.lab.test:443`. The probe dials the pod from its own node.
- Pods on one worker cannot reach pod addresses or the cluster DNS on
  another, so the authority runs on dfw-worker's host network behind a
  Service with a fixed address, and the provider pod resolves the authority's
  name to it through a host alias.

Its node-restart row restarts dfw-worker2's container with
`scripts/restart-node.sh`, which `docker restart`s a Kind worker and restores
what lived in its network namespace: its gvpc.clab.yaml links (through
`containerlab tools veth create`, so it needs passwordless `sudo`), its
sysctls and exec commands, its peers' bonds, the pass-through XDP programs and
its addresses. The script works for any Kind worker of the topology. It
refuses a control-plane node, whose etcd data is on tmpfs (see Notes).

### Tagged transport variant

The [VLAN transport contract](../../docs/designs/vlan-transport/contract.md) needs each side of an edge node to run tagged (802.1Q) or untagged. The topology above builds untagged bonds only. `scripts/vlan-transport.sh` re-plumbs sjc at run time, without changing a manifest. It changes the public side (sjc-worker2 `bond0` to tr2 `bond1`) and the fabric side (sjc-worker2 `bond1` to sjc-worker `bond0`).

- `resources/vlan-transport/cells.env` defines cells C1 to C6 of the [acceptance matrix](../../docs/designs/vlan-transport/acceptance.md), plus C1AB and C4AB on active-backup bonds. `PUB_VID` and `FAB_VID` override a cell's IDs, `PUB_PARENT` and `FAB_PARENT` its parent per side (`bond`, `nic` or `shared`), and `BOND_MODE` its bond mode. A later `apply` changes only the side whose ID or parent differs.
- C5 needs one parent that reaches both tr2 and sjc-worker, which point-to-point links cannot give. `scripts/vlan-transport-switch.sh` adds a bridge node, `clab-gvpc-vtsw`, on the transit routers' image, with four new veths. The edge's new bond `bondsw` trunks both VLANs to the bridge, which passes the public VLAN to tr2 and the fabric VLAN to sjc-worker. `apply C5` builds it and `revert` removes it. Creating the veths needs passwordless `sudo` for `containerlab tools veth create`, as `restart-node.sh` does.
- `apply` creates the VLAN netdevices on both ends of each tagged side and moves the link's addresses onto them: with `ip` on the Kind nodes and in vtysh's running configuration on tr2. It then points `galactic-gateway`, `galactic-nat` and `galactic-cni` at the new interfaces with `kubectl set env`. `SELECT=logical` names the VLAN netdevice, as the contract requires. `SELECT=parent` names the parent instead.
- sjc's single `galactic-cni` DaemonSet needs a different interface on each node once a side is tagged. By default `apply` gives sjc-worker2 its own copy, `galactic-cni-vt-edge`, and excludes that node from the original. `CNI_SELECT=by-node` instead sets `GALACTIC_CNI_EBPF_INTERFACES_BY_NODE` on the one DaemonSet, which needs a `galactic-cni` that reads it ([#1539](https://github.com/datum-cloud/galactic/pull/1539), for [#1404](https://github.com/datum-cloud/galactic/issues/1404)).
- `apply` saves the deployed settings on sjc-worker2 in `/galactic/vlan-transport.state`. `revert` uses it to restore C1. `offload on|off` toggles VLAN offloads on every transport member. `csum on|off` toggles their transmit checksum offload: a veth sender with it on hands a natively redirected frame on with a partial checksum, which the far end counts as a checksum error.
- `VT_SITE=dfw-worker3` re-plumbs only dfw-worker3's public side. It exists for the same-node delivery row, which `verify:edge-listener` runs on dfw. Set `EDGE_CONFORMANCE_UPLINK_DEV=dfw-worker3=bond2.101` so the test pins its VIP through the VLAN.

```bash
task variant:vlan-transport:plan CELL=C4 SELECT=logical     # no lab needed
task variant:vlan-transport:apply CELL=C4 SELECT=parent PUB_VID=1234 FAB_VID=3456
task baseline:vlan-transport CELL=C4 SELECT=parent OUT=/tmp/c4 ROWS="V06 V01 V03 V05"
task variant:vlan-transport:revert
```

`baseline:vlan-transport` (`scripts/vlan-transport-baseline.sh`) records the cell's rows. It captures on the receiving end of every transport link, on bond members, so the tag shows whether it travels in the frame or in skb metadata. It also records the gateway and NAT counters that moved and the components' interface log lines. Isolation (`vlan-transport-inject.sh`, with `vlan-inject.py` for raw frames) and interruption timing (`vlan-transport-interrupt.sh`) have their own scripts.

`verify-gateway-ingress*.sh` take `UPLINK_DEV="sjc-worker2=bond1.101"` to pin through a tagged transit-side device.

#### Acceptance run

`task verify:vlan-transport` runs the matrix's lab rows, V01 to V28, over the cells, the host XDP modes (`lab:xdp-mode`) and both VLAN offload states, and writes a row-by-row report:

```bash
task verify:vlan-transport DRY_RUN=1 CELL=C4                 # print every step; no lab needed
task verify:vlan-transport CELL="C1 C4" ROWS="V01-V08 V11" OUT=/tmp/vt
task verify:vlan-transport                                   # every cell, row, mode and offload state
task report:vlan-transport OUT=/tmp/vt                       # re-render the report
```

- `CELL` takes cell names, or `all`: C1 to C6, C4ALT (C4 with the IDs in `ALT_PUB_VID` and `ALT_FAB_VID`, default 1234 and 3456), C1AB and C4AB. Untagged cells run first, since each tagged cell's throughput, latency and recovery are compared with C1 (C1AB for C4AB) in the same XDP mode and offload state.
- `ROWS` takes row IDs, ranges such as `V01-V08`, or `all`. `XM` checks every XDP hook's mode, `NAA` reproduces the `verify:nat-active-active` finding from #1401 once, and `POST` runs sjc's untagged checks after the final revert.
- `XDP_MODES` (default `native generic`), `OFFLOADS` (default `on off`), `SELECT`, `CSUM` (default `off`) and `CNI_SELECT` set the run's configuration. `BASELINE` names a pre-change run's output for V20.
- V10 and V17 to V28 run once per cell and XDP mode, in the first offload state: they test configuration and lifecycle, or run on dfw-worker3, which the offload toggle leaves alone. V18's invalid configurations run in C1 and C4 only (`V18_CELLS`).
- Recovery probes start 10 s before each event and stop 10 s after it returns. The Kind nodes have no `ping`, so probes from them run the netshoot image `galactic-debug` builds on, in the node's network namespace.

`OUT` holds `report.md` (pinned revisions, configuration, expected against observed for every check, skips, captures and counters, commands), `results.tsv`, and a directory per cell, mode and offload state with each step's output and captures. A check is PASS, FAIL, SKIP (did not run, with the reason), BASELINE (an untagged measurement), N/A (excluded by the contract for that cell) or PLANNED (dry run). A skip is never a pass: the task exits 1 when a check failed and 3 when none failed but some were skipped. An interrupted live run still reverts sjc to C1, restores the XDP mode and writes the report.

The rows reuse the variant's scripts: `vlan-transport.sh` for cells, offloads and captures (with the tenant attachment's own capture), `vlan-transport-inject.sh` for V11 to V13, `vlan-transport-interrupt.sh` for V21 to V28 with a public, a fabric and an end-to-end probe every 20 ms, and `vlan-transport-perf.sh` for V09 (iperf3 and ping between tenants and through NAT66). Rows that call the `verify-*` scripts and tasks run them unchanged.

Hold a containerlab-manager reservation for everything except `plan`, and end with `revert` and the sjc checks: `verify-gateway-ingress*.sh --node sjc-worker2`, `verify:nat-datapath SENDER_SITE=sjc SHARD_NODE=sjc-worker2 SHARD_SITE=sjc`, `verify-ns20.sh` and `verify:bonds`. The [baseline report](../../docs/archive/benchmarks/vlan-transport-baseline-2026-11-30.md) lists which rows have run.

## Notes

- All three Kind clusters use `disableDefaultCNI: true`. Cilium and Multus are installed
  by `scripts/deploy-cni.sh` (task `deploy:cni`); the BGP (datum-cloud/network) and VPC
  (datum-cloud/cloud) CRDs are installed by `scripts/deploy-system.sh` (task `deploy:system`).
  Neither is baked into the `kindest/node:galactic` image.
- Each site's etcd keeps its data in `/tmp/etcd` on the control-plane node, a tmpfs Kind mounts,
  set by a `ClusterConfiguration` patch in `node_files/<site>/config.yaml`. On the shared host
  disk, etcd's fsync stalls during a deploy made the API servers time out. The data does not
  survive a restart of the control-plane container, a Docker daemon restart or a host reboot.
  Rebuild the lab with `task destroy` and `task deploy` after any of those.
- Every link is dual-stack: numbered IPv6 (/64) and IPv4 (/24) subnets, each carrying its own
  BGP session — eBGP on the edge uplinks, iBGP on the site-internal links.
- Kind worker names are used exactly as Kind assigns them. Nothing renames a container or a
  node after creation, so `fabric-router.<nodename>` ConfigMap names, `targetRef` names, `kubernetes.io/hostname`
  pins and container names never drift apart.
- Cilium's iptables rules block BGP by default; the worker bootstrap script
  (`install.sh`) inserts `ip6tables -I INPUT` *and* `iptables -I INPUT` rules for TCP/179 before
  Cilium starts — one per address family, since the underlay runs a session on each. Changing
  `install.sh` requires rebuilding the node image (`task build:node`).
- Cilium itself is installed with `ipv4.enabled=false` (the clusters are `ipFamily: ipv6`), so the
  IPv4 addresses FRR puts on `lo` and the fabric links are underlay-only and invisible to the cluster network.
- Cilium reaches each site's API server at `<site>-control-plane:6443` (`k8sServiceHost`), not through the
  `kubernetes` Service it load-balances, so a site recovers by itself after its API server restarts.
- iad-worker3, the EVPN route reflector, peers with tr3 as AS 65000 like every other worker — its reflector role is an overlay concern only, invisible to the underlay.
