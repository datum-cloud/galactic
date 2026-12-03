# SRv6 ingress source filtering

Status: Implemented in the CNI uSID datapath. Partial in the NAT gateway: its
datapath checks are in place, but nothing populates its allow-list yet.

This is the record of the decision. For the interface and operating procedure,
use the component guides:

- [CNI architecture](../cni/architecture.md#srv6-ingress-source-filter):
  datapath maps and the control-plane reconciler.
- [CNI environment variables](../cni/environment-variables.md#srv6-ingress-source-filter):
  `GALACTIC_CNI_SRV6_*` settings and metrics.
- [NAT configuration](../nat/configuration.md): `GALACTIC_NAT_SRV6_SOURCE_FILTER`
  and its metrics.

## Summary

Galactic nodes accept SRv6 traffic for a tenant network only when it comes
from another node in the Galactic fabric. Before this change a node decided
what to do with an SRv6 packet from its destination alone, so the fabric's
isolation rested on its SRv6 address space never being reachable from outside.
The source filter adds a second, independent check: the node also verifies the
packet's outer source against the fabric peers it has routes to, and the
uplink the packet arrived on, and in enforce mode drops anything else.

## Motivation

Customers expect a private network to accept traffic only from their own
instances and from the platform services they have configured, such as load
balancers and NAT gateways. A single routing mistake, a provider announcing a
prefix it should not, or a future cross-site link should not be enough to let
outside traffic into a tenant network or through a NAT gateway.

Source filtering makes that guarantee hold inside the datapath rather than
depending on how the underlay is routed, and gives operators visibility into
any traffic that would have violated it.

## Goals

- Deliver SRv6 traffic into a tenant network only when its source is a known
  fabric peer.
- Apply the same rule to NAT gateways, so only fabric members can send traffic
  through them.
- Reject a packet that claims a peer's source but arrives on a link that peer
  is not reachable through.
- Roll out safely: an audit mode that counts would-be drops without dropping,
  metrics for every decision, and no change in behaviour until enabled.
- Keep the per-packet cost to a single table lookup on traffic already
  addressed to the node.

## Non-goals

- Encrypt or authenticate traffic between sites. A source address can still be
  forged on a path that legitimately carries fabric traffic; closing that needs
  an authenticated underlay, which is a separate enhancement.
- Restrict which tenant a fabric peer may send to. Per-tenant source binding
  is a follow-up.
- Filter non-SRv6 traffic, or change BGP, BFD or route reflector sessions.

## Decisions

### Derive the allow-list from fabric routes

Every legitimate SRv6 packet is sourced from the sender's own SRv6 address:
compute nodes, edge gateways and NAT gateways all set the outer source to an
address inside their node's locator. Each node already learns every peer's
locator from the fabric underlay, so the set of legitimate sources is known
locally and updates as the fabric converges.

The allow-list is built from installed routes rather than from the BGP peer
list because the two carry different addresses. A peer's BGP session runs
between link or private addresses, but its SRv6 traffic is sourced from its
locator. BGP is how each node learns which locator belongs to which peer, and
the resulting route also records the link that peer is reachable through,
which is what interface binding needs.

A route becomes an allow-list entry only when all of these hold:

- it was installed by the fabric's own routing: protocol `bgp` in the main
  table (the underlay), or protocol 250 in `galactic-router`'s plain-route
  table. A plain-route gateway or shard route counts only when no specific
  main-table route overlaps its prefix, because the main-table route takes
  precedence and a partly shadowed fallback cannot grant its interface for the
  whole prefix. Static, boot, kernel and other routes never count;
- it falls inside a configured SR domain prefix, is at least a /64, and is not
  the node's own locator;
- when `GALACTIC_CNI_SRV6_FABRIC_NEXTHOPS` is set, at least one of its hops has
  a gateway inside that list and leaves through an uplink. When it is unset the
  next-hop check is skipped and the reconciler logs a warning. The underlay's
  peer set is not something galactic reads, so the list is operator-supplied.

Each entry is bound to the uplinks its route's hops leave through, a bond or
a VLAN on a bond counting as the bond's slaves.

### Check the source only on traffic addressed to the node

The uSID ingress program checks the outer source only after the destination
matches the node's own locator, before any tenant delivery. BGP, BFD and other
traffic never reaches the check. The NAT gateway program applies the same
prefix and interface checks before either forward leg, and also rejects a
source that is not a well-formed tenant SID, since it could not be answered.

### Fail open on the control plane, closed only by choice

- **Modes.** `off` (default, no behaviour change), `audit` (count and record
  would-be drops, deliver everything) and `enforce` (drop).
- **Before the first sync** every packet passes and is counted as a bypass,
  so the filter cannot drop traffic before its allow-list is complete.
- **On a failed pass** nothing changes and the last allow-list stays in force,
  rather than being cleared, so a control-plane fault cannot black-hole tenant
  traffic.
- **Invalid configuration** writes mode `off` and starts no reconciler.
- **New maps only.** The filter's state lives in new pinned maps, so upgrading
  does not disturb existing uSID datapath state.

## Implementation status

| Component        | Datapath check                    | Allow-list populated by                          | Status                   |
| ---------------- | --------------------------------- | ------------------------------------------------ | ------------------------ |
| CNI uSID ingress | Prefix and uplink                 | `galactic-cni run`, through `internal/srcfilter` | Implemented              |
| NAT gateway      | Structural SID, prefix and uplink | Nothing yet                                      | Partial: structural only |

### Open gaps

- **NAT allow-list.** `galactic-nat` writes the filter's mode and numbers its
  uplinks into slots, but no reconciler populates its allow-list or its
  populated flag. Until one does, NAT `audit` and `enforce` apply only the
  structural SID check and count the prefix and interface checks as bypassed.
  `internal/srcfilter` writes through a `Target` interface with a
  `SlotAssigner`, so the NAT datapath can reuse it behind an adapter.
- **Fabric next hops.** The next-hop check is optional on main. Making
  `GALACTIC_CNI_SRV6_FABRIC_NEXTHOPS` required for `enforce` is proposed in
  #1594.
- **Failing to turn the filter off.** When the CNI cannot write mode `off`
  (invalid configuration, or the reconciler fails to start), the failure is
  only logged and the datapath keeps whatever mode it last held. #1594 proposes
  exporting this as `galactic_cni_src_filter_disable_failing`.

## Rollout

1. Ship with the filter off.
2. Enable `audit` on staging cells and review denials through the decision
   metrics and the debug log of most-denied sources.
3. Set the fabric next hops, enforce on staging, then audit and enforce in
   production.

NAT gateways should stay in `audit` for the prefix and interface checks until
their allow-list is populated; enforcing earlier applies only the structural
check.

## Follow-ups

- A reconciler for the NAT gateway's allow-list.
- Per-tenant source binding: a tenant network accepts traffic only from the
  sources that advertise that tenant.
- Authenticated underlay for cross-site links.
