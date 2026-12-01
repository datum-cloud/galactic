# XDP attach mode

Every Galactic XDP attachment on a host uses one attach mode, chosen once per
process at startup by `internal/plumbing/ebpf/xdpmode`. That covers
`galactic-gateway`'s `edge_lb` and `edge_return`, `galactic-nat`'s
`nat_ingress`, and the shared dispatcher (`xdp_dispatch`) both of them use in
dispatch mode.

| Host                               | Mode            | Shown by `ip -d link show` as |
| ---------------------------------- | --------------- | ----------------------------- |
| `GALACTIC_XDP_MODE=generic`        | generic (SKB)   | `xdpgeneric`                  |
| `GALACTIC_XDP_MODE=native`         | native (driver) | `xdp`                         |
| Unset: any NIC driven by `bnxt_en` | generic (SKB)   | `xdpgeneric`                  |
| Unset: every other host            | native (driver) | `xdp`                         |

`GALACTIC_XDP_MODE` is unset by default, and the drivers decide. See
[Forcing a mode](#forcing-a-mode).

## Why bnxt_en hosts run generic mode

On `bnxt_en`, native XDP redirect traffic is associated with receive queues
that stop delivering and never recover (#673). The suspected driver defect is
that RX producer updates are suppressed while the paired XDP TX ring is busy.
That mechanism is a hypothesis, not a confirmed root cause.

Generic mode runs the same programs after the driver has built an skb. Their
`XDP_TX` and `XDP_REDIRECT` verdicts then go through the kernel's ordinary
transmit path, so the driver's XDP TX ring is never used. Short test runs in generic mode
saw no NIC queue discards or stalls. That is limited-duration evidence, not
proof that the stall is gone.

The `GalacticNatUplinkRxQueueStalled` alert (`config/monitoring/`) still
watches for it, and `galactic-nat` still exports the `bnxt_en` ring counters
from #779.

## What the selection looks at

- **Drivers come from sysfs.** Each interface under `/sys/class/net` with a
  `device` link is a physical NIC, and its driver is the last element of
  `device/driver`. Bond masters, VLANs, veths and other virtual interfaces have
  no `device` link and are ignored, but they still get the host's mode, so a
  host never mixes native and generic redirect paths.
- **A bnxt_en NIC anywhere selects generic for everything.** It doesn't have
  to be one of the datapath's own targets.
- **Unknown state fails startup.** A target interface that doesn't exist, a
  target NIC whose driver can't be read, or any NIC whose driver link exists
  but can't be read, stops the process at startup with the reason in the
  error. None of them ever settles the mode by omission.
- **A NIC with no driver at all is skipped.** That happens while a driver
  unbinds. If the NIC isn't one of the datapath's targets it carries no
  driver traffic, so it is left out of the decision with a warning naming
  it.
- **The decision is logged.** Each process logs
  `Selected the XDP attach mode for this host` with `mode`, `source` and
  `reason`. `source` is `driver` or `forced`. For a driver decision the reason
  names the matching NICs; for a forced one it names the setting and the mode
  the drivers alone would select.
- **The mode is fixed for the life of the process.** A NIC hot-added later
  doesn't change it, so restart both pods after adding one. Restart them
  together: the [host-wide claim](#one-mode-per-host) stops the first one
  restarted while the other still runs in the old mode.
- **The latest decision is recorded on the host.** Each dispatch-mode process
  that attaches records the mode it selected in a pinned record beside the
  dispatcher (`/sys/fs/bpf/galactic-xdp/host_mode`). A datapath being turned
  off only clears its slots and records nothing. A process whose mode no longer
  matches the record doesn't move a link back. It logs the error, reports its
  interfaces uncovered, and stays not-ready until it is restarted. Two
  processes that disagree therefore never move one link back and forth. Since
  the [host-wide claim](#one-mode-per-host), two live processes that disagree
  no longer both start, so this record matters only beside a release older
  than claims.

## Forcing a mode

`GALACTIC_XDP_MODE` (flag `--xdp-mode`) forces the mode of every Galactic XDP
attachment on a host. Its use is testing, such as running a host without
`bnxt_en` in generic mode.

| Value           | Mode                         | Logged `source` |
| --------------- | ---------------------------- | --------------- |
| unset or `auto` | decided from the NIC drivers | `driver`        |
| `native`        | native                       | `forced`        |
| `generic`       | generic                      | `forced`        |

- **One name for every component.** `galactic-gateway` and `galactic-nat`
  read the same variable, with no component prefix. Set it to the same value
  on both DaemonSets.
- **Any other value fails startup.** The error names the variable and the
  accepted values.
- **A forced mode skips no check.** A missing target or an unreadable driver
  still fails startup.
- **Forcing `native` on a `bnxt_en` host is allowed but warned about.** Each
  process logs `Forced native XDP on NICs whose native XDP redirect stalls
  receive queues (#673)` with the NICs, and those NICs' receive queues can
  stall again.
- **Changing it moves a running node.** It works like any other mode change:
  direct mode reattaches on restart, and dispatch mode
  [migrates in place](#moving-a-running-node-to-the-selected-mode), bouncing
  each uplink once. Change both DaemonSets together.

## One mode per host

Each process that attaches claims the host's mode before it attaches anything.
That covers direct and dispatch mode, and every mode source.

1. It records its mode and source under
   `/sys/fs/bpf/galactic-xdp/modes/<component>/`, as a directory named
   `<mode>_<source>` such as `generic_forced`.
2. It holds a lock on that directory until it exits. The kernel drops the lock
   when the process ends, however it ends.
3. Before recording, it reads every other component's claim. If one is held
   by a live process in the other mode, it fails startup with
   `another Galactic XDP component on this host attaches in a different XDP
   mode`, naming both components, modes and sources.
4. A claim whose process has exited is stale, and the next claim replaces it.

So two components on one host never attach in mixed modes, whatever each
decision came from. That includes a `bnxt_en` NIC hot-added while one pod
runs: the pod restarted next, now deciding generic, fails beside the other
pod's native claim until the other restarts too.

Before claims, the later process migrated the dispatcher links it covers and
the earlier one went not-ready. Interfaces only the earlier one covered, such
as the gateway's internal interfaces, stayed in the old mode, so the host was
mixed until the earlier process restarted.

When both DaemonSets roll to a new mode together, the pod that starts first
may fail once beside the other's old pod. Its restart succeeds once the other
pod is replaced.

**Upgrading from a release without claims.** An old pod writes no claim, so
it blocks nothing, and a new pod beside it starts. The dispatcher's
`host_mode` record from the old release is not a claim and is never read as
one. The new pod's dispatcher overwrites it, and the
[migration rules](#moving-a-running-node-to-the-selected-mode) apply as
before. Roll out the release before setting `GALACTIC_XDP_MODE`, so every pod
on the host makes a claim.

## VLAN netdevices always use generic mode

The host's mode applies to every interface except a VLAN netdevice. A VLAN
netdevice always attaches in generic mode, whatever the host's mode or
`GALACTIC_XDP_MODE`:

- the kernel offers a VLAN netdevice no native XDP;
- generic XDP on it runs after the kernel matched the frame's VLAN ID, so a
  tagged transport side's hook sees only its own VLAN, whatever the parent's
  receive VLAN offload.

`galactic-gateway` and `galactic-nat` attach a tagged side's hooks there,
directly or through the dispatcher, and skip the native support check for it.
The rule depends only on the interface, so both components agree on it, and
the [host-wide claim](#one-mode-per-host) is unchanged: it records the host's
mode. A node whose sides are all untagged behaves exactly as before. See the
[transport contract](../designs/vlan-transport/contract.md#logical-interface-to-hook-targets)
for the hook placement and the transmit tagging, and its
[measurement targets](../designs/vlan-transport/contract.md#measurement-and-recovery-targets)
for the generic-mode cost on a native host.

## Attach, readiness and coverage

- **No fallback between modes.** Every attach requests its mode explicitly
  (`XDPGenericMode` or `XDPDriverMode`) and returns an error rather than
  trying the other one.
- **The native-support check runs only in native mode.** The netdev
  `xdp-features` check is skipped in generic mode, which runs on any
  interface.
- **Readiness reads the real attach mode.** Coverage, and so readiness, reads
  the mode back from the kernel (`IFLA_XDP_ATTACHED`). An interface whose hook
  holds the program in the other mode counts as uncovered.
  - Direct mode: `xdpattach.Set.Attached` and `Reconcile`.
  - Dispatch mode: `xdpdispatch.Dispatcher.Linked` and `Coverage`, which
    report `ErrModeMismatch`.
  - The gateway's `readiness` gRPC service reports NOT_SERVING, and the
    shard's `EgressShard` reports `UplinksMissing`, until the mode matches.

## Moving a running node to the selected mode

**Direct mode** needs nothing special. Links aren't pinned, so the restart
that brings the new release detaches the old program and attaches in the
selected mode. That bounces each uplink, as every direct-mode restart does.

**Dispatch mode** keeps its links pinned across restarts, so a node already
running the dispatcher in native mode is migrated in place.

1. A link in the other mode isn't counted as linked. So the reconcile that
   finds it runs the same guards as a first attach, under the node-wide
   dispatch lock.
2. A bond member that is the only one carrying traffic is left for a later
   pass. Its old link still carries traffic, but its coverage reads as
   missing, so the pod stays not-ready until a sibling is up and the member
   can be migrated.
3. The pinned link is detached and the root attached again in the selected
   mode, then re-pinned. The kernel won't change a link's mode in place or
   hold a native and a generic program on one interface at once.
4. The driver resets its rings, as on a first attach. The process waits for
   the member to rejoin its bond before touching the next. A member that
   doesn't rejoin in time defers every remaining member to the next pass.
5. The interface carries no program between the detach and the new attach.

Only the link changes. The dispatch maps, the root program, every slot, lease
and role row survive, so each datapath's slot runs again as soon as the new
link is up.

If the new attach fails, the root is attached again in the mode it was in, the
error is logged, and the interface stays uncovered for readiness. Retries for
that interface back off, from 30 seconds doubling up to 10 minutes, so a
failure that persists doesn't bounce the uplink on every reconcile. If even
the restore fails, the interface has no dispatcher until a later reconcile
attaches one fresh.

A pinned link whose current mode can't be read is left alone with an error
rather than detached, and so is a foreign XDP program in either mode.

## Interfaces a component no longer selects

The dispatcher's links outlive the process that attached them. So when a
restart changes what `galactic-gateway` or `galactic-nat` selects, such as a
side moving from its bond members to a VLAN netdevice, or back, the new
process takes the old interfaces off itself:

1. It covers the interfaces it now selects first. Nothing comes off until
   every one of them is covered.
2. It removes its own role bits from every other interface. That stops its
   programs from claiming frames there at once. Another datapath's role bits
   and every slot stay as they are.
3. It detaches the dispatcher from every other interface that no Galactic
   role uses any more. An interface another datapath still uses keeps the
   dispatcher.
4. Detaching bounces the interface as attaching does, so the same bond guards
   apply. A member that is the only one of its bond carrying traffic keeps
   the dispatcher, with no role, until a sibling carries traffic. Each
   detached member is waited back into its bond before the next is touched.
   An interface left attached is logged and tried again on the next pass.

The gateway also retires after every re-resolution, so a member that leaves
its bond loses the hook without a restart. A role the gateway no longer runs,
such as the public role with load balancing off, comes off every interface.
`galactic-nat` retires on its first pass that covers every uplink, and after
later re-resolutions only with an explicit `GALACTIC_NAT_UPLINK_INTERFACES`. An auto-detected uplink set follows routes,
and a route flap would bounce the uplink twice, so an auto-detected uplink
keeps its hook until the next restart selects without it.

A component in direct mode uses the dispatcher nowhere. At startup it takes
its roles off every interface a dispatch-mode predecessor left them on, and
detaches the dispatcher wherever no role is left. A direct-mode process's own
links are not pinned, so a restart detaches them, and it detaches an interface
it no longer selects in the same way as above.

## Performance

Generic mode allocates an skb for every frame before the program runs, so
the program no longer sees frames straight from the driver's receive ring.
Expect fewer packets per second per core and
more CPU per packet than native mode on the same NIC. On `bnxt_en` hosts that
cost buys uplinks that keep receiving.

Compare `galactic_nat_*` and `galactic_edge_*` packet rates and node CPU
before and after the change on the same traffic before relying on the old
capacity figures.

## Rollback

- **Rolling back to a release without mode selection doesn't restore native
  mode by itself.** Those releases attach in native mode, but in dispatch mode
  they accept any live pinned link without checking its mode, so a node
  already migrated stays generic. To return such a node to native mode:
  1. Roll back the image.
  2. [Detach the dispatcher](#detaching-the-dispatcher) from the node.
  3. Restart `galactic-gateway` and `galactic-nat`.

  Every uplink bounces once, so do this in a maintenance window.
- **In direct mode, rolling back and restarting is enough.**
- **Unset `GALACTIC_XDP_MODE` before rolling back past it.** Older releases
  ignore it, so a host forced generic without `bnxt_en` would return to
  native. Older releases also ignore claims.

## Detaching the dispatcher

The dispatcher's links are pinned, so it stays on the uplinks after
`galactic-gateway` and `galactic-nat` stop or are removed. Detach it after
removing both from a node for good, and before rolling either back to an image
that predates the dispatcher, which would otherwise fail to attach with
`EBUSY`.

Removing a link pin detaches the dispatcher from that interface. Most drivers
reset the interface once, and every datapath attached through the dispatcher
on it stops seeing traffic at the same time, so do this in a maintenance
window and only where neither `galactic-gateway` nor `galactic-nat` still
serves that interface in dispatch mode. Work from a
[galactic-debug](../../containers/galactic-debug/README.md) node pod, which
mounts the host filesystem at `/host`, and delete the pod when you are done.

Each pin is named after the interface index it holds. To detach one uplink:

```sh
rm -f /host/sys/fs/bpf/galactic-xdp/links/$(cat /sys/class/net/<uplink>/ifindex)
```

To detach every uplink:

```sh
rm -f /host/sys/fs/bpf/galactic-xdp/links/*
```

`ip -d link show <uplink>` no longer lists `prog/xdp ... name xdp_dispatch`
once the dispatcher is detached. To also remove the dispatcher's pinned maps,
root program and role rows once neither datapath will run on the node again,
remove the whole directory:

```sh
rm -rf /host/sys/fs/bpf/galactic-xdp
```

Starting `galactic-gateway` or `galactic-nat` in dispatch mode attaches the
dispatcher again.

## Validation

On a host with a `bnxt_en` NIC after the release reaches it (in the
containerlab lab, `task lab:xdp-mode XDP_MODE=generic` and
`task verify:xdp-mode EXPECT=generic` cover steps 1 and 2):

1. Both pods log `Selected the XDP attach mode for this host` with
   `mode=generic`, `source=driver` and a reason naming the `bnxt_en` NICs.
2. `ip -d link show` on the node shows `xdpgeneric` with
   `prog/xdp ... name xdp_dispatch` on every bond member, and nothing in
   native mode.
3. The gateway's readiness probe passes, the `EgressShard` is `Ready`, and
   `galactic_nat_uplink_covered` is 1 for every uplink.
4. NAT64 and NAT66 TCP, UDP and ping through the shard, and VIP traffic
   through the gateway, all pass. Use `task verify:nat-egress` and
   `task verify:gateway-ingress` in the lab, and the same checks against
   your own clusters.
5. Over at least a day of normal traffic, neither
   `GalacticNatUplinkRxQueueStalled` nor `GalacticNatUplinkRxQueueLossy`
   fires, per-queue receive counters keep rising on every queue, and NIC
   queue discards stay at zero.

A node that already runs the dispatcher in generic mode needs no migration
and sees no bounce.
