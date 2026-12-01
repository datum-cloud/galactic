# VLAN transport lab acceptance, November 30 to December 1, 2026

This is the environment L report for issue [#1405](https://github.com/datum-cloud/galactic/issues/1405) under epic [#1399](https://github.com/datum-cloud/galactic/issues/1399). It checks the [transport contract](../../designs/vlan-transport/contract.md) against the [acceptance matrix](../../designs/vlan-transport/acceptance.md) in the containerlab lab. A lab result does not qualify hardware, a staging cell or a release.

## Scope

The smoke pass runs cells C1 and C4, native XDP, VLAN offload on, rows XM, NAA, V01 to V20 and POST, as the [lab scope](../../designs/vlan-transport/acceptance.md#lab-scope-for-1405) sets out. Every other cell, XDP mode and offload setting, and the reconfiguration and recovery rows V21 to V28, are gaps for [#1406](https://github.com/datum-cloud/galactic/issues/1406), not passes.

```sh
cd deploy/containerlab
task verify:vlan-transport CELL="C1 C4" ROWS="XM NAA V01-V20 POST" XDP_MODES=native OFFLOADS=on CNI_SELECT=by-node
```

A failure that loses only a few TCP flows of the gateway ingress check, and passes on its one rerun, is recorded as FLAKE under lab bug [#1483](https://github.com/datum-cloud/galactic/issues/1483). Any other failure, or a second one, is FAIL.

## Smoke pass results, December 1, 2026

| Item            | Value                                                                                                                                                                                                                                                                                          |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code            | This branch at `2671ebe1`: the epic branch at `c72a7e9f`, with [#1548](https://github.com/datum-cloud/galactic/pull/1548), plus the harness. It predates [#1551](https://github.com/datum-cloud/galactic/pull/1551), the fix for [#1550](https://github.com/datum-cloud/galactic/issues/1550). |
| Deployment      | Images built and the lab deployed from a dedicated worktree of this branch at `2671ebe1`, with no uncommitted changes                                                                                                                                                                          |
| Environment (L) | containerlab 0.75.0 on host kernel 7.3.3; three Kind clusters; veth members in 802.3ad bonds                                                                                                                                                                                                   |
| Run             | C1 from 03:42 UTC, C4 from 04:10 UTC, native XDP, VLAN offload on, `CNI_SELECT=by-node`; each failing row rerun once; load average 1.9 at C1's start and 4.2 at the run's start                                                                                                                |

Each failing row failed the same way on its rerun, so none is a FLAKE.

| Cell | Pass | Fail | Skip | N/A | Baseline |
| ---- | ---- | ---- | ---- | --- | -------- |
| C1   | 20   | 7    | 8    | 2   | 1        |
| C4   | 11   | 18   | 7    | 1   | 0        |

### C1, untagged

Passed: XM, NAA, V01 to V06, V08, V10, V12, V16 (wire), V17 (gateway), all six V18 invalid configurations, and V19 (galactic-cni). V09 recorded the untagged baseline: tenant traffic 1347 Mb/s out and 1360 Mb/s in with a 0.215 ms p99, and NAT 2858 Mb/s out and 2421 Mb/s in with a 0.123 ms p99.

| Row                         | Result | Finding                                                                                                                                       | Disposition                                                                                                                                                                                                         |
| --------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V07                         | Fail   | After a neighbour flush, `edge_lb` dropped one packet as `fib_no_neigh` where the kernel should have taken it; every flow answered            | Code: [#1550](https://github.com/datum-cloud/galactic/issues/1550), fixed by [#1551](https://github.com/datum-cloud/galactic/pull/1551), which these images predate                                                 |
| V11, V13                    | Fail   | Kernel-tagged frames were claimed on the untagged side; no frame with its tag in packet data was                                              | Harness: the [contract's note](../../designs/vlan-transport/contract.md#frame-handling-per-mode) accepts these. The corrected check, applied offline to this run's saved captures rather than observed live, passes |
| V17 (galactic-nat and -cni) | Fail   | galactic-nat reported its bonds unassigned, sjc's edge galactic-cni its public side only, the compute node's galactic-cni its bond unassigned | Harness: contract section 1 gives exactly these roles. The corrected check, applied offline to this run's saved captures rather than observed live, passes                                                          |
| V19 (galactic-nat)          | Fail   | Auto-detection also selected `eth0`                                                                                                           | Lab: Kind routes each node's IPv6 default through its management interface `eth0`. The check now leaves `eth0` out                                                                                                  |

### C4, tagged and tagged

Passed: XM, V06, V12, V17 (gateway), all six V18 invalid configurations, and POST after the revert to C1. V17 for galactic-nat and galactic-cni reported the tagged sides correctly (`bond0.101 tagged 101 bond0`, `bond1.202 tagged 202 bond1`), and passes the corrected check.

> [!IMPORTANT]
> C4's datapath rows give no verdict. Moving the side addresses onto the VLAN netdevices kept the BGP sessions up, so tr2 and the edge kept every BGP route through the untagged parents, and the traffic left untagged. The tagged sides correctly did not claim it. The harness now resets BGP after a move and waits for the routes to follow.

| Row                                         | Result | Finding                                                                                                                                                                                       | Disposition                                                                                                                   |
| ------------------------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| V01, V02, V05, V07, V08, V09, V10, V15, V16 | Void   | Gateway, tenant, PMTU, throughput, same-node and third-VLAN traffic followed BGP routes through the untagged parents                                                                          | Harness; rerun after the BGP fix                                                                                              |
| V03, V04                                    | Void   | NAT66 and NAT64 traffic passed; only the wire check failed                                                                                                                                    | Harness: frame counts combined `vlan` with other libpcap primitives, and the edge's and compute node's captures were not kept |
| V11, V13                                    | Fail   | The tagged public side claimed untagged frames and frames with other IDs. Native `xdp_dispatch` was still on the bond members, and on `eth0`, beside the generic hooks on the VLAN netdevices | Code: stale XDP hooks after reconfiguration, [#1552](https://github.com/datum-cloud/galactic/issues/1552)                     |
| V19 (compute)                               | Fail   | With no selection, the compute node selected `bond0` and `eth0`, not `bond0.202`                                                                                                              | Unconfirmed: the stale BGP routes through `bond0` may cause it; the rerun after the BGP fix decides                           |

The lab was returned to C1. Its first baseline after the run failed full-size transfers into sjc (`verify:mss-clamp`). After one repair of addresses and checksum offload, every baseline check passed. The native `xdp_dispatch` left on sjc-worker2's `eth0` remained ([#1552](https://github.com/datum-cloud/galactic/issues/1552)).

The C4 rerun below repeated these rows after #1552 merged, with the BGP fix.

## C4 rerun, December 1, 2026

| Item       | Value                                                                                                                                                                                                                                                                                                                                                          |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code       | This branch at `3c685792`: the epic branch at `fd773e03`, with [#1551](https://github.com/datum-cloud/galactic/pull/1551) and [#1553](https://github.com/datum-cloud/galactic/pull/1553), plus the harness's BGP reset. It predates [#1560](https://github.com/datum-cloud/galactic/pull/1560) and [#1558](https://github.com/datum-cloud/galactic/pull/1558). |
| Deployment | Images built and the lab deployed from a dedicated worktree of this branch at `3c685792`, with no uncommitted changes                                                                                                                                                                                                                                          |
| Run        | C1's V07 at 08:03 UTC, then C4 from 08:05 to 08:41 UTC with its reruns, native XDP, VLAN offload on, `CNI_SELECT=by-node`                                                                                                                                                                                                                                      |

C1's V07 passed: after a neighbour flush the first reply took the kernel path, and nothing was dropped.

In C4 the BGP reset moved every route onto the VLAN netdevices before any row ran: 24 checks passed, 5 failed (V07, V09, V10, and V15 on each side), 7 were skipped and 1 was N/A. Passed: XM, V01 to V06, V08, V11, V12, V13, V16 (wire, with no tag leakage on any link or at the tenant), V17 for every component, all six V18 invalid configurations, V19 (the compute node auto-detected its fabric side), and POST after the revert to C1.

Each failing row failed the same way on its rerun. Cilium reloaded its netdev programs only at 08:40 and 08:41, during the revert, after every row and rerun, so no failure is a lab artifact of those reloads.

| Row | Finding                                                                                                                                                          | Disposition                                                                                                                                                                                                                                             |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V07 | After a neighbour flush on tagged sides, the edge dropped 3 and then 4 replies as conntrack `INVALID`: they took the kernel's forwarding path, not `edge_return` | Code: [#1555](https://github.com/datum-cloud/galactic/issues/1555)                                                                                                                                                                                      |
| V10 | Same-node delivery through a tagged public side on dfw-worker3 timed out for IPv6 and IPv4                                                                       | Code: [#1556](https://github.com/datum-cloud/galactic/issues/1556), fixed by [#1560](https://github.com/datum-cloud/galactic/pull/1560) after these images                                                                                              |
| V15 | A third VLAN on each side's parent carried traffic from the edge, but none from tr2 or the compute node to the edge                                              | No Galactic defect ([#1557](https://github.com/datum-cloud/galactic/issues/1557)): Cilium drops a VLAN it has not yet adopted. The check is changed to wait for one round trip each way, at most 60 s, before measuring; the final retest below used it |
| V09 | Against the C1 baseline of the smoke pass: 64% to 75% of the tenant throughput, 89% to 92% for NAT, and a p99 latency 9% to 17% higher                           | Accepted cost of generic XDP on a tagged side ([contract §8](../../designs/vlan-transport/contract.md#measurement-and-recovery-targets)); [#1406](https://github.com/datum-cloud/galactic/issues/1406) measures it on hardware                          |

The lab was returned to C1, and every baseline check passed on the first try. The final retest below repeated V07, V10 and V15 after their fixes merged.

## Final C4 retest, December 1, 2026

| Item       | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code       | `b087178d`, since rebased: the epic branch at `f8cf46f2`, with every fix the earlier runs led to: [#1551](https://github.com/datum-cloud/galactic/pull/1551), [#1553](https://github.com/datum-cloud/galactic/pull/1553), [#1558](https://github.com/datum-cloud/galactic/pull/1558), [#1559](https://github.com/datum-cloud/galactic/pull/1559) and [#1560](https://github.com/datum-cloud/galactic/pull/1560). Its tree differs from this report's head only in this report, a probe-stop fix in the interrupt script and three Go test strings |
| Deployment | Images built and the lab deployed from a dedicated worktree of this branch at `b087178d`, with no uncommitted changes, after recovering a lab another session had left part-deployed                                                                                                                                                                                                                                                                                                                                                              |
| Run        | C4 from 15:47 UTC, native XDP, VLAN offload on, `CNI_SELECT=by-node`, rows V07, V10 and V15                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

Every check passed on its first run, so nothing was rerun:

| Row          | Result | Observed                                                                                               |
| ------------ | ------ | ------------------------------------------------------------------------------------------------------ |
| V07          | Pass   | After a neighbour flush on the tagged sides the first reply took the kernel path, with nothing dropped |
| V10          | Pass   | Same-node delivery through dfw-worker3's tagged public side answered for IPv6 and IPv4                 |
| V15 (public) | Pass   | Cilium admitted the third VLAN after 12 s; then 20 of 20 pings each way, 168 frames tagged with its ID |
| V15 (fabric) | Pass   | Cilium admitted the third VLAN after 25 s; then 20 of 20 pings each way, 168 frames tagged with its ID |

While the new VLAN waited, Cilium's "VLAN traffic disallowed by VLAN filter" drop counter rose on both the edge and the compute node, as [#1557](https://github.com/datum-cloud/galactic/issues/1557) found. Cilium reloaded its netdev programs on sjc and dfw while the rows ran, as the VLAN changes caused, and no row failed. The lab was returned to C1 with every baseline check passing.

With this retest, every smoke-pass row in C1 and C4 either passes, is a skip listed above, or is the accepted tagged-side cost of V09.

## First lab run, November 30, 2026

The first run of the full matrix, at the epic branch head plus the harness, stopped during cell C1 because of harness faults. No C1 result counts as acceptance. The run did find the following, by row:

| Row                  | Finding                                                                                                                                          | Disposition                                                                                                        |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------ |
| V11, V13             | `edge_lb` claimed frames whose tag the kernel carried as metadata on the untagged public side. It claimed none whose tag was in packet data.     | Accepted in the [contract's frame handling note](../../designs/vlan-transport/contract.md#frame-handling-per-mode) |
| V17                  | `galactic-nat` reported its uplinks' bond members, not the logical interfaces, as its sides                                                      | Code fix under #1399                                                                                               |
| V18                  | `galactic-gateway` and `galactic-nat` logged each invalid VLAN interface with its rule, but stayed ready                                         | Code fix under #1399 ([#1548](https://github.com/datum-cloud/galactic/pull/1548))                                  |
| V18                  | `galactic-nat` accepted an uplink listed twice                                                                                                   | Contract §1 rule 2 now requires `sides_overlap`; [#1548](https://github.com/datum-cloud/galactic/pull/1548)        |
| V07                  | One `fib_no_neigh` drop on the edge after a neighbour flush, with every flow answered                                                            | Reproduced in the smoke pass: [#1550](https://github.com/datum-cloud/galactic/issues/1550)                         |
| V10, V12, XM, NAA    | Passed                                                                                                                                           | Rerun in the smoke pass                                                                                            |
| V01 to V06, V08, V16 | The traffic checks passed, but no wire capture was summarised and the neighbour check misread its file                                           | Harness faults, fixed                                                                                              |
| V17, V19             | The harness expected a parent on untagged sides and sides the lab does not configure, and unset gateway settings the contract never auto-detects | Harness faults, fixed                                                                                              |
| V21                  | Reverting an untagged side on a plain NIC parent left its addresses on the bond member                                                           | Harness fault, fixed                                                                                               |

The harness faults, all fixed before the smoke pass:

- `capture-stop` interrupted itself through `pkill -f`, so no capture was summarised.
- A revert left an untagged NIC parent's addresses on its bond member, and turned on transmit checksum offload, which containerlab creates off.
- Several checks expected values the contract or the lab does not give.

`verify:nat-active-active`, which had failed once during a lab recovery before this run, passed on the epic branch three times.
