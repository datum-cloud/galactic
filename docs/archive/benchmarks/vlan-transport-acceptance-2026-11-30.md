# VLAN transport lab acceptance

This is the environment L report for issue [#1405](https://github.com/datum-cloud/galactic/issues/1405) under epic [#1399](https://github.com/datum-cloud/galactic/issues/1399). It checks the [transport contract](../../designs/vlan-transport/contract.md) against the [acceptance matrix](../../designs/vlan-transport/acceptance.md) in the containerlab lab. A lab result does not qualify hardware, a staging cell or a release.

## Scope

The smoke pass runs cells C1 and C4, native XDP, VLAN offload on, rows XM, NAA, V01 to V20 and POST, as the [lab scope](../../designs/vlan-transport/acceptance.md#lab-scope-for-1405) sets out. Every other cell, XDP mode and offload setting, and the reconfiguration and recovery rows V21 to V28, are gaps for [#1406](https://github.com/datum-cloud/galactic/issues/1406), not passes.

```sh
cd deploy/containerlab
task verify:vlan-transport CELL="C1 C4" ROWS="XM NAA V01-V20 POST" XDP_MODES=native OFFLOADS=on CNI_SELECT=by-node
```

A failure that loses only a few TCP flows of the gateway ingress check, and passes on its one rerun, is recorded as FLAKE under lab bug [#1483](https://github.com/datum-cloud/galactic/issues/1483). Any other failure, or a second one, is FAIL.

## Smoke pass results

> [!NOTE]
> Not run yet. This section gets the pinned revisions, the deploy path, the host load, and each row's expected and observed result from the harness's `report.md`.

## First lab run, 2026-11-30

The first run of the full matrix, at the epic branch head plus the harness, stopped during cell C1 because of harness faults. No C1 result counts as acceptance. The run did find the following, by row:

| Row                  | Finding                                                                                                                                          | Disposition                                                                                                        |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------ |
| V11, V13             | `edge_lb` claimed frames whose tag the kernel carried as metadata on the untagged public side. It claimed none whose tag was in packet data.     | Accepted in the [contract's frame handling note](../../designs/vlan-transport/contract.md#frame-handling-per-mode) |
| V17                  | `galactic-nat` reported its uplinks' bond members, not the logical interfaces, as its sides                                                      | Code fix under #1399                                                                                               |
| V18                  | `galactic-gateway` and `galactic-nat` logged each invalid VLAN interface with its rule, but stayed ready                                         | Code fix under #1399 ([#1548](https://github.com/datum-cloud/galactic/pull/1548))                                  |
| V18                  | `galactic-nat` accepted an uplink listed twice                                                                                                   | Contract §1 rule 2 now requires `sides_overlap`; [#1548](https://github.com/datum-cloud/galactic/pull/1548)        |
| V07                  | One `fib_no_neigh` drop on the edge after a neighbour flush, with every flow answered                                                            | Not rerun; the smoke pass checks it again                                                                          |
| V10, V12, XM, NAA    | Passed                                                                                                                                           | Rerun in the smoke pass                                                                                            |
| V01 to V06, V08, V16 | The traffic checks passed, but no wire capture was summarised and the neighbour check misread its file                                           | Harness faults, fixed                                                                                              |
| V17, V19             | The harness expected a parent on untagged sides and sides the lab does not configure, and unset gateway settings the contract never auto-detects | Harness faults, fixed                                                                                              |
| V21                  | Reverting an untagged side on a plain NIC parent left its addresses on the bond member                                                           | Harness fault, fixed                                                                                               |

The harness faults, all fixed before the smoke pass:

- `capture-stop` interrupted itself through `pkill -f`, so no capture was summarised.
- A revert left an untagged NIC parent's addresses on its bond member, and turned on transmit checksum offload, which containerlab creates off.
- Several checks expected values the contract or the lab does not give.

`verify:nat-active-active`, which had failed once during a lab recovery before this run, passed on the epic branch three times.
