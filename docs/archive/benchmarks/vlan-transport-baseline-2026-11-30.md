# VLAN transport baseline, 2026-11-30

This is the baseline for issue [#1401](https://github.com/datum-cloud/galactic/issues/1401) under epic [#1399](https://github.com/datum-cloud/galactic/issues/1399). It records what the code below does with tagged and untagged transport, checked against the [transport contract](../../designs/vlan-transport/contract.md) and its [acceptance matrix](../../designs/vlan-transport/acceptance.md). A failing or inferred row is discovery evidence, not acceptance. Nothing here qualifies a hardware environment, a staging cell or a release.

| Item          | Value                                                                                                                                                                      |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code          | `epic/1399-vlan-transport` at `352fe3a2`, which carries `main` at `c504549a` plus the contract documents. `main` has since moved; nothing here covers that.                |
| Environment U | veth and 802.3ad bond parents in network namespaces. Run as root in a privileged container on kernel 7.3.3, and in CI's root unit-test job on kernel 7.0.0, on 2026-11-30. |
| Environment L | Not run. The epic moved every lab run to one pass at its end ([#1405](https://github.com/datum-cloud/galactic/issues/1405)). The variant tooling is in place.              |
| Environment H | Not run; [#1406](https://github.com/datum-cloud/galactic/issues/1406).                                                                                                     |

Each answer and row is labelled:

- **Probe-measured**: executed by the kernel probe below.
- **Source-inferred**: read from code at `352fe3a2`, combined with probe results where stated. It is not observed behaviour of a Galactic component.
- **Deferred to #1405 end-of-epic lab pass**: not run here. It is never counted as passed.

No row is lab-measured.

## Answers to the contract's questions

| Question                                                    | Answer                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Label                                              |
| ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| Q1. Where XDP hooks attach for a tagged side                | A VLAN netdevice accepts generic XDP only. Native attach fails with `EOPNOTSUPP`, and the kernel reports it as having no native XDP, so Galactic's gate refuses it first. On `main`, `edgeattach.ResolveTargets` and `natattach.ResolveTargets` keep a VLAN netdevice as the target. A gateway or NAT shard pointed at a tagged side's logical interface therefore fails to attach in native mode. Native hooks have to go on the parent or its members, with the tag handled in the program.                                                                                                                                                                                                                               | Probe-measured; source-inferred for Galactic       |
| Q2. Where the tag is, and whether `XDP_PASS` keeps it       | At XDP the tag is in packet data unless VLAN offload has moved it into metadata: on veth, the sender's transmit offload decides. When it is in metadata the frame looks untagged. At tc on the physical interface or bond it is always in `skb->vlan_tci`. At tc on the VLAN netdevice it is gone. `XDP_PASS` delivered every frame to the correct VLAN netdevice in all 16 mode and offload combinations.                                                                                                                                                                                                                                                                                                                  | Probe-measured                                     |
| Q3. How XDP tells two VLANs on one parent apart             | From packet data it cannot when the tag is in metadata: both VLANs' frames are identical. The device-bound kfunc `bpf_xdp_metadata_rx_vlan_tag` returned the right VID on a veth and a bond member in native mode. It does not load for a VLAN netdevice, does not attach in generic mode, and binds a program to one device, which the shared XDP dispatcher does not do today.                                                                                                                                                                                                                                                                                                                                            | Probe-measured                                     |
| Q4. XDP redirect to a VLAN netdevice; FIB result through it | `bpf_fib_lookup` returns the VLAN netdevice. A native XDP redirect to it drops every frame, since there is no `ndo_xdp_xmit`. A generic redirect transmits it tagged. A redirect to the parent sends it untagged.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Probe-measured                                     |
| Q5. tc `bpf_redirect` to a VLAN netdevice                   | It inserts the tag, on veth and bond parents, with transmit VLAN offload on and off.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Probe-measured; hardware parents deferred to #1406 |
| Q6. Same-node delivery with a tagged public side            | Not reachable on `main` in the contract's configuration, because `edge_lb` cannot attach natively to the public VLAN netdevice (Q1). With the parent named instead and the tag in metadata, `edge_lb` would claim the frame: it checks only the EtherType (`edgedsr.c:1306`), and the probe shows such frames look untagged. It would push the outer header and return `XDP_PASS`, and the tag stays in metadata through `XDP_PASS` (Q2). `usid_ingress` on the bond members then sees it in `skb->vlan_tci` and pops it after decapsulation (`usid.c:4479`). With the tag in packet data, `edge_lb` does not claim the frame at all. Which hook claims the packet first, and the end-to-end result, are deferred to #1405. | Source-inferred from probe results                 |

## Kernel behaviour (environment U)

**Measured.** `TestVLANTransportProbe` (`internal/plumbing/ebpf/vlanprobe`) ran as root in a privileged container on host kernel 7.3.3. Parents are veths, either a single veth (the "NIC" case) or an 802.3ad bond of two veths, with VLANs 101 and 202 on every parent. Every delivery row sends 10 UDP datagrams after a warm-up datagram. Probe programs at each hook record the EtherType in packet data and any tag in metadata: `skb->vlan_tci` at tc, the `bpf_xdp_metadata_rx_vlan_tag` kfunc at XDP. Reproduce with:

```sh
task test:unit-root   # or, without host root, in a privileged container:
CGO_ENABLED=0 go test -c -o vlanprobe.test ./internal/plumbing/ebpf/vlanprobe/
clang -O2 -g -target bpf -c internal/plumbing/ebpf/vlanprobe/testdata/probe.c -o probe.o
docker run --rm --privileged -v "$PWD:/w" -w /w -e VLANPROBE_OBJ=/w/probe.o \
  -e VLANPROBE_REPORT=/w/vlanprobe-report.json fabric-router:latest /w/vlanprobe.test -test.v
```

`VLANPROBE_REPORT` writes every observation as JSON. Two local runs on kernel 7.3.3 produced identical outcomes. CI's root unit-test job on kernel 7.0.0 recorded the same tag representation at every hook and on every wire; the bond spread flows over its members differently. Two delivery counts differed in CI, and the Q4 table notes them.

### Q1: where XDP can attach

| Interface           | Kernel reports native XDP | Native attach | Generic attach | Device-bound program (kfunc) |
| ------------------- | ------------------------- | ------------- | -------------- | ---------------------------- |
| veth (plain NIC)    | yes                       | ok            | ok             | native ok, generic `EINVAL`  |
| 802.3ad bond master | yes                       | ok            | ok             | native ok, generic `EINVAL`  |
| bond member         | yes                       | ok            | ok             | native ok, generic `EINVAL`  |
| VLAN on a veth      | no                        | `EOPNOTSUPP`  | ok             | load fails with `EOPNOTSUPP` |
| VLAN on a bond      | no                        | `EOPNOTSUPP`  | ok             | load fails with `EOPNOTSUPP` |

`edgepreflight.InterfaceSupportsNativeXDP`, the check `xdpattach` runs before a native attach, reports both VLAN netdevices as unsupported. **Source:** `checkNativeXDPSupport` (`internal/plumbing/ebpf/xdpattach/gate.go`) then refuses the whole attach.

### Q2: where the tag is at each hook

Every row below delivered 10 of 10 datagrams on VLAN 101, on VLAN 202 and untagged, with an observing program at XDP on the physical interfaces returning `XDP_PASS`. So `XDP_PASS` always kept enough context for the kernel to deliver to the right VLAN netdevice.

| Sender `tx-vlan-offload` | XDP on the physical interface, native or generic | tc ingress on the physical interface or bond | tc ingress on the VLAN netdevice |
| ------------------------ | ------------------------------------------------ | -------------------------------------------- | -------------------------------- |
| on                       | Frame untagged, no tag in packet data            | Tag in `skb->vlan_tci`                       | No tag                           |
| off                      | Tag in packet data (EtherType `0x8100`)          | Tag in `skb->vlan_tci`                       | No tag                           |

- On veth, the receiver's `rx-vlan-offload` setting changed nothing. The sender's transmit offload decided where the tag was: with it on, the tag crosses the veth as skb metadata. A hardware NIC with receive VLAN offload strips the tag into its descriptor instead. That is the analogous case, but it was not measured here (environment H).
- The tc rows did not depend on either setting. The kernel moves an in-frame tag into metadata before tc ingress runs on the physical interface or bond, and pops it before the VLAN netdevice's tc ingress.
- Generic and native XDP saw the same representation.

### Q3: two VLANs on one parent

With the tag in metadata (sender offload on), XDP on the shared parent sees frames for VLAN 101 and VLAN 202 with identical, untagged packet data. **Packet data alone cannot tell the two VLANs apart.** A device-bound program calling `bpf_xdp_metadata_rx_vlan_tag` read VID 101 and VID 202 correctly on a veth and on a bond member in native mode, and both VLANs still delivered 10 of 10. That kfunc is the only XDP-side discriminator measured. It requires native mode, a driver that implements it (veth does; hardware drivers were not measured) and a program bound to one device. A program shared through the XDP dispatcher across several interfaces is not bound to one device. With the tag in packet data (sender offload off), the VID is readable from the frame.

### Q4: `bpf_fib_lookup` and XDP redirect to a VLAN

A route in B points through B's fabric VLAN (`parent.202`) toward A. A probe on B's ingress interface `bs0` looks the destination up and redirects. The neighbour is warm.

| Program           | Redirect target           | Delivered at A on 7.3.3, both B `tx-vlan-offload` settings | What reached A's wire, on 7.3.3 and 7.0.0 |
| ----------------- | ------------------------- | ---------------------------------------------------------- | ----------------------------------------- |
| XDP, native       | FIB result (`parent.202`) | 0/10                                                       | nothing                                   |
| XDP, generic      | FIB result (`parent.202`) | 10/10                                                      | 802.1Q VID 202                            |
| XDP, native       | the parent                | 10/10                                                      | untagged                                  |
| XDP, generic      | the parent                | 10/10                                                      | untagged                                  |
| tc `bpf_redirect` | FIB result (`parent.202`) | 10/10                                                      | 802.1Q VID 202                            |
| tc `bpf_redirect` | the parent                | 10/10                                                      | untagged                                  |

- `bpf_fib_lookup` returned success with the VLAN netdevice's ifindex, on veth and bond parents, from XDP and from tc.
- A native XDP redirect to that ifindex drops every frame: a VLAN netdevice has no `ndo_xdp_xmit`.
- A generic redirect transmits through the VLAN netdevice and is tagged.
- A redirect to the parent, in either mode, puts the frame on the wire untagged. Nothing inserts the tag on its behalf.

The rows are the same on a single veth and on a bond.

The answer rests on the last column, the frames A's tc probe saw on its physical interfaces. Both kernels agree on it. On the CI kernel, A's UDP listener received none of these redirected datagrams in any row, including the untagged redirects to the parent, and no drop or error counter rose in A's namespace. That points at the probe's receive side on that runner, not at tagging, and it is left unexplained. One run in CI also delivered 9 of 10 on VLAN 101 for the bond, native, offload-on row.

### Q5: tc redirect to a VLAN

`bpf_redirect` from tc to the VLAN netdevice put all 10 datagrams on the wire with VID 202, and A received all 10 on kernel 7.3.3. That held on veth and bond parents, with B's transmit VLAN offload on and off.

### Invalid VLAN netdevices the kernel accepts

**Measured**, for [contract section 5](../../designs/vlan-transport/contract.md#validation): the kernel creates a VLAN with ID 0, an 802.1ad VLAN, and an 802.1Q VLAN stacked on an 802.1ad VLAN. It refuses ID 4095 (`ERANGE`). So infrastructure can hand Galactic every invalid case except ID 4095, and Galactic's own validation ([#1404](https://github.com/datum-cloud/galactic/issues/1404)) has to reject them.

### Probe-rig artifact

A veth sender with transmit checksum offload hands the receiver a frame whose UDP checksum is still partial. A native XDP redirect forwards those bytes as they are, and the far end counts `Udp.InCsumErrors`. The rig turns the sender's checksum offload off. The lab has the same exposure wherever a veth peer's traffic is natively redirected, which the #1405 lab pass should account for.

### Finding: a single 802.1Q tag never reaches tc ingress in the frame

**Probe-measured.** Every frame carrying one 802.1Q tag reached tc ingress on the physical interface or bond with the tag in `skb->vlan_tci`. The sender's offload setting made no difference, because the kernel moves an in-frame tag into metadata before tc runs. The worksheet's [P6](../../designs/vlan-transport/packet-paths.md#p6-tenant-srv6-ingress-fabric-to-tenant) and the contract's section 10 say a tag left in packet data reaches `usid_ingress`'s EtherType check. That did not happen for a single 802.1Q tag on this kernel. It remains possible for frames the kernel does not untag, such as an 802.1ad outer tag or a second tag. Hardware receive paths were not measured.

## Expected result of each path on `main`

**Source-inferred**, from the code at `352fe3a2` combined with the probe results above. "Tag in metadata" is what receive VLAN offload produces, and what a veth produces with the sender's transmit offload on. "Logical selection" names the VLAN netdevice, as the contract requires. "Parent selection" names its parent, the misconfiguration the [contract's section 4](../../designs/vlan-transport/contract.md#failure-this-design-accepts) accepts.

| Path                       | Rows     | Expected on a tagged side                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Owner                                                                                                                      |
| -------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| P1 gateway ingress         | V01      | **Logical selection:** `edge_lb` does not attach (Q1), so no VIP traffic is claimed. **Parent selection, tag in metadata:** claimed, because the frame looks untagged. With a tagged fabric, `bpf_fib_lookup` then returns the fabric VLAN netdevice and the native redirect drops every packet (Q4). **Tag in data:** not claimed (`edgedsr.c:1306`); the kernel handles it.                                                                                                                                     | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                               |
| P2 same-node delivery      | V10      | As Q6: unreachable with logical selection. With parent selection, the tag survives `XDP_PASS` in metadata and `usid_ingress` pops it.                                                                                                                                                                                                                                                                                                                                                                             | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                               |
| P3 DSR return              | V02      | **Backend node:** `usid_egress` redirects to the `public_uplink_table` row, which `srv6.ResolvePublicUplink` fills from the first interface `attach.ResolveInterfaces` lists. With the fabric VLAN named, that is the VLAN netdevice, and a tc redirect to it is tagged (Q5). **Edge:** `edge_return` does not attach to a fabric VLAN (Q1). With parent selection it claims the reply, `bpf_fib_lookup` returns the public VLAN netdevice when the public side is tagged, and the native redirect drops it (Q4). | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                               |
| P4, P5 NAT66 and NAT64     | V03, V04 | `nat_ingress` does not attach to a VLAN netdevice (Q1). With parent selection: claimed when the tag is in metadata. A FIB result naming the other side's VLAN is dropped by the native redirect (Q4). A neighbour miss returns `XDP_PASS`, and the tag survives that (Q2), so a cold neighbour may succeed through the kernel where a warm one fails. That inverts V07's expectation.                                                                                                                             | [#1403](https://github.com/datum-cloud/galactic/issues/1403)                                                               |
| P6 tenant SRv6 ingress     | V05      | `usid_ingress` is tc on the VLAN netdevice and on the bond's members (`expandBondSlaves`). The members see the tag in metadata, and the tag is popped after decapsulation (`usid.c:4479`). Expected to deliver.                                                                                                                                                                                                                                                                                                   | [#1402](https://github.com/datum-cloud/galactic/issues/1402)                                                               |
| P7 tenant SRv6 egress      | V05      | `EgressRouteTable.Register` stores the route's interface, the VLAN netdevice, and a tc redirect to it is tagged (Q5). Expected to deliver.                                                                                                                                                                                                                                                                                                                                                                        | [#1402](https://github.com/datum-cloud/galactic/issues/1402)                                                               |
| P8 control plane           | V06      | Kernel only: BGP, ND and ARP run on the VLAN netdevice. Expected to work.                                                                                                                                                                                                                                                                                                                                                                                                                                         | [#1405](https://github.com/datum-cloud/galactic/issues/1405)                                                               |
| P9 unrelated trunk traffic | V11–V15  | With the tag in metadata, an XDP program on a parent sees every VLAN's frames as untagged (Q3). With parent selection, `edge_lb` and `nat_ingress` would claim VIP- or shard-addressed traffic arriving on any VLAN of that parent. `usid_ingress` on the members likewise does not compare `skb->vlan_tci` with the side's ID before claiming a local SID.                                                                                                                                                       | [#1402](https://github.com/datum-cloud/galactic/issues/1402), [#1403](https://github.com/datum-cloud/galactic/issues/1403) |

The untagged cell C1 is today's lab configuration, which `task verify` exercises. It is not re-measured here.

## Lab rows

Every L row of the [acceptance matrix](../../designs/vlan-transport/acceptance.md) is **deferred to #1405 end-of-epic lab pass**. None is reported as passed. That includes the untagged baselines that the [contract's section 8](../../designs/vlan-transport/contract.md#measurement-and-recovery-targets) assigned to #1401 for the throughput, latency and recovery targets: V09, and V21 to V28 in C1. The tooling below runs each row.

| Rows                 | Cells             | Command, from `deploy/containerlab`                                                                                                                          |
| -------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| V01–V07              | C1–C4, C6         | `task baseline:vlan-transport CELL=<cell> SELECT=logical\|parent OUT=<dir>`                                                                                  |
| V01–V05, offload off | C1–C4             | `task variant:vlan-transport:offload STATE=off`, then the row above                                                                                          |
| Other VLAN IDs       | C4                | the same with `PUB_VID=1234 FAB_VID=3456`                                                                                                                    |
| V10                  | C2 on dfw-worker3 | `VT_SITE=dfw-worker3 scripts/vlan-transport.sh apply C2 <select>`, then `task verify:edge-listener` with `EDGE_CONFORMANCE_UPLINK_DEV=dfw-worker3=bond2.101` |
| V11–V13, V15         | C1, C4            | `ROWS=V11` in `baseline:vlan-transport` (`scripts/vlan-transport-inject.sh`)                                                                                 |
| V23, V24, V27, V28   | C1, C2            | `scripts/vlan-transport-interrupt.sh <dir>`                                                                                                                  |
| V14                  | C5                | No lab cell: the lab's point-to-point links cannot put two sides on one parent. Probe-measured above (Q3).                                                   |

**Checked without the lab:**

- `shellcheck` 0.10.0 reports nothing on the variant scripts or the two changed gateway verify scripts.
- `scripts/vlan-transport.sh plan` printed the planned interfaces and Galactic settings for C1 to C4 and C6 in both selections, for C4 with IDs 1234 and 3456, and for C2 on dfw-worker3.
- `plan` rejected VLAN IDs 0 and 4095, cell C5 and an unknown selection.

## Expected failures and owners

| Expected failure                                                                                                                   | Basis                       | Outcome owner                                                |
| ---------------------------------------------------------------------------------------------------------------------------------- | --------------------------- | ------------------------------------------------------------ |
| Gateway and NAT XDP cannot attach to a tagged side's logical interface in native mode                                              | Q1                          | [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| XDP redirects toward a FIB result that is a VLAN netdevice are dropped in native mode                                              | Q4                          | [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| XDP on a parent cannot tell the side's VLAN from any other VLAN without a device-bound kfunc                                       | Q3                          | [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| A tag carried in packet data bypasses `edge_lb`, `edge_return` and `nat_ingress` classification                                    | Source, Q2                  | [#1403](https://github.com/datum-cloud/galactic/issues/1403) |
| `usid_ingress` claims local SIDs from any VLAN on the members it is attached to                                                    | Source                      | [#1402](https://github.com/datum-cloud/galactic/issues/1402) |
| Resolving a VLAN to its parent, members and ID for XDP targets; per-side diagnostics                                               | Source (`ResolveTargets`)   | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| The kernel accepts VLAN ID 0, 802.1ad and stacked VLANs, so only Galactic validation can reject them                               | Probe                       | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |
| One cluster-wide `galactic-cni` DaemonSet cannot name a tagged side when the same interface plays a different side on another node | Variant tooling (see below) | [#1404](https://github.com/datum-cloud/galactic/issues/1404) |

The last row comes from building the lab variant. On sjc, `bond0` is the public side on the edge node and the fabric side on the compute node, so one `GALACTIC_CNI_EBPF_INTERFACES` value names the right interface on both only while both are untagged. The variant works around it by giving the edge node its own copy of the DaemonSet. A deployment that tags one side meets the same limit.

## Gaps

| Gap                                                                                                                          | Owner                                                                                                                                                  |
| ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Every L row, including the untagged recovery, throughput and latency baselines                                               | [#1405](https://github.com/datum-cloud/galactic/issues/1405) end-of-epic lab pass                                                                      |
| Galactic components in generic XDP mode: `xdpmode` selects generic only when a `bnxt_en` NIC is present, and has no override | A separate task under [#1399](https://github.com/datum-cloud/galactic/issues/1399) adds a host-wide override; kernel behaviour is probe-measured above |
| Hardware NIC drivers: receive and transmit VLAN offload, native XDP, the metadata kfunc, every H row                         | [#1406](https://github.com/datum-cloud/galactic/issues/1406)                                                                                           |
| Active-backup bonds; the probe and the lab build 802.3ad only                                                                | [#1405](https://github.com/datum-cloud/galactic/issues/1405) (lab harness) and [#1406](https://github.com/datum-cloud/galactic/issues/1406)            |
| C5 in the lab: a shared parent that reaches both the external router and a compute node                                      | [#1405](https://github.com/datum-cloud/galactic/issues/1405); needs a switch or bridge node in the topology                                            |
| Worker-branch paths W1 to W4                                                                                                 | The [#1430](https://github.com/datum-cloud/galactic/issues/1430) reconciliation                                                                        |

## Proposed task and estimate refinements

These are proposals for the epic coordinator. The issues themselves are unchanged.

- **[#1402](https://github.com/datum-cloud/galactic/issues/1402), TC forwarding.** The tc paths are expected to work: the tag reaches tc in metadata (probe), `usid_ingress` pops it, and a tc redirect to a VLAN netdevice tags. Narrow the task to:
  - per-side VLAN filtering in `usid_ingress` (the P9 row);
  - removing or re-scoping the in-frame tag case (see the finding above);
  - confirming that `ResolvePublicUplink` picks the tagged side's VLAN netdevice.

  Estimate: small to medium, down from the current one.
- **[#1403](https://github.com/datum-cloud/galactic/issues/1403), gateway and NAT.** This carries most of the work. It needs:
  - XDP attached to the parent or members, with the side's VLAN context;
  - classification that reads the VID: in-frame parsing, plus the metadata kfunc where a driver offers it, which requires device-bound programs that the shared XDP dispatcher does not load today;
  - transmit that pushes the tag in the program and redirects to the parent or member, as the Worker branch's `vlan_push_if_needed` does, because a native redirect to a VLAN netdevice drops (Q4);
  - a defined `XDP_PASS` fallback.

  Estimate: large, up from the current one. The dispatcher design decision should be made first.
- **[#1404](https://github.com/datum-cloud/galactic/issues/1404), configuration and lifecycle.** It should cover:
  - resolving a VLAN netdevice into its parent, members and ID for XDP;
  - validation for VLAN ID 0, 802.1ad and stacked VLANs, which the kernel accepts;
  - per-node interface selection for `galactic-cni`;
  - per-side diagnostics.

  Estimate: medium, about unchanged.
- **[#1405](https://github.com/datum-cloud/galactic/issues/1405), automation.** It now also owns:
  - every deferred L row and the untagged recovery, throughput and latency baselines;
  - a C5 topology;
  - an active-backup cell;
  - generic-mode runs, once the mode override exists.

  The variant tooling here is its starting point. Estimate: up by the lab pass.
- **[#1406](https://github.com/datum-cloud/galactic/issues/1406), hardware.** Add the metadata kfunc's support on the target NIC drivers. Q3's design depends on it.
