# External tailnet subnet routing

This is the feasibility result (#1629) for the external tailnet access to gVPCs epic (#1628). In external mode, a `tailnet-provider` instance joins a customer's tailnet on Tailscale's service as a subnet router for the gVPC. Datum runs neither the control server nor the tailnet's devices. This page records whether the provider's engine, `datapath.Engine` running the pinned `tailscale.com` client over the filtering TUN that #1605 delivered, can do that job. It also lists the limits of Tailscale's service the design relies on.

The engine works as a subnet router on a tailnet it doesn't control. It routes in both directions without rewriting either address, and its own netmap shows which node is primary. The tailnet's control server, not the engine, chooses the primary. #1632, #1633 and #1634 can start on the existing design.

## Result

Results are for `tailscale.com` v1.102.5, the version pinned in `go.mod`, against `testcontrol` from that module.

| Behaviour                                                                                    | Result                                                                                       |
| -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Engine registers with a tagged, pre-authorized, ephemeral auth key                           | Registered; the node carries the requested tag                                               |
| Engine advertises an IPv6 prefix with `Engine.SetRoutes`, and the control server approves it | The engine's netmap lists the prefix as its primary route                                    |
| Tailnet peer sends to an address in the prefix                                               | Written to the engine's TUN unchanged, with the peer's `fd7a:115c:a1e0::/48` source          |
| Reply from the prefix to the peer                                                            | Delivered to the peer unchanged, with the prefix address as source                           |
| Another engine on the tailnet that doesn't advertise the prefix                              | Receives none of the peer's packets for the prefix                                           |
| Two engines advertise the same approved prefix                                               | Exactly one reports itself primary; the other lists that engine as the prefix's primary peer |
| The primary engine stops                                                                     | The other engine's netmap reports it primary                                                 |
| Registration with an unknown or expired key                                                  | `StartEngine` fails with an error wrapping `datapath.ErrCredentialsRejected`                 |
| Control server unreachable, or registration rate limited                                     | `StartEngine` fails, and the error does not wrap `ErrCredentialsRejected`                    |

### No address is rewritten, and no setting is needed

Tailscale's subnet routers apply source NAT to routed traffic by default ([Subnet routers](https://tailscale.com/kb/1019/subnets): "Subnet routers use Source Network Address Translation (SNAT) by default"). That NAT is a Linux netfilter rule. The client's `NoSNAT` preference reaches the OS router as `SNATSubnetRoutes` ([`ipn/ipnlocal/local.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/ipn/ipnlocal/local.go#L6532)), and only the Linux OS router acts on it ([`wgengine/router/osrouter/router_linux.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/wgengine/router/osrouter/router_linux.go#L521-L532)). Tailscale documents the flag as Linux-only.

The engine runs on `tsnet`, which gives the userspace engine no OS router, so it uses the no-op router ([`wgengine/userspace.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/wgengine/userspace.go#L320-L322)). With a custom TUN, `tsnet` also leaves routed packets out of its userspace network stack and passes them to the TUN ([`tsnet/tsnet.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/tsnet/tsnet.go#L875-L884)). The engine therefore writes a peer's packet to the filtering TUN with its source intact, and writes a reply to the peer with the gVPC source intact. The engine needs no `NoSNAT` setting, and setting one would change nothing.

### The control server chooses the primary

The client doesn't elect a primary router. The control server marks the routes each node is primary for in the node's `PrimaryRoutes`, in its own netmap and in its peers' netmaps. It adds them to that node's AllowedIPs in its peers' netmaps. The client reports both in its status, and `Engine.Netmap` now returns them as `Netmap.PrimaryRoutes` and `Peer.PrimaryRoutes`.

Tailscale's default route selection is active-passive. It "selects the eligible connector that joined the tailnet first", and on failure "selects the next eligible connector in oldest-first order" ([Route selection](https://tailscale.com/docs/features/route-selection)). The same page says failover after `tailscale down` "can take about 15 seconds", and longer after a network partition. #1634's handover must follow the netmap, not predict it from join order.

`testcontrol` models neither route approval nor primary election: it serves as primary whatever the test sets with `SetSubnetRoutes`. The test harness adds both. A node is online while its map stream is open, and each approved prefix goes to the oldest online node advertising it, which keeps it until it goes offline. The tests therefore prove that the engine reports what the control server decides, and that its routing follows that decision. They don't prove the timing of Tailscale's own failover.

### Rejected credentials

The client receives any refusal of its auth key as the register response's error ([`control/controlclient/direct.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/control/controlclient/direct.go#L883-L884)). `tsnet.Server.Up` returns it as text, `tsnet.Up: backend: <message>` ([`tsnet/tsnet.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/tsnet/tsnet.go#L552-L553)), and drops the error's type. The client cannot tell an unknown key from an expired or revoked one, so neither can `StartEngine`. `testcontrol` accepts a single key, so the expired case in the tests is a key the server no longer accepts.

The classification is a heuristic on that text. In v1.102.5, two other errors arrive through the same path:

- An HTTP 429 to the register request: "node registration rate limited; will retry after …" ([`control/controlclient/direct.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/control/controlclient/direct.go#L857-L861)). The client retries on its own.
- A tailnet that requires logging, described in the next section.

`StartEngine` wraps `ErrCredentialsRejected` for every backend message except those two. `TestExternalRejectedCredentials` and `TestClassifyUpError` pin the behaviour. If either fails after a `tailscale.com` upgrade, the client has changed how it reports login errors.

### Tailnets with network flow logs refuse the engine

The engine turns off log uploads to Tailscale (`envknob.SetNoLogsNoSupport`). When a tailnet has network flow logs on, its netmap carries the data-plane audit log capability, and a client with no logs stops itself: it sets `WantRunning` to false and reports "tailnet requires logging to be enabled" ([`ipn/ipnlocal/local.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/ipn/ipnlocal/local.go#L2005-L2020)). External mode therefore cannot join a customer tailnet that has network flow logs on unless the engine uploads logs. The external mode provider treats this case as a start failure that it retries with backoff, never as rejected credentials ([Provider in external mode](external-tailnet.md#provider-in-external-mode)). Reporting it under a reason of its own needs a new `ExternalTailnetReport` rejection value. The tests don't cover it, because the capability arrives in a netmap after registration, which `Up` does not reliably observe before it returns.

## Limits of Tailscale's service

The design relies on these documented limits. Each is quoted from Tailscale's documentation as it read when this page was written; Tailscale may change them.

| Limit                               | What Tailscale documents                                                                                                                                                                                                                                                                             | Source                                                                                                                |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Auth key lifetime                   | Between 1 and 90 days, 90 by default: "If you don't specify an expiry time, the auth key will expire after the maximum of 90 days."                                                                                                                                                                  | [Auth keys](https://tailscale.com/kb/1085/auth-keys)                                                                  |
| A device after its auth key expires | "If an auth key expires, any device authorized by it remains authorized until its node key expires." An instance that restarts registers as a new ephemeral node, so it needs a key that is still valid.                                                                                             | [Auth keys](https://tailscale.com/kb/1085/auth-keys)                                                                  |
| Key properties                      | Reusable, ephemeral, pre-approved and tags are set on the key. Pre-approved authorizes a device when device approval is on; tags apply to every device that registers with the key.                                                                                                                  | [Auth keys](https://tailscale.com/kb/1085/auth-keys)                                                                  |
| Tagged nodes don't expire           | When a device is tagged and authenticates, "the tagged device's key expiry is disabled by default".                                                                                                                                                                                                  | [Tags](https://tailscale.com/kb/1068/tags)                                                                            |
| Ephemeral node removal              | "Ephemeral devices are auto-removed anywhere normally from 30 to 60 minutes after the last activity." Tailscale says the timeframe is subject to change.                                                                                                                                             | [Ephemeral nodes](https://tailscale.com/kb/1111/ephemeral-nodes)                                                      |
| Route approval                      | Advertised routes must be enabled in the admin console unless `autoApprovers` approves them. A tag can be an auto approver, and Tailscale recommends one. Auto-approval applies when a route is first advertised; a later policy change "does not retroactively approve existing unapproved routes". | [Subnet routers](https://tailscale.com/kb/1019/subnets), [Policy syntax](https://tailscale.com/kb/1337/policy-syntax) |
| Primary selection and failover      | Active-passive by default, oldest eligible node first; failover after `tailscale down` "can take about 15 seconds".                                                                                                                                                                                  | [Route selection](https://tailscale.com/docs/features/route-selection)                                                |

## Run it

From the repository root:

```sh
go test -race -run 'TestExternal' ./internal/edge/tailnet/datapath/
```

`task test:unit` runs them as well. The tests need no privileges and no network access: the engines, the tailnet peer, the control server and a DERP server run in the test process on loopback.

## How the tests work

[`internal/edge/tailnet/datapath/external_test.go`](../../internal/edge/tailnet/datapath/external_test.go) runs `datapath.Engine` instances over fake packet devices and a stock `tsnet` client as the tailnet peer. Unlike the hosted-mode engine tests, they use `testcontrol`'s own map stream, which assigns Tailscale-range addresses, so the netmaps match those of a customer's tailnet. The server requires an auth key and grants the tag each engine requests. Its `HoldMapRequest` hook tells the harness which routes each node advertises and when its map stream opens and closes, which drives the primary election described above.

Each engine's filtering TUN admits the peer's tailnet `/128` to the gVPC prefix, so only the tailnet's routing decides which engine receives a packet. A packet counts as unchanged when the bytes written to the receiving side equal the bytes sent.

## Not covered

- Tailscale's real control server: its approval flow, its failover timing, and the text of its refusals.
- Device approval. `testcontrol` doesn't tie machine authorization to the key, so the tests don't show a pre-approved key skipping it.
- The tailnet ACL, which these tests leave open. `TestExternalACLDenied` covers ACL denials ([data path](external-tailnet.md#data-path)).
- Removal of ephemeral nodes. `testcontrol` keeps a stopped node.
- Client versions other than v1.102.5.
