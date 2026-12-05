# Tailscale client addressing for gVPC tailnets

This is the feasibility result (#1607) for the Tailscale client access to gVPCs epic (#1605). It records whether the stock Tailscale client accepts gVPC addressing, and the client behaviour the tailnet control server (#1608) and provider (#1609) are built around. The tailnet design gives each device a gVPC IPv6 `/128` outside Tailscale's ranges and no IPv4 address. Each device has one peer, its shard's provider, whose AllowedIPs are the provider's own `/128` and the gVPC destinations the device may reach.

The client accepts this addressing. It has one condition: it must accept subnet routes.

## Result

Results are for `tailscale.com` v1.102.5, the version pinned in `go.mod`.

| Behaviour                                                                                | Result                                                                           |
| ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Device applies a self `/128` from a global gVPC prefix, with no IPv4 address             | Applied; the client reports only that address                                    |
| Device applies a self `/128` from a ULA outside `fd7a:115c:a1e0::/48`                    | Applied                                                                          |
| Device sends to the provider's own `/128`                                                | Delivered, with the device's `/128` as source                                    |
| Provider replies to the device's `/128`                                                  | Delivered                                                                        |
| Device sends to a gVPC destination in the provider's AllowedIPs, route acceptance on     | Delivered to the provider                                                        |
| Device sends to a gVPC destination in the provider's AllowedIPs, route acceptance off    | Not delivered; the client installs no route                                      |
| A peer sends with a source outside the AllowedIPs the provider's netmap gives that peer  | Dropped by the provider's engine after decryption, before its packet filter      |

### Route acceptance is required

The client sorts each AllowedIPs entry of a peer into the peer's own addresses or its subnet routes ([`net/routemanager/routemanager.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/net/routemanager/routemanager.go#L423)). An entry counts as the peer's own only if it is a single Tailscale-range IP or equals one of the peer's `Addresses`. Every other entry is a subnet route, and the client installs subnet routes only when the `RouteAll` preference is set.

The provider's own `/128` is in both its `Addresses` and its AllowedIPs, so it is always reachable. The gVPC destinations are subnet routes, so they need `RouteAll`. `RouteAll` is on by default for Windows, Android, iOS and the sandboxed macOS app, and off for Linux and macOS `tailscaled` ([`ipn/prefs.go`](https://github.com/tailscale/tailscale/blob/v1.102.5/ipn/prefs.go#L789)). On those, a device must join with:

```sh
tailscale up --login-server <tailnet-control URL> --authkey <key> --accept-routes
```

Without `--accept-routes`, the device registers and reaches its provider's `/128`, but no gVPC workload. The tailnet control server therefore puts gVPC destinations in the provider's AllowedIPs only.

Listing the destination prefixes in the provider's `Addresses` as well would also make them routable without `RouteAll`. The design doesn't use it. That behaviour is an undocumented detail of the client, and other client code expects `Addresses` to hold single addresses.

### Other findings

- `tailscale.com` v1.104.0 and later require Go 1.27. v1.102.5 is the newest release that builds with Go 1.26. Upgrading the pin also means upgrading Galactic's Go version.
- `testcontrol` from `tailscale.com/tstest/integration` rewrites every node's addresses to `100.64.0.0/10` and `fd7a:115c:a1e0::/48` in each map response, so it can't serve gVPC addresses. The harness uses its `AltMapStream` hook to serve its own netmaps. testcontrol then stops copying each node's endpoints, home DERP region and disco key into its peers' netmaps, so the harness copies them itself. A control server that omits them leaves the peers unable to reach each other.
- Source enforcement is WireGuard's AllowedIPs check on the receiving engine. #1609's provider gets it by setting each device peer's AllowedIPs to that device's `/128`.

## Run it

From the repository root:

```sh
go test -race ./tests/tailnetfeasibility/
```

`task test:unit` runs the package as well. The tests need no privileges and no network access: every node, the control server and a DERP server run in the test process on loopback.

`TestGVPCRoutesNeedRouteAll` pins the route-acceptance requirement. If it fails after a `tailscale.com` upgrade, the client has changed how it classifies AllowedIPs, and the `--accept-routes` requirement should be reviewed.

## How the tests work

[`tests/tailnetfeasibility`](../../tests/tailnetfeasibility) runs `tsnet` nodes, the full client backend in userspace, against `testcontrol`. A `tsnet` node stands in for the provider; it is not the #1609 provider. The provider's packet filter admits only its own `/128`. The tests read the provider's debug capture, which records a received packet after WireGuard decryption and before the packet filter. A captured packet to a gVPC destination therefore reached the provider's engine, and the filter drops it without forwarding it off the host.

## Not covered

- OS route, interface and DNS integration on each platform. `tsnet` uses a userspace network stack and installs no OS routes, so the tests don't show how each platform's client installs a `/128` and gVPC routes outside Tailscale's ranges.
- Client versions other than v1.102.5.
- MagicDNS, DERP fallback and the other features #1605 leaves out of scope.
