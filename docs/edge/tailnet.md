# Tailnet

A tailnet lets a stock Tailscale client join one VPC. Each device gets an IPv6 `/128` inside the VPC, so devices, workloads and MASQUE clients reach each other by ordinary VPC routing, under the VPC's `TrafficPolicy`. Two components serve it, and both use the [Edge provider contract](provider-contract.md) without changing it:

- `tailnet-control`, the Tailscale coordination server;
- `tailnet-provider`, an Edge provider using `PacketAccess`, `PrefixReachability` and `PublicListener`.

Status: the resources, the address allocator, the `EdgeService` derivation, the control server, the provider data path and the slot listeners exist (`api/v1alpha1/tailnet_types.go`, `internal/edge/tailnet`, `internal/edge/tailnet/control`, `internal/edge/tailnet/datapath`, `internal/edge/tailnet/edgeprovider`, `cmd/tailnet-control`, `cmd/tailnet-provider`). `config/tailnet` packages both, and [Tailnet service](tailnet-service.md) installs them. The engines do not yet send and receive on their slot's listener ([#1620](https://github.com/datum-cloud/galactic/issues/1620)). This page is the design they implement.

## Resources and writers

All three resources live in the VPC's namespace.

| Resource         | Spec writer       | Status writer     | Holds                                                                                                         |
| ---------------- | ----------------- | ----------------- | ------------------------------------------------------------------------------------------------------------- |
| `Tailnet`        | platform          | allocator         | VPC, device `/80`, shard size, allowed destinations, traffic policy, device key expiry                        |
| `TailnetDevice`  | `tailnet-control` | none              | tailnet name and UID, node key, shard, `/128`, allowed destinations, enabled flag, expiry                     |
| `TailnetAuthKey` | platform          | `tailnet-control` | tailnet name and UID, SHA-256 digest of the key, reusable or single use, expiry; status records the first use |
| `EdgeService`    | `tailnet-control` | Edge core         | derived from the `Tailnet`: provider, VPC, shards as prefixes, traffic policy references                      |

The [generated API reference](../api/galactic.md) lists every field and validation rule. The fields that identify an object are immutable:

- on a `Tailnet`: the VPC, the device prefix and the shard size;
- on a `TailnetDevice`: the tailnet, the node key, the shard and the address;
- on a `TailnetAuthKey`: the tailnet, the digest and the reusable flag.

A key is stored only as its digest. Whoever creates a key sees it once; nothing in the API can recover it.

## Shards and slots

A tailnet's device prefix is a `/80` inside the VPC. It splits into `/96` shards. Shard `i` sets bits 80 to 95 of the prefix to `i`. Each shard is one `EdgeRoute`, held by one provider instance, so the number of routes grows with shards, not devices.

A tailnet uses its first 64 shards, each with 1024 slots:

- **Index.** `Tailnet.status.nextDeviceIndex` counts the addresses issued. It only increases: the API refuses a status write that lowers it.
- **Address.** Index `n` maps to shard `n / 1024` and slot `n % 1024 + 1`. The slot is the low 32 bits of the address. Slot 0, the shard's first address, is never issued.
- **Spill.** Shard 0 fills first. When it is full, the next device lands in shard 1.
- **Exhaustion.** After 65,536 addresses the tailnet issues no more. `Allocate` returns `ErrExhausted` and writes nothing.
- **No reuse.** An address is issued once per tailnet object; a recreated tailnet is a new one (see [Ownership](#ownership)). A deleted device's address, or one issued to a registration that never completed, stays unused.

`Allocate` updates the status counter with a `resourceVersion` precondition and retries on conflict, so two control server replicas never issue one address. The control server creates the `TailnetDevice` after the counter write succeeds.

### Why 64 shards

`EdgeService.spec.prefixes` holds at most 64 prefixes, and the tailnet's grant lists each shard, so a tailnet can never use more than 64 shards. The derived `EdgeService` grants all 64 when it is created. Granting them as they fill would change the service's spec each time, and every change re-admits all of the service's attachments and routes under the new generation. A tailnet that needs more than 65,536 addresses in its life needs a new tailnet.

## The tailnet's EdgeService

`DesiredEdgeService` derives one `EdgeService` per `Tailnet`, with the same name and namespace:

- `providerRef`: the tailnet provider, given by the control server's configuration;
- `vpcRef`: the tailnet's;
- `capabilities`: `PacketAccess` and `PrefixReachability`;
- `prefixes`: the 64 shards;
- `clientPool`: the last `/96` of the device prefix, which no shard uses, for the provider's `PacketAccess` attachments;
- `trafficPolicy`: copied from the tailnet;
- an owner reference to the `Tailnet`, so deleting the tailnet deletes the grant.

`UpdateEdgeService` copies the traffic policy onto an existing service, and adds the client pool to one issued without it. The API fixes a pool once set. The provider, VPC, capabilities and prefixes stay as first issued.

The per-slot ingress `EdgeService` behind each listener is separate; see [Slot listeners](#slot-listeners).

## Revocation

Each of these stops a device forwarding. The control server and provider Tasks build the actors; until they land, nothing acts on these events.

| Event                                                     | Who acts                                                                                                                                                           |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `TailnetDevice` deleted, or `enabled: false`              | the provider removes the device's peer                                                                                                                             |
| `TailnetDevice.spec.expiresAt` passes without renewal     | the provider removes the peer; the device must register again                                                                                                      |
| `TailnetAuthKey` expired, deleted or single use and spent | the control server refuses new registrations with it                                                                                                               |
| `Tailnet` deleted                                         | garbage collection deletes its `EdgeService`, devices and keys through the owner references their writers set; deleting the `EdgeService` revokes every attachment |
| `Tailnet` recreated under the same name                   | the control server and provider refuse every device and key whose tailnet UID is not the new tailnet's, until garbage collection removes them                      |
| `Tailnet.spec.trafficPolicy` changed                      | the new policy applies through the `EdgeService`                                                                                                                   |

### Ownership

Every device and key names its tailnet by name and UID, both immutable. Its writer also gives it an owner reference to the `Tailnet` (`OwnerReference` in `internal/edge/tailnet`), as the derived `EdgeService` has. Two rules follow:

1. Deleting a tailnet deletes its devices, keys and `EdgeService`.
2. A tailnet recreated under an old name gets a new UID and starts its counter at 0. Old devices and keys that garbage collection has not yet removed fail `CheckReference`. They register nothing and forward nothing in the new tailnet, so an address the new tailnet issues is never held by a live device of the old one.

Addresses are unique per tailnet UID, not per name.

An expired or deleted key does not revoke the devices it registered. To remove them, delete or disable each device.

## Control server

`tailnet-control serve` speaks the Tailscale control protocol. It is built on the `tailscale.com` packages pinned in `go.mod` (`control/controlbase`, `control/controlhttp/controlhttpserver`, `tailcfg`, `types/key`): `/key`, the `/ts2021` Noise upgrade, then `/machine/register` and the `/machine/map` long-poll over HTTP/2 inside the Noise connection. It also issues each tailnet's `EdgeService`.

One server serves every tailnet. The auth key a client presents picks the tailnet, so every device uses the same login server URL:

```sh
tailscale up --login-server <tailnet-control URL> --authkey <key> --accept-routes
```

`--accept-routes` is needed on Linux and macOS `tailscaled`; [Tailscale client addressing](tailnet-client.md) explains why.

### Registration

| Client                    | Auth key                                 | What the server checks                                                                                                                                                                                                                        | Result                                                                                                                                                                        |
| ------------------------- | ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Device                    | a `TailnetAuthKey`'s key                 | the key's SHA-256 matches one key; the key is unexpired, and unspent if single use; its tailnet reference passes `CheckReference`                                                                                                             | `Allocate` issues an address, a `TailnetDevice` is created with the owner reference, the machine and auth key names and an expiry of `deviceKeyExpiry`, then the key is spent |
| Device already registered | a usable key of the same tailnet         | the same machine key registered it                                                                                                                                                                                                            | the expiry is renewed; the address stays                                                                                                                                      |
| Provider pod              | `provider:<namespace>/<tailnet>:<token>` | a TokenReview of the projected ServiceAccount token for audience `tailnet-control` returns the provider's ServiceAccount, bound to a pod; `EdgeInstance` `ei-<podUID>` exists for this provider; the tailnet's `EdgeService` is the tailnet's | the node's keys are recorded on the tailnet's `EdgeService` in the annotation `tailnet.galactic.datumapis.com/node.<instance>`; each instance and tailnet is its own node     |
| Any registered node       | none                                     | the node key is registered and the device is unexpired                                                                                                                                                                                        | accepted, as after a client restart                                                                                                                                           |
| Any registered node       | logout                                   | the same machine key registered it                                                                                                                                                                                                            | a device's `TailnetDevice` is deleted; a provider node's annotation is removed                                                                                                |

Every refusal happens before an address is allocated. A single-use key is spent under a `resourceVersion` precondition only after its device exists, so a failed registration leaves the key usable, and of two clients racing with one key, the loser's device is removed. A client that lost the response to its registration may retry with its spent key for one minute; the server answers it without renewing the device. A client below capability version 124 is refused with a message naming the minimum (`--min-capability-version`); from 124 on, cryptokey routing is mandatory in the client. A client that rotates its node key gets a new device and a new address.

### Netmaps

- A device's only peer is the accepted holder of its shard: the instance in `EdgeRoute.status.accepted` while the route's `Accepted` condition is True. The peer's address is the shard's first address, slot 0, and its AllowedIPs are the tailnet destinations the device may send to. A device that is disabled or expired, or whose shard has no registered holder, has no peer.
- A holder's addresses are slot 0 of each shard it holds. Its peers are the enabled, unexpired devices in those shards, each with AllowedIPs of exactly its `/128`.
- Peers are read only from the node's own `Tailnet`, by UID.
- Every change to a `Tailnet`, `TailnetDevice`, `EdgeRoute`, `EdgeService` or `EdgeInstance` makes each open stream rebuild its netmap. A stream sends only when its netmap changed, so a holder change reaches only that shard's devices. A device or holder expiry wakes the stream without an API change.
- A device's stream ends when its `TailnetDevice` is deleted or expires; a provider's ends when its `EdgeInstance` is gone.
- With `--slots` set, a device sees its holder at the holder's [slot listener](#slot-listeners): each `--slot-addresses` address at `--slot-base-port` plus the slot, the ordinal ending the holder pod's name. The endpoint moves when the holder does. Without `--slots`, a holder's endpoints are the ones its provider reports. No DERP map is served.

### Replicas

Device and key state is in the API. Live session state is in memory: disco keys, endpoints and open map streams. One replica serves, the leader elected through the `tailnet-control` Lease; the others are not ready. When leadership moves, clients reconnect to the new leader and report their endpoints again.

### Metrics

`tailnet-control serve` serves `galactic_tailnet_control_*` on `--metrics-listen` (port 9189, plain HTTP).

| Metric                                         | Type    | Labels                   | Meaning                                                          |
| ---------------------------------------------- | ------- | ------------------------ | ---------------------------------------------------------------- |
| `galactic_tailnet_control_registrations_total` | counter | `registration`,`outcome` | Registrations by kind (`device`, `provider`, `resume`, `logout`) |
| `galactic_tailnet_control_map_streams`         | gauge   | none                     | Map long-polls held open                                         |

`outcome` is `ok`, `refused` (a request the client may not make) or `failed` (an API error; the client retries).

## Provider

`tailnet-provider` runs one Edge provider instance per pod, following the [provider contract](provider-contract.md):

1. It registers the pod's `EdgeInstance` and holds its lease.
2. For each `EdgeService` of its provider that a `Tailnet` controls, it requests one `PacketAccess` attachment.
3. Once galactic-edge programs an attachment, it starts one WireGuard engine on the attachment's packet device.
4. It claims the `EdgeRoute` of each shard assigned to its slot.

On `SIGTERM` it stops forwarding, then releases its routes, deletes its attachments and releases its lease.

### Shards and slots

The provider runs as a StatefulSet. Pod `i` of `N` (`--slot`, taken from the pod name by default, and `--slots`) claims shard `j` of every tailnet when `j mod N = i`. It claims only shards in use: those in which the tailnet has issued an address.

### Engines

Each attachment's engine is a `tsnet` server from the pinned `tailscale.com`, running over a filtering TUN device on the attachment's packet device.

- **Registration.** The engine registers with `tailnet-control` as the tailnet's provider node, with the auth key `provider:<namespace>/<tailnet>:<token>`. The token is the pod's projected ServiceAccount token for `tailnet-control` (`--control-token`).
- **Isolation.** The engine keeps its node state in memory, so each attachment is its own node, with its own keys and peers. A restarted engine is a new node.
- **Routes.** The engine advertises the tailnet's destinations, so its packet filter admits traffic to them.
- **No uploads.** The engine never uploads logs to Tailscale.

### Forwarding checks

The control server gives each device peer AllowedIPs of exactly its `/128`. The engine therefore drops a packet whose source is not the sending device's address, before the filter sees it.

The filter forwards a packet from a device into the VPC only while all of these hold:

- the instance holds its lease, up to the lease's deadline;
- the device is in the current netmap, and is an enabled, unexpired `TailnetDevice` of this tailnet object in a shard whose route core accepted for this attachment;
- the device's lease has not lapsed;
- the destination is in the device's `allowedDestinations` that the tailnet still lists.

A packet from the VPC goes to the engine only when its destination is such a device. Everything else is dropped and counted.

A device's lease is 10 minutes (`--device-lease`). A netmap that newly lists the device starts it. While the map stream is up, keep-alives included, every reconcile renews the leases of the listed devices. A device that leaves the netmap stops at once. If the stream stays down, the devices it listed stop when their leases lapse, and no new device is admitted until it is back.

### Provider metrics

`tailnet-provider` serves `/healthz`, `/readyz` and `/metrics` on `--health-listen` (port 9190).

| Metric                                            | Type    | Labels               | Meaning                                                                                                |
| ------------------------------------------------- | ------- | -------------------- | ------------------------------------------------------------------------------------------------------ |
| `galactic_tailnet_provider_dropped_packets_total` | counter | `direction`,`reason` | Packets dropped between a device (`to_vpc`) or the VPC (`to_devices`) and the packet device, by reason |

`reason` is one of `not_forwarding`, `malformed`, `unknown_device`, `device_lease_expired` and `destination_not_allowed` (`to_vpc` only). An external tailnet's provider uses the [external mode reasons](external-tailnet.md#data-path) instead.

## Slot listeners

A gateway listener picks a backend by client, not by shard, so one listener shared by every provider pod cannot steer a device to its shard's holder. Each StatefulSet slot gets its own public UDP port instead.

### What tailnet-control writes

With `--slots N`, `tailnet-control` writes two objects per slot `i` below `N`, both named `tailnet-slot-<i>`, in `--slot-namespace` (default `galactic-system`). Both carry the label `tailnet.galactic.datumapis.com/slot: "<i>"`.

- **`EdgeService`**: `SocketAccess` and `PublicListener` for the provider on its ingress gVPC `edge-ingress-<provider>`. The client pool is `/120` number `i` of the gVPC's IPv6 network, so no two slots' pools overlap. `--slot-ingress-policy` and `--slot-egress-policy` name its traffic policies; without them, the gVPC's default denies all.
- **`EdgeListener`**: `--slot-addresses` (one IPv6, one IPv4 or one of each), one UDP port `--slot-base-port` plus `i` with the same backend port, `healthPort` `--slot-health-port`, session affinity `ClientIP` and failure policy `FailClosed`.

The reconciler runs on the leader. It waits for the ingress gVPC and never changes or deletes an object at a slot name that lacks the label or names another provider. A service whose ingress gVPC was recreated, or whose pool moved, is deleted and created again, since the API fixes both.

### Scaling down

A slot at or above `--slots` keeps its objects while it still holds a shard: an `EdgeRoute` of the provider has an unreleased claim, or an acceptance, by an `EdgeInstance` whose pod name ends with that ordinal. Once none does, `tailnet-control` deletes the listener, then the service on a later pass.

### What the provider does

With `--slot-namespace` set, `tailnet-provider`:

1. Keeps one `SocketAccess` attachment to `tailnet-slot-<slot>` (or `--slot-service`). It refuses a service whose slot label is not its own ordinal and requests no attachment to it. The provider enforces this, not core.
2. Once galactic-edge programs the attachment, serves TCP `--slot-health-port` on the attachment's address in its pod VRF. It reports the attachment Ready while that serves and it holds its lease.
3. Reads the slot listener's `status.backends`. While its own attachment is not a serving backend, for example while core reports `LocalBackendsExcluded`, it releases every shard and claims none. A failed API read leaves the last answer in place. Shards are assigned to slots by index, so no other pod takes them: their devices have no peer until the backend serves again and the pod claims them again.

Without `--slot-namespace`, the provider claims its shards whatever a listener reports. Set it explicitly, to the same namespace as `tailnet-control --slot-namespace`.

Core serves a listener backend on a node that a `NetworkGateway` targets only while that gateway reports `localDelivery` (see [the provider contract](provider-contract.md#public-listener)). Provider pods therefore need gateway local delivery on their nodes, or must run on nodes no gateway targets.

The engines' WireGuard sockets are not yet bound to the slot attachment. The pinned `tailscale.com` has no hook to bind them to an address or VRF, and a slot's one port must be shared by its pod's engines. [#1620](https://github.com/datum-cloud/galactic/issues/1620) tracks it.

## Bounds the later Tasks enforce

| Bound                                                                                     | Enforced by                     |
| ----------------------------------------------------------------------------------------- | ------------------------------- |
| A device's allowed destinations are a subset of its tailnet's destinations                | control server, at registration |
| A device's shard is one of its tailnet's 64 shards, which the CRD cannot check            | control server, at registration |
| A device's registration expiry is `deviceKeyExpiry` after registration (default 180 days) | control server                  |
| A device peers only with the provider instance holding its shard                          | control server netmap           |
| A device's WireGuard AllowedIPs on the provider is exactly its `/128`                     | provider                        |
| A device sends only from its `/128` and only to its allowed destinations                  | provider                        |
| One provider instance holds one shard's `EdgeRoute` at a time                             | Edge core route claims          |
| Each provider slot has its own UDP listener                                               | slot listeners                  |

Out of scope for the MVP: DERP, OIDC login, IPv4, subnet routes, a tailnet spanning more than one cell, and Taildrop, Funnel, Serve, SSH and exit nodes.
