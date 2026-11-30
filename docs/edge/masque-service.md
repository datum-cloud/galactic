# MASQUE connector service

`cmd/masque-provider` is the CONNECT-IP service a MASQUE connector reaches. It serves CONNECT-IP ([RFC 9484](https://www.rfc-editor.org/rfc/rfc9484)) over HTTP/3 on UDP, and over HTTP/2 with TLS on TCP for clients whose UDP is blocked. It runs as an unprivileged Galactic Edge provider. It forwards each admitted connector's packets into the connector's gVPC through the [provider adapter](masque-provider.md). The [grant authority](masque-authority.md) authorizes every request. The service accepts no credential of its own.

The service and the conformance fixture (`tests/edgeconformance/masqueprovider`) run the same code, `internal/edge/masque/service`. They differ only in where grants come from: the fixture can also use static test credentials.

Images:

- `ghcr.io/datum-cloud/masque-provider` (`containers/masque-provider/Dockerfile`)
- `ghcr.io/datum-cloud/masque-authority` (`containers/masque-authority/Dockerfile`)

`.github/workflows/publish.yaml` publishes both.

## Deployment

`config/masque` holds the manifests. None of them is in the root `config/kustomization.yaml`. CI stamps both images into the `galactic-kustomize` bundle at the tag of the same build, so an overlay of that bundle needs no image pin. The TUN device plugin's image is a third-party image pinned by digest, which CI does not stamp or mirror.

| Path                                                | Applies                                                                                                                                                                      | Needs from an overlay                                                                                                                 |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `config/galactic-edge/tun-device-plugin`            | DaemonSet `galactic-system/tun-device-plugin`, which serves `devic.es/tun` on the nodes labeled `galactic.datumapis.com/node=edge` and `galactic.datumapis.com/edge=enabled` | Nothing                                                                                                                               |
| `config/masque`                                     | Namespace `masque-system`, both ServiceAccounts, the authority's RBAC, and the `EdgeProvider` named `masque`                                                                 | Nothing                                                                                                                               |
| `config/masque/authority`                           | The `masque-authority` Deployment and Service                                                                                                                                | `--cell`, and Secret `masque-authority-tls` for `masque-authority.masque-system.svc`                                                  |
| `config/masque/provider`                            | The `masque-provider` Deployment. It ships no Service                                                                                                                        | `--authority`, Secret `masque-provider-tls` for that name, ConfigMap `masque-authority-ca` (`ca.crt`), and how clients reach the pods |
| `config/masque/provider/components/public-listener` | The `EdgeService` and `EdgeListener` of the public listener, the provider's read access to that `EdgeService`, and `--listener-service`                                      | The ingress gVPC's UID and `/64`, and the listener's addresses ([public listener](#public-listener))                                  |

The [certificates](#certificates) section covers both Secrets and the CA.

The bases leave out `--cell` and `--authority`, so a pod started without its overlay exits at startup instead of serving a wrong name. An overlay appends them, for example:

```yaml
patches:
  - target: {kind: Deployment, name: masque-provider}
    patch: |
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --authority=masque.example.com
```

The cell must already run Galactic Edge: CRDs, `config/galactic-edge`, galactic-controller with `--edge` and the galactic-edge DaemonSet on the edge nodes ([provider contract](provider-contract.md)). The provider pods schedule only on nodes labeled `galactic.datumapis.com/node=edge` and `galactic.datumapis.com/edge=enabled`, and each requests one `devic.es/tun` device from the node's TUN device plugin. An overlay can rename that resource; the plugin must then serve the new name.

The TUN device plugin runs [`squat/generic-device-plugin`](https://github.com/squat/generic-device-plugin) privileged, with the host's `/dev` and the kubelet's `/var/lib/kubelet/device-plugins`. It needs the `galactic-system` namespace (`config/galactic-system`) and the kernel's `tun` driver, with its device node at `/dev/net/tun`, on each edge node. Any `PacketAccess` provider in the cell can use it, not only MASQUE.

To bring up a cell:

1. Apply `config/galactic-edge/tun-device-plugin` and wait for its pods to be ready on the edge nodes. Until a node's plugin registers, `kubectl describe node` lists no `devic.es/tun` and provider pods stay Pending with `Insufficient devic.es/tun`.
2. Apply `config/masque`.
3. Approve the provider by applying `config/masque/approval`, the `EdgeProviderApproval` named `masque`. galactic-controller then sets `status.approved` on `EdgeProvider/masque` and binds the provider role and admission policy to `masque-system/masque-provider`. In a GitOps cell, include `config/masque/approval` in the same overlay as `config/masque`; removing it from the overlay, with pruning on, withdraws the approval and both bindings. Applying it needs write access to `edgeproviderapprovals`, which no MASQUE or galactic ServiceAccount holds. A manual write to `status.approved` is reverted.
4. In each tenant namespace the authority serves, bind ClusterRole `masque-authority-tenant` to `masque-system/masque-authority` with a RoleBinding. Without it the authority can't issue that namespace's EdgeServices.
5. Apply the `authority` and `provider` overlays. Each provider pod reports ready once it holds its instance Lease and, with the [public listener](#public-listener), serves on its listener attachment.
6. Create each VPC's ledger and the test connectors with the [operator commands](masque-authority.md#operator-tasks).

The provider Deployment uses a rolling update. A connector that moves to a new pod gets a new authorization: the authority retires the old pod's incarnation and core releases its route before the new pod forwards ([cross-instance replacement](../designs/masque/contract.md#cross-instance-replacement-and-stale-cleanup)). The resource requests are starting values; [#984](https://github.com/datum-cloud/galactic/issues/984) qualifies the pod's size.

To take MASQUE out of a cell, delete the provider overlay first so its pods release their routes, then the authority overlay, then `config/masque`. Delete `config/galactic-edge/tun-device-plugin` last, and only once no other `PacketAccess` provider in the cell requests `devic.es/tun`. Pods already running keep their device, but new ones stay Pending.

### Public listener

Clients reach the provider pods through the cell's public listener ([design](../designs/edge-public-listener.md)): one IPv6 and one IPv4 address that every gateway node in the cell advertises, delivered to the pods through Galactic. The bundle ships no Service. An overlay that keeps its own Service, `LoadBalancer` or `NodePort` leaves out the component below; the pods then listen on the pod network as before.

The cell needs:

- galactic-controller started with `--edge-ingress-identity=masque=<identity>`, `--edge-ingress-prefix` and `--edge-listener-vip-prefixes` ([controller flags](../controller/README.md)). Once `config/masque` and its approval are applied, it creates the ingress gVPC `galactic-system/edge-ingress-masque`.
- Gateway nodes that serve IPv4 VIPs, for the IPv4 address.
- Edge nodes whose uplink carries replies sourced from the listener's addresses back to clients.

The `masque` `EdgeProvider` lists `PublicListener/v1` in every cell. In a cell whose galactic-controller has no `--edge-ingress-identity` for `masque`, core records an `IngressIdentityMissing` Warning event on `EdgeProvider/masque` and creates no ingress gVPC. That is expected in a cell that serves MASQUE without the listener.

To serve through it, in this order:

1. Read the ingress gVPC's UID and `/64`:

   ```sh
   kubectl -n galactic-system get vpc edge-ingress-masque -o jsonpath='{.metadata.uid} {.spec.networks[0]}'
   ```

2. Include `config/masque/provider/components/public-listener` in the provider overlay. It adds the `EdgeService` `galactic-system/masque-ingress` and its two traffic policies, the `EdgeListener` `galactic-system/masque-public` for UDP/443 and TCP/443 to the pods' port 8443, the provider's read access to that one `EdgeService`, `--listener-service=galactic-system/masque-ingress` and a 40-second termination grace period.
3. In the same overlay, before it is first applied, patch the UID and `/64` into the `EdgeService`, and the cell's addresses into the `EdgeListener`, one per family from `--edge-listener-vip-prefixes`. Both `EdgeService` fields are immutable, so an `EdgeService` created with the component's placeholders has to be deleted and created again.

   ```yaml
   patches:
     - target: {kind: EdgeService, name: masque-ingress}
       patch: |
         - {op: replace, path: /spec/vpcRef/uid, value: <uid>}
         - {op: replace, path: /spec/clientPool, value: <the /64>}
     - target: {kind: EdgeListener, name: masque-public}
       patch: |
         - {op: replace, path: /spec/addresses, value: [<IPv6 VIP>, <IPv4 VIP>]}
   ```

4. Set `--authority` to a hostname whose AAAA and A records resolve to those addresses, and issue `masque-provider-tls` for it.

`kubectl -n galactic-system get edgelistener masque-public` then reports `Accepted` and `Programmed`, and lists each pod's attachment under `status.backends` with `serving: true` once the pod serves on it. [Startup and readiness](#startup-and-readiness) describes the pod's side.

#### Moving from a Service

The bundle no longer ships the `masque-provider` Service. An overlay that patches that Service fails to build after the upgrade, and one that only relied on it loses it. To keep serving through a Service, add one to the overlay and leave out the component.

A pod started with `--listener-service` listens only on its listener attachment, not on the pod network, so the same pods cannot serve the Service and the listener at once. Moving a cell to the listener therefore has a window in which a client that still resolves the Service's address cannot connect:

- The window opens when the last pod without the listener terminates, which happens during the rollout as soon as a replacement pod is `Ready` on the listener.
- It closes for each client when its DNS answer expires and it resolves the listener's addresses.
- An open tunnel on an old pod ends when that pod terminates, and the connector reconnects to whatever address it then resolves.

To keep the window to the DNS TTL:

1. Lower the TTL of the `--authority` hostname's records, for example to 60 seconds, and wait for the old TTL to pass.
2. Read the ingress gVPC's values and include the component as above, keeping the Service in the overlay for now. Apply it. The pods roll over to the listener.
3. Once `kubectl -n galactic-system get edgelistener masque-public` reports `Programmed` with a serving backend, point the hostname's AAAA and A records at the listener's addresses.
4. After the TTL passes, remove the Service from the overlay and raise the TTL again.

To roll back, remove the component from the overlay, add the Service back if it was removed, and apply. The pods roll back to the pod network. Then point the hostname at the Service's address again. The same window applies in reverse. Each pod deletes its listener attachment on shutdown, and pruning the overlay removes the listener's `EdgeService`, `EdgeListener` and policies.

### Certificates

The provider pods need two certificates and one CA:

- `masque-provider-tls`, the connector service's certificate, for the name in `--authority`. Clients verify it, so it comes from whatever CA the cell's clients trust. No component in `config/masque` issues it.
- `masque-authority-tls`, the grant authority's certificate, for `masque-authority.masque-system.svc`. Only the provider pods connect to it.
- The CA that signed `masque-authority-tls`, as `ca.crt` in the provider's `authority-ca` volume. The provider trusts no other root for the authority.

The authority and the provider reread their files when the Secret or ConfigMap changes, so a renewed certificate needs no restart.

**With cert-manager.** Include `components/cert-manager` in both overlays:

```yaml
# authority overlay
resources:
  - ../../config/masque/authority
components:
  - ../../config/masque/authority/components/cert-manager
---
# provider overlay
resources:
  - ../../config/masque/provider
components:
  - ../../config/masque/provider/components/cert-manager
```

The authority component creates a self-signed CA used only for the authority (Certificate and Issuer `masque-authority-root`) and issues `masque-authority-tls` from it. The provider component reads `ca.crt` from that Secret, so the pods trust exactly the CA that signed the certificate the authority serves. The authority's key is not mounted in the provider pods. The CA keeps its key when cert-manager renews it, so serving certificates issued before a renewal still verify.

**With another CA.** Supply `masque-authority-tls` yourself, and the CA as ConfigMap `masque-authority-ca` with key `ca.crt`. If the cell's CA tooling publishes the bundle under another name or key, replace the volume's sources with a strategic merge patch on the volume's name. The patch replaces the whole `sources` list, whatever the volume's position:

```yaml
patches:
  - target: {kind: Deployment, name: masque-provider}
    patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: masque-provider
      spec:
        template:
          spec:
            volumes:
              - name: authority-ca
                projected:
                  sources:
                    - configMap:
                        name: cell-trust-bundle
                        items:
                          - key: bundle.pem
                            path: ca.crt
```

A `secret` source works the same way. Keep `path: ca.crt`, or set `--grant-authority-ca` to the path you mount instead.

## Configuration

| Flag                      | Default                                   | Meaning                                                                                                                     |
| ------------------------- | ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `--provider`              | none, required                            | The `EdgeProvider` the pod runs as                                                                                          |
| `--authority`             | none, required                            | The `host[:port]` clients send as `:authority`; a request naming another one gets 400. With a public listener, its hostname |
| `--listen`                | `:8443`                                   | UDP address of the HTTP/3 server; only `:port` with a public listener                                                       |
| `--listen-tcp`            | `:8443`                                   | TCP address of the HTTP/2 server; empty serves HTTP/3 only; only `:port` with a public listener                             |
| `--listener-service`      | none                                      | `namespace/name` of the public listener's `EdgeService`; see [Public listener](#public-listener)                            |
| `--health-listen`         | `:9188`                                   | TCP address of `/healthz`, `/readyz` and `/metrics`                                                                         |
| `--tls-cert`, `--tls-key` | `/etc/masque-provider/tls/tls.{crt,key}`  | Server certificate and key, reread when either file changes                                                                 |
| `--grant-authority-url`   | none, required                            | `https://` base URL of `masque-authority serve`                                                                             |
| `--grant-authority-ca`    | `/etc/masque-provider/authority/ca.crt`   | PEM roots the authority's certificate must chain to, reread when the file changes                                           |
| `--grant-authority-token` | `/var/run/secrets/masque-authority/token` | Projected ServiceAccount token with audience `masque-authority`, reread on every call                                       |
| `--log-level`             | `LOG_LEVEL`, then `info`                  | Log level                                                                                                                   |

The HTTP/2 server needs Extended CONNECT ([RFC 8441](https://www.rfc-editor.org/rfc/rfc8441)), which Go's `net/http` offers only when the process starts with `GODEBUG` containing `http2xconnect=1`. The image sets it. With `--listen-tcp` set and the variable missing, the provider exits at startup rather than serve a listener no client can use. An overlay that sets `GODEBUG` for another reason must keep `http2xconnect=1` in it.

The pod also needs the downward-API variables `POD_NAMESPACE`, `POD_NAME`, `POD_UID` and `NODE_NAME`, the in-cluster API credentials of its ServiceAccount, and a TUN device from a device plugin. The [adapter's setup](masque-provider.md#setup) lists the cluster side.

The server applies the per-pod limits of the [MASQUE contract](../designs/masque/contract.md#resource-budgets-and-benchmark-contract) with these values:

| Limit                                    | Value                  | Over the limit                                                       |
| ---------------------------------------- | ---------------------- | -------------------------------------------------------------------- |
| Open QUIC and TCP connections            | 128                    | QUIC closed with `H3_EXCESSIVE_LOAD`; TCP closed when accepted       |
| Open QUIC and TCP connections per source | 8                      | QUIC closed with `H3_EXCESSIVE_LOAD`; TCP closed when accepted       |
| QUIC or TLS handshake                    | 5 s                    | Connection dropped                                                   |
| Request streams per connection           | 2                      | QUIC refuses the stream; HTTP/2 advertises it and refuses the excess |
| Request header section                   | 8 KiB                  | Request refused                                                      |
| Requests in admission                    | 16                     | 503                                                                  |
| Requests in admission per credential     | 2                      | 503                                                                  |
| Authorization of one request             | 3 s                    | 503                                                                  |
| Admitted requests                        | 64                     | 503                                                                  |
| Queued packets toward one client         | 128 packets or 256 KiB | Packet dropped, counted as `queue_full`                              |
| Stuck delivery toward one client         | 5 s                    | That request ends, counted as `slow_client`                          |
| HTTP/2 connection with no request        | 30 s                   | Connection closed                                                    |

Delivery is stuck when one write toward the client blocks for 5 s, or when writes that each take over 1.25 s keep recurring for 5 s, with fewer than 16 prompt writes in a row between them. The second case catches an HTTP/3 client that stopped reading, whose QUIC connection still sends two datagrams per probe timeout.

Both transports share every limit from the connection caps down: an HTTP/3 session and an HTTP/2 session each take one of the 64 admitted requests. A QUIC connection counts toward its source IP once its handshake completes, so spoofed packets cannot use up another client's slots. A TCP connection counts once it is accepted, because TCP's own handshake proves the address. The source-IP limit counts every client behind one NAT as one source.

## Packet size

Every admitted request carries 1280-byte inner IPv6 packets in both directions. Over HTTP/3, admission sends a 1280-byte probe datagram after authorization and waits for the client's QUIC stack to acknowledge it. It sends up to three such probes 200 ms apart, and answers 503 when three 1280-byte packets sent on the QUIC connection after the first probe are lost, its own probes or another request's traffic, or when none is acknowledged within 3 seconds. A request over a path that answers nothing therefore holds its session slot and address lease for up to 3 seconds before it is refused.

- The server sends QUIC packets of a fixed 1350 bytes and does not run path MTU discovery. quic-go never shrinks a size that discovery found, so a path that shrank later would drop the larger packets without an error. A 1350-byte QUIC packet carries an inner packet of about 1310 bytes.
- A gVPC packet larger than that gets an ICMPv6 Packet Too Big with MTU 1280, which passes the [packet policy](masque-provider.md#packet-policy) and goes to the sender. This holds on any path that carries 1280-byte inner packets, however its MTU changes.
- When the QUIC connection cannot fit a packet of 1280 bytes or less, the request ends and the packet is counted as `reason="path_mtu"`. The sender cannot shrink below 1280 bytes, so RFC 9484 section 10.1 calls for termination over an error.
- When the path shrinks mid-tunnel so that a 1280-byte packet no longer arrives, the server sees it from the client's acknowledgements. Once three such packets in a row are lost over at least one second, while later packets on the connection still arrive, every request on the QUIC connection ends and one packet is counted as `reason="path_mtu"` per request. The server sends its own probes while it waits, so a request that carries no further traffic is also ended. The sender cannot shrink below 1280 bytes, so RFC 9484 section 10.1 calls for termination over an error. The connector reconnects, and the admission probe refuses it while the path stays too small.
- The HTTP/2 limits are under [HTTP/2 fallback](#http2-fallback).

The device, SRv6 and underlay limits are set by the foundation, not here. `galactic-edge --mtu` sets the attachment MTU.

## HTTP/2 fallback

A client whose UDP/443 is blocked sends the same request over HTTP/2 with TLS on TCP/443: an Extended CONNECT with `:protocol: connect-ip`, the same path, bearer credential and `Galactic-VPC` header. Packets travel in DATAGRAM capsules on the request stream. The request goes through the same admission, grant checks, backend and [packet policy](masque-provider.md#packet-policy) as over HTTP/3. The service does not pick a transport for the client.

- **Packet size.** The HTTP/2 path carries inner packets of up to 1500 bytes. A larger packet from the gVPC gets an ICMPv6 Packet Too Big with MTU 1500. A larger packet from the client is dropped and counted as `reason="too_large"`.
- **Malformed input.** The server holds at most one DATAGRAM capsule per request. It discards larger DATAGRAM capsules and unknown capsules as they arrive. A malformed capsule or an oversized `ADDRESS_REQUEST` ends only its own request.
- **Slow readers.** A capsule write that cannot finish in 5 seconds ends its request. Another request on the same connection keeps forwarding. Over HTTP/3, every request on a QUIC connection shares one datagram send queue, so a blocked packet write closes the client's whole QUIC connection.
- **Moving between transports.** A connector that reconnects over HTTP/2 while its HTTP/3 tunnel still exists is admitted again through the adapter. The adapter treats the new request as a [replacement](masque-provider.md#replacing-a-connectors-request): the old session ends before the new one forwards, so the connector never has two forwarding owners. A replacement on another pod goes through the grant authority's [cross-instance replacement](../designs/masque/contract.md#cross-instance-replacement-and-stale-cleanup).

## Startup and readiness

At start the service registers the pod's `EdgeInstance`, opens its UDP and TCP listeners and starts renewing the instance's Lease. `/readyz` answers 200 only while the listeners are open and the pod holds the Lease at a valid epoch. A pod without its Lease admits no request, so a readiness gate keeps it out of a Service's endpoints until then. `/healthz` answers 200 while the process runs.

### Public listener

With `--listener-service`, the pod serves clients through its cell's public listener ([PublicListener/v1](../designs/edge-public-listener.md)) instead of on the pod network. `--listen` and `--listen-tcp` then name only ports, and `--authority` is the hostname that resolves to the listener's addresses.

1. The pod reads the named `EdgeService` and creates one `SocketAccess` attachment to it, named for the pod and the service's UID like every attachment of the pod.
2. Once galactic-edge programs the attachment on the pod's node, the pod binds its UDP socket and TCP listener to the attachment's pod VRF, on the attachment's address and those ports. Binding a socket to a VRF needs no capability.
3. The pod reports the attachment `Ready` only while both servers run on those sockets and the pod holds its Lease. Gateways send new flows only to a `Ready` attachment, and the gateway health check probes the TCP port.
4. When galactic-edge programs the attachment again with another address or VRF, or a server stops, the pod closes the sockets, and the HTTP/2 connections they accepted, and binds new ones on its next pass, one second later.

A draining attachment keeps serving its open connections and keeps its `Ready` condition. Core and the gateways stop sending it new flows. When the `EdgeService` is deleted the pod closes the sockets, and when it is recreated the pod deletes the attachment to the old one and creates a new one. `/readyz` also needs the listener to be serving.

The pod needs `get` on that one `EdgeService`. The adapter neither admits a grant that names the listener's service nor reuses or deletes the listener attachment as idle.

A request is admitted only after the authority authorizes its credential and the adapter's attachment and route are ready ([readiness](masque-provider.md#readiness)). The first request of a connector on a pod can take several seconds while galactic-edge programs the attachment.

## Shutdown

SIGTERM or SIGINT starts shutdown:

1. `/readyz` fails. With a public listener, the pod reports its listener attachment not `Ready` and keeps serving for 5 seconds while core and the gateways stop sending it new flows.
2. Both listeners close, which ends every session on either transport, including the HTTP/2 connections a listener accepted.
3. The pod deletes its listener attachment. The adapter stops renewing, releases each route claim, deletes its attachments and releases the Lease ([drain and shutdown](masque-provider.md#drain-and-shutdown)).

Step 3 has 20 seconds, so give the pod a termination grace period of at least 30 seconds, or 40 seconds with a public listener, whose step 1 takes up to 10. A pod killed before it finishes leaves its routes to expire: galactic-edge closes their gates at the Lease deadline, and core reaps the pod's objects.

## Metrics

`/metrics` serves the instrumentation library's registry: the CONNECT-IP server's request, tunnel and packet metrics (`galactic_connectip_*`) and the adapter's admission, route claim and request state metrics (`galactic_masque_*`), listed in [the MASQUE metrics reference](../observability/masque.md). [Diagnose a MASQUE connector](troubleshooting.md#diagnose-a-masque-connector) uses them with the provider's log lines.

## Verification

`task verify:masque-service`, run from `deploy/containerlab`, deploys this service and the grant authority from `config/masque` in the lab, through the overlays in `deploy/containerlab/resources/masque-service`, and grants its connectors with the [operator commands](masque-authority.md#operator-tasks). Its rows run against real gVPC workloads and cover:

- independent clients connecting, exchanging 1280-byte packets in both directions with a workload on the provider's node and one on the compute node, disconnecting and reconnecting;
- 401 for an unknown credential and 403 for another VPC's selection;
- a client refusing a certificate from another CA or for another name, on both transports;
- return traffic to client-managed addresses in subdivisions of a connector's /96;
- `grant disable` and credential expiry stopping one connector within their bounds while another keeps forwarding through the same instance;
- readiness only while the pod holds its Lease;
- process restart and drain on SIGTERM;
- the same lifecycle, denials, spoofing, cross-tenant isolation and expiry over HTTP/2 with the client's UDP to the provider blocked;
- 1280-byte packets in both directions over each transport, to local and remote workloads and through NAT egress;
- an HTTP/3 request replaced by an HTTP/2 one on the same pod, and moved to a pod on the other edge node, never with two forwarding at once;
- local cutoff, local withdrawal and remote convergence measured separately, the last by polling the compute node's router through its GoBGP API;
- a live path MTU reduction during an HTTP/3 tunnel ([#1237](https://github.com/datum-cloud/galactic/issues/1237));
- each connector state of [the diagnostic workflow](troubleshooting.md#diagnose-a-masque-connector) as the provider's metrics and logs report it;
- a restart of the provider's node container (`scripts/restart-node.sh` restores the lab links the restart removes).

The [lab README](../../deploy/containerlab/README.md#masque-service) lists what the overlays change for the lab.

`task verify:masque-listener` deploys the same service through `deploy/containerlab/resources/masque-service/provider-listener`, the [public listener](#public-listener), and from the lab's off-fabric host connects through dfw's listener VIPs over HTTP/3 and HTTP/2 on both families, again over HTTP/2 with the client's UDP/443 blocked, and checks the provider pod stays unprivileged. It needs gateway local delivery ([#1526](https://github.com/datum-cloud/galactic/issues/1526)), since every lab edge node also runs a gateway.
