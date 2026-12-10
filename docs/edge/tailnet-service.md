# Tailnet service

This guide installs and runs the tailnet service in a cell: `tailnet-control`, the Tailscale coordination server, and `tailnet-provider`, the Galactic Edge provider that forwards devices into their VPC. [Tailnet](tailnet.md) describes the design these commands implement: the resources, shards and slots, the control protocol and revocation.

Images:

- `ghcr.io/datum-cloud/tailnet-control` (`containers/tailnet-control/Dockerfile`)
- `ghcr.io/datum-cloud/tailnet-provider` (`containers/tailnet-provider/Dockerfile`)

`.github/workflows/publish.yaml` publishes both.

> [!WARNING]
> The provider's WireGuard engines do not yet send and receive on their slot listener ([#1620](https://github.com/datum-cloud/galactic/issues/1620)). Until that lands, a device outside the cell registers and gets its address, but its packets do not reach the provider pod. Read [Limits](#limits) before you install.

## Deployment

`config/tailnet` holds the manifests. None of them is in the root `config/kustomization.yaml`. CI stamps both images into the `galactic-kustomize` bundle at the tag of the same build, so an overlay of that bundle needs no image pin.

| Path                                       | Applies                                                                                                                                             | Needs from an overlay                                                                               |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `config/galactic-edge/tun-device-plugin`   | DaemonSet `galactic-system/tun-device-plugin`, which serves `devic.es/tun` on edge nodes                                                            | Nothing                                                                                             |
| `config/tailnet`                           | Namespace `tailnet-system`, both ServiceAccounts, their RBAC, the `tailnet-control-writes` admission policy, and the `EdgeProvider` named `tailnet` | Nothing                                                                                             |
| `config/tailnet/approval`                  | The `EdgeProviderApproval` of `tailnet`                                                                                                             | Nothing. Include it once you decide to approve the provider                                         |
| `config/tailnet/control`                   | The `tailnet-control` Deployment (1 replica) and its Service on port 443                                                                            | Secrets `tailnet-control-tls` and `tailnet-control-key`, and a way for devices to reach the Service |
| `config/tailnet/provider`                  | The `tailnet-provider` StatefulSet and its headless Service                                                                                         | ConfigMap `tailnet-control-ca` (`ca.crt`), and `replicas` equal to its `--slots`                    |
| `config/tailnet/components/slot-listeners` | The slots' TrafficPolicies in `galactic-system`, and the slot flags on both workloads                                                               | `--slots` and `--slot-addresses` on `tailnet-control` ([Slot listeners](#slot-listeners))           |

Applying `config/tailnet` approves nothing: core refuses the provider's attachments until `config/tailnet/approval` is applied. Neither tailnet ServiceAccount may write an `EdgeProviderApproval`.

### What each workload may do

The provider pod needs nothing from its node. It has no host namespace, hostPath, `NET_ADMIN` or BPF access, and drops every capability. galactic-edge creates its packet devices in the pod's own network namespace, and the device plugin gives it `/dev/net/tun`.

| ServiceAccount     | Reads                                                                                      | Writes                                                                                                                                                                        |
| ------------------ | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tailnet-provider` | `EdgeService`s, `Tailnet`s and `TailnetDevice`s; its slot's `EdgeListener`                 | What the core provider role grants once approved: its `EdgeInstance`, Lease, `EdgeAttachment`s and `EdgeRoute`s. No `EdgeService` and no `EdgeListener`                       |
| `tailnet-control`  | The tailnet kinds, `EdgeService`s, `EdgeListener`s, `EdgeRoute`s, `EdgeInstance`s and VPCs | `Tailnet` status, `TailnetDevice`s, `TailnetAuthKey` status, the tailnets' `EdgeService`s, and in `galactic-system` the `tailnet-slot-<i>` `EdgeService`s and `EdgeListener`s |

RBAC cannot limit a create by name, so the `tailnet-control-writes` admission policy holds `tailnet-control` to `EdgeService`s and `EdgeListener`s whose `providerRef` is `tailnet`. In `galactic-system` it also holds it to objects named `tailnet-slot-<i>` and labelled `tailnet.galactic.datumapis.com/slot: "<i>"`, before and after each write. Core's `galactic-edge-provider-listener` policy refuses every `EdgeListener` write by `tailnet-provider`, even if an operator binds it a broader role.

The policy fixes the provider name `tailnet`, the namespace `galactic-system` and the account `tailnet-system/tailnet-control`, because kustomize does not rewrite names inside expressions. A cell that renames any of them edits `config/tailnet/policies.yaml` to match.

## Before you install

The cell needs:

1. Galactic Edge: `config/galactic-edge`, and `galactic-controller` running with `--edge`.
2. The TUN device plugin, `config/galactic-edge/tun-device-plugin`.
3. For slot listeners, `galactic-controller` with `--edge-ingress-identity` listing `tailnet`, and with `--edge-listener-vip-prefixes`. The first makes the ingress gVPC `galactic-system/edge-ingress-tailnet` the slots attach to. The second holds the addresses the listeners may use.
4. Gateway local delivery on the provider's nodes ([Local delivery](#local-delivery)).

## Install

1. Generate the control server's Noise key, and store it:

   ```sh
   docker run --rm ghcr.io/datum-cloud/tailnet-control:<tag> generate-key > control.key
   kubectl -n tailnet-system create secret generic tailnet-control-key --from-file=control.key=control.key
   ```

   Every replica uses this key. Replacing it makes every device and provider node register again, so keep it with the cell's other secrets.

2. Issue the control server's certificate as Secret `tailnet-control-tls` (`tls.crt`, `tls.key`). It must be valid for two names: the public login server name that devices use, and `tailnet-control.tailnet-system.svc`, which the provider pods use.

3. Publish the CA that issued it as ConfigMap `tailnet-control-ca` with key `ca.crt`. The provider sets `SSL_CERT_FILE` to it and trusts no other CA. To use a CA published under another name, patch the `control-ca` volume's sources by name.

4. Make the control Service's port 443 reachable from devices at the login server name, through the cell's ingress or a Service of your own. The server terminates TLS itself, so pass TCP through.

5. Apply an overlay:

   ```yaml
   resources:
     - galactic-kustomize/config/tailnet
     - galactic-kustomize/config/tailnet/control
     - galactic-kustomize/config/tailnet/provider
   components:
     - galactic-kustomize/config/tailnet/components/slot-listeners
   patches:
     - target:
         kind: Deployment
         name: tailnet-control
       patch: |-
         - op: add
           path: /spec/template/spec/containers/0/args/-
           value: --slots=2
         - op: add
           path: /spec/template/spec/containers/0/args/-
           value: --slot-addresses=2001:db8::41,192.0.2.41
     - target:
         kind: StatefulSet
         name: tailnet-provider
       patch: |-
         - op: replace
           path: /spec/replicas
           value: 2
         - op: replace
           path: /spec/template/spec/containers/0/args/2
           value: --slots=2
   ```

   `tests/manifests/tailnet/slot-listeners` renders the same composition in CI.

6. Once `tailnet-control` is ready, add `config/tailnet/approval` to the overlay. Until the approval is applied, the provider pods can't create their `EdgeInstance`s: they keep running, log that the create is forbidden, retry with backoff and report not ready. They register at their next retry, at most 30 seconds after the approval, and become ready without restarting.

7. Check that it runs. One `tailnet-control` pod is ready, the leader. Each provider pod has an `EdgeInstance` in `tailnet-system`. With slot listeners, each slot has an `EdgeService` and an `EdgeListener` named `tailnet-slot-<i>` in `galactic-system`:

   ```sh
   kubectl -n tailnet-system get pods
   kubectl -n tailnet-system get edgeinstances
   kubectl -n galactic-system get edgeservices,edgelisteners -l tailnet.galactic.datumapis.com/slot
   ```

### Slot listeners

Each provider pod gets its own public UDP port: slot `i` listens on `--slot-base-port` (41641) plus `i`, on every `--slot-addresses` address. [Slot listeners](tailnet.md#slot-listeners) explains why one shared listener cannot work. Keep these equal, because a pod with an ordinal at or above `--slots` refuses to start:

- the StatefulSet's `replicas`;
- `tailnet-provider --slots`;
- `tailnet-control --slots`.

To scale, change all three together. `tailnet-control` keeps a removed slot's listener until no pod of that slot holds a shard.

`--slot-addresses` takes one IPv6 address, one IPv4 address, or one of each, from the prefixes in `--edge-listener-vip-prefixes`. Every slot listener shares them.

The component's TrafficPolicies, `tailnet-slot-ingress` and `tailnet-slot-egress`, admit the gateways' public listener traffic and the gateway's TCP health probe on port 9191 (`--slot-health-port`), and nothing else.

Without the component, `tailnet-control` writes no slot objects. The provider then claims its shards whatever a listener reports, and devices have no public endpoint for it.

### Local delivery

Core serves a listener backend on a node that a `NetworkGateway` targets only while that gateway reports `localDelivery` ([public listener](provider-contract.md#public-listener)). Run the provider pods on nodes whose gateway has `GALACTIC_GATEWAY_LOCAL_DELIVERY` on, or on nodes no gateway targets. Otherwise the slot listener reports `LocalBackendsExcluded`, and the pod releases every shard it holds: its devices have no peer until its backend serves.

## Create a tailnet

The platform writes each `Tailnet` in the namespace of its VPC. `tailnet-control` then issues its `EdgeService` with the same name.

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: Tailnet
metadata:
  name: corp
  namespace: tenant
spec:
  vpcRef:
    name: prod
    uid: <the VPC's metadata.uid>
  devicePrefix: 2001:db8:7:0:1::/80
  destinations:
    - 2001:db8:7::/64
  deviceKeyExpiry: 4320h
```

The [generated API reference](../api/galactic.md) lists every field. The VPC, device prefix and shard size cannot change after creation.

## Create an auth key

A device joins with a `TailnetAuthKey`. Only the key's SHA-256 digest is stored, so whoever creates the key hands it to the device owner once, and nothing can recover it later.

1. Generate a key and its digest. A key must not start with `provider:`, which the provider pods use:

   ```sh
   key=$(openssl rand -hex 32)
   digest=$(printf %s "$key" | sha256sum | cut -d' ' -f1)
   ```

2. Create the `TailnetAuthKey` in the tailnet's namespace, with the tailnet's name and UID:

   ```yaml
   apiVersion: galactic.datumapis.com/v1alpha1
   kind: TailnetAuthKey
   metadata:
     name: corp-laptop-1
     namespace: tenant
   spec:
     tailnetRef:
       name: corp
       uid: <the Tailnet's metadata.uid>
     digest: <digest>
     reusable: false
     expiresAt: "2027-01-31T00:00:00Z"
   ```

3. Give the device owner the key and the login server URL:

   ```sh
   tailscale up --login-server https://<login server name> --authkey <key> --accept-routes
   ```

   `--accept-routes` is required on Linux and macOS; [Tailscale client addressing](tailnet-client.md) explains why. The client must support capability version 124 or later.

A single-use key registers one device, and `status.usedAt` records when. A reusable key registers devices until `expiresAt`. To stop a key registering devices, delete it. Deleting or expiring a key does not remove the devices it registered.

## Revoke a device

Each registered device is a `TailnetDevice` in the tailnet's namespace. `kubectl get` shows its tailnet, address, enabled flag and expiry:

```sh
kubectl -n tenant get tailnetdevices
```

- To stop a device forwarding and keep its record, set `enabled` to false. It loses its peer at once. Setting it back to true restores it at the same address.

  ```sh
  kubectl -n tenant patch tailnetdevice <name> --type merge -p '{"spec":{"enabled":false}}'
  ```

- To remove it, delete the `TailnetDevice`. Its map stream ends, and the device must register again with a usable key. It gets a new address.

To revoke every device of a tailnet, delete the `Tailnet`. Garbage collection then deletes its devices, keys and `EdgeService`, and deleting the `EdgeService` revokes the provider's attachments.

## Ports and metrics

| Workload           | Port     | Serves                                                                                                                |
| ------------------ | -------- | --------------------------------------------------------------------------------------------------------------------- |
| `tailnet-control`  | 8443/TCP | The control protocol, over TLS; the Service publishes it on 443                                                       |
| `tailnet-control`  | 8081/TCP | `/healthz`, and `/readyz`, which passes only on the leader                                                            |
| `tailnet-control`  | 9189/TCP | `/metrics`: `galactic_tailnet_control_*` ([Metrics](tailnet.md#metrics))                                              |
| `tailnet-provider` | 9190/TCP | `/healthz`, `/readyz` and `/metrics`: `galactic_tailnet_provider_*` ([Provider metrics](tailnet.md#provider-metrics)) |
| `tailnet-provider` | 9191/TCP | The gateway's health probe, on the slot attachment only, not the pod network                                          |

## Limits

- **Slot traffic.** The engines' WireGuard sockets are not bound to the slot attachment yet ([#1620](https://github.com/datum-cloud/galactic/issues/1620)), so device traffic does not reach the provider through its slot listener.
- **Addresses.** A tailnet issues at most 65,536 addresses in its life, in 64 shards of 1024. Addresses are never reused, so a tailnet that needs more needs a new tailnet.
- **Slots.** At most 256 provider slots.
- **Control server.** One replica serves at a time. When leadership moves, clients reconnect to the new leader.
- **Device keys.** A device's registration lapses after `deviceKeyExpiry`, 180 days by default. The device must then register again.
- **Clients.** Tailscale clients below capability version 124 are refused.

## Not in the MVP

DERP, OIDC login, IPv4 device addresses, subnet routes, a tailnet spanning more than one cell, and Taildrop, Funnel, Serve, SSH and exit nodes.
