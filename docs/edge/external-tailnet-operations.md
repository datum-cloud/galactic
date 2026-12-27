# External tailnet operations

This guide installs external mode in a cell and links a customer's tailnet to a gVPC. External mode runs `tailnet-provider --mode=external`, which joins tailnets that customers run on Tailscale's service, and the `ExternalTailnet` reconciler in `tailnet-control`. [External tailnet](external-tailnet.md) describes the design: the API, the reconciler, the route on the primary and the data path.

External mode uses the hosted service's images, `ghcr.io/datum-cloud/tailnet-control` and `ghcr.io/datum-cloud/tailnet-provider`. CI stamps both into the `galactic-kustomize` bundle at the tag of the same build.

## Deployment

| Path                                         | Applies                                                                                                                                                                                                                                               | Needs from an overlay                                             |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `config/tailnet/external`                    | Namespace `tailnet-external`, ServiceAccount `tailnet-provider`, the `tailnet-provider` StatefulSet (2 replicas, `--mode=external`), its headless Service, the `EdgeProvider` `tailnet-external`, and the provider's report RBAC and admission policy | Nothing                                                           |
| `config/tailnet/external/approval`           | The `EdgeProviderApproval` of `tailnet-external`                                                                                                                                                                                                      | Nothing. Include it once you decide to approve the provider       |
| `config/tailnet/components/external-control` | `--external-provider` and `--external-provider-namespace` on `tailnet-control`, the reconciler's RBAC and the policies bounding its RoleBindings, and the widened `tailnet-control-writes` admission policy                                           | `config/tailnet` and `config/tailnet/control` in the same overlay |

Applying `config/tailnet/external` approves nothing: core refuses the provider's attachments until `config/tailnet/external/approval` is applied. Until then the provider pods can't create their `EdgeInstance`s: they keep running, log that the create is forbidden, retry with backoff and report not ready. They register at their next retry, at most 30 seconds after the approval, and become ready without restarting.

### What each workload may do

The provider pod needs nothing from its node. It has no host namespace, hostPath, `NET_ADMIN` or BPF access, and drops every capability. Unlike the hosted provider it mounts no `tailnet-control` token or CA: its engines dial out to the tailnet's control server.

| ServiceAccount                      | Reads                                                                                                                                                               | Writes                                                                                                                                                                                                                                                                    |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tailnet-external/tailnet-provider` | `EdgeService`s and `ExternalTailnet`s in every namespace; Secrets in `tailnet-external` only, which hold nothing but the auth key copies                            | Its `ExternalTailnetReport`s, held to its own pod by the `tailnet-external-reports` policy; the spec of `ExternalTailnetPeer`s in `tailnet-external`; and what the core provider role grants once approved                                                                |
| `tailnet-system/tailnet-control`    | Beyond the hosted grants: `ExternalTailnet`s, `ExternalTailnetReport`s, `ExternalTailnetPeer`s, `EdgeAttachment`s, `VPCAttachment`s, and Secrets in every namespace | `ExternalTailnet` status and finalizers, each `ExternalTailnet`'s `EdgeService`; in `tailnet-external` only, the auth key copies, `ExternalTailnetPeer` status, and the deletion of peers; its own auth key RoleBinding in each namespace that holds an `ExternalTailnet` |

`tailnet-control` holds read on Secrets in every namespace for one more release ([upgrade](#upgrade-from-the-cluster-wide-secret-grant)). Its narrower grant is already in place. It gains get on a namespace's Secrets when an `ExternalTailnet` is created there, through a RoleBinding it makes for itself, and loses it with the last one. The `tailnet-control-auth-key-reader` admission policy refuses it any other RoleBinding. Nobody has to create the RoleBinding by hand. [Reconciler](external-tailnet.md#reconciler) describes the grant.

RBAC lets `tailnet-control` write `EdgeService`s in every namespace, so the `tailnet-control-writes` admission policy is what holds it to its own provider's. In `config/tailnet` the policy admits only the hosted provider, `tailnet`. `components/external-control` patches the same policy where the overlay applies it, so it also admits `EdgeService`s whose `providerRef` is `tailnet-external`, outside `galactic-system`. A cell gets the external writes only by including the component. The component copies the base policy's other cases, so an edit to `config/tailnet/policies.yaml` is made in the component too.

The component's policy patch, `components/external-reports` and `config/tailnet/external` fix the names `tailnet-external` for the namespace and the provider. A cell that renames either edits all three.

## Before you install

The cell needs:

1. Galactic Edge: `config/galactic-edge`, and `galactic-controller` running with `--edge`.
2. The TUN device plugin, `config/galactic-edge/tun-device-plugin`.
3. `tailnet-control`, installed as [Tailnet service](tailnet-service.md#install) describes. External mode doesn't use its slot listeners or the hosted provider, but the reconciler runs in the control server.
4. Egress from the provider's nodes to Tailscale's control server and DERP relays over HTTPS, and UDP for direct WireGuard paths.

## Install

1. Add the bundle, the control component and, once you approve the provider, the approval to the cell's overlay:

   ```yaml
   resources:
     - ../../config/tailnet
     - ../../config/tailnet/control
     - ../../config/tailnet/external
     - ../../config/tailnet/external/approval
   components:
     - ../../config/tailnet/components/external-control
   ```

2. Check that both provider pods are ready and each holds an `EdgeInstance`:

   ```sh
   kubectl -n tailnet-external get pods,edgeinstances
   ```

3. Check that `tailnet-control` logs no RBAC or admission errors for `external-tailnet`:

   ```sh
   kubectl -n tailnet-system logs deploy/tailnet-control | grep external-tailnet
   ```

To scale the provider, change `replicas` and `--slots` together. Every instance serves every `ExternalTailnet`, and the tailnet makes one of them the primary subnet router. The second replica is the standby the tailnet fails over to.

## What the customer creates

The customer prepares their tailnet in the Tailscale admin console. Examples use `tag:datum-gvpc` for the tag, a gVPC whose first IPv6 network is `2001:db8:7:1::/64`, and `2001:db8:7:1::/80` for the advertised prefix.

Advertise prefixes narrower than the gVPC's network, covering only the workload subnets the tailnet reaches. The reconciler places the link's client pool in the highest free `/120` of the gVPC's first IPv6 network, and counts the advertised prefixes as taken. A prefix that covers the whole network leaves no `/120` free, and the link fails with `NoClientPool`. A `Translated` link first takes a free `/96` there the same way, so it fails earlier, with `NoTranslatedPrefix`. A gVPC in a cell holds its location's `/64`, not the network's `/48`, so advertising the `/48` fails with `PrefixOutsideVPC`. In the example, if nothing else in the gVPC holds it, the pool lands at `2001:db8:7:1:ffff:ffff:ffff:ff00/120`, outside the advertised `/80`.

1. A tag the key can carry, in the tailnet policy file:

   ```json
   "tagOwners": {
     "tag:datum-gvpc": ["autogroup:admin"]
   }
   ```

2. An `autoApprovers` entry, so the tailnet approves the advertised prefixes when an instance first advertises them. Without it, each prefix waits for approval in the admin console and `RoutesApproved` stays `Pending`. Tailscale doesn't approve routes advertised before the entry existed.

   ```json
   "autoApprovers": {
     "routes": {
       "2001:db8:7:1::/80": ["tag:datum-gvpc"]
     }
   }
   ```

3. An auth key that is reusable, pre-authorized and tagged with `tag:datum-gvpc`. Each instance registers its own node, and a restarted instance registers again, so the key must be reusable. The key lives at most 90 days; see [Rotate the auth key](#rotate-the-auth-key).

4. Access rules. The tailnet's policy applies on top of the gVPC's `TrafficPolicy`, and the provider's engine enforces it before forwarding. Allow devices to reach the gVPC prefix, and, for connections the gVPC starts, the gVPC prefix to reach devices:

   ```json
   "grants": [
     {"src": ["group:eng"], "dst": ["2001:db8:7:1::/80"], "ip": ["*"]},
     {"src": ["2001:db8:7:1::/80"], "dst": ["group:eng"], "ip": ["*"]}
   ]
   ```

   Replies to an allowed connection need no rule of their own. A packet the policy denies toward the gVPC is counted as `acl_denied`.

5. Route acceptance on each device that reaches the gVPC. Windows, iOS, Android and the sandboxed macOS app accept routes by default. Linux and macOS `tailscaled` don't, and need:

   ```sh
   tailscale set --accept-routes
   ```

   [Tailscale client addressing](tailnet-client.md#route-acceptance-is-required) explains why.

The tailnet must not have network flow logs on. The engine doesn't upload logs, and a tailnet with flow logs stops it ([routing findings](external-tailnet-routing.md#tailnets-with-network-flow-logs-refuse-the-engine)).

## Link a tailnet

The platform creates the auth key Secret and the `ExternalTailnet` in the gVPC's namespace:

```sh
kubectl -n <namespace> create secret generic corp-tailnet-key --from-literal=authkey=<auth key>
```

```yaml
apiVersion: galactic.datumapis.com/v1alpha1
kind: ExternalTailnet
metadata:
  name: corp
  namespace: <namespace>
spec:
  vpcRef:
    name: <VPC name>
    uid: <VPC UID>
  authKeySecretRef:
    name: corp-tailnet-key
    key: authkey
  tags: ["tag:datum-gvpc"]
  advertisedPrefixes: ["2001:db8:7:1::/80"]
  trafficPolicy:
    ingressPolicyRef:
      name: <policy for gVPC to tailnet>
    egressPolicyRef:
      name: <policy for tailnet to gVPC>
```

An omitted policy reference denies that direction.

`addressMode` defaults to `Routed`, which routes `fd7a:115c:a1e0::/48` into the gVPC. Every tailnet on Tailscale's service uses that prefix, so a gVPC takes one `Routed` link. Set `addressMode: Translated` to give each tailnet device a stable address in a `/96` of the gVPC instead, so several tailnets can share it ([Translated mode](external-tailnet.md#translated-mode)). The mode can't change once set.

Then watch the conditions until `Ready` is True:

```sh
kubectl -n <namespace> get externaltailnet corp -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
```

The instances appear in the tailnet's machine list as `datum-<VPC name>-<slot>`, tagged `tag:datum-gvpc`.

## Status reasons

[ExternalTailnet status](external-tailnet.md#externaltailnet-status) defines each condition. What to do for each reason that isn't True:

| Reason                | Condition        | Do this                                                                                                                                                        |
| --------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AuthKeyNotFound`     | `Registered`     | Create the Secret `authKeySecretRef` names, in the `ExternalTailnet`'s namespace, with a non-empty value under its key                                         |
| `CredentialsRejected` | `Registered`     | The key expired, was revoked, isn't reusable or lacks a tag in `tags`, or no `tagOwners` entry covers a tag. Fix the policy, or [rotate](#rotate-the-auth-key) |
| `Pending`             | `Registered`     | No instance has registered yet. Check the provider pods, their egress to Tailscale, and that the tailnet has no flow logs                                      |
| `NotApproved`         | `RoutesApproved` | Approve the prefixes in the admin console, or add `autoApprovers` and re-create the `ExternalTailnet`                                                          |
| `NoPrimary`           | `RouteAccepted`  | The tailnet made no instance primary for every prefix. Tailscale picks the oldest router for a prefix, so check for another machine advertising one of them    |
| `AddressOverlap`      | `RouteAccepted`  | Another route in the gVPC covers `fd7a:115c:a1e0::/48`, often a second `Routed` link. The message names it. Use `Translated` for a second tailnet              |
| `NoTranslatedPrefix`  | `Ready`          | A `Translated` link found no free `/96` in the gVPC's first IPv6 network. Free one, or add room                                                                |
| `PrefixOutsideVPC`    | `Ready`          | Narrow `advertisedPrefixes` to the gVPC's IPv6 networks                                                                                                        |
| `VPCNotFound`         | `Ready`          | Fix `vpcRef`: the name and UID must match a VPC with an IPv6 network in the same namespace                                                                     |
| `ServiceNameTaken`    | `Ready`          | An `EdgeService` named `et-<name>` exists that the `ExternalTailnet` doesn't own. Rename the `ExternalTailnet`, or remove the other service                    |
| `NoClientPool`        | `Ready`          | No `/120` is free near the top of the gVPC's first IPv6 network, often because `advertisedPrefixes` covers it. Narrow them to the workload subnets             |

Each instance's state is in `status.instances`, and its `ExternalTailnetReport` in `tailnet-external` holds the rejection reason the instance saw.

## Rotate the auth key

The key copy follows the source Secret within a minute. To rotate:

1. Issue a new key in the admin console with the same properties and tags.
2. Replace the value in the source Secret:

   ```sh
   kubectl -n <namespace> create secret generic corp-tailnet-key --from-literal=authkey=<new key> \
     --dry-run=client -o yaml | kubectl apply -f -
   ```

3. Wait a minute for the copy, then revoke the old key once `Registered` is True.

Rotation leaves registered instances running: tagged nodes don't expire, and a revoked auth key doesn't remove the nodes it registered. An instance that registers later, such as a restarted pod, uses the new key. Rotate before the old key expires, or a restarted instance can't register and reports `CredentialsRejected`.

Changing `tags` makes every instance log out and register again with the new tags. The new key must carry them.

## Upgrade from the cluster-wide Secret grant

Earlier versions of `tailnet-control` watch Secrets in every namespace and exit when they cannot. The grant therefore narrows over two releases:

1. This release adds the per-namespace RoleBindings and their admission policies, and keeps the cluster-wide grant. Either version of `tailnet-control` runs with it, in any order. Check that each namespace holding an `ExternalTailnet` has its RoleBinding:

   ```sh
   kubectl get rolebindings -A --field-selector metadata.name=tailnet-control-auth-key-reader
   ```

2. The next release drops the cluster-wide grant. Install it only once the first release's `tailnet-control` runs in the cell.

To roll back from the second release, go to the first. To roll back from the first to an earlier bundle, also delete the RoleBindings the command above lists, because earlier versions neither use nor remove them.

## Unlink a tailnet

Delete the `ExternalTailnet`. The reconciler deletes its `EdgeService`, its key copy and, for a `Translated` link, its `ExternalTailnetPeer`s. The instances stop forwarding, log their engines out so the tailnet drops the nodes at once, and delete their attachments and reports. Then delete the key Secret, and revoke the key in the admin console.

## Ports and metrics

| Workload           | Port     | Serves                                                                                                                                                   |
| ------------------ | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tailnet-provider` | 9190/TCP | `/healthz`, `/readyz` and `/metrics`: `galactic_tailnet_provider_dropped_packets_total`, with the [external mode reasons](external-tailnet.md#data-path) |
| `tailnet-control`  | 9189/TCP | `/metrics`: `galactic_tailnet_control_*` ([Metrics](tailnet.md#metrics))                                                                                 |

In `galactic_tailnet_provider_dropped_packets_total`, a rising `acl_denied` means the tailnet's policy denies the traffic. A rising `unknown_peer` toward the gVPC means a source isn't a device in the instance's netmap. `not_primary` and `not_forwarding` count packets that reach an instance while it doesn't forward, such as during a failover; a steady rise means the tailnet and core disagree on the primary.

## Limits

- A `Translated` link never reclaims a departed device's address ([Translated mode](external-tailnet.md#translated-mode)).
- Tailscale's service only: `controlURL` accepts `https://controlplane.tailscale.com` alone.
- No tailnet with network flow logs on.
- Failover follows Tailscale's route selection, which takes about 15 seconds after the primary leaves ([routing findings](external-tailnet-routing.md#limits-of-tailscales-service)).
