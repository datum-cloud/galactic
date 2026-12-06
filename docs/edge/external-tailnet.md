# External tailnet

An external tailnet links one gVPC to a tailnet the customer already runs on Tailscale's service. Tailnet devices reach gVPC workloads by the workloads' gVPC IPv6 addresses, and gVPC workloads reach tailnet devices by their tailnet IPv6 addresses. The customer's tailnet ACL and the gVPC's `TrafficPolicy` both apply.

Datum controls neither the tailnet's control server nor its devices. `tailnet-provider` in external mode joins the tailnet as ephemeral, tagged subnet routers, one per provider instance, and attaches to the gVPC through the [Edge provider contract](provider-contract.md) with `PacketAccess` and `PrefixReachability`. External mode reuses the hosted [Tailnet](tailnet.md) engine and changes neither Edge core nor the contract.

Status: the `ExternalTailnet` API exists (`api/v1alpha1/externaltailnet_types.go`). The reconciler, provider registration, data path, HA, packaging and `Translated` mode follow in epic [#1628](https://github.com/datum-cloud/galactic/issues/1628). This page is the design they implement.

## Resources and writers

| Resource                      | Spec writer                 | Status writer               | Holds                                                                                                                              |
| ----------------------------- | --------------------------- | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `ExternalTailnet`             | platform                    | external tailnet reconciler | gVPC, auth key Secret, tags, advertised prefixes, address mode, traffic policy; status aggregates the instances' reports           |
| `EdgeService`                 | external tailnet reconciler | Edge core                   | one per `ExternalTailnet`: `PacketAccess` and `PrefixReachability`, the tailnet prefix as its grant, a client pool, traffic policy |
| `ExternalTailnetReport`       | provider instance           | none                        | one instance's registration, route approval and primary state for one `ExternalTailnet`; see [Instance reports](#instance-reports) |
| `EdgeAttachment`, `EdgeRoute` | provider instance           | core and node               | as in the [provider contract](provider-contract.md)                                                                                |

`ExternalTailnet` lives in the gVPC's namespace. The external tailnet reconciler runs in `tailnet-control`, which already holds the platform authority for tailnet `EdgeService`s.

## ExternalTailnet spec

The [generated API reference](../api/galactic.md#externaltailnet) lists the same fields. The platform writes every spec field.

| Field                | Required | Validation                                                                                                                                                                          |
| -------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vpcRef`             | yes      | name and UID of a VPC in the same namespace; immutable                                                                                                                              |
| `controlURL`         | no       | defaults to `https://controlplane.tailscale.com`; a CEL rule refuses any other value                                                                                                |
| `authKeySecretRef`   | yes      | Secret name and key in the same namespace; the key is a reusable, pre-authorized, tagged Tailscale auth key                                                                         |
| `tags`               | yes      | 1 to 16 ACL tags of the form `tag:<name>`, the name starting with a letter; the auth key must carry them                                                                            |
| `advertisedPrefixes` | yes      | 1 to 16 masked IPv6 CIDRs in canonical form; none may overlap the tailnet prefix `fd7a:115c:a1e0::/48`                                                                              |
| `addressMode`        | no       | `Routed` or `Translated`, default `Routed`; immutable; a CEL rule allows only `Routed` until `Translated` mode ships ([#1636](https://github.com/datum-cloud/galactic/issues/1636)) |
| `trafficPolicy`      | no       | `ingressPolicyRef` for gVPC to tailnet, `egressPolicyRef` for tailnet to gVPC; an omitted reference denies that direction                                                           |

`Routed` routes the tailnet prefix into the gVPC unchanged. Every tailnet on Tailscale's service uses the same `/48`, so a second `ExternalTailnet` on one gVPC, or a gVPC subnet inside that `/48`, is refused by Edge core and reported as `AddressOverlap`.

## ExternalTailnet status

The reconciler writes the status through the status subresource, so a spec write cannot change it.

| Field                | Holds                                                                                                                                             |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `observedGeneration` | the generation the conditions describe                                                                                                            |
| `tailnetPrefix`      | the tailnet's IPv6 prefix, `fd7a:115c:a1e0::/48` on Tailscale's service; a CEL rule requires a masked IPv6 CIDR                                   |
| `conditions`         | `Registered`, `RoutesApproved`, `RouteAccepted` and `Ready`                                                                                       |
| `instances`          | up to 64 entries keyed by `EdgeInstance` name: node, tailnet addresses, and the `registered`, `routesApproved`, `primary` and `routeHolder` flags |

| Condition        | True when                                                                | Reasons                                                           |
| ---------------- | ------------------------------------------------------------------------ | ----------------------------------------------------------------- |
| `Registered`     | at least one instance is a node of the tailnet                           | `Registered`, `Pending`, `CredentialsRejected`, `AuthKeyNotFound` |
| `RoutesApproved` | the tailnet approved every advertised prefix for a registered instance   | `Approved`, `Pending`, `NotApproved`                              |
| `RouteAccepted`  | Edge core accepted an instance's claim on the tailnet prefix `EdgeRoute` | `Accepted`, `Pending`, `AddressOverlap`                           |
| `Ready`          | the other three are True                                                 | `Ready`, `NotReady`                                               |

`CredentialsRejected` means the tailnet refused the auth key because it expired, was revoked or lacks the tags. `AddressOverlap` means core refused the route with `PrefixConflict`; its message names the conflicting route.

## Instance reports

Registration, route approval and primary state are facts only each provider instance sees, in its own netmap. They reach `ExternalTailnet.status` this way:

1. Each instance writes one `ExternalTailnetReport` per `ExternalTailnet` it serves, in the provider's own namespace.
2. The reconciler reads the reports and the tailnet prefix `EdgeRoute`, and writes `ExternalTailnet.status`. `routeHolder` comes from the route's accepted holder in core's status, not from the report.

The report kind is added with provider registration ([#1632](https://github.com/datum-cloud/galactic/issues/1632)) and aggregated by the reconciler ([#1631](https://github.com/datum-cloud/galactic/issues/1631)). It holds the instance's pod UID and `EdgeInstance`, the `EdgeService` it serves, and the instance's registered flag, rejection reason, tailnet node ID and addresses, routes-approved flag and primary flag. It is named `etr-<podUID>-<serviceUID>`, as an attachment is named for its pod and service.

It needs:

- **RBAC.** A Role in the provider namespace lets the provider's ServiceAccount get, create, update, patch and delete `externaltailnetreports`. `tailnet-control` gets get, list and watch on them in the provider namespace, get, list and watch on `externaltailnets`, and update and patch on `externaltailnets/status` in every namespace.
- **Admission policy.** A `ValidatingAdmissionPolicy` on `externaltailnetreports` holds the provider's ServiceAccount to reports naming its own pod: on create, update and delete, `spec.podUID` must equal the `authentication.kubernetes.io/pod-uid` extra of the caller's bound token, and a created report must be named `etr-<that pod UID>-<spec.serviceRef.uid>`. This is the rule `galactic-edge-provider` applies to attachments, so one pod cannot write another pod's report.

Two other designs were considered and rejected:

- **Providers write their own entry in `ExternalTailnet.status`.** `ExternalTailnet` lives in the tenant's gVPC namespace, and providers neither read nor write tenant namespaces. The provider's ServiceAccount would need write access to every gVPC namespace's status, bounded only by an admission policy.
- **Providers annotate their own `EdgeAttachment`.** The `galactic-edge-provider` ClusterRole grants `create` and `delete` on `edgeattachments` but not `update`. Granting it would change the Edge foundation, which this design leaves unchanged.
