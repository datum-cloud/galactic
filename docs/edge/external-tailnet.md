# External tailnet

An external tailnet links one gVPC to a tailnet the customer already runs on Tailscale's service. Tailnet devices reach gVPC workloads by the workloads' gVPC IPv6 addresses, and gVPC workloads reach tailnet devices by their tailnet IPv6 addresses. The customer's tailnet ACL and the gVPC's `TrafficPolicy` both apply.

Datum controls neither the tailnet's control server nor its devices. `tailnet-provider` in external mode joins the tailnet as ephemeral, tagged subnet routers, one per provider instance, and attaches to the gVPC through the [Edge provider contract](provider-contract.md) with `PacketAccess` and `PrefixReachability`. External mode reuses the hosted [Tailnet](tailnet.md) engine and changes neither Edge core nor the contract.

Status: the `ExternalTailnet` and `ExternalTailnetReport` APIs exist (`api/v1alpha1/externaltailnet_types.go`, `api/v1alpha1/externaltailnetreport_types.go`), and so does the [reconciler](#reconciler) (`internal/edge/tailnet/external`). Provider registration, data path, HA, packaging and `Translated` mode follow in epic [#1628](https://github.com/datum-cloud/galactic/issues/1628). This page is the design they implement.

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

When the reconciler refuses the link, `Ready` is False with the refusal's reason, and the other three conditions are `Pending`:

- `PrefixOutsideVPC`: an advertised prefix is outside every IPv6 network of the gVPC.
- `VPCNotFound`: the gVPC doesn't exist, has another UID, or has no IPv6 network.

For these two, no `EdgeService` is issued, and the `EdgeService` and key copy issued earlier for the `ExternalTailnet` are deleted. A failed read of the gVPC is retried and deletes nothing.
- `ServiceNameTaken`: an `EdgeService` the `ExternalTailnet` doesn't control holds the derived name. The reconciler doesn't change it or delete it.
- `NoClientPool`: no `/120` near the top of the gVPC's first IPv6 network is free for the client pool.

## Reconciler

`tailnet-control` runs the reconciler, on the leader only, when `--external-provider` and `--external-provider-namespace` are both set. They name the `EdgeProvider` the services grant and the namespace holding its instances, reports and key copies. For each `ExternalTailnet` it:

1. Adds the finalizer `tailnet.galactic.datumapis.com/external-tailnet`.
2. Checks the gVPC, and that every advertised prefix is inside one of its IPv6 networks.
3. Issues the `EdgeService` `et-<name>` in the `ExternalTailnet`'s namespace, with the `ExternalTailnet` as its controlling owner:
   - it grants `PacketAccess` and `PrefixReachability`;
   - it grants the prefix `fd7a:115c:a1e0::/48`;
   - it carries the traffic policy, kept in step with the spec.
   A name too long for the prefix is replaced by its digest.
4. Gives the service a client pool, fixed once set. The pool is the highest `/120` of the gVPC's first IPv6 network that overlaps none of these:
   - another service's grant or pool in the gVPC;
   - a workload subnet (a `VPCAttachment`'s pod subnet);
   - an advertised prefix.
5. Copies the auth key into the provider namespace as the Secret `etk-<ExternalTailnet UID>`, under the key `authkey`. The copy is labelled `tailnet.galactic.datumapis.com/external-tailnet-uid` with that UID, and is updated when the source changes. If the source Secret or key is missing, the copy stays as it is and `Registered` reports `AuthKeyNotFound`.
6. Writes the status from the reports and the tailnet prefix `EdgeRoute`, which the next section describes. `AddressOverlap` also comes from an attachment to the service that core refused with `PrefixConflict`.

On deletion, it deletes the service, if the `ExternalTailnet` controls it, and the key copy, then removes the finalizer. The copy is in another namespace, so an owner reference cannot garbage-collect it.

Turning the reconciler on in a cell is packaging ([#1635](https://github.com/datum-cloud/galactic/issues/1635)). It needs these grants for `tailnet-control`:

- read, update and patch on `externaltailnets`;
- update and patch on `externaltailnets/status` and `externaltailnets/finalizers`;
- get, list and watch on `externaltailnetreports`, `edgeattachments` and `vpcattachments`;
- get, list and watch on Secrets in every namespace (the watch is metadata only);
- create, update and delete on Secrets in the provider namespace.

The `tailnet-control-writes` admission policy also has to admit the external provider's `EdgeService`s.

## Instance reports

Registration, route approval and primary state are facts only each provider instance sees, in its own netmap. They reach `ExternalTailnet.status` this way:

1. Each instance writes one `ExternalTailnetReport` per `ExternalTailnet` it serves, in the provider's own namespace.
2. The reconciler reads the reports and the tailnet prefix `EdgeRoute`, and writes `ExternalTailnet.status`. `routeHolder` comes from the route's accepted holder in core's status, not from the report.

The report kind and its aggregation exist. Writing reports, and the RBAC and admission policy below, come with provider registration ([#1632](https://github.com/datum-cloud/galactic/issues/1632)). A report holds the instance's pod UID and `EdgeInstance`, the `EdgeService` it serves, and the instance's registered flag, rejection reason, tailnet node ID and addresses, routes-approved flag and primary flag. It is named `etr-<podUID>-<serviceUID>`, as an attachment is named for its pod and service.

It needs:

- **RBAC.** A Role in the provider namespace lets the provider's ServiceAccount get, create, update, patch and delete `externaltailnetreports`. `tailnet-control` gets get, list and watch on them in the provider namespace, get, list and watch on `externaltailnets`, and update and patch on `externaltailnets/status` in every namespace.
- **Admission policy.** A `ValidatingAdmissionPolicy` on `externaltailnetreports` holds the provider's ServiceAccount to reports naming its own pod: on create, update and delete, `spec.podUID` must equal the `authentication.kubernetes.io/pod-uid` extra of the caller's bound token, and a created report must be named `etr-<that pod UID>-<spec.serviceRef.uid>`. This is the rule `galactic-edge-provider` applies to attachments, so one pod cannot write another pod's report.

Two other designs were considered and rejected:

- **Providers write their own entry in `ExternalTailnet.status`.** `ExternalTailnet` lives in the tenant's gVPC namespace, and providers neither read nor write tenant namespaces. The provider's ServiceAccount would need write access to every gVPC namespace's status, bounded only by an admission policy.
- **Providers annotate their own `EdgeAttachment`.** The `galactic-edge-provider` ClusterRole grants `create` and `delete` on `edgeattachments` but not `update`. Granting it would change the Edge foundation, which this design leaves unchanged.
