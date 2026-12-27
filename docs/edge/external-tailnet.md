# External tailnet

An external tailnet links one gVPC to a tailnet the customer already runs on Tailscale's service. Tailnet devices reach gVPC workloads by the workloads' gVPC IPv6 addresses, and gVPC workloads reach tailnet devices by their tailnet IPv6 addresses. The customer's tailnet ACL and the gVPC's `TrafficPolicy` both apply.

Datum controls neither the tailnet's control server nor its devices. `tailnet-provider` in external mode joins the tailnet as ephemeral, tagged subnet routers, one per provider instance, and attaches to the gVPC through the [Edge provider contract](provider-contract.md) with `PacketAccess` and `PrefixReachability`. External mode reuses the hosted [Tailnet](tailnet.md) engine and changes neither Edge core nor the contract.

Status: the `ExternalTailnet` and `ExternalTailnetReport` APIs exist (`api/v1alpha1/externaltailnet_types.go`, `api/v1alpha1/externaltailnetreport_types.go`), and so does the [reconciler](#reconciler) (`internal/edge/tailnet/external`). So do [provider registration](#provider-in-external-mode) (`tailnet-provider --mode=external`, `internal/edge/tailnet/edgeprovider/external.go`), [the route on the primary](#route-on-the-primary), the [data path](#data-path), [`Translated` mode](#translated-mode) and the packaging in `config/tailnet/external`. [External tailnet operations](external-tailnet-operations.md) installs it and links a tailnet. This page is the design.

## Resources and writers

| Resource                      | Spec writer                 | Status writer               | Holds                                                                                                                                    |
| ----------------------------- | --------------------------- | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `ExternalTailnet`             | platform                    | external tailnet reconciler | gVPC, auth key Secret, tags, advertised prefixes, address mode, traffic policy; status aggregates the instances' reports                 |
| `EdgeService`                 | external tailnet reconciler | Edge core                   | one per `ExternalTailnet`: `PacketAccess` and `PrefixReachability`, its route prefix as its grant, a client pool, traffic policy         |
| `ExternalTailnetReport`       | provider instance           | none                        | one instance's registration, route approval and primary state for one `ExternalTailnet`; see [Instance reports](#instance-reports)       |
| `ExternalTailnetPeer`         | provider instance           | external tailnet reconciler | one peer of a `Translated` link: its node ID and tailnet address; status holds its gVPC address; see [Translated mode](#translated-mode) |
| `EdgeAttachment`, `EdgeRoute` | provider instance           | core and node               | as in the [provider contract](provider-contract.md)                                                                                      |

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
| `addressMode`        | no       | `Routed` or `Translated`, default `Routed`; immutable                                                                                                                               |
| `trafficPolicy`      | no       | `ingressPolicyRef` for gVPC to tailnet, `egressPolicyRef` for tailnet to gVPC; an omitted reference denies that direction                                                           |

`Routed` routes the tailnet prefix into the gVPC unchanged. Every tailnet on Tailscale's service uses the same `/48`, so a second `Routed` `ExternalTailnet` on one gVPC, or a gVPC subnet inside that `/48`, is refused by Edge core and reported as `AddressOverlap`. `Translated` gives each peer its own address in a `/96` of the gVPC instead, so any number of `Translated` links can share a gVPC with each other and with one `Routed` link ([Translated mode](#translated-mode)).

## ExternalTailnet status

The reconciler writes the status through the status subresource, so a spec write cannot change it.

| Field                | Holds                                                                                                                                             |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `observedGeneration` | the generation the conditions describe                                                                                                            |
| `tailnetPrefix`      | the tailnet's IPv6 prefix, `fd7a:115c:a1e0::/48` on Tailscale's service; a CEL rule requires a masked IPv6 CIDR                                   |
| `conditions`         | `Registered`, `RoutesApproved`, `RouteAccepted` and `Ready`                                                                                       |
| `instances`          | up to 64 entries keyed by `EdgeInstance` name: node, tailnet addresses, and the `registered`, `routesApproved`, `primary` and `routeHolder` flags |
| `translatedPrefix`   | a `Translated` link's `/96`; fixed once set                                                                                                       |
| `nextPeerIndex`      | the index the last peer address was issued at; it never goes back                                                                                 |
| `peerCount`, `peers` | how many current peers a `Translated` link has mapped, and up to 256 of them by gVPC address: node ID, tailnet address and gVPC address           |

| Condition        | True when                                                                | Reasons                                                           |
| ---------------- | ------------------------------------------------------------------------ | ----------------------------------------------------------------- |
| `Registered`     | at least one instance is a node of the tailnet                           | `Registered`, `Pending`, `CredentialsRejected`, `AuthKeyNotFound` |
| `RoutesApproved` | the tailnet approved every advertised prefix for a registered instance   | `Approved`, `Pending`, `NotApproved`                              |
| `RouteAccepted`  | Edge core accepted an instance's claim on the route prefix `EdgeRoute`   | `Accepted`, `Pending`, `NoPrimary`, `AddressOverlap`              |
| `Ready`          | the other three are True                                                 | `Ready`, `NotReady`                                               |

`CredentialsRejected` means the tailnet refused the auth key because it expired, was revoked or lacks the tags. `NoPrimary` means instances have reported and the tailnet made none of them the primary subnet router for every advertised prefix. `AddressOverlap` means core refused the route with `PrefixConflict`; its message names the conflicting route.

When the reconciler refuses the link, `Ready` is False with the refusal's reason, and the other three conditions are `Pending`:

- `PrefixOutsideVPC`: an advertised prefix is outside every IPv6 network of the gVPC.
- `VPCNotFound`: the gVPC doesn't exist, has another UID, or has no IPv6 network.
- `AddressOverlap`: a `Translated` link's gVPC has a network or a workload subnet inside the tailnet prefix.
- `NoTranslatedPrefix`: no `/96` near the top of the gVPC's first IPv6 network is free for a `Translated` link's peers.

For these four, no `EdgeService` is issued, and the `EdgeService` and key copy issued earlier for the `ExternalTailnet` are deleted. A failed read of the gVPC is retried and deletes nothing.
- `ServiceNameTaken`: an `EdgeService` the `ExternalTailnet` doesn't control holds the derived name. The reconciler doesn't change it or delete it.
- `NoClientPool`: no `/120` near the top of the gVPC's first IPv6 network is free for the client pool.

## Reconciler

`tailnet-control` runs the reconciler, on the leader only, when `--external-provider` and `--external-provider-namespace` are both set. They name the `EdgeProvider` the services grant and the namespace holding its instances, reports and key copies. For each `ExternalTailnet` it:

1. Adds the finalizer `tailnet.galactic.datumapis.com/external-tailnet`.
2. Checks the gVPC, and that every advertised prefix is inside one of its IPv6 networks.
3. For a `Translated` link, refuses a gVPC with an address inside the tailnet prefix, and allocates the link's `/96` once ([Translated mode](#translated-mode)). It rechecks the link when a `VPCAttachment` of the gVPC changes, so a link refused for a workload subnet is served once that subnet goes.
4. Issues the `EdgeService` `et-<name>` in the `ExternalTailnet`'s namespace, with the `ExternalTailnet` as its controlling owner:
   - it grants `PacketAccess` and `PrefixReachability`;
   - it grants the route prefix: `fd7a:115c:a1e0::/48` for `Routed`, the allocated `/96` for `Translated`;
   - it carries the traffic policy, kept in step with the spec.
   A name too long for the prefix is replaced by its digest.
5. Gives the service a client pool, fixed once set. The pool is the highest `/120` of the gVPC's first IPv6 network that overlaps none of these:
   - another service's grant or pool in the gVPC;
   - another `Translated` link's `/96` in the gVPC, or this link's own;
   - a workload subnet (a `VPCAttachment`'s pod subnet);
   - an advertised prefix.
6. Copies the auth key into the provider namespace as the Secret `etk-<ExternalTailnet UID>`, under the key `authkey`. The copy is labelled `tailnet.galactic.datumapis.com/external-tailnet-uid` with that UID, and is updated within a minute of a change to the source, which the reconciler reads again every minute. If the source Secret or key is missing, the copy stays as it is and `Registered` reports `AuthKeyNotFound`.
7. For a `Translated` link, deletes each `ExternalTailnetPeer` no netmap has shown for 24 hours, then issues each new one its address ([Translated mode](#translated-mode)).
8. Writes the status from the reports, the peers and the route prefix `EdgeRoute`, which the next section describes. `AddressOverlap` also comes from an attachment to the service that core refused with `PrefixConflict`.

On deletion, it deletes the service, if the `ExternalTailnet` controls it, the key copy, the peers and, for the last `ExternalTailnet` in its namespace, the auth key RoleBinding, then removes the finalizer. The copy and the peers are in another namespace, so an owner reference cannot garbage-collect them.

`config/tailnet/components/external-control` turns the reconciler on, with the provider `tailnet-external` and its namespace `tailnet-external`. It grants `tailnet-control`:

- read, update and patch on `externaltailnets`;
- update and patch on `externaltailnets/status`, and update on `externaltailnets/finalizers`;
- get, list and watch on `externaltailnetreports`, `externaltailnetpeers`, `edgeattachments` and `vpcattachments`;
- delete and deletecollection on `externaltailnetpeers`, and update and patch on `externaltailnetpeers/status`, in the provider namespace;
- get, create, update and delete on Secrets in the provider namespace;
- get, list and watch on Secrets in every namespace, for one release ([upgrade](external-tailnet-operations.md#upgrade-from-the-cluster-wide-secret-grant));
- create on RoleBindings, and get, list and delete on those named `tailnet-control-auth-key-reader`;
- get on the admission policies `tailnet-control-auth-key-reader` and `tailnet-control-rolebindings` and their bindings;
- bind on the ClusterRole `tailnet-control-auth-key-reader`, which holds get on Secrets.

The reconciler reads source auth keys through a RoleBinding named `tailnet-control-auth-key-reader` in each namespace that holds an `ExternalTailnet`. It creates the RoleBinding when it first needs a key there, and deletes it with the namespace's last `ExternalTailnet`. RBAC cannot limit a RoleBinding by its contents or its namespace, so two `ValidatingAdmissionPolicy` objects do. `tailnet-control-rolebindings` lets `tailnet-control` create only that RoleBinding, only for itself. `tailnet-control-auth-key-reader` refuses a RoleBinding of that name, from any writer, in a namespace without an `ExternalTailnet`. `tailnet-control` cannot create an `ExternalTailnet`. It creates no RoleBinding until it finds both policies and their bindings in the cluster. At startup and every ten minutes it deletes a RoleBinding of that name left in a namespace without an `ExternalTailnet`, such as after a finalizer was removed by hand. The RoleBinding covers get on any Secret in such a namespace, by name, and no list or watch, because RBAC cannot follow the Secret name in a spec.

The component also patches the `tailnet-control-writes` admission policy from `config/tailnet`, so it admits `tailnet-control`'s writes of the external provider's `EdgeService`s outside `galactic-system`. A cell without the component keeps the hosted policy, which refuses them.

## Provider in external mode

`tailnet-provider --mode=external` serves the `EdgeService`s of its provider that an `ExternalTailnet` controls. It shares the hosted provider's instance registration, lease and attachment setup, and takes none of its shards, `TailnetDevice`s or slot listener. External mode refuses `--control-url` and `--slot-namespace`, and doesn't read the `tailnet-control` token. For each service, an instance:

1. Reads the `ExternalTailnet` and checks that its UID is the service's controller UID.
2. Reads the key copy `etk-<that UID>` in its own namespace, and uses it only if the copy's `tailnet.galactic.datumapis.com/external-tailnet-uid` label holds the same UID. Without a usable copy it starts no engine and reports `AuthKeyNotFound`.
3. Requests a `PacketAccess` attachment, and starts one engine once core programs it. The engine joins the tailnet at the spec's `controlURL` as an ephemeral node with the spec's `tags`. Its state is in memory, log upload is off, and its hostname is `datum-<VPC name>-<slot>`, cut to one DNS label.
4. Advertises the `advertisedPrefixes`, and changes them when the spec does.
5. Writes its [report](#instance-reports) whenever what it sees changes. `registered` is true while the engine's map stream is up. `routesApproved` is true while the tailnet routes every advertised prefix to the node, and `primary` while the node is primary for every one.

When the tailnet refuses the key, the instance reports `CredentialsRejected`. It tries the same key and tags again after one minute, doubling to 30 minutes, since a change to the tailnet's policy, such as a `tagOwners` entry for a requested tag, can make them valid. Once the key copy or the `tags` change, it starts a new engine at once. A node's tags are fixed when it registers. So when the `tags` change, a running engine logs out and registers again with the new tags, and never keeps a tag the spec dropped. A key rotation leaves a registered engine running. An engine that is no longer registered, such as one the tailnet expired, restarts with the new key. Other start failures retry after one second, doubling to a minute:

- a rate-limited registration;
- an unreachable control server;
- a tailnet that requires the logging the engine turns off ([routing findings](external-tailnet-routing.md)).

None of these is reported as a rejection.

When an engine stops for any reason, such as the service or its attachment going away, a tag change or the pod shutting down, the instance stops forwarding, releases its route claim, and then logs the engine out before closing it, so the tailnet drops the node at once. On shutdown it then deletes its attachment and report.

## Route on the primary

Each instance advertises the same gVPC prefixes, and the tailnet sends their traffic to one of them, its primary subnet router. So the gVPC's route for the link's route prefix must point at that instance. The route prefix is the tailnet prefix `fd7a:115c:a1e0::/48` for `Routed`, and the link's `/96` for `Translated`; a `Translated` link claims no route until its `/96` is allocated. On every pass, an instance:

1. Claims the `EdgeRoute` for the route prefix while it holds its lease and its netmap shows it primary for every advertised prefix. It uses the [provider contract](provider-contract.md)'s claim helpers, so a claim over another holder or a released claim takes the next epoch. A standby, or an instance primary for only some prefixes, writes no claim.
2. Forwards only while core accepts its claim, and never past its lease deadline.
3. When its netmap stops showing it primary, stops forwarding first, then releases the claim.

If an instance stops renewing its lease, its gate closes at the lease deadline even when its netmap still shows it primary. Core then fences the lease and accepts the next primary's claim. If the tailnet moves the primary while two instances' netmaps disagree, both can claim in turn until the netmaps agree. Each claim stops the other's forwarding until core accepts it, so at most one instance forwards at a time.

`tailnet-control` reports the accepted holder as the instance's `routeHolder` and `RouteAccepted`.

## Data path

The engine is a subnet router for the gVPC. Packets pass between the engine and the attachment's packet device through the filtering TUN. In `Routed` mode neither address is rewritten; [`Translated` mode](#translated-mode) rewrites the peer's. The tailnet's ACL applies first: the engine's own packet filter drops a packet the ACL denies before the TUN sees it. Then the TUN checks each packet against the engine's netmap, which the instance reads on every reconcile.

Toward the gVPC, a packet forwards only while:

- the instance holds its lease, and core accepts its claim on the tailnet prefix route ([route on the primary](#route-on-the-primary));
- the netmap makes the engine primary for every advertised prefix;
- its source is an IPv6 address the tailnet assigned to a peer in the current netmap. A `/128` subnet route a node serves is not its address, so it doesn't count, even inside Tailscale's range;
- its destination is in the `advertisedPrefixes`.

Toward the tailnet, a packet forwards only while the lease and the route claim hold, its destination is such a peer and its source is in the `advertisedPrefixes`.

The instance rereads the netmap on every reconcile, once a second by default (`Tick`). A peer that leaves the netmap stops at the next reconcile, even one that can't list the `EdgeService`s, and the engine's ACL denials are counted then too. A prefix removed from the `advertisedPrefixes` stops forwarding at the next reconcile even if the netmap can't be read then. A prefix added waits for a netmap. Peers have no lease of their own: the instance lease bounds them all. While the engine's map stream is down, the instance admits no peer it doesn't already forward for, and it releases the route claim, which stops forwarding until the stream is back.

Every dropped packet is counted in `galactic_tailnet_provider_dropped_packets_total`, labelled `to_vpc` toward the gVPC and `to_devices` toward the tailnet:

| `reason`                  | Direction    | Dropped because                                                                         |
| ------------------------- | ------------ | --------------------------------------------------------------------------------------- |
| `not_forwarding`          | both         | the lease has lapsed, core doesn't accept the route claim, or the engine is stopping    |
| `malformed`               | both         | the packet isn't IPv6, or `Translated` mode cannot rewrite it with a valid checksum     |
| `unsupported_header`      | both         | `Translated` mode cannot rewrite a packet with an Authentication Header                 |
| `not_primary`             | `to_vpc`     | the engine isn't primary for every advertised prefix                                    |
| `unknown_peer`            | both         | the tailnet address is no peer in the current netmap, or no peer holds the gVPC address |
| `destination_not_allowed` | `to_vpc`     | the destination is outside the `advertisedPrefixes`                                     |
| `source_not_advertised`   | `to_devices` | the gVPC source is outside the `advertisedPrefixes`                                     |
| `acl_denied`              | `to_vpc`     | the engine's filter dropped it under the tailnet's ACL                                  |

[`external_table_test.go`](../../internal/edge/tailnet/datapath/external_table_test.go) and [`external_peers_test.go`](../../internal/edge/tailnet/edgeprovider/external_peers_test.go) feed packets through the TUN with a fake netmap and clock. `TestExternalSubnetRouting` and `TestExternalACLDenied` in [`external_test.go`](../../internal/edge/tailnet/datapath/external_test.go) run real engines against `testcontrol`.

## Translated mode

`Translated` maps each tailnet peer to a stable `/128` in a `/96` of the gVPC, so tailnets whose prefixes overlap, such as two tailnets on Tailscale's service, can share a gVPC. gVPC workloads see each peer at its gVPC address and reach it by that address. gVPC addresses are not rewritten.

The `/96`:

- is the highest `/96` of the gVPC's first IPv6 network that overlaps none of the reconciler's [taken prefixes](#reconciler), recorded in `status.translatedPrefix` and fixed once set;
- is the `EdgeService`'s grant and the prefix the primary instance routes;
- is never allocated while the gVPC has a network or workload subnet inside the tailnet prefix: a peer sends every address in the tailnet prefix over the tailnet, so the link is refused with `AddressOverlap`.

Each peer's address is kept in an `ExternalTailnetPeer` in the provider namespace, named `etp-<ExternalTailnet UID>-<digest of the node ID>` and labelled `tailnet.galactic.datumapis.com/external-tailnet-uid`:

1. Every instance whose map stream is up writes one for each peer in its netmap, with the peer's stable node ID, its IPv6 tailnet address and `spec.lastSeen`. It updates the tailnet address when it changes, and refreshes `lastSeen` once it is an hour old, not on every pass. The name is fixed by the node ID, so instances write the same object.
2. The reconciler moves `status.nextPeerIndex` on by the number of new peers, under an optimistic lock, then writes each new peer's `status.address`: the `/96`'s address at the next index. The counter never goes back, and a peer's address is immutable once set, so no address is issued twice, even to a node that left the tailnet.
3. Each instance reads the addresses by node ID. It rereads them when the netmap's peers change, while a peer has no address, and once a minute.

A peer forwards once it is in the current netmap and has an address. A restart, a failover to another instance and a new tailnet address all keep its gVPC address, which follows the node ID. A peer that leaves the netmap stops at the next reconcile, as in `Routed` mode.

A node leaves the netmap only when it leaves the tailnet; an offline node stays in it. The reconciler deletes a peer whose `lastSeen` is more than 24 hours old, so a tailnet whose nodes register again under new node IDs, such as ephemeral CI runners, keeps about one day of departed peers rather than all of them:

- A peer any one instance sees stays fresh, whatever another instance's netmap lacks.
- The reconciler deletes no peer unless at least one of the link's peers was seen in the last two hours. If every map stream is down, absence says nothing, and nothing is deleted until an instance syncs again.
- A peer with no `lastSeen`, written by an older provider, ages from its creation time. A `lastSeen` that an instance wrote is the only sign that instances sync, so peers that only older providers wrote are never deleted.
- Each delete is conditional on the peer's resourceVersion, so a peer an instance refreshed meanwhile survives.
- The reconciler comes back when the next peer expires, since a departed peer raises no watch event.

A deleted peer's address stays spent: `status.nextPeerIndex` never goes back, so a node that returns gets a new peer and a new address. `peerCount` and `peers` leave out deleted peers. The `/96` holds 2<sup>32</sup> − 1 peer addresses; once they are spent, the reconciler issues no more and returns an error for each new peer.

Peers are not held to the instance that wrote them, as reports are. Every provider pod already reads every link's auth key copy in the provider namespace, so a pod that wrote another link's peers would gain nothing it cannot already do. Such a peer would spend an address of that link and appear in its status. It would not change forwarding, which takes each peer's tailnet address from the instance's own netmap.

The TUN rewrites each packet it passes:

- toward the gVPC, the source from the peer's tailnet address to its gVPC address;
- toward the tailnet, the destination from the peer's gVPC address to its tailnet address. A gVPC packet to an address no current peer holds is dropped as `unknown_peer`.

It updates the TCP, UDP and ICMPv6 checksum incrementally (RFC 1624), past any extension headers; a non-first fragment, which has no transport header, has only its address rewritten. It drops a packet with an IPv6 Authentication Header as `unsupported_header`: the header's integrity check covers the addresses, so the receiver would discard the rewritten packet. In an ICMPv6 error it also rewrites the address of the quoted packet, the other side of the original flow, updates the quoted transport checksum, and carries both changes into the error's checksum. [`translate_test.go`](../../internal/edge/tailnet/datapath/translate_test.go) checks each checksum against a full recomputation.

DNS names for gVPC addresses are not published; `status.peers` lists the mapping.

## Instance reports

Registration, route approval and primary state are facts only each provider instance sees, in its own netmap. They reach `ExternalTailnet.status` this way:

1. Each instance writes one `ExternalTailnetReport` per `ExternalTailnet` it serves, in the provider's own namespace.
2. The reconciler reads the reports and the tailnet prefix `EdgeRoute`, and writes `ExternalTailnet.status`. `routeHolder` comes from the route's accepted holder in core's status, not from the report.

The RBAC and policy below are in `config/tailnet/components/external-reports`, which `config/tailnet/external` includes with the namespace, the ServiceAccount and the provider StatefulSet. A report holds the instance's pod UID and `EdgeInstance`, the `EdgeService` it serves, and the instance's registered flag, rejection reason, tailnet node ID and addresses, routes-approved flag and primary flag. It is named `etr-<podUID>-<serviceUID>`, as an attachment is named for its pod and service.

It needs:

- **RBAC.** The provider runs as `tailnet-provider` in its own namespace, `tailnet-external`, so the key copies are the only Secrets it can read. A Role there lets it get, create, update, patch and delete `externaltailnetreports`, get, list, create, update and patch `externaltailnetpeers`, and get Secrets. A ClusterRole lets it get and list `edgeservices` and get `externaltailnets`. `tailnet-control` reads the reports and peers, and writes the peers' status, with the [reconciler's grants](#reconciler).
- **Admission policy.** The `ValidatingAdmissionPolicy` `tailnet-external-reports` holds every caller whose token was issued for a pod to reports naming that pod: on create, update and delete, `spec.podUID` must equal the `authentication.kubernetes.io/pod-uid` extra of the caller's bound token, and a created report must be named `etr-<that pod UID>-<spec.serviceRef.uid>`. This is the rule `galactic-edge-provider` applies to attachments, so one pod cannot write another pod's report.

Two other designs were considered and rejected:

- **Providers write their own entry in `ExternalTailnet.status`.** `ExternalTailnet` lives in the tenant's gVPC namespace, and providers neither read nor write tenant namespaces. The provider's ServiceAccount would need write access to every gVPC namespace's status, bounded only by an admission policy.
- **Providers annotate their own `EdgeAttachment`.** The `galactic-edge-provider` ClusterRole grants `create` and `delete` on `edgeattachments` but not `update`. Granting it would change the Edge foundation, which this design leaves unchanged.
