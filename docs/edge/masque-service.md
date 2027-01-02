# MASQUE connector service

`cmd/masque-provider` is the CONNECT-IP service a MASQUE connector reaches. It serves CONNECT-IP ([RFC 9484](https://www.rfc-editor.org/rfc/rfc9484)) over HTTP/3 on UDP, and over HTTP/2 with TLS on TCP for clients whose UDP is blocked. It runs as an unprivileged Galactic Edge provider. It forwards each admitted connector's packets into the connector's gVPC through the [provider adapter](masque-provider.md). The [grant authority](masque-authority.md) authorizes every request. The service accepts no credential of its own.

The service and the conformance fixture (`tests/edgeconformance/masqueprovider`) run the same code, `internal/edge/masque/service`. They differ only in where grants come from: the fixture can also use static test credentials.

Images:

- `ghcr.io/datum-cloud/masque-provider` (`containers/masque-provider/Dockerfile`)
- `ghcr.io/datum-cloud/masque-authority` (`containers/masque-authority/Dockerfile`)

`.github/workflows/publish.yaml` publishes both.

## Deployment

`config/masque` holds the manifests. None of them is in the root `config/kustomization.yaml`. CI stamps both images into the `galactic-kustomize` bundle at the tag of the same build, so an overlay of that bundle needs no image pin. The TUN device plugin's image is a third-party image pinned by digest, which CI does not stamp or mirror.

| Path                                                  | Applies                                                                                                                                                                      | Needs from an overlay                                                                                                                 |
| ----------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `config/galactic-edge/tun-device-plugin`              | DaemonSet `galactic-system/tun-device-plugin`, which serves `devic.es/tun` on the nodes labeled `galactic.datumapis.com/node=edge` and `galactic.datumapis.com/edge=enabled` | Nothing                                                                                                                               |
| `config/masque`                                       | The admission policies and shared ClusterRoles, plus `stack/` and `registration/`: Namespace `masque-system`, both ServiceAccounts, their RBAC and `EdgeProvider/masque`     | Nothing                                                                                                                               |
| `config/masque/authority`                             | The `masque-authority` Deployment and Service                                                                                                                                | `--cell`, and Secret `masque-authority-tls` for `masque-authority.masque-system.svc`                                                  |
| `config/masque/provider`                              | The `masque-provider` Deployment. It ships no Service                                                                                                                        | `--authority`, Secret `masque-provider-tls` for that name, ConfigMap `masque-authority-ca` (`ca.crt`), and how clients reach the pods |
| `config/masque/provider/components/public-listener`   | The `EdgeService` and `EdgeListener` of the public listener, the provider's read access to that `EdgeService`, and `--listener-service`                                      | The ingress gVPC's UID and `/64`, and the listener's addresses ([public listener](#public-listener))                                  |
| `config/masque/provider/components/workload-identity` | `--workload-identity`, the namespace `masque-workload-identity`, and the provider's read access to the networks' configurations, `EdgeService`s and VPCs                     | Nothing. Each network then needs a pool and a configuration ([workload identity admission](#workload-identity-admission))             |
| `config/masque/workload-identity-pool`                | One network's pool `EdgeService`                                                                                                                                             | The VPC's namespace, name and UID, the pool's prefix and client pool, and its traffic policies                                        |

The [certificates](#certificates) section covers both Secrets and the CA.
For shared logical gateway hostnames, use [managed endpoints](#managed-endpoints)
instead of a single `--authority` and mounted public certificate.

## Managed endpoints

`masque-provider --managed-endpoints` serves all
`galactic.datumapis.com/v1alpha1` `MASQUEEndpoint` resources in `POD_NAMESPACE`
whose `spec.provider` matches the process's `--provider`. This reuses the existing
provider Deployment, EdgeInstance/Lease, and both listeners. It creates no
per-gateway capacity. Defaults remain TCP and UDP `:8443`; expose both through
the existing Service's port 443. Remove the legacy public TLS volume and its
mount when enabling managed mode, but retain the private grant-authority CA.

Install the generated CRD on the distribution control plane and serving cells
before delivering registrations. `config/masque/managed-endpoints-crd` exports
only this CRD; its canonical source is in `config/crd`. `task generate:crd`
refreshes the local generated copy so the export builds with default Kustomize
load restrictions. `task test:manifests` checks that both copies match exactly.
`config/masque` includes runtime RBAC;
the root Galactic Kustomization still does not enable MASQUE.

### Registration and delivery contract

The [API reference](../api/galactic.md#masqueendpoint) defines the complete
schema. The spec contains only `hostname`, `provider`, `revision`,
`certificateRef` and `enabled`. Registration name, hostname and provider are
immutable. No customer project, gateway, endpoint,
network or binding identifiers are copied into the spec or ownership annotations.
One gateway endpoint serves separately authorized network bindings. The hostname
is a lowercase DNS name without a port. Every mutable change increments the
positive `spec.revision`, including certificate replacement, disable and
reactivation. Exactly one registration may claim a hostname within the namespace,
even across different providers in that namespace.

Each cell/metro has a separate control plane. Connect retains placement in its
service-provider Project, targets exactly one selected cell through Karmada,
and uses that control plane's reader and grant credentials. Registration and
its retained fence contain no copied cell/metro fields. The provider has no
`--cell` flag. The grant authority retains `--cell`, and configured grant issuers and
per-VPC/cell ledgers retain their existing cell scope; a grant from another
cell remains unauthorized.

`provider` selects a local named `EdgeProvider`, not placement. `--provider`
selects registrations and EdgeInstance membership, and the authority rejects
other providers' registrations. Each EdgeProvider has its own approval and
ServiceAccount identities. The default bundle instantiates `masque` in
`masque-system`. A cell can run more providers, each as its own stack in its
own namespace ([more than one provider stack](#more-than-one-provider-stack)):
the authority keeps its ledgers and grant records in its namespace, so two
stacks can't share one.

`certificateRef.name` identifies a `kubernetes.io/tls` Secret in the provider's certificate namespace: the endpoint's own namespace by default, or the one `--certificate-namespace` names.
`certificateRef.revision` is lowercase SHA-256 of the leaf certificate DER,
matching `TLSCertificate.status.certificateRevision`, never an expiry ordering.
The Secret contains `tls.crt` and `tls.key` and this annotation:

```yaml
masque.galactic.datumapis.com/certificate-revision: <leaf-der-sha256>
```

Use immutable, versioned Secret names. Issuance infrastructure and selected
serving cells hold the keys; neither customer nor service-provider Projects
receive them. Delivery validates issuance ownership upstream; the runtime
checks the named registration certificate reference, exact fingerprint, matching private
key, SAN hostname and validity. Runtime trusts the authorized delivery writer;
external probes must verify public WebPKI trust and packet reachability.

Before the provider image that watches rolls out, any Role you render yourself
that grants only `get` on the TLS Secrets, or only `get` on the listener's
`EdgeService`, must gain `list` and `watch` on the same Secrets and the same
`EdgeService`. Until it does, a Secret the provider cannot watch leaves every
endpoint unserved, and an `EdgeService` it cannot watch leaves the listener
adapter on backoff checks.

The base provider Role cannot read any Secrets or ConfigMaps. Give the
certificates a namespace of their own that holds nothing else, set the
provider's `--certificate-namespace` to it, and grant the provider `get`,
`list` and `watch` on Secrets in that namespace and no Secret rights anywhere
else. The provider watches each Secret by name. The endpoints' namespace holds
the grant records and the authority's key, so the provider reads no Secret
there. Because the certificate namespace holds only endpoint certificates, a
grant on the whole namespace is fine, and a grant scoped to the delivered
Secrets by exact `resourceNames` works too. Grant `get` on the hostname fences
in the endpoints' namespace by exact `resourceNames`, as in the
[rendered overlay fixture](../../tests/manifests/masque/endpoint-access/kustomization.yaml).
Use a separately bound Role per provider. If the grant is scoped by
`resourceNames`, derive them from trusted delivery inventory, not a
registration's requested Secret name. The runtime watches each Secret its
endpoints name with a `metadata.name` field selector, which RBAC authorizes
against either form of grant, so a Secret it is not granted cannot be watched
and only its endpoint is not served. Never grant ConfigMap writes. During
rotation with scoped grants, authorize both Secret
names until the new revision is acknowledged. For upgrades, stage these named
grants and the new authority before switching providers and removing old RBAC;
the old provider binding must no longer grant broad access after rollout.

### Bounded legacy coexistence

`--managed-endpoints` alone is exclusive: it replaces the file certificate and
legacy authority with the registration registry. Do not enable it alone while
legacy clients still need the existing authority and nil-endpoint grants.
Explicit `--legacy-coexistence` requires `--managed-endpoints` and the existing
`--authority`. Keep that authority, file certificate/key and volume mount intact.
The same provider and shared listeners then serve both paths without additional
capacity or per-gateway deployments.

When legacy clients reach the listener by IP address, the `--authority` is that
address and clients send the file certificate's DNS name as SNI. Set
`--legacy-server-name` to that DNS name. Without it the authority must be a DNS
hostname the file certificate covers.

Only the exact configured legacy HTTP authority (including any explicit port)
with its matching lowercase DNS SNI can use the legacy path. Its file certificate
must be available, valid and cover that hostname; it is reloaded on change.
Only grants with no endpoint reference authorize there. Managed grants cannot
be replayed there, and legacy grants cannot authorize a managed hostname.
The legacy hostname is reserved against managed registration. Unknown, stale,
disabled or mismatched managed names never fall back to the legacy certificate
or authorization path; unknown SNI fails TLS even if a client skips verification.
Every stream is checked independently, including reused H3/H2 connections.

Managed certificate replacement and endpoint disable drain only that endpoint's
streams; legacy streams remain independent and retain ordinary grant revocation.
The legacy authority is an explicit operator configuration, not a MASQUEEndpoint,
and has no managed applied-status acknowledgment. Removing the opt-in requires
first migrating or retiring its clients, not editing grants to bypass scope.

Stage schema/RBAC and compatible authority/provider binaries together. A binary
upgrade without managed mode keeps the legacy listener behavior but does not
prove continuity: rolling a single replica interrupts its current connections.
Before enabling coexistence, verify existing clients reconnect and forward with
their retained grants and /96 allocations, then exercise both transport paths,
cross-name denials, managed rotation/disable and legacy grant revocation on the
same provider. Never reset ledgers/fences or rewrite legacy grants as managed.
`TestLegacyManagedCoexistenceAuthority` covers shared-listener H3/H2 behavior with
real envtest authorization and a fake packet backend. It does not establish
live route/VRF correctness or certify a particular staging client's continuity.

### Activation, readiness and revocation

The runtime watches `MASQUEEndpoint` objects, and each TLS Secret they name by that Secret's name, and acts on each change as it arrives; it does not poll. It reads a Secret and a fence by name, since the provider may not list or watch Secrets or ConfigMaps as a whole. A Secret that is created, updated in place or deleted runs a pass, so a served endpoint whose Secret is deleted stops serving on that event, and an endpoint whose Secret does not exist yet or does not match its certificate revision is served when the Secret does. The grant authority's fence controller records the revision a fence accepts in the endpoint's `masque.galactic.datumapis.com/fence-revision` annotation, and the endpoint watch reports that change, so a fence written after its endpoint, or at a new revision, is picked up on an event. The runtime also runs a pass when the provider becomes Ready, when the listener binds or stops, and when the transport epoch changes. A broken watch stops serving what rests on it at once, which is within the staleness bound: the endpoint watch takes every endpoint down, and a Secret's watch only the endpoints whose certificate came from that Secret. Serving resumes after the watch re-reads the state. A watch the server closed counts as broken if it is not open again within 2 seconds. A change the watches reported that no pass has yet confirmed is served for at most `MaxStaleness` (10 seconds) after the first such change, however many others follow it. A watch the API refuses, as for a missing grant, is logged once with the API's error and retried with a capped backoff. Each endpoint switches certificate and
registration together after validation. Same-expiry and shorter-lived rekeys
are supported. Replacements cancel and drain that endpoint's active requests
before activation, including emergency rekeys; clients reconnect. Other
hostnames and their connections are unaffected. SNI selects the certificate;
every HTTP/3 or HTTP/2 request checks authority and SNI before authenticating
its own credential and VPC selector against the authority. Two authenticated
CONNECT-IP streams may select different VPCs on **one** QUIC or TLS/TCP
connection. Authentication of one stream never authorizes a sibling stream.
Only the registered hostname or that hostname with `:443` is accepted. Unknown,
removed and mismatched authorities return 421.

The old valid registration may continue during a failed replacement while its
own Secret remains readable and valid. Deletion of the active Secret stops
admission and drains sessions. Ten seconds without successfully validating the
active Secret, or certificate expiry, closes admission; a 250 ms sweep cancels
active requests. API failure is not interpreted as registration deletion.

`status.instances` is keyed by `instanceName` and reports `observedRevision`, `appliedRevision`, `appliedCertificateRevision`,
`state` (`Applied`, `Disabled`, `Error`), `forwardingStopped`,
`lastHeartbeatTime` and an optional `message`. A failed replacement reports
the old applied version and `Error`, never the desired certificate revision.
`Disabled` and `forwardingStopped` are acknowledged only after tracked request
handlers finish releasing their admission leases and packet backends. Physical
route withdrawal remains subject to the existing Edge claim lifecycle; this
acknowledgment does not certify that every kernel route has been removed.

Readiness consumers enumerate **all** matching EdgeInstances in the provider
namespace using `spec.providerRef.name`, not only instances already in the
acknowledgment list. Require an exact desired revision/certificate revision, a
`lastHeartbeatTime` strictly after both instance creation and Lease
`spec.acquireTime`, and a live same-name Lease owned by that instance, whose
`spec.renewTime` plus `spec.leaseDurationSeconds` has not passed. The provider
writes an instance's entry when what it reports changes, or when the entry
does not follow the instance's creation, the Lease's acquisition or the
creation of the pod's listener attachment, and does not renew it on a timer, so
`lastHeartbeatTime` is the time of the last write and says nothing about
liveness: the Lease's renewal does. The provider preserves acquisition time on
renewal and changes it on takeover.
`instanceName` is the EdgeInstance object name, `ei-<pod UID>`, so status
exposes each provider pod's UID. This is an accepted exposure: the name matches
the EdgeInstance and its same-name Lease that readiness consumers check, and a
pod UID grants no access. Status copies no other UIDs, and the runtime
privately checks object incarnations again before publishing the
acknowledgment. Lease boot-clock annotations are not wall timestamps; remote
readers can use renewal time/duration and released state as a liveness check but must not replace the runtime lease gate. New pods
without acknowledgments block endpoint readiness. Karmada delivery, pod
`/readyz`, and these acknowledgments alone do not establish DNS, external TLS,
both transport paths, or real VPC forwarding readiness.

For a shared public listener, also pin the `EdgeListener` namespace/name/UID,
its provider's UID, and the resolved ingress `EdgeService` namespace/name/UID
in the cell assignment. These are existing infrastructure identities, not
fields in `MASQUEEndpoint.spec`. Require the listener's `status.observedGeneration`
and both `Accepted=True` and `Programmed=True` condition generations to match
its current generation. Match its public `spec.addresses` and TCP/UDP ports to
the assignment; backend ports must match the provider's `--listen` and
`--listen-tcp` ports. Backend IPv6 addresses are never DNS VIPs.

Resolve every `status.backends[].attachment` and require the exact reported
attachment UID, provider, service UID, node and ingress address. Map its
`spec.instanceRef.name` to an EdgeInstance in the attachment namespace, with
matching pod UID and node and a live owned Lease. Require its endpoint
`lastHeartbeatTime` strictly after the current attachment's creation as well
as instance creation and Lease acquisition. The provider writes the entry
again when its listener attachment is created or recreated after it. Both
stamps are truncated to the second, so it writes only once the clock is past
the attachment's creation second. Keep the all-provider-instance acknowledgment requirement;
neither `serving=false` nor `Draining=True` proves that old connections have
ended. Never omit draining instances from disable or certificate acknowledgments.
These API reads and status writes are not atomic with transport shutdown or
gateway convergence: freshness checks bound stale observations, not eliminate
them. External DNS, WebPKI, H3/H2 and forwarding probes remain necessary.

Disable at a new revision and wait for all relevant instances' stopped
acknowledgments before deleting registrations and delivered Secrets. The
grant authority retains `masque-endpoint-<sha256(hostname)>` ConfigMaps labeled
`masque.galactic.datumapis.com/endpoint-fence=<provider>` without owner references.
The hash is lowercase hex SHA-256 of canonical hostname bytes only; the
registration namespace scopes the ConfigMap. The fence privately binds the
registration name and incarnation, immutable spec identity, and accepted/revoked
revisions. They fence stale revisions, equal-version conflicts, identity reuse, and
deletion/recreation. Never delete or roll back these fences during endpoint
cleanup. A higher revision may reactivate the same live identity; retired
gateway identities and hostname reservations remain Connect's responsibility.
Lost-cell cleanup requires explicit operational recovery, not a fabricated ack.

Placement-field upgrade uses compatible decoding of existing hostname fences:
old `spec.cell` and `spec.metro` JSON fields are ignored, while the registration
name/incarnation, hostname/provider, accepted revision, revoked revision and
removed state remain enforced. An otherwise identical live registration may
reconcile at the same revision without rewriting the fence. A later revision
rewrites the five-field spec while preserving the revoked revision; removed
registrations still cannot reactivate at the same revision. Never delete/reset
fences or private receipts to upgrade. This is not a cross-control-plane
migration: retain the original selected control plane and authority/grant cell
scope. Upgrade schema, provider arguments and authority/provider binaries
together; rollback to a placement-requiring binary is not supported after new
fences are written without those fields.

### Endpoint-bound grants

`pkg/masquegrant.New(uncachedCellClient, namespace, cell)` exposes `Create`, `Rotate`,
`Disable` and `Retire` using the existing authority/ledger implementation. Cell is service configuration,
not a CreateRequest field. An empty configured cell rejects operations, and
rotation, disable and retirement cannot mutate another cell's grants or
unrecorded allocations. Administrative NewLedgers.Init retains its explicit cell.
`CreateRequest.EndpointRef` is `{Namespace, Name}` and `CreateRequest.VPC`
is the public name-only `VPCRef {Namespace, Name}`. No caller supplies object
UIDs. Connect authenticates the customer project and caller, resolves authorized
named bindings/networks, and privately pins their incarnations. Galactic does
not resolve customer Network objects. Connect checks its pinned VPC before and
after mint using uncached reads and retires any raced grant before returning it.
Galactic independently resolves and privately pins the cell VPC at creation,
verifies each request's controller-issued VPC selector, and rechecks that pin
on authorization, rotation and refresh. Creation and rotation resolve the named
endpoint and verify its accepted durable fence. Old managed record schemas are
rejected rather than silently treated as unscoped legacy credentials.
Retain a deterministic, binding-specific
connector UUID across retries: a failed create reuses its allocation, while an
already-created record requires rotation because plaintext credentials are not
stored. `Retire` retains the `/96` allocation tombstone.

Each binding has its own credential, EdgeService, route/attachment claims and
`/96` allocation in its VPC/cell ledger. Revoking a binding or deleting its VPC
ends only the corresponding sessions, not the shared transport or other VPCs.
Recreating a same-name VPC cannot revive the old UID-pinned credential. Network
binding changes do not alter endpoint registration, DNS or certificates.
Disabling the endpoint drains **all** its streams. Overlapping VPC address
space still requires isolated VRFs and client routing; sharing a transport
does not combine routing domains or qualify overlapping OS routes.

`pkg/masquegrant.NewLedgers(client, namespace)` exposes the existing `Ledgers`
administrative bootstrap API, including `Init`. Provision ledgers explicitly;
the broker must never initialize them as a side effect of a grant request.

The upstream `config/masque/endpoint-status-policy.yaml` restricts status writes
by a stack's provider, the ServiceAccount `masque-provider` of any namespace,
to endpoints in its own namespace and to the authenticated pod's
`ei-<podUID>` entry, and preserves every other entry. Install the policy and
binding with runtime RBAC. The policies match the ServiceAccount names
`masque-provider` and `masque-authority`, so keep those names and give each
stack its own namespace. Providers need pod-bound tokens with the Kubernetes
pod UID authentication extra. Managed listeners disable TLS session tickets
so a new connection cannot bypass certificate selection through session
resumption.

Providers include the locally resolved named endpoint reference in `/v1/authorize`; the authority compares
it to the credential record and rechecks registration/fences during refresh.
The `/v1/authorize` response contains named service/endpoint references, not
VPC or service UIDs. Its opaque authorization receipt binds the private service
incarnation. The provider uses an uncached local reader to resolve the service
and VPC, validate the receipt and hydrate private datapath identity. Bind the
unbound `masque-provider-tenant` ClusterRole in each authorized VPC namespace:
it grants only `get` on `edgeservices` and `vpcs`, never tenant Secrets or writes.
Install these tenant bindings before upgrading authority-backed providers,
including legacy single-hostname deployments. Upgrade authority and providers
together for the name-only wire contract; stale incarnation receipts fail closed.
Legacy credentials are accepted only on the legacy single-authority path, never
on a managed endpoint. Disabling/removing an endpoint advances a durable
revocation floor. Reactivation does not revive old credentials; retire them and
create a new authorized connector. Certificate renewal alone preserves the
credential epoch. Cell migration needs a new assignment, grant and attachment;
this feature does not implement transparent roaming or address preservation.

### Shared-transport authorization test

With `setup-envtest` installed, run:

```sh
CI=true \
  KUBEBUILDER_ASSETS="$(setup-envtest use 1.37.0 -p path)" \
  go test -race ./internal/edge/masque/authority \
  -run '^(TestManagedEndpointMultiplexedAuthority|TestLegacyManagedCoexistenceAuthority)$' -count=1 -v
```

Alternatively set `KUBEBUILDER_ASSETS` to an installed Kubernetes envtest
binary directory. `CI=true` makes missing assets fail instead of skipping.
This test counts physical dials and requires exactly one connection per H3/H2
case. It uses the real grant ledger, authorization and refresh implementation
against an API server, with managed SNI/authority resolution and separate
CONNECT-IP streams. It covers two VPCs, denied sibling/third-VPC replay,
independent revocation, VPC deletion/recreation, unchanged endpoint identity
during network changes, shorter-lived certificate replacement, and endpoint
disable draining all streams. Its packet backend is a test double: this is
not kernel VRF, route withdrawal, overlapping client OS routes, public TLS/DNS,
or production datapath qualification. The existing containerlab and external
cross-system acceptance gates remain required.

The bases leave the authority's `--cell` and the legacy provider's `--authority`
to their overlays. Managed-only providers instead load their hostnames from
registrations; coexistence still requires the legacy authority and certificate.
An overlay appends the legacy authority, for example:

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
4. In each tenant namespace the authority serves, create two RoleBindings. Bind ClusterRole `masque-authority-tenant` to `masque-system/masque-authority`; without it the authority can't issue that namespace's EdgeServices. Bind ClusterRole `masque-provider-tenant` to `masque-system/masque-provider`; without it the provider can't read the EdgeService and VPC that each authorization names, and refuses every CONNECT-IP request with 503 after the authority has issued it. Create both before the provider overlays roll out.
5. Apply the `authority` and `provider` overlays. Each provider pod reports ready once it holds its instance Lease and, with the [public listener](#public-listener), serves on its listener attachment.
6. Create each VPC's ledger and the test connectors with the [operator commands](masque-authority.md#operator-tasks).

The provider Deployment uses a rolling update. A connector that moves to a new pod gets a new authorization: the authority retires the old pod's incarnation and core releases its route before the new pod forwards ([cross-instance replacement](../designs/masque/contract.md#cross-instance-replacement-and-stale-cleanup)). The resource requests are starting values; [#984](https://github.com/datum-cloud/galactic/issues/984) qualifies the pod's size.

To take MASQUE out of a cell, delete the provider overlay first so its pods release their routes, then the authority overlay, then `config/masque`. Delete `config/galactic-edge/tun-device-plugin` last, and only once no other `PacketAccess` provider in the cell requests `devic.es/tun`. Pods already running keep their device, but new ones stay Pending.

### More than one provider stack

A stack is one authority and its provider pods, with their endpoints,
authorized keys, ledgers and grant records. Each stack runs in its own
namespace and is identified by it: its ServiceAccounts are
`<namespace>/masque-authority` and `<namespace>/masque-provider`.
`config/masque` installs the default stack, `masque` in `masque-system`.

`config/masque` splits into the parts every stack shares and the parts each
stack has:

| Path                         | Holds                                                                                                                                            | Per stack        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------- |
| `config/masque`              | the three admission policies and their bindings, and the ClusterRoles `masque-authority`, `masque-authority-tenant` and `masque-provider-tenant` | no, applied once |
| `config/masque/stack`        | the Namespace, both ServiceAccounts, the Roles and RoleBindings, and the ClusterRoleBinding `masque-authority`                                   | yes              |
| `config/masque/registration` | `EdgeProvider/masque`, listing the provider's ServiceAccount                                                                                     | yes              |
| `config/masque/approval`     | `EdgeProviderApproval/masque`                                                                                                                    | yes              |

To add a stack, for example `masque-b` in `masque-b-system`:

1. Render `config/masque/stack` with `namespace: masque-b-system`. Kustomize moves the Namespace, the ServiceAccounts, the Roles and the binding subjects. Rename the cluster-scoped ClusterRoleBinding, for example to `masque-b-authority`. Keep the ServiceAccount names: the admission policies match on them.
2. Render `config/masque/registration` and `config/masque/approval` in a separate kustomization without a namespace field, and patch the EdgeProvider's and the approval's names to `masque-b` and `spec.serviceAccounts[0].namespace` to `masque-b-system`. Kustomize doesn't know `EdgeProvider` is cluster-scoped, so a namespace field would stamp one on it. Approval works as for the default stack: galactic-controller binds the provider role and admission policy to `masque-b-system/masque-provider`.
3. In each tenant namespace the stack serves, bind `masque-authority-tenant` to `masque-b-system/masque-authority` and `masque-provider-tenant` to `masque-b-system/masque-provider`.
4. Render the `authority` and `provider` overlays with `namespace: masque-b-system`, and set `--provider=masque-b` on both and `--provider-service-account=masque-b-system/masque-provider` on the authority.
5. Create the stack's MASQUEEndpoints with `spec.provider: masque-b`, and its MASQUEAuthorizedKeys and ledgers, in `masque-b-system`.

[`tests/manifests/masque/second-stack`](../../tests/manifests/masque/second-stack) composes steps 1 and 2.

The admission policies cover every stack without a copy per stack:

- `masque-endpoint-status` holds the ServiceAccount `masque-provider` of any namespace to endpoints in its own namespace, a pod-bound token and its own pod's `ei-<podUID>` acknowledgment.
- `masque-endpoint-fence` holds the ServiceAccount `masque-authority` of any namespace to endpoints in its own namespace, and to changing only the fence-revision annotation.
- `masque-authorized-key-status` lets only the ServiceAccount `masque-authority` of a key's own namespace write the key's status.

One stack therefore can't write another stack's endpoint status, fence annotations or key status, even where RBAC would let it. A ServiceAccount named `masque-authority` in any namespace may write key status in that namespace if RBAC also grants it `masqueauthorizedkeys/status` there, so grant that only to a stack's authority. The envtests `TestEndpointPoliciesPerStack` and `TestAuthorizedKeyStatusPerStack` check both stacks.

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

### Workload identity admission

With `--workload-identity`, the provider also admits workloads by a token from an issuer the project registered, as the [workload identity design](../designs/masque/workload-identity.md) describes. A router sends a JWT to token admission and every other credential to the grant authority, unchanged, so operator grants and authorized keys keep their path. Without the flag, nothing changes.

A network admits by identity while two objects exist for it in the cell:

- its configuration: ConfigMap `workload-identity-<VPC UID>` in the namespace `masque-workload-identity`, labelled `masque.galactic.datumapis.com/workload-identity: config`, with the network's issuers, keys, audiences, rules and freshness stamp in `config.json`;
- its pool: an `EdgeService` in the VPC's namespace, labelled `masque.galactic.datumapis.com/workload-identity: pool`, that core has admitted. Each session takes a `/112` from its one prefix.

The provider lists and watches both, so a change to either takes effect without a restart. Until it has listed both, it refuses a request for a network it doesn't know yet as retryable, never as forbidden, and so it does for a network whose admitted pool it can't add yet. A provider whose token admission can't start exits rather than admit grant credentials alone. Its [metrics](../observability/masque.md#workload-identity-admission) show whether it follows the cluster.

Each session is rechecked against its network's current configuration at every refresh, every 5 seconds. It ends when its issuer leaves the configuration, when the key that signed its credential leaves the issuer's key set, when the claims its issuer requires change, when a rule that admitted it is no longer listed, or when the routes its issuer's rules grant, taken together, change. A change undone before a session's next refresh isn't observed by it. Loosening an issuer's required claims ends its sessions too, and their clients rejoin under the new claims. A request being verified while its network's configuration changes is asked to retry, and is judged against the new configuration. Lowering an issuer's maximum token lifetime doesn't shorten sessions already admitted: each keeps its credential's expiry as its deadline, unless its pool lapses or another change ends it first.

A provider admits at most `--max-workload-sessions` workloads at once, and at most `--max-workload-sessions-per-project` of one project, so no project takes them all. These limits bound the number of distinct workloads. Workloads still share the provider's sessions with connectors and their reconnects. A project is the path its configuration's audiences share, such as `/projects/<UID>`; a configuration whose audiences have different paths is refused. A device that reconnects keeps its place, with at most three sessions open or ending. A workload over either limit gets 503 with `Retry-After: 30`, and its token isn't spent. It gets `Retry-After: 5` when its project has a session of the same issuer and subject whose client has sent nothing for 12 seconds: that is probably the workload's own earlier session, about to end.

Each token authorized is logged once, as `workload identity token authorized`, with its connector, the rules that admitted it and the configuration's revision. The adapter's `request admitted` line, for the same connector, follows once the session is prepared. The token itself is never logged.

To serve a network:

1. Include `config/masque/provider/components/workload-identity` in the provider overlay. It adds the flag, the configuration namespace and the provider's read access to its ConfigMaps, to `EdgeService`s and to VPCs.
2. Apply `config/masque/workload-identity-pool` for the network, patching the VPC's namespace, name and UID, the pool's prefix, its client pool and its traffic policies. Keep the pool's ranges apart from every ledger's and every authorized key's.
3. Write the network's configuration into its ConfigMap. The control plane renders it from the project's registered issuers.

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

| Flag                                  | Default                                   | Meaning                                                                                                                     |
| ------------------------------------- | ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `--provider`                          | none, required                            | The `EdgeProvider` the pod runs as                                                                                          |
| `--authority`                         | none, required                            | The `host[:port]` clients send as `:authority`; a request naming another one gets 400. With a public listener, its hostname |
| `--listen`                            | `:8443`                                   | UDP address of the HTTP/3 server; only `:port` with a public listener                                                       |
| `--listen-tcp`                        | `:8443`                                   | TCP address of the HTTP/2 server; empty serves HTTP/3 only; only `:port` with a public listener                             |
| `--listener-service`                  | none                                      | `namespace/name` of the public listener's `EdgeService`; see [Public listener](#public-listener)                            |
| `--workload-identity`                 | `false`                                   | Also admit workloads by a token from a registered issuer; see [Workload identity admission](#workload-identity-admission)   |
| `--max-workload-sessions`             | `32`                                      | Workloads admitted by token at once, of the 64 sessions the provider serves                                                 |
| `--max-workload-sessions-per-project` | `16`                                      | How many of those one project may have                                                                                      |
| `--health-listen`                     | `:9188`                                   | TCP address of `/healthz`, `/readyz` and `/metrics`                                                                         |
| `--tls-cert`, `--tls-key`             | `/etc/masque-provider/tls/tls.{crt,key}`  | Server certificate and key, reread when either file changes                                                                 |
| `--grant-authority-url`               | none, required                            | `https://` base URL of `masque-authority serve`                                                                             |
| `--grant-authority-ca`                | `/etc/masque-provider/authority/ca.crt`   | PEM roots the authority's certificate must chain to, reread when the file changes                                           |
| `--grant-authority-token`             | `/var/run/secrets/masque-authority/token` | Projected ServiceAccount token with audience `masque-authority`, reread on every call                                       |
| `--max-connections-per-source`        | `40`                                      | Connections from one IPv4 address or IPv6 /64, from 1 to 64; see [Limits](#connection-limits-and-shared-nat)                |
| `--certificate-namespace`             | none                                      | Namespace the endpoints' certificate Secrets are read from; empty reads each from the endpoint's own namespace              |
| `--retire-grace`                      | `10s`                                     | Wait after a client's last request ends before its grant is retired, none for a token; negative: never wait, 0: rejected    |
| `--log-level`                         | `LOG_LEVEL`, then `info`                  | Log level                                                                                                                   |

The HTTP/2 server needs Extended CONNECT ([RFC 8441](https://www.rfc-editor.org/rfc/rfc8441)), which Go's `net/http` offers only when the process starts with `GODEBUG` containing `http2xconnect=1`. The image sets it. With `--listen-tcp` set and the variable missing, the provider exits at startup rather than serve a listener no client can use. An overlay that sets `GODEBUG` for another reason must keep `http2xconnect=1` in it.

The pod also needs the downward-API variables `POD_NAMESPACE`, `POD_NAME`, `POD_UID` and `NODE_NAME`, the in-cluster API credentials of its ServiceAccount, and a TUN device from a device plugin. The [adapter's setup](masque-provider.md#setup) lists the cluster side.

The server applies the per-pod limits of the [MASQUE contract](../designs/masque/contract.md#resource-budgets-and-benchmark-contract) with these values:

| Limit                                    | Value                  | Over the limit                                                       |
| ---------------------------------------- | ---------------------- | -------------------------------------------------------------------- |
| Open QUIC and TCP connections            | 128                    | QUIC closed with `H3_EXCESSIVE_LOAD`; TCP closed when accepted       |
| Open QUIC and TCP connections per source | 40                     | QUIC closed with `H3_EXCESSIVE_LOAD`; TCP closed when accepted       |
| QUIC or TLS handshake                    | 5 s                    | Connection dropped                                                   |
| Request streams per connection           | 2                      | QUIC refuses the stream; HTTP/2 advertises it and refuses the excess |
| Request header section                   | 8 KiB                  | Request refused                                                      |
| Requests in admission                    | 16                     | 503                                                                  |
| Requests in admission per credential     | 2                      | 503                                                                  |
| HTTP/3 path probes                       | 32                     | 503 with `Retry-After: 1`                                            |
| HTTP/3 path probes per credential        | 2                      | 503 with `Retry-After: 1`                                            |
| Authorization of one request             | 3 s                    | 503                                                                  |
| Admitted requests                        | 64                     | 503                                                                  |
| Queued packets toward one client         | 128 packets or 256 KiB | Packet dropped, counted as `queue_full`                              |
| Stuck delivery toward one client         | 5 s                    | That request ends, counted as `slow_client`                          |
| Connection with no request               | 30 s                   | Connection closed                                                    |
| HTTP/3 client that stops answering       | 25 s                   | Connection closed, which ends its sessions                           |
| HTTP/2 client that stops answering       | 20 s                   | Connection closed, which ends its sessions                           |

Delivery is stuck when one write toward the client blocks for 5 s, or when writes that each take over 1.25 s keep recurring for 5 s, with fewer than 16 prompt writes in a row between them. The second case catches an HTTP/3 client that stopped reading, whose QUIC connection still sends two datagrams per probe timeout.

The server pings a client it has heard nothing from for 5 seconds over HTTP/3, or 10 seconds over HTTP/2. A client that sends nothing of its own therefore stays connected for as long as it answers. QUIC uses the lower of the two ends' idle timeouts, and the server's is 20 seconds, so it also shortens how long an HTTP/3 client waits for a provider that went silent.

A request leaves its admission slots when its path probe starts, so probes over paths that never answer cannot keep healthy connectors out of admission. The probe caps bound those probes instead, and only over HTTP/3.

Both transports share every limit from the connection caps down, except the probe caps: an HTTP/3 session and an HTTP/2 session each take one of the 64 admitted requests. A QUIC connection counts toward its source once its handshake completes, so spoofed packets cannot use up another client's slots. A TCP connection counts once it is accepted, because TCP's own handshake proves the address. A source is one IPv4 address or one IPv6 /64; an IPv4-mapped IPv6 address counts as its IPv4 address. The per-source limit counts every client behind one NAT as one source.

### Connection limits and shared NAT

The public listener uses client-IP session affinity, so every client behind one NAT address reaches the same pod and counts against one source. The per-source default of 40 covers the pod's 32 active connectors behind one NAT address, plus 8 more so that a quarter of them can briefly hold a second connection while moving from HTTP/2 back to HTTP/3.

The default also bounds how few sources can fill the pod's 128 connections. At 40 it takes four sources, the same as at 32; at 43 or more, three would do. An IPv6 source is a whole /64, because one host is routinely given a /64 and could otherwise open a new source per address.

An IPv6 LAN therefore counts like one NAT address. Hosts that pick their own addresses in one /64 with SLAAC share one source's limit on each pod they reach. Session affinity is keyed on the client address rather than its /64, so those hosts can spread across pods, but a site with more than 40 connectors in one /64 can still reach the limit on one pod. Size such a site with `--max-connections-per-source` as you would a large NAT.

Set `--max-connections-per-source` to change the limit: raise it where many connectors share one NAT address, or lower it where a single source should get a smaller share of the pod. It accepts 1 to 64, half the pod's connection cap, so at least two sources are always needed to fill the pod. The server enforces the same bound on its own configuration: a per-source limit over half its connection cap is rejected at startup.

## Packet size

Every admitted request carries 1280-byte inner IPv6 packets in both directions. Over HTTP/3, admission sends a 1280-byte probe datagram after authorization and waits for the client's QUIC stack to acknowledge it. It sends up to three such probes 200 ms apart, and answers 503 with `Proxy-Status: galactic-connectip; error=galactic_path_mtu` and no `Retry-After` when three 1280-byte packets sent on the QUIC connection after the first probe are lost, its own probes or another request's traffic, or when none is acknowledged within 3 seconds. A request over a path that answers nothing therefore holds its session slot and address lease for up to 3 seconds before it is refused. The MASQUE provider runs this probe after preparing the request and before it replaces the connector's open request, so a refused request leaves the open one forwarding.

After a failed probe, the server refuses that credential's HTTP/3 requests for 5 seconds with the same 503 and `error=galactic_path_mtu`, without calling the authority or probing again, so a client on HTTP/2 that keeps retrying HTTP/3 stays on HTTP/2. Each further failure doubles the interval, up to 5 minutes. A passed probe clears it, and an interval idle for 5 minutes starts over at 5 seconds. HTTP/2 requests are never refused this way. The server remembers at most 4096 credentials and forgets the one whose interval ends first when full. These refusals are counted as `mtu_backoff`.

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

## Ending a session

When the provider ends an accepted request on purpose, it first sends the client a `SESSION_END` capsule on the request stream, then closes the stream cleanly, over HTTP/3 and HTTP/2 alike. It never resets the stream after sending one. The capsule type is `0x67616c02`, sent as an 8-byte variable-length integer. Its value is one variable-length integer, the reason. [Replacement](masque-provider.md#replacing-a-connectors-request) and [grant refresh](masque-provider.md#grant-refresh-and-revocation) describe when each applies.

| Reason | Sent when                                                        | Client action                                                       |
| ------ | ---------------------------------------------------------------- | ------------------------------------------------------------------- |
| 1      | Another client's request of the same connector replaced this one | Stops; another client holds the connector                           |
| 2      | The grant was revoked, refused on refresh or past its deadline   | Fetches the credential again before reconnecting                    |
| 3      | A newer request of the same client replaced this one             | Goes on with its newer session, such as after a move back to HTTP/3 |

A client names itself with the `Galactic-Client-Id` request header: 16 random bytes in unpadded base64url, 22 characters, the same on every request of one client. The provider sends reason 3 only when the replaced and the replacing request carry the same well-formed ID. A missing or malformed ID counts as no ID, so its replacement gets reason 1.

The client ID is unauthenticated: it is the client's own claim. The provider compares it only between requests of one connector, which both had to pass admission with that connector's credential, and it only changes which reason the replaced request receives. It never affects admission and is not logged. A holder of the same credential who copies another client's ID makes that client's replaced session read reason 3 and reconnect with backoff instead of stopping. Anyone holding the credential can take over the connector anyway, so the credential, not the ID, is the trust boundary. The provider counts these replacements as `reason="replaced_same_client"` in `galactic_masque_request_ends_total` ([MASQUE metrics](../observability/masque.md)).

For example, a `SESSION_END` with reason 1 is the bytes `c0 00 00 00 67 61 6c 02 01 01`. A request that ends any other way, such as a lost Lease, a closed attachment, a changed grant or a transport failure, gets no capsule, and the client reconnects with backoff.

The capsule never delays the end. Over HTTP/3 it is sent only if the stream can take it at once. Over HTTP/2 its write gets 250 ms, since a replacement waits at most 1 second for the request it replaces to close.

## Startup and readiness

At start the service registers the pod's `EdgeInstance`, opens its UDP and TCP listeners and starts renewing the instance's Lease. `/readyz` answers 200 only while the listeners are open and the pod holds the Lease at a valid epoch. A pod without its Lease admits no request, so a readiness gate keeps it out of a Service's endpoints until then. `/healthz` answers 200 while the process runs.

### Public listener

With `--listener-service`, the pod serves clients through its cell's public listener ([PublicListener/v1](../designs/edge-public-listener.md)) instead of on the pod network. `--listen` and `--listen-tcp` then name only backend ports. Managed endpoint hostnames, and the legacy `--authority` when configured, resolve to the listener's public addresses. The listener and VIPs remain infrastructure-owned; deleting a managed endpoint never deletes them.

1. The pod reads the named `EdgeService` and creates one `SocketAccess` attachment to it, named for the pod and the service's UID like every attachment of the pod.
2. Once galactic-edge programs the attachment on the pod's node, the pod binds its UDP socket and TCP listener to the attachment's pod VRF, on the attachment's address and those ports. Binding a socket to a VRF needs no capability.
3. The pod reports the attachment `Ready` only while both servers run on those sockets and the pod holds its Lease. Gateways send new flows only to a `Ready` attachment, and the gateway health check probes the TCP port.
4. When galactic-edge programs the attachment again with another address or VRF, or a server stops, the pod closes the sockets, and the HTTP/2 connections they accepted, and binds new ones on its next pass, one second later.

A draining attachment keeps serving its open connections and normally keeps its
`Ready` condition. Core can continue reporting it `serving=true` until its drain
deadline; `Draining=True` alone does not establish new-flow exclusion. When the
`EdgeService` is deleted the pod closes the sockets, and when it is recreated
the pod deletes the attachment to the old one and creates a new one. `/readyz`
also needs the listener to be serving.

In managed mode, each new binding must persist `Ready=False` before opening its
sockets. A rejected status write or exhausted conflict retry prevents binding;
shutdown still reports not Ready on a best-effort basis. The independent endpoint controller loads all registrations and
certificates and acknowledges them only while the instance lease and the actual
transport are ready. Before publishing attachment `Ready=True`, the listener
checks a completed synchronization for that binding and verifies that each
enabled certificate it synchronized is still installed and fresh. Managed
`/readyz` also requires a fresh completed synchronization and installed
certificates. The registry serves a hostname only while it holds a current
certificate for it, so a registration added after the last synchronization has
no path and does not fail the check. The check fails, and the attachment
reports `EndpointsNotReady`, when a synchronized registration is disabled,
deleting, removed, or has a different hostname or certificate reference, and
when an enabled one has no installed, fresh certificate. A change that keeps the
hostname and certificate reference of an enabled registration, such as a
revision bump, passes while the old or the new version is installed. A
synchronization pass that cannot apply an added registration, with nothing
installed for its hostname, leaves it out of the synchronization instead of
clearing it. Any other failed apply, including a pass that runs before the
fence accepts a changed revision, clears the synchronization and withdraws the
listener for every registration until a pass completes. A later synchronization
of the same epoch does not fail a check already in progress. A
pass that fails only on API timeouts or throttling, with every registration
unchanged and applied, keeps the previous synchronization, which stops counting
10 s after it completed (`MaxStaleness`). When the endpoint list itself fails,
the kept synchronization vouches for the previously listed registrations for
up to that bound. A pass whose context expires, or whose fence or certificate
read times out or is throttled, stops at that endpoint: it leaves the
endpoints it has not reached installed and unacknowledged, still removes
disabled and deleting ones, and each installed certificate stops serving 10 s
after its last successful fence and certificate check, as it would if the
list had failed. Any other failed pass, including a cancelled one, clears the
previous synchronization at once. These checks do not mutate or wait for
registry drains.
Transport loss or a changed lease incarnation invalidates the local
synchronization epoch immediately; rebinding, including
service replacement, requires another completed synchronization. API acknowledgments
catch up on the endpoint controller's next pass, not atomically with socket loss.

Endpoint synchronization continues while the listener is unready or draining;
disable still revokes requests and acknowledges completion only after their
handlers release. An inherited limitation remains: a hung handler can hold the
registry's global mutation lock and delay other endpoint reconciliations and
disable acknowledgments. It cannot hold the listener's bounded prepublication
check or shutdown; no timeout manufactures a successful stopped acknowledgment.

On Linux, run the combined local regression:

```sh
go test -race ./internal/edge/masque \
  -run TestManagedPublicListenerTransports -count=1
```

The test packages enable HTTP/2 Extended CONNECT themselves: their `TestMain`
re-runs the test binary with `GODEBUG=http2xconnect=1` when it is missing, so
`go test` and `task test:unit` run the HTTP/2 cases without it.

It combines the listener lifecycle, managed controller and real H3/H2 TLS
servers on IPv4 and IPv6 loopback, covering multi-host SNI, shorter-lived rekey,
disable during drain, lease loss, service replacement and legacy coexistence.
Its API and socket binding are test doubles: it does not exercise public VIP
translation, VRF forwarding, real WebPKI issuance, UDP-blocked client fallback
or a Connect broker process. The real-authority multiplexing test above covers
authenticated CONNECT-IP separately, not as one end-to-end public-listener test.

The pod needs `get`, `list` and `watch` on that one `EdgeService`, by exact `resourceNames`: it watches the service by name and acts when it changes. The adapter neither admits a grant that names the listener's service nor reuses or deletes the listener attachment as idle.

A request is admitted only after the authority authorizes its credential and the adapter's attachment and route are ready ([readiness](masque-provider.md#readiness)). The first request of a connector on a pod can take several seconds while galactic-edge programs the attachment.

## Shutdown

SIGTERM or SIGINT starts shutdown:

1. `/readyz` fails. With a public listener, the pod reports its listener attachment not `Ready` and keeps serving for 5 seconds while core and the gateways stop sending it new flows.
2. The server closes, which ends every session on either transport and sends each HTTP/3 client a QUIC CONNECTION_CLOSE. Only then do the listener's sockets close, including the HTTP/2 connections it accepted. Closing the UDP socket first would leave the server nothing to send the close on, and clients would learn of it only at their idle timeout, 20 seconds or more.
3. The pod deletes its listener attachment. The adapter retires the authorization of every request it ended, stops renewing, releases each route claim, deletes its attachments and releases the Lease ([drain and shutdown](masque-provider.md#drain-and-shutdown)).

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

`task verify:masque-endpoints` deploys the same service through `deploy/containerlab/resources/masque-service/provider-managed`: two provider instances, one on each dfw edge node, in [managed-endpoint](#managed-endpoints) mode with legacy coexistence. It registers two `MASQUEEndpoint` hostnames on the shared listener, each with its own certificate, grants connectors on them through `pkg/masquegrant`, and checks that:

- each hostname presents its own certificate by SNI and refuses the other hostname's grants with 403 over HTTP/3 and HTTP/2, and an `:authority` that differs from the SNI gets 421;
- one HTTP/3 connection carries two CONNECT-IP requests to two VPCs, each reaches only its own VPC, and revoking one grant ends only its request;
- with one instance's process stopped, `status.instances` shows the running instance at the new revision and the stopped one at the old revision with its Lease past `renewTime` plus its duration;
- a certificate replacement and then a disable reach both instances, the endpoint's requests end before both acknowledge, the other hostname keeps forwarding, and a disabled hostname fails the TLS handshake.
