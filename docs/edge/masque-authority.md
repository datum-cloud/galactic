# MASQUE grant authority

`internal/edge/masque/authority` and `cmd/masque-authority` authenticate MASQUE connector credentials and issue the finite `EdgeService` of each connector authorization. The [MASQUE provider adapter](masque-provider.md) consumes them through `authority.Client`, its `masque.Authorizer`. The design is in the [MASQUE connector contract](../designs/masque/contract.md#authority-and-durable-allocations). This page covers what is built and how to operate it. `.github/workflows/publish.yaml` publishes its image, `ghcr.io/datum-cloud/masque-authority`, and `config/masque` deploys it ([deployment](masque-service.md#deployment)).

The authority runs under its own ServiceAccount. It holds no provider token and no host access. The provider can't write grant records, ledgers or EdgeServices; it receives each grant from the authority.

## Server configuration

`masque-authority serve` accepts these options in addition to
[shared logging](../observability/logging.md). The global `--namespace`
selects the authority namespace and defaults to `POD_NAMESPACE`; one must be set.

| Flag                         | Default                             | Meaning                                                |
| ---------------------------- | ----------------------------------- | ------------------------------------------------------ |
| `--provider`                 | required                            | EdgeProvider named in issued EdgeServices.             |
| `--provider-service-account` | required                            | Provider pod ServiceAccount as `namespace/name`.       |
| `--cell`                     | required                            | Cell whose grant records are honored.                  |
| `--listen`                   | `:8443`                             | HTTPS listener.                                        |
| `--metrics-listen`           | `:9188`                             | Plain HTTP listener serving `/metrics`.                |
| `--tls-cert`                 | `/etc/masque-authority/tls/tls.crt` | Server certificate, reread on change.                  |
| `--tls-key`                  | `/etc/masque-authority/tls/tls.key` | Server key, reread on change.                          |
| `--audience`                 | `masque-authority`                  | Audience required on provider pod tokens.              |
| `--sweep-interval`           | `1s`                                | Interval for sweeping revoked authorizations.          |
| `--max-skew`                 | `2s`                                | Cell MaxSkew. See below.                               |
| `--resolver-address`         | none                                | Private DNS resolver address. See below.               |
| `--network-pool`             | `MASQUE_AUTHORITY_NETWORK_POOL`     | Pool the platform allocates networks from. See below.  |
| `--workload-identity`        | `false`                             | Write networks' workload identity settings. See below. |

Administrative commands also use the global namespace and Kubernetes client
credentials. `ledger init` takes `--vpc` (`namespace/name`), `--cell`,
`--connectors` (reserved connector IPv6 /80) and `--pools` (reserved attachment
pool IPv6 /80); all are required. `ledger show` takes required `--vpc` and
`--cell` and optional `--output` (`table`, the default, or `json`); it writes
nothing. `grant create` takes required `--vpc` and
`--cell`, optional `--connector` (UUID, generated when empty), `--lifetime`
(default and maximum `24h`), repeatable `--route` (allowed destination prefix),
`--ingress-policy` and `--egress-policy`. `grant rotate CONNECTOR` accepts
`--lifetime` with the same default and maximum. `grant disable CONNECTOR` and
`grant retire CONNECTOR` have no command-specific flags. All grant operations
require inherited `--cell`; records and unrecorded allocations from other cells
are never mutated. See
[operator tasks](#operator-tasks) for examples and lifecycle constraints.

## State

Every grant and allocation is in the API, and the authority rereads them before it issues anything, so a restarted instance needs nothing from the last one. Its [record of used key tokens](#authorized-keys) is in memory. While no authority runs, new sessions are refused with a retryable 503. Open sessions keep forwarding for at least 20 s, and end if no authority is back before their grant runs out.

| Object                                  | Where                          | Written by                      | Holds                                                                                                                                                                                     |
| --------------------------------------- | ------------------------------ | ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Grant record `masque-grant-<UUID>`      | Secret, authority namespace    | `grant` commands                | Connector UUID, cell, VPC namespace/name/UID, credential revision, SHA-256 digest of the credential, expiry (at most 24 h), enabled flag, at most 64 allowed destinations, traffic policy |
| Ledger `masque-ledger-<VPC UID>-<cell>` | ConfigMap, authority namespace | `ledger init`, `grant`, `serve` | The VPC's connector /80 and pool /80, and one entry per connector: allocation UUID, /96, /120 pool, creation time, retired flag                                                           |
| `EdgeService masque-<UUID>`             | The VPC's namespace            | `serve`                         | One authorization incarnation: the /96 as its only prefix, the /120 as `clientPool`, `validUntil`, and annotations naming the authorization, pod UID, revision, nonce and cell            |

The credential itself is never stored, logged or returned after the command that created it. A ledger holds at most 1,024 entries, retired ones included ([Ledger limit](#ledger-limit-and-recovery)). Every ledger and record write carries the read's UID and resourceVersion, so a concurrent writer or a recreated object makes the write fail rather than overwrite. A retired ledger entry is a tombstone: its /96 and pool are never allocated again. A missing ledger refuses every allocation until the operator restores it.

## Calls

Provider pods call `serve` over HTTPS (TLS 1.3) at `POST /v1/authorize`, `/v1/refresh` and `/v1/retire`. Each call presents the pod's projected ServiceAccount token for audience `masque-authority`. The authority reviews it with a `TokenReview` and accepts only a token bound to one pod of `--provider-service-account`. Each call has a 2 s budget, and every read it makes is uncached.

| Call        | Succeeds when                                                                                                                                                                                                                                                           | Effect                                                                                                                                                                                         |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authorize` | The credential's digest matches one record (compared in constant time against every record), the credential is unexpired, the record is enabled and in this cell, the VPC selector `namespace/name` matches, the VPC has the record's UID, and the ledger entry is live | Returns the pod's current incarnation, renewed, if it has one under this revision. Otherwise retires every other incarnation of the connector and issues a new one once core has released them |
| `refresh`   | The incarnation is the calling pod's, unretired and unexpired, issued under the record's current revision, and the record, VPC and ledger entry still pass                                                                                                              | Moves `validUntil` forward. A refusal also retires the incarnation                                                                                                                             |
| `retire`    | The incarnation is the calling pod's                                                                                                                                                                                                                                    | Marks it retired and sets `validUntil` in the past. Retiring one already deleted succeeds                                                                                                      |

An issued or renewed `validUntil` is the credential's expiry, when the record has one, or the grant read's start plus 28 s (30 s less a 2 s issuer allowance), whichever is earlier, rounded down to the second. Core and galactic-edge stop the connector 2 s (MaxSkew) before it. The adapter refreshes every 5 s, so a renewal comes well before that cutoff. Core never readmits an attachment it refused, so the authority treats an incarnation as expired from that same cutoff (`--max-skew`): `authorize` retires it rather than renewing it and answers 503 until core releases it, then issues a successor; `refresh` refuses it; and the sweep retires it. A credential that expires within MaxSkew is refused, since core would never admit its grant. `--max-skew` must equal galactic-controller's `--edge-max-skew` and galactic-edge's `--max-skew`. Renewing in place is a new EdgeService generation, and core keeps the attachment, route and epoch across it (`TestAgainstCore/renewing_the_service_keeps_forwarding`).

Answers map to HTTP status as follows. 401 is unauthenticated: an unknown, malformed or expired credential, or a caller that is not a provider pod. 403 is forbidden: a disabled connector, another VPC or cell, a recreated VPC, a retired allocation or authorization, or a stale revision. 400 is a malformed call. 503 means the authority couldn't decide now and issued nothing. Every refused call's JSON body carries `reason`, its outcome label, such as `forbidden` or `vpc_no_fabric_id` ([MASQUE metrics](../observability/masque.md#grant-authority)). The reason never names a connector, credential or VPC, and the provider passes it on to its client in `Proxy-Status`, with any `Retry-After`.

### Retries and replacement

Each `authorize` call carries a random nonce and the time it was first sent. A retry resends both. The authority refuses a call sent more than 10 s ago (`RetryWindow`) or more than 2 s in the future. A retired incarnation is kept `RetryWindow` after its retirement, or only until a retry of the call that issued it can no longer be accepted when that is sooner: 12 s after its issue (`RetryWindow` plus the 2 s allowance), by the issue time the authority records in `masque.galactic.datumapis.com/issued-at`. An incarnation retired long after its issue, as at a provider's shutdown, is therefore not held for retries. It is deleted only once core has released every client-pool address it held (`status.allocations` empty), and the delete is conditioned on the resourceVersion read, so an address core records after that read keeps the incarnation for a later pass. A retry therefore either finds the incarnation it created, or is refused as stale. It never creates a second one.

A connector's pool is the same in every incarnation, and core refuses the attachments of the later of two services with overlapping pools. Replacement is therefore sequential:

1. Retire the old incarnation, which ends its forwarding at core and galactic-edge.
2. Wait for core to release its attachments and, unless a retry of its issuing call can no longer be accepted, for `RetryWindow` to pass.
3. Delete it.
4. Issue the successor.

Until then, `authorize` answers 503 with body `{"error":"Service Unavailable","reason":"pending_release"}` and a `Retry-After` header. The delay is the time left before step 2's `RetryWindow` passes, or 5 s while core still holds the old incarnation's address, kept between 1 s and 30 s. The provider counts the refusal as `release_pending`, not `authorizer_failed`, and passes `Retry-After` on to its client. An incarnation is named for its connector, and the authority creates one only after every other incarnation of the connector is gone. Pods racing to issue therefore contend for one name: the API server accepts one create, and the others get 503. The UID tells successive incarnations of one name apart. After each create or renewal, the authority rereads the grant record. If the record was rotated, disabled or deleted in the meantime, it retires the incarnation and answers 403.

### Revocation

`serve` sweeps every second (`--sweep-interval`), and only touches incarnations its own cell issued. An unretired incarnation is retired when:

- its record is deleted, disabled or expired;
- its record is at another revision; or
- it reached `validUntil` less MaxSkew without renewal.

Retired incarnations that core has released are deleted as the retry rule above allows. A provider retires a connector's grant 10 s after the connector's last request on that pod ends (`--retire-grace`), and at once at shutdown. A client that reconnects within the 10 s gets the same authorization back, renewed in place, so a network blip costs no reissue and no `pending_release`. A client that stays away has its authorization end 10 s after it left, or at the sweep or `validUntil` if its pod dies within those 10 s, and a connector it served can then be admitted elsewhere without waiting for the sweep. A reconnect after the grant was retired waits for core to release the old incarnation, as the retry rule above describes. The provider learns of a revocation from its next `refresh` (403), at most 5 s later. The service's `validUntil` is the backstop if the provider, the authority or the API stalls: no packets 31 s after a committed revocation, or 1 s after credential expiry. Revocation push notifications are not built. Revoking one connector never touches another connector's incarnation, and the shared instance Lease keeps renewing.

## Authorized keys

A `MASQUEAuthorizedKey` in the authority namespace authorizes one Ed25519 public key on one `MASQUEEndpoint` for one VPC. Its spec holds `endpointRef.name` (an endpoint in the same namespace), `publicKey` (lowercase hex), `vpcRef` (`namespace` and `name`), `routes` (at most 64 masked IPv6 prefixes) and `enabled`. The key, endpoint and VPC are immutable. Every route must lie inside one of the VPC's `spec.networks`, be the /128 of one of the authority's `--resolver-address` values, or be the VPC's own /48 from its `--network-pool`. The authority refuses a key with any other route as `InvalidSpec` and writes it no record, so a writer can't widen a key past its own VPC. The [API reference](../api/galactic.md#masqueauthorizedkey) has the full schema.

`--resolver-address` (repeatable, a global unicast IPv6 address, bare or as a /128) admits the platform's private DNS resolver. It takes single addresses only: a route anywhere inside a configured range would be admitted for every VPC, so a range would open all of it to every key's writer. The resolver address is the same in every VPC and lies outside the VPC's networks, and a controller that grants private DNS adds its /128 to a key's routes. Set the flag to the resolver frontend addresses the network control plane presents. Without it, the authority refuses a key that carries the resolver route. Only the operator sets the flag, so a key's writer cannot reach past its VPC and the resolver.

`--network-pool` (one masked IPv6 prefix of /48 or shorter, by default the value of `MASQUE_AUTHORITY_NETWORK_POOL`) admits the prefix of a key's whole network. A network can span locations, and its VPC in a cell holds only that location's prefix, so a key that reaches workloads in the other locations carries the network's prefix, which no VPC holds. Set it only where the platform allocates every network its own /48 from this pool and each of the network's locations a /64 inside it. The authority then admits exactly the /48 around a VPC's /64, and only while every IPv6 network of the VPC is a /64 inside it. It doesn't check which network a /48 belongs to: it relies on that allocation, and on the VPC holding the /64 the platform gave its network. A wider prefix, another network's /48 and another location's /64 on its own are refused. Assigned ranges must still lie inside the VPC's `spec.networks`. Without a pool, or with an empty one, the authority refuses a key that carries its network's prefix. An authority doesn't start with an invalid pool.

`serve` reconciles these resources every 2 s, for endpoints whose provider is its `--provider`. For each enabled one it writes a key-bound grant record, which holds the key, the endpoint and the VPC but no credential digest and no expiry, and allocates a /96 from the VPC's ledger. It reports the /96 in `status.prefix` and readiness in the `Ready` condition, with `status.observedGeneration`. The record is named for the key, endpoint, VPC and cell, so a key has one /96 and at most one forwarding session on each endpoint. One key may be authorized on every endpoint of a VPC at once, with a separate /96 on each, and each one takes an entry of the VPC's ledger, which counts toward its [limit](#ledger-limit-and-recovery). A second resource for the same key, endpoint and VPC is refused as `KeyConflict`. The record is kept only for its owner, and only while the owner is present, enabled and still valid. Disabling or deleting the owner deletes the record, which ends its session. When another resource names the same key, endpoint and VPC, it takes the record over under a new revision, so the former owner's session is never renewed. Its ledger entry stays, so the same key, endpoint and VPC get the same /96 back, under a new record revision. The VPC's ledger must exist (`ledger init`).

The writer may assign the key's addresses itself, by setting `spec.prefix` (a /96) and `spec.clientPool` (the range the gateway's attachments for the key use, /64 to /120) together. The authority then uses those ranges, reports `spec.prefix` in `status.prefix`, and takes nothing from the ledger, so the VPC needs no ledger for that key. The writer is responsible for keeping assigned ranges unique in the VPC, for example by drawing them from an address manager. The authority still refuses, as `InvalidSpec`, ranges that are malformed, overlap each other or lie outside the VPC's networks, and, as `PrefixConflict`, ranges that overlap those of another present and enabled key in the authority's namespace, the ranges of any ledger of the VPC there, or those of the VPC's workload identity pool. Of two keys with overlapping ranges, or of a key and a pool, the one written first keeps them. A ledger of the VPC that the authority cannot decode holds every range, so no new key with assigned ranges is authorized in that VPC until the ledger is repaired; a record written before it broke stays, and its key reports `PrefixConflict`. The same holds when anything else comes to overlap the ranges of a record already written: the key reports the conflict, still takes changes to its routes and traffic rules, and can't start a session, once its current one has ended, while an EdgeService carries an overlapping range. A grant that a revoked or replaced endpoint ended is not renewed until the conflict is over. When the ledgers or the pools cannot be listed at all, the sync authorizes no new assigned key, keeps the records of the present ones, and still deletes the records of disabled and deleted keys. Assigned ranges are free for another key as soon as the key that held them is disabled, deleted or given other ranges, but the session that key had may still carry them. `authorize` therefore issues nothing for a key with assigned ranges while another EdgeService of the VPC carries an overlapping prefix or pool: it answers 503 with reason `pending_release` and a `Retry-After`, until the sweep has retired that service and core has released it. The authority sees only its own cluster, so across cells that share a VPC the writer alone keeps assigned ranges unique; galactic-controller refuses the later of two overlapping services. `ledger init` refuses ranges that overlap a key's assigned ranges or the VPC's workload identity pool, and `grant retire` leaves no ledger tombstone for a connector whose record holds assigned ranges, since no ledger holds an entry for it. Changing the assigned ranges puts the record under a new revision, which ends the key's session. Removing them returns the key to the ledger under a new revision, or to `AllocationFailed` when the VPC has none. Apply the CRD before a writer sets the fields: an older CRD drops them, and the key is then allocated from the ledger while reporting `Authorized`, so a writer should compare `status.prefix` with the prefix it assigned.

The writer needs the unbound `masque-authorized-key-writer` Role in the authority namespace. `config/masque/authorized-key-status-policy.yaml` lets only the authority's ServiceAccount write status.

`status.session` shows whether the key has a live session on its endpoint: `instance`, the EdgeInstance of the provider pod serving it (as `MASQUEEndpoint` `status.instances[].instanceName` names it); `transport`, `h3` or `h2`; `since`, when the authority admitted it; and `lastHeartbeatTime`. `authorize` writes the session when it grants the key, `refresh` renews `lastHeartbeatTime` on every renewal (every 5 s), and `retire` removes it when the retiring pod holds it. A session whose `lastHeartbeatTime` is more than 15 s old (`MASQUEAuthorizedKeySessionTTL`, three missed refreshes) is disconnected: the sweep removes it, so it clears within about 16 s of the session's last renewal, and a reader should apply the same TTL rather than wait for the removal. A key has at most one session, since a new admission supersedes the previous one. The provider reports the transport in the `Masque-Transport` header of its `authorize` call; a header rather than a body field, because the server refuses unknown fields and an authority that predates it must still accept the call. A session the authority knows only from renewals, for example one still open after its status was cleared, has no `since` or `transport`. Each session write is a merge patch of `status.session` alone, conditioned on the resourceVersion read, so it never changes `prefix`, `observedGeneration` or `conditions`, and the key controller's full status update, conditioned the same way, never drops a session it did not read. A failed session write is logged and does not fail the call. Credential-bound connectors have no MASQUEAuthorizedKey and no session status.

A key's sessions pass no traffic to or from the VPC unless the key carries rules. Without `spec.trafficPolicy` the authority issues EdgeServices with no policy reference, which selects the built-in `default-deny-all` in both directions (see [Traffic policy](provider-contract.md#traffic-policy)); the client then reaches only the gateway's own address. `spec.trafficPolicy.ingress` holds the rules for traffic delivered to the client from the VPC, and `spec.trafficPolicy.egress` those for traffic the client sends into it. Each is a `TrafficPolicy` spec. The authority writes each direction as a TrafficPolicy named `masque-<connector>-ingress` or `masque-<connector>-egress` in the VPC's namespace, labelled with the connector, and names them in every EdgeService it issues for the key. An omitted direction has no policy and is denied. Changed rules update the policy in place and apply to the live session. A direction added or removed puts the record under a new revision, which ends the session. The policies are deleted with the key's record, and never hold it back: a policy that cannot be read or deleted is logged and left behind, so revoking a key does not depend on anything in the VPC's namespace.

The authority marks a policy it wrote with its `app.kubernetes.io/managed-by` and connector labels and with annotation `masque.galactic.datumapis.com/policy-owner`, the UID of the key. It never adopts, changes or deletes a policy of that name without all three. A key with rules whose policy name is taken that way is not authorized, and its sync reports the error. A policy left behind by a deleted key carries that key's UID, so a new resource for the same key, endpoint and VPC is refused until the policy is removed by hand. A key without rules, whose record named none, reads no policy.

Writing the policies needs the `trafficpolicies` rule of ClusterRole `masque-authority-tenant`. Roll that ClusterRole out before a build that writes policies, or keys with rules fail until it lands. The rule is not scoped by name: wherever the ClusterRole is bound, the authority can read and write every TrafficPolicy of that namespace, including the ones the network operator generates for workload interfaces. The rules themselves are not restricted to the `Private` path either. A key may allow `PublicNAT` and `PublicService`, so whoever may write MASQUEAuthorizedKeys is trusted with those paths for every VPC the authority serves.

The authority checks only that `spec.vpcRef` names an existing VPC. Nothing ties that VPC to whoever wrote the resource. Isolation rests on two operator decisions: who is bound to `masque-authorized-key-writer`, and which tenant namespaces bind `masque-authority-tenant`. A writer can name any VPC in a namespace the authority serves. A VPC in a namespace without that binding yields no grant: the authority cannot read it, the sync logs the forbidden read, and the resource gets no record and reports `Ready=False` with reason `VPCUnreadable` (`TestAuthorizedKeyAccess`).

The authority reports in the `Ready` condition the failures that stay until an operator acts, at the key's current generation. A forbidden VPC read, such as the one above, reports `VPCUnreadable`. A TrafficPolicy write the API server forbids or rejects as invalid, or a policy name taken by one the authority did not write, reports `TrafficPolicyFailed`. A forbidden endpoint read reports `EndpointUnavailable`, and a forbidden ledger, or one that cannot allocate for the key, reports `AllocationFailed`. Every message is a fixed text per cause and never carries the API server's error, which can name the authority's ServiceAccount. Such a failure changes only the condition: `status.prefix` and `status.observedGeneration` keep the values of the generation last authorized or refused, so a reader compares the condition's `observedGeneration` with the key's generation. The key keeps a record it already has, and returns to `Authorized` at the first sync that succeeds (`TestKeyStatusOnFailure`).

A key that is `Ready` reports such a failure only once it has lasted 30 s (`DefaultFailureGrace`, 15 syncs), so an RBAC cache that lags or a tenant binding that a rollout recreates does not mark it not ready and end its sessions. A key that is not `Ready` reports at once. The authority tracks the grace in memory, so a restart starts it again. A sync that succeeds clears it, and a passing error between two failures leaves it running.

Any other error, including one the authority does not recognize, is treated as passing: it is logged and retried and leaves the status as it was, wherever it happens in the sync. That covers a timeout, throttling, an unavailable or failing server, a conflict, a rejected credential, a lost connection, a cache that is not ready, and a failed grant record write. A missing ledger (`AllocationFailed`), a missing endpoint fence, and an endpoint that is revoked, disabled, duplicated or otherwise refused (`EndpointUnavailable`) still refuse the key at once. The authority reads without a cache, so these answers are current.

Only the authority whose `--provider` serves the key's endpoint writes its status; a key whose endpoint belongs to another provider is left to that provider's authority, and gets no status when none serves it.

The client authenticates with a token it signs with its key, sent as `Authorization: Bearer dck1.<P>.<S>`. `dck1` is an opaque version tag. `P` is base64url without padding of a JSON object with exactly the members `key` (lowercase hex public key), `vpc` (the `Galactic-VPC` value), `aud` (the gateway hostname dialed, lowercase, no port), `iat` and `exp` (Unix seconds, `exp - iat` at most 300) and `nonce` (base64url of at least 16 random bytes). `S` is base64url without padding of the Ed25519 signature over the ASCII bytes `dck1.<P>`. `authorize` finds this cell's records holding `key` and verifies the signature with the record's key. It requires `vpc` to match the request and the call to fall within `iat` less 60 s and `exp` plus 60 s. It also requires `aud` to equal the host the request was sent to, which the provider sends in the call as `authority`, and uses the record whose endpoint has that hostname. A malformed, unknown, badly signed, expired or misaddressed token is 401; a key authorized only for another VPC is 403. Only providers serving managed endpoints admit these tokens, since the record names an endpoint. A token opens one session. `authorize` remembers each token it accepted until the token can no longer be valid, and answers any other call that carries it with 503, reason `token_in_use` and `Retry-After`, before it touches the connector's live session. The provider's own retry of the same call still gets its grant. The answer is retryable because a client may send one token over HTTP/3 and then over HTTP/2. Clients sign a new token for each later attempt, so a reconnect is not held up.

The record of used tokens is in the authority's memory. After a restart, `authorize` gives the same answer to a token issued before the authority started, so a client whose clock runs behind can wait for that difference, at most 60 s, before it opens a new session. A token copied before its first use can still be used first. TLS protects it on the way to the gateway, and only a proof bound to the TLS connection would close that.

The token only opens the authorization. `refresh` never sees it, so the authorization is renewed while the record exists at the same revision. Disabling or deleting the resource ends it at the provider's next refresh, at most about 7 s later (2 s reconcile plus 5 s refresh). A route change ends the provider's request at its next refresh, and the client reconnects with the new routes. `internal/edge/masque/authority/keytoken_test.go` carries a fixed test vector for client implementations.

## Workload identity settings

With `--workload-identity` (`config/masque/authority/components/workload-identity`), `serve` makes each `NetworkWorkloadIdentity` of its namespace whose `providerRef` names its `--provider` real in the cell, for the provider's [workload identity admission](masque-service.md#workload-identity-admission). For the VPC the resource names, it:

1. checks that the network context controlling the VPC carries the resource's `networkUID` in its `networking.datumapis.com/network-uid` label, so a network re-created under the same name never inherits the settings;
2. checks that one of the configuration's audiences names the host of an enabled `MASQUEEndpoint` of its provider, and otherwise writes nothing (`NotServed`);
3. checks the pool as it checks an authorized key's assigned ranges: inside the VPC's networks, and, unless the pool is already written with the same ranges, clear of the VPC's ledgers and of authorized keys' assigned ranges;
4. writes the pool `EdgeService` `workload-identity-<VPC UID>` and its TrafficPolicies in the VPC's namespace, and the configuration, with `network` added and its other bytes unchanged, as the ConfigMap the provider follows.

It reports the outcome in the resource's `Ready` condition, with the VPC's UID and the `revision` and `renderedAt` it wrote. Once it has removed what it wrote, it clears all three, so a reader tells a removal by `Ready`'s reason at the resource's generation, not by a missing revision. A removal that waits on finalizers is reported only once the objects are gone. A refused configuration leaves the last one written in place, and the status naming it. A written pool keeps its ranges: if a ledger or a key comes to overlap it anyway, such as a ledger ConfigMap created without `ledger init`, the network still takes changes, and the condition's message names what overlaps it. New ranges that are refused leave the pool on the ones it has, and the policies and the configuration are still written for it: `Ready` is false and says why, and `revision` is the one written. A pool holds its ranges only while it is written, so a key that waits for them takes them within 30 seconds of the network being disabled, and the network then waits for the key. A changed client pool replaces the pool, since an `EdgeService`'s client pool can't change once set: its attachments drain and clients must reconnect. Choose the new client pool apart from the old one, since a draining attachment can still hold an address in the old range. Nothing is written, or reported as written, while the pool, its configuration or a traffic policy the pool needs is being deleted: it is written once they are gone. A traffic policy of the pool is taken over only from a resource of the provider that names the VPC, in any state, such as one disabled after a failed write. A policy that names any other owner is left untouched and blocks the pool (`TrafficPolicyFailed`). A deleted resource's policies are removed with its pool; if an unrecognized policy remains without its pool, an operator must remove it. Each pass also deletes the pools, policies and configurations it wrote that no present, enabled resource needs, conditioned on the UID and resourceVersion it read, as it deletes authorized keys' records. It never takes over or deletes a pool or configuration it did not write. Of two resources that name one VPC, the one that wrote its pool and configuration keeps them while it is enabled, even while its own configuration is refused, and otherwise the earlier one takes the VPC. The other reports `VPCHeld` once it is checked in full, its ranges and the traffic policies it needs included, and takes the VPC over once the holder is disabled or deleted. `PoolConflict` means a pool or configuration the authority didn't write holds the VPC, which retiring another resource doesn't clear, or that another resource took the VPC in this pass. It syncs when the resources, endpoints, grant records, pools or configurations change, and every 30 s for what it does not watch.

A writer of the resource can check its configuration first with `pkg/workloadidentity`, which runs the same checks as the cell: each issuer alone, so the writer can leave out one the cell would refuse rather than have the whole configuration refused, and then the whole configuration, without `network`.

## Operator tasks

All commands take `--namespace` (or `POD_NAMESPACE`) for the authority namespace and use the caller's kubeconfig.

```sh
# Once per VPC and cell: reserve a connector /80 and a pool /80 inside the VPC.
masque-authority ledger init --vpc tenant/vpc --cell cell-1 \
  --connectors fd20:a1b:2c3d:10:1::/80 --pools fd20:a1b:2c3d:10:2::/80

# Create a test connector. The credential is printed once, as JSON.
masque-authority grant create --vpc tenant/vpc --cell cell-1 --lifetime 12h \
  --route fd20:a1b:2c3d::/48 --ingress-policy allow-in --egress-policy allow-out

masque-authority grant rotate  <connector> --cell cell-1   # new credential, next revision
masque-authority grant disable <connector> --cell cell-1   # revoke; the allocation is kept
masque-authority grant retire  <connector> --cell cell-1   # revoke and tombstone the allocation
```

`ledger init` refuses ranges that aren't masked IPv6 /80s inside one of the VPC's networks, or that overlap each other. It also refuses ranges that overlap those of another cell's ledger for the same VPC, so two cells are never handed overlapping /80s. It refuses ranges that overlap the VPC's workload identity pool, too. And it refuses while any EdgeService the authority issued for the VPC in that cell still exists, so a recreated ledger can't hand out a /96 or pool that one still holds. Issued services of other cells don't block it. Choose ranges that overlap no workload subnet; core refuses a delegated route that does.

`grant create` allocates the /96 before it writes the grant record. If the record write fails, the error names the connector and its /96. Run `grant create` again with `--connector <connector>` to keep that /96, or `grant retire <connector>` to tombstone it. A plain retry allocates another /96. If the error says the connector already has a grant record, the write succeeded but its reply was lost: run `grant rotate <connector>` for a credential.

Run the server with:

```sh
masque-authority serve --provider masque --provider-service-account edge/masque --cell cell-1 \
  --tls-cert /etc/masque-authority/tls/tls.crt --tls-key /etc/masque-authority/tls/tls.key
```

It rereads the certificate and key when either file changes. `authority.Client` rereads its CA bundle when it changes, so roots can rotate with an overlap and no restart.

The authority's ServiceAccount needs these permissions:

- get, list, watch, create and update on Secrets and ConfigMaps, and delete on Secrets, in its namespace;
- get, list and watch on `masqueendpoints` and `masqueauthorizedkeys`, patch on `masqueendpoints` (the fence's revision annotation), and update and patch on `masqueauthorizedkeys/status`, in its namespace;
- get, list, create, update and delete on `edgeservices`, get, list and watch on `vpcs`, and get, list, watch, create, update and delete on `trafficpolicies`, in each tenant namespace it serves;
- list on `edgeservices` across the cluster, for the sweep;
- create on `tokenreviews`.

The fence controller records each fence's accepted revision in the `masque.galactic.datumapis.com/fence-revision` annotation of its endpoint, which is how a provider that cannot watch ConfigMaps learns of the fence. The key controller runs a pass when a watch of the keys, grant records, endpoints, endpoint fences, or the VPCs and TrafficPolicies of the tenant namespaces its keys name reports a change. While any watch is down it passes after each backoff (250 ms growing to 5 s), since a down watch reports nothing. A change made while a watch is down is therefore found within the backoff cap plus one sync (at most about 10 s). A watch that stalls without an error is detected by the HTTP/2 pings the deployment sets, about 8 s, and then counts as down. A down watch never revokes anything: the controller keeps the grant records it has. `authorize` and `refresh` read the grant record, not the `MASQUEAuthorizedKey` itself, so a key that is deleted or disabled keeps its record, and its client keeps authorizing and refreshing, until the controller removes the record. With its watches up, that follows the key's event within one sync. With a watch down it takes up to about 10 s after the next backoff, and a silent stall adds the HTTP/2 ping detection of about 8 s. While the controller is not running, the records stay. A key that waits for its allocation ledger, which nothing watches, is retried the same way. The provider's ServiceAccount needs none of these. It may list and watch only its endpoints, the EdgeService of its listener, and each TLS Secret its endpoints name, by that name, and read its endpoints' fences by name.

The conformance fixture uses the authority when its configuration sets `grantAuthority` (`url`, `caFile`, `tokenFile`) in place of `services` and `connectors`.

## Ledger limit and recovery

A ledger holds at most 1,024 entries (`MaxEntries`) and 256 KiB. 1,024 entries of the longest form an entry takes fit in 256 KiB (`TestLedgerWorstCaseFits`). An entry is never removed, so the limit counts every allocation the ledger ever made:

- A retired entry stays as a tombstone. `grant retire`, and `Retire` of `pkg/masquegrant`, leave one.
- A key takes one entry for each endpoint it is authorized on, since `KeyGrantID` includes the key, the VPC's UID, the cell and the endpoint's name. Disabling or deleting a key keeps its entries, so the same key gets the same /96 back.
- Renaming a `MASQUEEndpoint`, or replacing it with one of another name, takes a new entry for every key on it. The old entries stay. Recreating an endpoint under the same name keeps them.
- Credential connectors and keys share the limit. A key with [assigned ranges](#authorized-keys) takes no entry.

A full ledger refuses every new allocation with `ledger is full at 1024 entries`. A key that needs one reports `Ready` False with reason `AllocationFailed`, and `grant create` fails. Connectors and keys that already have an entry keep being authorized and refreshed.

Don't remove entries by hand to free space. A new allocation takes the index one past the entry count, so after one entry is removed the next allocation gets the /96 and pool of the last entry, which another connector still holds.

The only recovery is a new ledger on fresh /80s:

1. Run `ledger show` to confirm that the ledger is full, and to see how many entries are retired or have neither a record nor a key.
2. Reserve a connector /80 and a pool /80 that no earlier ledger of the VPC used. Old /96s and pools must never be handed out again.
3. End every session of the VPC in the cell. Disable its keys and its connectors (`grant disable`), then wait until no EdgeService the authority issued for the VPC in that cell remains. List them with `kubectl get edgeservices -n <VPC namespace> -l app.kubernetes.io/managed-by=masque-authority`, and check each one's `masque.galactic.datumapis.com/cell` annotation. `ledger init` refuses while one remains.
4. Save a copy of the ledger ConfigMap `masque-ledger-<VPC UID>-<cell>`, then delete it. Until the next step, a key of the VPC that is enabled and has no assigned ranges reports `AllocationFailed`.
5. Run `ledger init` with the new /80s.
6. Enable the keys again. Each gets a new /96 and pool from the new ledger. A credential connector has no entry in the new ledger and is refused, so create a new grant for it with `grant create`.

This renumbers every connector of the VPC in the cell and ends all of their sessions. Clients reconnect with the new addresses. Watch for a full ledger before it happens: `galactic_masque_authority_ledger_fill_ratio` and the `GalacticMasqueLedgerNearlyFull` alert.

During a rollout or rollback, a release from before the 1,024 limit still reads, authorizes and refreshes every entry of a ledger with more than 256 entries. It refuses only new allocations, with `ledger is full at 256 entries`. The same holds for an older build of a program that links `pkg/masquegrant`.

### A key reports AllocationFailed

`AllocationFailed` means the authority could not take a /96 for the key from the VPC's ledger in this cell. The key's `Ready` condition shows it:

```sh
kubectl get masqueauthorizedkey -n masque-system <key> \
  -o jsonpath='{.status.conditions[?(@.type=="Ready")]}'
```

The message names the cause. The authority counts each refused allocation in `galactic_masque_authority_ledger_refusals_total` by cell and reason ([MASQUE metrics](../observability/masque.md#grant-authority)). A key sync retries every 2 s, so a refused key adds to the count every 2 s.

| Message                                                                     | Reason label          | What to do                                                                                                                           |
| --------------------------------------------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `the VPC has no allocation ledger in this cell; create it with ledger init` | `missing`             | Run `ledger init` for the VPC and cell, or give the key assigned ranges                                                              |
| `the authority is not allowed to read or write the VPC's allocation ledger` | `forbidden`           | Restore the authority's ConfigMap permissions in its namespace                                                                       |
| `the VPC's allocation ledger cannot allocate for the key`                   | `full` or `too_large` | The ledger is full. Run `ledger show --vpc <namespace/name> --cell <cell>` and follow [the recovery](#ledger-limit-and-recovery)     |
| The same                                                                    | `retired`             | The key's entry is retired, and its /96 is never handed out again. Authorize the key on another endpoint, or give it assigned ranges |
| The same                                                                    | `malformed`           | The ledger ConfigMap does not decode, or names another VPC or cell. Restore it from a copy; `ledger show` reports the decode error   |

The rest of the sync goes on. Entries the ledger already holds keep working, and the key returns to `Authorized` at the first sync after the cause is fixed.

## Metrics

`serve` counts every call by call and outcome, and every retirement by reason, on `--metrics-listen`. It also counts refused ledger allocations by cell and reason, and exports the fill of the cell's fullest ledger. Each 503 outcome names its cause, such as `pending_release` or `vpc_no_fabric_id`, so a provider admission that ended as `authorizer_failed` can be explained without the authority's logs. The [MASQUE metrics reference](../observability/masque.md#grant-authority) lists the metrics and every label value. `config/masque/authority/deployment.yaml` names the port `metrics`, and `config/monitoring/podmonitor-masque-authority.yaml` scrapes it. If a cell restricts ingress to `masque-system`, allow Prometheus to reach the metrics port.

## Verification

- `go test ./internal/edge/masque/authority/` runs the ledger unit tests. With `KUBEBUILDER_ASSETS` set, `TestAuthority` runs against a real API server. It covers:
  - admission and every refusal;
  - retries and the retry window;
  - takeover after release, and racing pods;
  - rotation, credential expiry, revocation and the sweep;
  - an unavailable store;
  - recreated VPCs and ledgers;
  - credentials staying out of logs.

  `TestOverHTTPS` runs `authority.Client` against `Server` on TLS 1.3.
- `go test ./internal/edge/masque/ -run TestAgainstCore` includes the in-place renewal check against core.
- `task verify:masque-service` runs the authority with the [MASQUE service](masque-service.md#verification) in the lab. It creates ledgers and grants with the operator commands, measures `grant disable` and credential expiry against forwarding over HTTP/3, and credential expiry over HTTP/2.
