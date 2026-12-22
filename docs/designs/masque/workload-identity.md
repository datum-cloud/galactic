# MASQUE workload identity admission

Status: implemented design, opt-in behind `masque-provider --workload-identity`. The [MASQUE service guide](../../edge/masque-service.md#workload-identity-admission) is the operating reference. Its [acceptance rows](acceptance.md#workload-identity-admission) become evidence once their tests pass by name in a CI run on `main`.

A workload joins a gVPC through the MASQUE provider with the identity its platform already gives it: a sandbox's short-lived token, or a credential that names a device's hardware key. Nothing is issued, stored or registered per workload. The provider checks the credential itself, opt-in, beside operator grants and authorized keys, which keep their path through the [grant authority](../../edge/masque-authority.md) unchanged. This is the gateway side of [datum-cloud/enhancements#961](https://github.com/datum-cloud/enhancements/issues/961), tracked in [#1588](https://github.com/datum-cloud/galactic/issues/1588).

## Summary

- **Nothing to register per workload.** A project registers the token issuers it trusts, once. A sandbox that lives for seconds joins, and nothing is registered for it: each session takes a `/112` from a pool the network is granted once.
- **No call per join.** The provider checks each credential against per-network settings already in the cell, so joins stay fast and keep working while the control plane is unreachable, until the settings are an hour old.
- **Devices prove their key on every connection.** A device's credential names its hardware key, and the device signs a value unique to its TLS connection ([RFC 9729](https://www.rfc-editor.org/rfc/rfc9729)), so a copied credential is useless.
- **The existing admission interfaces don't change.** One `masque.Authorizer` sits behind a router. Devices add one optional field to `connectip.Config`, and an authorizer may implement one optional interface so the adapter releases a grant whose admission failed. Nothing changes unless the flag is set.
- **No client change for tokens.** A client that already sends a bearer credential sends its platform's token instead.

## Motivation

The grant authority admits clients an operator registered ahead of time ([contract](contract.md#authority-and-durable-allocations)), and an authorized key registers one client's key on an endpoint. Both suit long-lived connectors. For workloads that start and stop in seconds, or whose key never leaves hardware, they cost:

- **a registration per client,** written before the client can connect;
- **addresses:** a ledger holds at most 256 entries per VPC and cell, and a retired `/96` is never reused;
- **refresh writes:** each connector's `EdgeService` is rewritten every 5 s. The contract budgets 25.6 writes/s for 128 connectors ([resource budgets](contract.md#resource-budgets-and-benchmark-contract)); a thousand sandboxes would need 200;
- **a stored secret,** which the operator has to issue and rotate.

These workloads already carry an identity. A sandbox platform or a Kubernetes cluster gives each workload a short-lived token, and a device maker can vouch for a device's hardware key.

**Out of scope:** replacing operator grants or authorized keys; rendering the per-network settings, which the control plane does; revoking one workload at a time; IPv4.

## How it fits

```mermaid
flowchart LR
  subgraph CP["Control plane"]
    REG["Registered issuers<br/>(WorkloadIdentityIssuer)"]
  end
  subgraph CELL["A Galactic cell"]
    CFG["Per-network settings<br/>(ConfigMap: issuers, keys, rules)"]
    POOL["Pool EdgeService<br/>(one per network)"]
    subgraph PROV["MASQUE provider"]
      RT{"Router"}
      TOK["Token admission<br/>(new, opt-in)"]
    end
    AUTH["Grant authority<br/>(unchanged)"]
    VPC(("gVPC"))
  end
  SB["Sandbox<br/>(bearer token)"]
  DEV["Device<br/>(credential + key proof)"]
  CON["Connector<br/>(operator credential<br/>or authorized key)"]

  REG -->|"rendered ahead of time"| CFG
  SB ==> RT
  DEV ==> RT
  CON ==> RT
  RT -->|"a token"| TOK
  RT -->|"anything else"| AUTH
  CFG -.-> TOK
  POOL -.->|"a /112 per session"| TOK
  PROV ==> VPC
```

- **Issuers:** a project registers the token issuers it trusts with the control plane (`WorkloadIdentityIssuer`, added in [milo-os/milo#930](https://github.com/milo-os/milo/pull/930)). Each network's settings are rendered from those issuers' public keys.
- **The cell:** a network admits by identity while two objects exist for it:
  - a ConfigMap with its issuers and their keys, the audience of each endpoint that serves it, rules that map an issuer to routes, and a freshness stamp;
  - a pool `EdgeService`, applied by an operator as the public listener's is, and admitted by core.

  The control plane can [deliver both](#how-settings-reach-the-cell-proposed) instead.
- **The provider:** a router sends a JWT to token admission, and every other credential, including authorized keys' `dck1` tokens, to the grant authority. Token admission verifies the credential, takes a `/112` from the pool, and issues a grant that names the managed endpoint the request came through. Every 5-second refresh rechecks the session against the current settings.

### How settings reach the cell (proposed)

Today an operator applies each network's pool and settings. A writer on the Karmada hub can't name either one, because both are keyed by the VPC's UID, which only the cell knows. So the control plane delivers them through one more object, and the grant authority turns it into the two objects above:

- **One object per network and Location** (working name `NetworkWorkloadIdentity`), in the grant authority's namespace. The control plane writes it on the hub and places it on the Location's gateway cell, as it places an authorized key. It names the VPC and carries the network's control-plane UID, the pool's ranges and the configuration, at most 524,288 characters, which reaches the cell unchanged.
- **The grant authority makes it real, behind a flag that is off by default.** It uses the VPC only while the VPC's `NetworkContext` carries that network UID, so a re-created network never inherits settings. It checks that an audience names one of this cell's endpoints, and checks the pool as it checks an authorized key's assigned ranges. Then it writes the pool and the settings, with `network` added, and reports in the object's status what it wrote or removed, not whether every provider has loaded it. Disabling or deleting the object removes the pool and settings the authority manages, and the network's sessions end once the provider observes the removal.
- **Delivery changes neither the provider nor the settings format.**

## A sandbox joins

1. The sandbox's platform gives it a short-lived token whose audience is the endpoint's host, such as a Kubernetes projected ServiceAccount token.
2. The client sends it as its bearer credential on the CONNECT-IP request, as it would an operator's credential.
3. The provider checks the token locally (signature, issuer, audience, lifetime and a rule), takes a `/112` from the pool, and makes the token's expiry the session's deadline.

```mermaid
sequenceDiagram
    autonumber
    participant P as Sandbox platform
    participant S as Sandbox
    participant G as MASQUE provider
    participant V as gVPC
    P->>S: a short-lived token
    S->>G: CONNECT-IP, Authorization: Bearer token, Galactic-VPC
    G->>G: check the token against the cell's settings (no call out)
    G-->>S: a /112 from the pool, and the rules' routes
    S->>V: traffic
```

## A device joins

1. The device maker's issuer, registered like any other, signs a credential that names the device's P-256 key (`cnf`, [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)), for at most a day.
2. On each TLS connection, the device signs the connection's exporter value with that key, and sends the proof in `Proxy-Authorization: Concealed` beside its credential.
3. The provider checks both. The same credential on another connection, without a fresh proof, is refused.

```mermaid
sequenceDiagram
    autonumber
    participant I as Device maker's issuer
    participant D as Device (TPM key)
    participant G as MASQUE provider
    I->>D: a credential naming the TPM key (up to a day)
    D->>G: TLS, then CONNECT-IP: the credential, and a proof bound to this connection
    G->>G: check the credential and the proof
    G-->>D: a /112 and the routes
```

## Decisions

| Decision               | Choice                                                                                                                                                                                                                                                                                                                                                         | Why                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Where the check runs   | In the provider                                                                                                                                                                                                                                                                                                                                                | No call per join or per refresh. The provider decides which workload joins, never which addresses or networks it reaches: the pool was applied by an operator and admitted by core, and routes come only from the rendered rules. The verifier makes no network calls, so it can move into the grant authority.                                                                                                                  |
| Addresses              | A `/112` per session from the network's pool, quarantined for a minute after its session ends                                                                                                                                                                                                                                                                  | No ledger entry or registration per workload. Core's exclusive route claim settles a clash between provider pods, and each pod's pool starts at a random `/112`, so clashes are rare. A `/96`, the block the address service gives any endpoint, then holds a network's sessions at a Location. An authorized key's assigned `/96` must stay outside every pool, since core admits only the earlier of two overlapping services. |
| Session deadline       | The credential's expiry, checked by the provider on every packet. The pool's deadline is the node's backstop                                                                                                                                                                                                                                                   | This answers the [contract's objection](contract.md#alternatives-and-consequences) to a shared `EdgeService`. Packets pass through the provider, so a stalled provider forwards nothing, and a stalled control worker delays revocation, not expiry.                                                                                                                                                                             |
| Revocation             | Disable the issuer, remove one of its keys, change the claims it requires, or remove a rule. The sessions each change affects end at their first refresh that observes it, once the provider has loaded it; a change undone before that refresh isn't observed. A request being verified as it loads is asked to retry, and is judged against the new settings | Settings more than an hour old admit nothing new, so a stopped renderer can't keep a disabled issuer trusted. The credential's expiry is the backstop: an issuer's tokens live a day at most.                                                                                                                                                                                                                                    |
| A bearer token's reuse | Its token ID is held while its session lives, and released when the session ends. A bearer token without a token ID is refused                                                                                                                                                                                                                                 | A copy can't join beside a live session through the same provider, and a workload that reuses its token can join again.                                                                                                                                                                                                                                                                                                          |
| Audiences              | One per endpoint. A token counts only on its audience's host, and a request with no host is refused                                                                                                                                                                                                                                                            | A token counts only at an endpoint its audience names, so a token for one endpoint can't be replayed at another. A token that names several endpoints counts at each.                                                                                                                                                                                                                                                            |
| Settings format        | Strict: a field the provider doesn't know refuses the network's settings, and the provider keeps its last good ones                                                                                                                                                                                                                                            | A field may carry a restriction, so ignoring it could widen access. Providers are upgraded before the renderer, and the renderer writes a new field only once every provider in the cell reads it.                                                                                                                                                                                                                               |
| Device proof           | RFC 9729 with ECDSA P-256 (`s=1027`), bound to the CONNECT-IP request's `:authority`, its host compared in lowercase, over TLS 1.3, as corrected by [erratum 8807](https://www.rfc-editor.org/errata/eid8807)                                                                                                                                                  | A TPM can sign it. The provider terminates TLS, including behind the [public listener](../edge-public-listener.md), so it computes the exporter value itself.                                                                                                                                                                                                                                                                    |
| Interfaces             | Opt-in with `--workload-identity`. One optional field, `connectip.Config.RequestContext` (with device proofs), carries the proof to admission, and one optional interface lets the adapter release a grant whose admission failed                                                                                                                              | Operator grants and authorized keys keep their path, and a provider without the flag behaves as before.                                                                                                                                                                                                                                                                                                                          |

## Limits

- **Trusting an issuer trusts every workload it issues tokens for.** A rule matches a token by its issuer, so a rule for a Kubernetes cluster's issuer admits any pod there that asks for a token with the endpoint's audience. An issuer's required claims narrow it. Rules that select workloads by their claims come later.
- **One deadline per pool in the kernel.** The node's gate enforces the pool's deadline, and the provider enforces each session's. A grant per route that expires on its own, a foundation extension, would add a kernel deadline per session.
- **Spent token IDs are recorded per provider process.** A copy of a bearer token can join through another provider pod while its owner's session lives, and through any pod once that session ends, until the token expires. Short lifetimes and per-endpoint audiences bound it, and credentials bound to a key remove it.
- **A second request with the same bearer token waits for the first session to end,** at most 15 s after that session's last refresh, or 50 s after its admission if it never refreshed. This includes a client that moves between HTTP/3 and HTTP/2, where an operator grant's new request [replaces its predecessor](contract.md#same-instance-replacement). Replacing on a bearer token would let any holder of a copy end the owner's session.
- **A route claim per session.** A gVPC's route index holds 1024 entries ([prefix conflicts](../../edge/provider-contract.md#prefix-conflicts)), which caps its concurrent token sessions near a thousand, less its other routes.
- **One gateway cell per Location,** when the control plane delivers the settings: each object is placed on one cluster.

## Later

- **Rules on claims.** A rule could select workloads by the claims in their tokens, such as a Kubernetes namespace, and every rule would then name a subject or a claim, not only an issuer.
- **The tailnet.** Galactic's tailnet control server could accept the same credentials at [registration](../../edge/tailnet.md#registration), in place of an auth key, checked by the same verifier and rules.
- **Device proofs in clients.** A client credential that signs each connection's exporter value would let client libraries present a device's proof as they present a bearer token today.
- **Delivery to several gateway cells per Location,** and a pool expiry the grant authority renews, so a stopped authority eventually stops admissions.
- **Beyond the network.** Outside Galactic, the same registered issuers can let workloads call Datum's API with token exchange, so a workload holds no stored key there either.

## Delivery

The implementation follows in stacked pull requests, each building and passing its tests on its own: loading the settings, verifying tokens, token admission, the opt-in wiring, the RFC 9729 proof, devices, and then tests for what the [acceptance rows](acceptance.md#workload-identity-admission) don't cover yet. The rows name the tests that show each requirement.
