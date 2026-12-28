# Galactic controller

`galactic-controller` runs either cell controllers or the central fabric identity allocator. Choose the role explicitly; they are separate deployments with different credentials. This binary does not load a node datapath or replace `galactic-router`.

## Responsibilities

| Process                                  | Responsibility                                                                                                                                                                                                                                                                                                |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| NSO cell manager                         | VPC, subnet-status and attachment reconciliation, attachment identifiers and NetworkAttachmentDefinitions when Galactic integration is enabled                                                                                                                                                                |
| `galactic-controller --role=cell`        | TrafficPolicy admission, default policies and binding resolution; pod-interface injection; projection of BGP programming status to attachments and NSO interfaces/claims; certification of a proxy attachment's node from its pod; [running instances' attachment state](../observability/vpc-attachments.md) |
| `galactic-controller --role=cell --edge` | The cell role plus admission, allocation and draining of Edge attachments, acceptance/revocation of Edge route claims, and public listeners: ingress gVPCs, `EdgeListener` admission and status                                                                                                               |
| `galactic-controller --role=fabric`      | Central NetworkFabricIdentity allocation using the federation hub and platform IPAM                                                                                                                                                                                                                           |
| `galactic-router`                        | Node BGP and traffic-policy programming and node-owned status                                                                                                                                                                                                                                                 |
| `galactic-edge`                          | Node-side Edge attachment programming, fencing and release                                                                                                                                                                                                                                                    |

The ownership split above is reflected in `cmd/galactic-controller/main.go` (`SetupCloud`, `Setup`) and `fabric.go`. The [API consolidation migration](../operations/migrations/galactic-api-consolidation.md) describes the transition from the previous cloud controller. Do not run two attachment writers during that transition.

## Shared flags

CLI defaults below describe the binary. Deployment overlays may override them; for example, the fabric Deployment configures metrics on `:8080` instead of the binary default.

| Flag                          | Default                                      | Meaning                                                         |
| ----------------------------- | -------------------------------------------- | --------------------------------------------------------------- |
| `--role`                      | required                                     | `cell` or `fabric`                                              |
| `--namespace`                 | `POD_NAMESPACE`, otherwise `galactic-system` | Local pod and leader-election namespace                         |
| `--metrics-bind-address`      | `:9184`                                      | Metrics listener                                                |
| `--health-probe-bind-address` | `:8081`                                      | Health and readiness listener                                   |
| `--leader-elect`              | `true`                                       | Elect one reconciler; cell webhook replicas all serve admission |

Logging takes `--log-level` (`LOG_LEVEL`) and the standard `--zap-*` flags; see [Logging](../observability/logging.md).

## Cell flags

| Flag                             | Default                                                 | Meaning                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--webhook-port`                 | `9443`                                                  | Admission webhook listener                                                                                                                                                                                                                                                                                                                                                                      |
| `--webhook-cert-dir`             | `/tmp/k8s-webhook-server/serving-certs`                 | Directory containing `tls.crt` and `tls.key`                                                                                                                                                                                                                                                                                                                                                    |
| `--controller-username`          | `system:serviceaccount:<namespace>:galactic-controller` | Identity allowed to write the reserved default policy                                                                                                                                                                                                                                                                                                                                           |
| `--edge`                         | `false`                                                 | Enable Edge attachment, route and public listener controllers after their CRDs and admission prerequisites are installed                                                                                                                                                                                                                                                                        |
| `--edge-max-skew`                | `2s`                                                    | Maximum assumed clock error; must match `galactic-edge --max-skew`                                                                                                                                                                                                                                                                                                                              |
| `--edge-ingress-identity`        | none                                                    | With `--edge`: `<provider>=<identity>`, the decimal fabric VPC identity of a provider's ingress gVPC. Repeat it or separate entries with commas. A provider that holds `PublicListener` without one gets no ingress gVPC, and an Event on the `EdgeProvider` says so. An identity another VPC already holds is not recorded: the ingress gVPC reports `Ready` False with reason `IdentityInUse` |
| `--edge-ingress-prefix`          | none                                                    | With `--edge`: IPv6 unique local prefix, `/64` or shorter, from which each ingress gVPC takes a `/64`. Required with `--edge-ingress-identity`                                                                                                                                                                                                                                                  |
| `--edge-listener-vip-prefixes`   | none                                                    | With `--edge`: comma-separated IPv6 and IPv4 prefixes of the cell's gateway VIPs. An `EdgeListener` address outside them is refused with `AddressOutsidePool`, as is every address when none are given                                                                                                                                                                                          |
| `--edge-listener-withdraw-delay` | `30s`                                                   | With `--edge`: how long a refused or deleted `EdgeListener`'s backend `/128`s outlive its `NetworkService`s. It covers the gateway's drain delay (5 s) plus BGP convergence and must exceed the drain delay; the controller refuses to start otherwise                                                                                                                                          |

### Installing the cell role

1. Install the Galactic CRDs with `kubectl apply -k config/crd/`.
2. Install cert-manager if the cell does not already provide it.
3. Apply `kubectl apply -k config/galactic-controller/` for the ServiceAccount and RBAC.
4. Apply the deployment and webhook resources from `config/galactic-controller/base/` through the cell's deployment configuration.
5. Verify the replica becomes ready and admission succeeds before enabling node policy enforcement. Use the [traffic-policy rollout](../traffic-policy/rollout.md) for audit, enforcement and rollback.

Admission fails closed, and the Deployment runs one replica: while its pod restarts or is rescheduled, `TrafficPolicy` writes and pod creation that needs a VPC interface are refused until the pod is ready. Deploy the webhook with its serving Deployment, and keep its certificates and Service reachable. Neither the controller nor its CRDs are installed by the root `config/` kustomization.

For `--edge`, first install the Edge prerequisites in `config/galactic-edge/` and its node agent on eligible nodes. Apply the bundle's CRDs (`config/crd/`) and `config/galactic-edge/`, with its RBAC, before rolling out a controller image that serves public listeners: without the `EdgeListener` CRD the controller logs that it does not start the listener controllers and runs the rest, and without the RBAC its caches cannot sync. A deleting attachment is held until the node reports `Released` or the node is removed. See [Edge troubleshooting](../edge/troubleshooting.md) and the [provider contract](../edge/provider-contract.md) for ownership and timing requirements.

### Keeping the controllers off control-plane nodes

The `galactic-controller`, `fabric-router-controller` and `fabric-api` bases each run one replica and set no node affinity, pod affinity or anti-affinity, so they make no choice about control-plane placement. On a cluster whose control-plane nodes are untainted, the replica can land on one.

To keep the pods off control-plane nodes, add the opt-in `config/components/avoid-control-plane` component to the overlay that includes the base. It adds a required node affinity to the three Deployments that excludes nodes carrying the `node-role.kubernetes.io/control-plane` label:

```yaml
resources:
  - ../../config/galactic-controller/base
components:
  - ../../config/components/avoid-control-plane
```

The component replaces a Deployment's `affinity`, so if an overlay already patches one, merge the two. The bases themselves stay unchanged. The component affects only these three Deployments and is safe to include with any subset of the bases.

### Rolling back the cell role

Rolling `galactic-controller` back below the version that adds the listener controllers leaves every `EdgeListener` with core's `galactic.datumapis.com/edge-listener` finalizer, which nothing then removes, so a listener deleted after the rollback stays deleting. Delete the listener's `NetworkService`s, wait until they are gone and then the withdraw delay (30 s by default) more, delete its backend `/128` advertisements, and only then clear the finalizer by hand, for example:

```sh
kubectl -n galactic-system delete networkservices -l galactic.datumapis.com/edge-listener=<listener-uid>
kubectl -n galactic-system delete bgpadvertisements -l galactic.datumapis.com/edge-listener=<listener-uid>
kubectl -n galactic-system patch edgelistener <listener-name> --type=json \
  -p '[{"op":"remove","path":"/metadata/finalizers"}]'
```

The listener's ingress gVPC (`edge-ingress-<provider>`) and the `galactic-edge-controller-listener-services` policy are left in place; remove them with the bundle that added them.

### Pod-interface injection

The pod webhook admits a pod labelled `networking.datumapis.com/inject-interfaces=true` only when its controlling `Instance` has a bound `NetworkInterface` for every declared interface. Each one needs a NetworkAttachmentDefinition of the same name that belongs to that instance. The definition, its `VPCAttachment` and its `NetworkInterface` are named after the interface slot, so a replacement instance of the same name can find its predecessor's objects until garbage collection removes them. A pod wired from those objects attaches under the previous attachment identifier and is never reported `Programmed`.

The webhook reads the `Instance`, the definition and every object behind it from the API server rather than the cache. The `Instance` must carry the UID the pod's controller reference names and must not be deleting. The webhook then follows the controller references NSO writes: definition → `VPCAttachment` → `NetworkInterface` → the claim in `spec.claimRef`. Every object must exist, must not be deleting, and must carry the UID its reference names. The attachment's interface must be the one bound to the instance, and the claim must be controlled by this `Instance` or by nothing. Otherwise admission is denied with the link that failed, and the provider retries pod creation once the chain belongs to the replacement. An interface retained across replacements keeps its chain and passes once the replacement holds its claim. A failed read returns an admission error rather than a denial. The controller's ClusterRole already grants read access to every kind in the chain.

## Fabric flags

| Flag                   | Default   | Meaning                                                             |
| ---------------------- | --------- | ------------------------------------------------------------------- |
| `--identity-class`     | required  | IPClass from which globally unique network identities are allocated |
| `--identity-namespace` | `default` | Namespace for platform IP claims                                    |
| `--platform-project`   | required  | Platform project used for IPAM                                      |
| `--ipam-kubeconfig`    | required  | Credential/configuration for the addressing service                 |
| `--hub-kubeconfig`     | required  | Credential/configuration for the federation hub                     |

### Installing the fabric role

Use `config/galactic-controller/fabric/` as the deployment base and supply the platform project and both credentials through the environment's overlay. Its default project is empty, so the base is not a complete deployment. Apply `hub-rbac.yaml` to the hub for the hub credential; the local ServiceAccount and lease remain in the deployment's own cluster.

The allocator reads network intent from the hub, requests identities through platform IPAM, and writes NetworkFabricIdentity there for distribution to cells. Keep these central credentials out of cell deployments. Verify identity objects and their propagation before migrating attachment writers, following the [migration sequence](../operations/migrations/galactic-api-consolidation.md#cutover-sequence).

### Releasing a gone network's identity

When a network is gone, the allocator deletes its NetworkFabricIdentity and placement policy, then holds the identity claim until no member has Karmada `Work` for the identity left on the hub. A member that is offline or stuck keeps its `Work`, so the claim stays and the allocator checks again every 15 seconds. The hub credential needs read access to `work.karmada.io` `works`, which `hub-rbac.yaml` grants, and the platform IPAM credential needs `list` on `ipclaims` in `--identity-namespace`.

The claim is the only record of a pending release. The leader lists the claims at start and every five minutes, and re-checks each whose network is gone, so a restart or a leader change loses no release. A claim whose name was shortened with a hash cannot be matched to a network and is never released this way; an operator releases it.

`galactic_fabric_identity_release_pending{member}` is the age in seconds of the oldest hold that member is causing. A member with no hold has no series, so an alert can use the age against a threshold of its own. The age counts from when the current leader first saw the hold.

This proves the identity left each member, not that the member removed the network's VRF; cells remove VRFs on the `GALACTIC_VRF_TEARDOWN_GRACE_PERIOD` timer after the identity goes.

## Further reading

- [Cell traffic-policy behavior](../traffic-policy/controller.md)
- [Node traffic-policy programming](../traffic-policy/node.md)
- [Generated cloud API](../api/cloud.md)
- [Generated policy and Edge API](../api/galactic.md)
