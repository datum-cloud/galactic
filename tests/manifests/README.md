# Manifest render fixtures

`task test:manifests` builds every kustomization here with kustomize. Each
directory under `fabric-api/` composes opt-in Components the way a cell
overlay does and must build; each directory under `masque/` composes the
MASQUE bases the ways [the service guide](../../docs/edge/masque-service.md#certificates)
describes and must build; each directory under `tailnet/` composes the
tailnet bases the way [the tailnet service guide](../../docs/edge/tailnet-service.md)
describes and must build; each directory under `invalid/` lists a Component
without the one it requires and must fail to build.

The same task renders every kustomization under `config/` and `deploy/`, and
runs `hack/check-log-settings` on the output and on the source YAML, so an
unsupported log level or format fails CI. See
[logging](../../docs/observability/logging.md).

`galactic-vrf/` composes `config/galactic-vrf` onto a stand-in Envoy
Deployment labelled `galactic.datumapis.com/galactic-vrf: enabled` and must
build. It has no `invalid/` counterpart: the Component is self-contained and
requires no other Component.
