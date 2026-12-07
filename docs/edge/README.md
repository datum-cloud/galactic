# Galactic Edge

Galactic Edge gives providers authorized attachments to tenant VPCs and controls which provider may forward each prefix. The provider owns its protocol and client sessions; Galactic owns attachment isolation, policy, route lifetime and forwarding ownership.

- [Agent configuration](configuration.md): node-agent flags and defaults.
- [Provider contract](provider-contract.md): resources, writers, lifecycle, timing assumptions and required failure evidence.
- [Troubleshooting](troubleshooting.md): conditions, Events, metrics and locating the current prefix holder.
- [MASQUE connector service](masque-service.md): the `masque-provider` command and image, its configuration, limits, readiness and shutdown.
- [MASQUE provider adapter](masque-provider.md): setup, readiness, drain and cleanup of the CONNECT-IP provider's attachments and routes.
- [MASQUE grant authority](masque-authority.md): connector credentials, allocation ledgers, EdgeService issue, refresh and revocation, and the operator commands.
- [MASQUE capacity](masque-capacity.md): the CONNECT-IP load harness, its loopback results and what the containerlab qualification run adds.
- [Tailnet](tailnet.md): Tailscale device access to a VPC: the tailnet resources, shard and slot allocation, the derived EdgeService and revocation.
- [Tailnet service](tailnet-service.md): installing `tailnet-control` and `tailnet-provider`, auth keys, device revocation, slot listeners and limits.
- [External tailnet](external-tailnet.md): linking a gVPC to a customer's own tailnet on Tailscale's service: the `ExternalTailnet` API, its validation and status, and how provider instances report.
- [External tailnet operations](external-tailnet-operations.md): installing external mode, what the customer sets up in their tailnet, linking a tailnet, status reasons, key rotation and metrics.
- [CONNECT-IP interoperability](connectip-interop.md): HTTP/3 and HTTP/2 protocol proof with an independent client, and the stacks selected for it.
- [Tailscale client addressing](tailnet-client.md): whether the stock Tailscale client accepts gVPC addressing for tailnet devices, and the route acceptance it needs.
- [External tailnet subnet routing](external-tailnet-routing.md): whether the provider's engine works as a subnet router on a customer's tailnet without rewriting addresses, how it sees the primary router, and the Tailscale service limits external mode relies on.
- [Foundation metrics](../observability/edge.md): lifecycle and forwarding-gate measurements.
- [Design record](../designs/galactic-edge.md): motivation and design alternatives.
- [Generated API](../api/galactic.md): exact resource fields and validation.

Implemented code and a conformance harness are not proof of production qualification. Review the contract's open items and the evidence for the candidate release before relying on capacity or timing targets.
