# Historical evidence

These records retain the state, findings and measurements of their named revisions. They are not current operating instructions or proof that a candidate release passed the same checks.

## Reviews

- [Egress active/active review, October 9](reviews/egress-active-active_2026-10-09.md).
- [Resolution record](reviews/egress-active-active_2026-10-09-resolution.md).
- [Re-review of the intermediate fixes](reviews/egress-active-active_2026-10-09_rereview.md).

Use the [current egress rollout checklist](../nat/active-active-rollout.md). In particular, an open disposition in a historical review can predate a fix in the candidate release, while a recorded lab pass does not establish staging acceptance.

## Measurements

- [fabric-api full-table measurements, October 7](benchmarks/fabric-api-2026-10-07.md).
- [Looking Glass qualification on the lab, October 27](benchmarks/looking-glass-qualification-2026-10-27.md).
- [VLAN transport baseline, November 30](benchmarks/vlan-transport-baseline-2026-11-30.md): kernel probe results and the expected result of each path, before the transport work.
- [VLAN transport lab acceptance, November 30 to December 1](benchmarks/vlan-transport-acceptance-2026-11-30.md): the lab smoke pass of cells C1 and C4, and what the first lab run found.

Use the [maintained load-test procedure](../fabric-api/load-test.md) and the [Looking Glass qualification procedure](../fabric-api/qualification.md) to qualify a new release. Record its revision, environment and result instead of replacing the older evidence.
