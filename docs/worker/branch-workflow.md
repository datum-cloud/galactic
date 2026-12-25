# Delivery workflow

Status: the Worker work merged to `main` and the long-lived
`integration/galactic-worker` branch no longer exists. Every Worker change
now follows the repository's normal flow: a PR to `main` with the usual
required checks.

## Delivery

| Item      | Value                                                                           |
| --------- | ------------------------------------------------------------------------------- |
| PR target | `main`                                                                          |
| CI        | `ci.yaml` and `required-ci.yaml` run on the PR; read the results on GitHub      |
| Closing   | The PR says `Fixes datum-cloud/galactic#<task>`, so merging to `main` closes it |
| History   | The planning baseline was `11323a99642aecb0e53220c1dbc49f61652f0b52` on `main`  |

## Artifacts

`publish.yaml` publishes every component image and the `galactic-kustomize`
bundle from `main` and from release tags, as multi-architecture images tagged
`v0.0.0-main` and `v0.0.0-<short-sha>`. A branch push publishes amd64 images
tagged `v0.0.0-<branch>` and `v0.0.0-<short-sha>`, for review only.

A deployment pins every image to one commit, `v0.0.0-<short-sha>`.

## Coverage of the epic's outcomes

[Test coverage](test-coverage.md) maps each completion outcome of
[epic #1430](https://github.com/datum-cloud/galactic/issues/1430) to the unit
and root tests that demonstrate it, and lists what no unit or root test
covers.
