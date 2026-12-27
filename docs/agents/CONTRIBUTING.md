# Contributing as an agent

This guide tells coding agents how to deliver a change to Galactic. It
complements [AGENTS.md](../../AGENTS.md), which maps subsystems to their guides,
and the human [development guide](../development/README.md). Where they
overlap, those documents are the source of truth for commands and rules.

## Before you change anything

1. Read [AGENTS.md](../../AGENTS.md), then the architecture guide for the
   subsystem you will touch ([architecture index](ARCHITECTURE.md)).
2. Read [coding conventions](../development/conventions.md). The linters
   enforce much of it, but not all.
3. Check ownership before assuming where code lives. Verify command
   registration under `cmd/` instead of inferring it from package names.
4. Find the issue for the change. Every pull request requires an issue. If
   none exists, open one first and describe the problem there. Search open
   issues and pull requests for the same change and do not duplicate work in
   flight.

## Work in a branch and worktree

- Never commit to `main`. Create a branch from the current `origin/main` in a
  separate `git worktree`; leave other checkouts alone.
- Name the branch for the change, for example `fix/issue-1234` or
  `docs/agent-contributing`.
- Keep one logical change per pull request. Dependent changes go in separate
  pull requests, each based on the one before it.

## Make the change

- Keep the diff to what the task needs. Do not reformat or refactor unrelated
  code.
- Prefer Kubernetes events (watches, informers, change-triggered reconciles) to
  polling. Use timers only for deadlines, retry backoff and stalled-watch
  detection, and add the list/watch RBAC the watches need.
- Create metrics and loggers through `go.miloapis.com/instrumentation` and
  `internal/logging`; the instrumentation adoption test enforces it.
- Never hand-edit generated files. Change the source and run the generator
  (`task generate:crd`, `task generate:proto`, `task generate:api-docs`,
  `task build:ebpf`), then commit the output where the
  [development guide](../development/README.md#generated-artifacts) says to.
- Use `.yaml`, never `.yml`.
- Update the canonical guide when behavior changes, following
  [documentation maintenance](../development/documentation.md). Do not add a
  second copy of a table or procedure.
- Add or update tests with the change. A test that needs root or a kernel
  feature and skips is missing coverage, not a pass.

## Validate

CI runs on GitHub and is the acceptance gate. Locally, run only the focused
`task` targets that cover what you changed (`task --list` shows them), such as
`task build:ebpf` followed by `go test` on the affected package. Then push and
read the GitHub checks. Fix failures, including flaky tests, at the cause. Do
not weaken or skip a test or check to get a green run, and do not rerun past a
failure.

Report results faithfully: say what passed, what failed, what was blocked and
what you did not run. An unprivileged unit run does not prove kernel datapath
correctness, and a lab result does not prove production readiness.

## Write public-safe text

This repository is public. Everything you commit or post (code comments, docs,
fixtures, commit messages, pull request text, issue comments) must be free of
operational data: real hostnames, cluster or site names, IP addresses, ASNs,
tenant or customer identifiers, internal links and real logs. Replace them with
consistent synthetic values (documentation address ranges, `example.com`,
private-use ASNs). Never include secrets or credentials. Do not link to or
describe private repositories, issues or pull requests.

## Commit and open the pull request

- Use [Conventional Commits](https://www.conventionalcommits.org/). Keep the
  subject at 72 characters or fewer and write it in the imperative.
- Make each commit message and the pull request body self-contained: what
  changed, why, and how you checked it. Do not refer to private notes or
  planning labels.
- Open the pull request as a draft and link its issue with `Fixes #<n>` (or
  `Related to #<n>` when the pull request does not complete it). A pull request
  without a linked issue will not be reviewed.
- Reviewers look only at pull requests that are marked ready for review and
  whose CI has passed. Keep the pull request in draft while checks run or fail,
  and mark it ready only once every check is green.
- Do not force-push shared branches or merge a pull request unless asked. You
  may force-push your own branch with `--force-with-lease` after a rebase.

## After you open the pull request

Watch the checks until they finish. Address review comments by changing the
code or replying with evidence, and push the fixes to the same branch. If the
base moves and the branch conflicts, rebase onto `main` and adapt your change to
what `main` now contains; do not restore code that `main` removed.
