# Contribute as an agent

This guide tells coding agents how to deliver a change to Galactic. It
complements [AGENTS.md](../../AGENTS.md), which maps subsystems to their guides,
and the [development guide](README.md). Where they overlap, those documents are
the source of truth for commands and rules; this guide links to them instead of
copying them.

## Before you change anything

1. Read [AGENTS.md](../../AGENTS.md), then the [system overview](../overview.md)
   and the component guide for the subsystem you will touch (indexed in the
   [documentation index](../README.md)).
2. Read the [coding conventions](conventions.md). The linters enforce much of
   them, but not all.
3. Check ownership before assuming where code lives. Verify command
   registration under `cmd/` instead of inferring it from package names.
4. Find the issue for the change. Every pull request needs an open,
   same-repository issue that is not an Epic and is assigned to the pull request
   author; assign it when you start. If none exists, open one first. The
   [issue reference check](../../AGENTS.md#pull-requests-and-the-issue-reference-check)
   lists the exact rules. Search open issues and pull requests for the same
   change and do not duplicate work in flight.

## Work in a branch and worktree

- Never commit to `main`. Create a branch from the current `origin/main` in a
  separate `git worktree`; leave other checkouts alone.
- Name the branch for the change, for example `fix/issue-1234` or
  `docs/agent-contributing`.
- Keep one logical change per pull request. Dependent changes go in separate
  pull requests, each based on the one before it. CI runs on any base branch,
  and each pull request in a stack still needs its own assigned issue.

## Make the change

- Keep the diff to what the task needs. Do not reformat or refactor unrelated
  code.
- Follow the [conventions](conventions.md) for metrics and logging, YAML
  (`.yaml`, never `.yml`) and Markdown (including table alignment).
- Never hand-edit generated files. Change the source, run the generator and
  follow the commit policy in the
  [generated artifacts table](README.md#generated-artifacts); some outputs, such
  as the eBPF objects, are not committed.
- New Go files carry the repository's copyright and SPDX license header; copy it
  from an existing file such as `cmd/galactic-router/main.go`. Run
  `task notice` when dependencies change; CI fails when NOTICE is stale.
- Update the canonical guide when behavior changes, following
  [documentation maintenance](documentation.md). Do not add a second copy of a
  table or procedure.
- Add or update tests with the change. A test that needs root or a kernel
  feature and skips is missing coverage, not a pass.

## Validate

CI runs on GitHub and is the acceptance gate. It runs a superset of `task ci`:
lint, unit, privileged unit, build, manifest rendering, alert rule tests, docs
and e2e checks. Agents do not need to run the full suite locally. Run only the
focused `task` targets that cover what you changed (`task --list` shows them),
then push and read the GitHub checks:

- Go code: `task build:ebpf`, then `go test` on the affected package.
- Documentation: `task docs:check`, and `task docs:check-generated` when
  changing API comments.
- Manifests and alert rules: `task test:manifests` and `task test:alerts`.
- Dependency changes: `task test:notice` regenerates NOTICE and fails when it
  differs from the committed file.

Fix failures, including flaky tests, at the cause. Do not weaken or skip a test
or check to get a green run, and do not rerun a failed check without a fix. The
exception is the `Issue reference` check, which does not run when you assign the
issue: re-run it after assigning.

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

- Use [Conventional Commits](conventions.md#commit-messages) with a subject of
  72 characters or fewer.
- Make each commit message and the pull request body self-contained: what
  changed, why, and how you checked it. There is no pull request template, so
  the body is free-form. Do not refer to private notes or planning labels.
- The pull request author must have signed the CLA. The organization's CLA
  check, which is not defined in this repository's workflows, must report.
- Open the pull request as a draft and link its issue with `Fixes #<n>` (or
  `Refs #<n>` when the pull request does not complete it). A pull request
  without a qualifying linked issue fails the `Issue reference` check and will
  not be reviewed.
- Reviewers look only at pull requests that are marked ready for review and
  whose CI has passed. Keep the pull request in draft while checks run or fail,
  and mark it ready only once every check is green, including `Issue reference`
  and `Documentation`. Request review from the code owners listed in
  `.github/CODEOWNERS` when you mark it ready.
- Do not force-push shared branches or merge a pull request unless asked. You
  may force-push your own branch with `--force-with-lease` after a rebase.

## After you open the pull request

Watch the checks until they finish. Address review comments by changing the
code or replying with evidence, and push the fixes to the same branch. If the
base moves and the branch conflicts, rebase onto `main` and adapt your change to
what `main` now contains; do not restore code that `main` removed.
