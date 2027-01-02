#!/usr/bin/env bash
# Passes when the pull request title or description references at least one
# GitHub issue that is open and assigned to the pull request author.
#
# Inputs (environment): PR_TITLE, PR_BODY, PR_AUTHOR, GITHUB_REPOSITORY and
# GH_TOKEN. Pull requests that a reference points at do not count: the target
# must be an issue, and not one of type Epic. Epics are delivered through their
# child tasks, so a pull request must reference a task rather than the epic.
set -euo pipefail

: "${PR_AUTHOR:?}" "${GITHUB_REPOSITORY:?}"
text="$(printf '%s\n%s' "${PR_TITLE:-}" "${PR_BODY:-}")"

# Normalise every accepted form to "owner/repo#N":
#   #123, owner/repo#123, and github.com/owner/repo/(issues|pull)/123 URLs.
refs="$(
  {
    printf '%s' "$text" \
      | grep -Eo 'github\.com/[[:alnum:]._-]+/[[:alnum:]._-]+/(issues|pull)/[0-9]+' \
      | sed -E 's#^github\.com/([^/]+/[^/]+)/(issues|pull)/([0-9]+)$#\1\#\3#' || true
    printf '%s' "$text" \
      | grep -Eo '(^|[^[:alnum:]_/&])([[:alnum:]._-]+/[[:alnum:]._-]+)?#[0-9]+' \
      | sed -E 's/^[^[:alnum:]#]//' \
      | sed -E "s#^\##${GITHUB_REPOSITORY}\##" || true
  } | sort -u
)"

if [ -z "$refs" ]; then
  echo "::error title=Missing issue reference::Reference an issue in the PR title or description, for example 'Fixes #123' or 'Refs #123'."
  exit 1
fi

author="$(printf '%s' "$PR_AUTHOR" | tr '[:upper:]' '[:lower:]')"
problems=""
while IFS= read -r ref; do
  repo="${ref%%#*}"
  num="${ref##*#}"
  if ! info="$(gh api "repos/${repo}/issues/${num}" 2>/dev/null)"; then
    if [ "$repo" != "$GITHUB_REPOSITORY" ]; then
      problems+="${ref}: not found or not readable; the workflow token reads only ${GITHUB_REPOSITORY}, so an issue in another repository cannot be checked. Reference an issue in this repository"$'\n'
    else
      problems+="${ref}: not found or not readable"$'\n'
    fi
    continue
  fi
  if [ "$(jq -r 'has("pull_request")' <<<"$info")" = "true" ]; then
    problems+="${ref}: is a pull request, not an issue"$'\n'
    continue
  fi
  if [ "$(jq -r '(.type.name // "") | ascii_downcase' <<<"$info")" = "epic" ]; then
    problems+="${ref}: is an Epic; reference one of its child issues instead"$'\n'
    continue
  fi
  state="$(jq -r '.state' <<<"$info")"
  if [ "$state" != "open" ]; then
    problems+="${ref}: is ${state}, not open"$'\n'
    continue
  fi
  if ! jq -r '.assignees[].login | ascii_downcase' <<<"$info" | grep -Fxq "$author"; then
    assignees="$(jq -r '[.assignees[].login] | if length == 0 then "nobody" else join(", ") end' <<<"$info")"
    problems+="${ref}: is assigned to ${assignees}, not ${PR_AUTHOR}"$'\n'
    continue
  fi
  echo "OK: ${ref} is open and assigned to ${PR_AUTHOR}."
  exit 0
done <<<"$refs"

printf '%s' "$problems" | while IFS= read -r line; do echo "  $line"; done
echo "::error title=No usable issue reference::The PR must reference an open issue assigned to ${PR_AUTHOR}. See the log for each reference."
exit 1
