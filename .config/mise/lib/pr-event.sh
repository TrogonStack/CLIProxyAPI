# shellcheck shell=bash
# pr_event_number <dir> prints the pull request number recorded by the
# pull-request-event workflow. That run executes the pull request's own copy of
# the workflow, so the artifact is untrusted: only a plain number is accepted,
# and every other fact about the pull request has to be read back from the API.
pr_event_number() {
  local raw
  raw="$(tr -d '\r\n' < "$1/number" 2>/dev/null || true)"
  if [[ ! "$raw" =~ ^[1-9][0-9]{0,9}$ ]]; then
    echo "::error::Refusing a pull request number that is not numeric." >&2
    return 1
  fi
  printf '%s' "$raw"
}

# pr_event_open_pr <dir> prints the open pull request the artifact names, as
# JSON from the API, or nothing when it is no longer open.
pr_event_open_pr() {
  local number pr
  number="$(pr_event_number "$1")" || return 1
  pr="$(gh api "repos/$GITHUB_REPOSITORY/pulls/$number")"
  if [[ "$(jq -r .state <<< "$pr")" != "open" ]]; then
    echo "::notice::PR #$number is not open; nothing to do."
    return 0
  fi
  printf '%s' "$pr"
}
