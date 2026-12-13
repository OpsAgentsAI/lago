#!/usr/bin/env bash
# Run the content firewall for one GitHub Actions event. Fails closed.
#
# Environment:
#   GITHUB_EVENT_NAME, GITHUB_EVENT_PATH  set by Actions
#   CF_DENY_FILE   the fetched deny-list
#   CF_GITLEAKS    path to gitleaks (optional; required when
#                  CONTENT_FIREWALL_REQUIRE_GITLEAKS=1)
#   CF_UPSTREAM_URL  the upstream repository (optional). Commits already on
#                  its main branch are public there, so they are not scanned;
#                  if it cannot be fetched, every commit is scanned.
#
# pull_request_target: scans the commits the pull request adds to its base,
#   its branch name, title and body. The head is fetched as data only; nothing
#   from it is executed (this script and scan.sh come from the base).
#   A pull request whose author is not an owner, member or collaborator is
#   blocked before the deny-list is read, with the same output whatever it
#   carries: an outsider cannot use the check to probe the list. A maintainer
#   carries such a change on a fork branch instead.
# push: scans the branch name and, on the default branch, the pushed range;
#   on any other branch, every commit the default branch does not have.
# Either way, commits already on the upstream main branch are skipped.
set -u

here="$(cd "$(dirname "$0")" && pwd)" || exit 1
die() { printf '::error::content-firewall: %s Blocked (fail closed).\n' "$*"; exit 1; }

ev="${GITHUB_EVENT_PATH:-}"
[ -n "$ev" ] && [ -r "$ev" ] || die "event payload unreadable."
command -v jq > /dev/null 2>&1 || die "jq is required."
TMP="$(mktemp -d)" || die "cannot create a temp dir."
trap 'rm -rf "$TMP"' EXIT

SHA_RE='^[0-9a-f]{40}$'
ZERO_RE='^0+$'
jqr() { jq -r "$1" "$ev" 2> /dev/null || die "cannot read the event payload."; }

# Commits already on the upstream main branch are public upstream: exclude them.
upstream_not() {
  [ -n "${CF_UPSTREAM_URL:-}" ] || return 0
  if git fetch -q --no-tags "$CF_UPSTREAM_URL" "+refs/heads/main:refs/content-firewall/upstream" > /dev/null 2>&1; then
    printf ' ^refs/content-firewall/upstream'
  else
    printf '::warning::content-firewall: upstream not fetched; every commit is scanned.\n' >&2
  fi
}

args=(--deny "${CF_DENY_FILE:-}")
[ -z "${CF_GITLEAKS:-}" ] || args+=(--gitleaks "$CF_GITLEAKS")

case "${GITHUB_EVENT_NAME:-}" in
  pull_request_target | pull_request)
    assoc="$(jqr '.pull_request.author_association // empty')"
    case "$assoc" in
      OWNER | MEMBER | COLLABORATOR) ;;
      *)
        printf '::error::content-firewall: pull requests from outside authors are not scanned. A maintainer carries the change on a fork branch. Blocked.\n'
        exit 1
        ;;
    esac
    number="$(jqr '.pull_request.number // empty')"
    base="$(jqr '.pull_request.base.sha // empty')"
    head="$(jqr '.pull_request.head.sha // empty')"
    head_ref="$(jqr '.pull_request.head.ref // empty')"
    [[ "$number" =~ ^[0-9]+$ ]] || die "no pull request number."
    if ! [[ "$base" =~ $SHA_RE ]] || ! [[ "$head" =~ $SHA_RE ]]; then die "no base or head commit."; fi
    jq -r '.pull_request.title // ""' "$ev" > "$TMP/title" 2> /dev/null || die "cannot read the title."
    jq -r '.pull_request.body // ""' "$ev" > "$TMP/body" 2> /dev/null || die "cannot read the body."
    if ! git cat-file -e "${head}^{commit}" 2> /dev/null; then
      git fetch -q --no-tags origin "+refs/pull/${number}/head:refs/content-firewall/head" > /dev/null 2>&1 \
        || die "cannot fetch the pull request head."
      [ "$(git rev-parse refs/content-firewall/head 2> /dev/null)" = "$head" ] \
        || die "the pull request head moved; the run for the new head decides."
    fi
    git cat-file -e "${base}^{commit}" 2> /dev/null || die "base commit not in history."
    args+=(--range "${head} ^${base}$(upstream_not)" --ref "$head_ref"
      --text "pull request title" "$TMP/title" --text "pull request body" "$TMP/body")
    ;;
  push)
    if [ "$(jqr '.deleted // false')" = "true" ]; then
      printf 'content-firewall: branch deleted; nothing is published.\n'
      exit 0
    fi
    ref="$(jqr '.ref // empty')"
    before="$(jqr '.before // empty')"
    after="$(jqr '.after // empty')"
    default="$(jqr '.repository.default_branch // empty')"
    case "$ref" in
      refs/heads/?*) branch="${ref#refs/heads/}" ;;
      *) die "not a branch push." ;;
    esac
    [ -n "$default" ] || die "no default branch in the payload."
    if ! [[ "$after" =~ $SHA_RE ]] || ! git cat-file -e "${after}^{commit}" 2> /dev/null; then
      die "pushed commit not in history."
    fi
    if [ "$branch" = "$default" ]; then
      if ! [[ "$before" =~ $SHA_RE ]] || [[ "$before" =~ $ZERO_RE ]]; then
        die "no previous head of the default branch."
      fi
      git cat-file -e "${before}^{commit}" 2> /dev/null || die "previous head not in history (history rewritten?)."
      range="${after} ^${before}"
    else
      git rev-parse -q --verify "refs/remotes/origin/${default}^{commit}" > /dev/null \
        || die "default branch not fetched."
      range="${after} ^refs/remotes/origin/${default}"
    fi
    args+=(--range "${range}$(upstream_not)" --ref "$branch")
    ;;
  *) die "unsupported event." ;;
esac

exec bash "$here/scan.sh" "${args[@]}"
