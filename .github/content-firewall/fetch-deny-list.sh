#!/usr/bin/env bash
# Fetch the private deny-list for the content firewall. Fails closed.
#
# Usage: fetch-deny-list.sh OUT_FILE
# Environment (set from repository secrets; never printed):
#   DENY_LIST_REPO        owner/name of the private repository holding the list
#   DENY_LIST_DEPLOY_KEY  read-only SSH deploy key of that repository
#   DENY_LIST_PATH        path of the list in that repository (optional;
#                         default firewall/deny-terms.txt)
# The list is read from the private repository's default branch.
set -u
umask 077

die() { printf '::error::content-firewall: deny-list unavailable (%s). Blocked (fail closed).\n' "$*"; exit 1; }

out="${1:-}"
[ -n "$out" ] || die "no output path given"
[ -n "${DENY_LIST_REPO:-}" ] || die "secret DENY_LIST_REPO is not set"
[ -n "${DENY_LIST_DEPLOY_KEY:-}" ] || die "secret DENY_LIST_DEPLOY_KEY is not set"
path="${DENY_LIST_PATH:-firewall/deny-terms.txt}"
printf '%s' "$DENY_LIST_REPO" | LC_ALL=C grep -qxE '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' \
  || die "DENY_LIST_REPO is not in owner/name form"

work="$(mktemp -d)" || die "cannot create a temp dir"
trap 'rm -rf "$work"' EXIT

printf '%s\n' "$DENY_LIST_DEPLOY_KEY" | tr -d '\r' > "$work/key" || die "cannot stage the key"
# GitHub's published ed25519 host key (GET /meta .ssh_keys); no trust on first use.
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' \
  > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$work/known_hosts"
export GIT_TERMINAL_PROMPT=0

git init -q "$work/repo" > /dev/null 2>&1 || die "cannot init a scratch repository"
git -C "$work/repo" fetch -q --depth 1 --no-tags "git@github.com:${DENY_LIST_REPO}.git" HEAD > /dev/null 2>&1 \
  || die "fetch from the private repository failed"
git -C "$work/repo" cat-file -e "FETCH_HEAD:$path" 2> /dev/null \
  || die "the list is not on the private repository's default branch"
mkdir -p "$(dirname "$out")" || die "cannot create the output directory"
git -C "$work/repo" show "FETCH_HEAD:$path" > "$out" 2> /dev/null || die "cannot read the list"
[ -s "$out" ] || die "the list is empty"
printf 'content-firewall: deny-list fetched (%s active entries).\n' \
  "$(LC_ALL=C grep -cvE '^[[:space:]]*(#|$)' "$out")"
