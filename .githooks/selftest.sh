#!/usr/bin/env bash
# Self-test for .githooks/pre-push in a throwaway repo.
#
#   .githooks/selftest.sh
#       Synthetic cases against a throwaway deny-list (touches no real data).
#   .githooks/selftest.sh --real <deny-file> [--probes <probe-file>]
#       Also runs the hook with the real (private) deny-list: a clean push must
#       pass, and every non-comment line of <probe-file> (one literal string per
#       line, kept next to the private deny-list) must be blocked when it appears
#       in a pushed file. Probe strings are never printed.
set -u
HOOK="$(cd "$(dirname "$0")" && pwd -P)/pre-push"
REAL="" PROBES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --real) REAL="$2"; shift 2 ;;
    --probes) PROBES="$2"; shift 2 ;;
    *) echo "usage: $0 [--real <deny-file> [--probes <probe-file>]]" >&2; exit 64 ;;
  esac
done
[ -z "$PROBES" ] || [ -n "$REAL" ] || { echo "--probes needs --real" >&2; exit 64; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
git init -q --bare "$T/remote.git"
git init -q -b main "$T/work" && cd "$T/work" || exit 2
git config user.email t@example.invalid; git config user.name tester
git config core.hooksPath "$T/work/.git/hooks"
git config tag.gpgSign false; git config commit.gpgSign false
git remote add origin "$T/remote.git"
git init -q --bare "$T/private.git"
git remote add private "$T/private.git"
mkdir -p .git/hooks && cp "$HOOK" .git/hooks/pre-push
printf 'base\n' > a.txt; git add a.txt; git commit -qm base
git push -q --no-verify origin HEAD:refs/heads/main 2>/dev/null
printf 'forbidden-example-term\n' > "$T/deny.txt"
export FORK_DENY_FILE="$T/deny.txt"
rc=0 total=0

# expect <name> <0 pass | 1 block> <refspec> [grep pattern the error must carry]
expect() {
  total=$((total + 1))
  git push origin "$3" >/dev/null 2>"$T/err"; got=$?; [ "$got" -ne 0 ] && got=1
  # A probe that got through leaves its ref on the remote; drop it so later probes are not
  # rejected as non-fast-forward (which would read as "blocked").
  case "$3" in *:refs/*) git push -q --no-verify origin ":${3#*:}" 2>/dev/null || true ;; esac
  if [ "$got" = "$2" ] && { [ -z "${4:-}" ] || grep -q -- "$4" "$T/err"; }; then
    echo "PASS $1 (exit $got)"
  else
    echo "FAIL $1 (exit $got, wanted $2${4:+, message: $4})"; cat "$T/err"; rc=1
  fi
}
cleanup_remote() { git push -q --no-verify origin "$@" 2>/dev/null; true; }
reset_main() { git checkout -q main; git reset -q --hard origin/main; }

# 1. A clean commit passes.
printf 'a clean change\n' > b.txt; git add b.txt; git commit -qm clean
expect "clean commit passes" 0 HEAD:refs/heads/t
cleanup_remote :refs/heads/t; reset_main

# 2. A deny-listed term in an added line is blocked.
printf 'x forbidden-example-term x\n' > c.txt; git add c.txt; git commit -qm term
expect "deny-listed term in content blocked" 1 HEAD:refs/heads/t "deny-list match"
reset_main

# 3. A deny-listed term in the commit message only is blocked.
printf 'neutral\n' > m.txt; git add m.txt; git commit -qm "fix: see forbidden-example-term"
expect "commit-message hit blocked" 1 HEAD:refs/heads/t "deny-list match"
reset_main

# 4. A deny-listed term in the ref name is blocked (clean content).
printf 'neutral ref\n' > r.txt; git add r.txt; git commit -qm neutral
expect "ref-name hit blocked" 1 HEAD:refs/heads/forbidden-example-term-fix "deny-list match"
reset_main

# 5. Content introduced only by a merge commit is blocked.
git checkout -q -b side; printf 'side\n' > s.txt; git add s.txt; git commit -qm side
git checkout -q main; printf 'main side\n' > ms.txt; git add ms.txt; git commit -qm main-side
git merge -q --no-ff --no-commit side >/dev/null 2>&1
printf 'only in the merge: forbidden-example-term\n' > evil.txt; git add evil.txt
git commit -qm "merge side"
expect "merge-commit-only content blocked" 1 HEAD:refs/heads/t "deny-list match"
git branch -q -D side; reset_main

# 6. An annotated tag message is blocked (tag name and target commit clean).
git tag -a v0.0.1-selftest -m "release note: forbidden-example-term"
expect "annotated tag message blocked" 1 refs/tags/v0.0.1-selftest "deny-list match"
git tag -d v0.0.1-selftest >/dev/null

# 7. A secret-shaped string is blocked.
printf 'aws = "%s%s"\n' "AKIA" "QYLPMN5HHHFPZAM2" > d.txt; git add d.txt; git commit -qm key
expect "fake key blocked" 1 HEAD:refs/heads/t "secret-shaped"
reset_main

# 8. A missing deny-list blocks (fail closed).
printf 'clean again\n' > e.txt; git add e.txt; git commit -qm clean2
FORK_DENY_FILE="$T/missing.txt" expect "missing deny-list blocked (fail closed)" 1 HEAD:refs/heads/t "not readable"

# 9. One invalid regex line blocks every push, even a push carrying a listed term
#    that the valid lines would otherwise miss (grep exit 2 is never "no hits").
printf 'forbidden-example-term\nacme(\n' > "$T/bad.txt"
FORK_DENY_FILE="$T/bad.txt" expect "invalid regex line blocks (clean push)" 1 HEAD:refs/heads/t "invalid regex"
printf '[z-a\n' > "$T/bad2.txt"
FORK_DENY_FILE="$T/bad2.txt" expect "invalid range regex blocks" 1 HEAD:refs/heads/t "invalid regex"
reset_main

# 9b. A deny-list saved with CRLF line endings matches nothing; it must block.
printf 'forbidden-example-term\r\n' > "$T/crlf.txt"
printf 'x forbidden-example-term x\n' > f.txt; git add f.txt; git commit -qm crlf
FORK_DENY_FILE="$T/crlf.txt" expect "CRLF deny-list blocks" 1 HEAD:refs/heads/t "carriage return"
reset_main

# 9c. A commit already present on ANOTHER remote is still scanned when pushed here.
git checkout -q -b fromprivate; printf 'x forbidden-example-term x\n' > h.txt; git add h.txt
git commit -qm "from the private remote"
git push -q --no-verify private HEAD:refs/heads/fromprivate 2>/dev/null
git fetch -q private
expect "commit fetched from another remote still scanned" 1 HEAD:refs/heads/t "deny-list match"
git checkout -q main; git branch -q -D fromprivate; reset_main

# 9d. A commit the destination already has is not rescanned (incremental pushes stay cheap).
printf 'neutral again\n' > i.txt; git add i.txt; git commit -qm neutral2
git push -q --no-verify origin HEAD:refs/heads/seen 2>/dev/null
expect "commit the destination already has is skipped" 0 HEAD:refs/heads/seen2
cleanup_remote :refs/heads/seen :refs/heads/seen2; reset_main

# 10. Optional: the real deny-list.
if [ -n "$REAL" ]; then
  [ -r "$REAL" ] || { echo "FAIL real deny-list not readable: $REAL"; exit 1; }
  printf 'a generic, clean change for the real list; owner OpsAgentsAI\n' > g.txt; git add g.txt; git commit -qm "Fix a typo in the docs"
  FORK_DENY_FILE="$REAL" expect "real list: clean push passes" 0 HEAD:refs/heads/fix-docs-typo
  cleanup_remote :refs/heads/fix-docs-typo; reset_main
  if [ -n "$PROBES" ]; then
    [ -r "$PROBES" ] || { echo "FAIL probe file not readable: $PROBES"; exit 1; }
    i=0
    while IFS= read -r probe || [ -n "$probe" ]; do
      case "$probe" in ''|'#'*) continue ;; esac
      i=$((i + 1))
      printf 'value: %s\n' "$probe" > p.txt; git add p.txt; git commit -qm probe
      FORK_DENY_FILE="$REAL" expect "real list: probe #$i blocked" 1 HEAD:refs/heads/t "deny-list match"
      reset_main
    done < "$PROBES"
    [ "$i" -gt 0 ] || { echo "FAIL probe file has no probes"; rc=1; }
  fi
fi

[ "$rc" -eq 0 ] && echo "selftest: ALL $total PASS" || echo "selftest: FAILURES (see FAIL lines above)"
exit $rc
