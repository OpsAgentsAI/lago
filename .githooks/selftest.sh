#!/usr/bin/env bash
# Self-test for .githooks/pre-push using a throwaway repo and a throwaway deny-list.
set -u
HOOK="$(cd "$(dirname "$0")" && pwd -P)/pre-push"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
git init -q --bare "$T/remote.git"
git init -q "$T/work" && cd "$T/work" || exit 2
git config user.email t@example.invalid; git config user.name tester
git config core.hooksPath "$T/work/.git/hooks"
git remote add origin "$T/remote.git"
mkdir -p .git/hooks && cp "$HOOK" .git/hooks/pre-push
printf 'base\n' > a.txt; git add a.txt; git commit -qm base; git push -q origin HEAD:refs/heads/main 2>/dev/null
printf 'forbidden-example-term\n' > "$T/deny.txt"
export OPSAGENTS_DENY_FILE="$T/deny.txt"
rc=0
check() { # name, expected exit (0 pass, 1 block)
  git push origin HEAD:refs/heads/t >/dev/null 2>"$T/err"; got=$?; [ "$got" -ne 0 ] && got=1
  if [ "$got" = "$2" ]; then echo "PASS $1 (exit $got)"; else echo "FAIL $1 (exit $got, wanted $2)"; cat "$T/err"; rc=1; fi
  git push -q origin ":refs/heads/t" 2>/dev/null; true
}
printf 'a clean change\n' > b.txt; git add b.txt; git commit -qm clean;                   check "clean commit passes" 0
printf 'x forbidden-example-term x\n' > c.txt; git add c.txt; git commit -qm term;       check "deny-listed term blocked" 1
git reset -q --hard HEAD~1
printf 'aws = "%s%s"\n' "AKIA" "QYLPMN5HHHFPZAM2" > d.txt; git add d.txt; git commit -qm key; check "fake key blocked" 1
git reset -q --hard HEAD~1
OPSAGENTS_DENY_FILE="$T/missing.txt" check "missing deny-list blocked (fail closed)" 1
exit $rc
