#!/usr/bin/env bash
# Self-test for the content firewall, with a synthetic deny-list in a throwaway
# repository. Prints one line per case and "selftest: ALL <n> PASS" on success.
#
# Optional, against a real list (nothing from it is printed; probes are
# reported by number only):
#   selftest.sh --real DENY_FILE --probes PROBE_FILE
# Each probe line must be blocked when it appears in a pull request body, and a
# clean commit must pass with the real list.
set -u

here="$(cd "$(dirname "$0")" && pwd)" || exit 1
SCAN="$here/scan.sh"
CIRUN="$here/ci-run.sh"
FETCH="$here/fetch-deny-list.sh"
REAL="" PROBES="" WORKFLOW=""
while [ $# -gt 0 ]; do
  case "$1" in
    --real) REAL="$2"; shift 2 ;;
    --probes) PROBES="$2"; shift 2 ;;
    --workflow) WORKFLOW="$2"; shift 2 ;;
    *) echo "usage: selftest.sh [--workflow FILE] [--real DENY_FILE --probes PROBE_FILE]" >&2; exit 2 ;;
  esac
done
# The workflow whose scanner-selection block is tested (default: the one in the
# repository the self-test runs from).
if [ -z "$WORKFLOW" ]; then
  top="$(git rev-parse --show-toplevel 2> /dev/null)" && WORKFLOW="$top/.github/workflows/content-firewall.yml"
fi

T="$(mktemp -d)" || exit 1
trap 'rm -rf "$T"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); printf 'PASS %s\n' "$1"; }
bad() { failn=$((failn + 1)); printf 'FAIL %s\n' "$1"; }

# Synthetic terms. They are written at run time so this file never carries a
# whole term on one line (the firewall scans this repository too).
TERM_A="zeb""raquill"
TERM_B="plover""nest"
printf '# synthetic list\n\n%s\n%s[-_ ]?%s\n' "$TERM_A" "$TERM_B" "x9" > "$T/deny"
ALL_TERMS=("$TERM_A" "$TERM_B" "${TERM_B}x9" "${TERM_B}-x9")

R="$T/repo"
git init -q -b main "$R"
gitc() { git -C "$R" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
echo base > "$R/README"
gitc add README && gitc commit -q -m "base"
BASE="$(git -C "$R" rev-parse HEAD)"

GL=""
command -v gitleaks > /dev/null 2>&1 && GL="$(command -v gitleaks)"

# run_scan <expect-rc> <name> <scan args...>: the output must never carry a term.
run_scan() {
  local want="$1" name="$2" out rc t leaked=""
  shift 2
  out="$(cd "$R" && bash "$SCAN" "$@" 2>&1)"
  rc=$?
  for t in "${ALL_TERMS[@]}"; do
    printf '%s' "$out" | grep -qiF -- "$t" && leaked=1
  done
  LAST_OUT="$out"
  if [ -n "$leaked" ]; then bad "$name (output echoed a term)"; return; fi
  if [ "$rc" -eq "$want" ]; then ok "$name (rc=$rc)"; else bad "$name (rc=$rc, want $want)"; fi
}
expect_out() { # <name> <fixed string the output must contain>
  if printf '%s' "$LAST_OUT" | grep -qF -- "$2"; then ok "$1"; else bad "$1 (missing: $2)"; fi
}
expect_no() { # <name> <extended regex the output must NOT match>
  if printf '%s' "$LAST_OUT" | grep -qE -- "$2"; then bad "$1 (output matched: $2)"; else ok "$1"; fi
}
branch_from_base() { git -C "$R" checkout -q -B "$1" "$BASE"; }

# 1 clean commit passes
branch_from_base clean
echo "generic change" > "$R/a.txt"; gitc add a.txt; gitc commit -q -m "generic"
run_scan 0 "clean commit passes" --deny "$T/deny" --range "$BASE..HEAD" --ref clean

# 2 term in an added line, reported by commit:file:line
branch_from_base added
printf 'one\ntwo\nsee %s here\n' "$TERM_A" > "$R/src.rb"; gitc add src.rb; gitc commit -q -m "add src"
run_scan 1 "term in an added line blocks" --deny "$T/deny" --range "$BASE..HEAD"
expect_out "added-line hit names file:line" "src.rb:3"

# 3 term added then removed in a later commit is still published in history
gitc rm -q src.rb; gitc commit -q -m "remove src"
run_scan 1 "term added then removed still blocks" --deny "$T/deny" --range "$BASE..HEAD"

# 4 term in a commit message
branch_from_base msg
echo m > "$R/m.txt"; gitc add m.txt; gitc commit -q -m "fix" -m "context: $TERM_B x9"
run_scan 1 "term in a commit message blocks" --deny "$T/deny" --range "$BASE..HEAD"
expect_out "message hit is labelled" "commit author, committer or message:5"

# 5 term in a file name: blocked and the name is withheld
branch_from_base fname
echo "$TERM_A" > "$R/${TERM_A}.md"; gitc add "${TERM_A}.md"; gitc commit -q -m "add doc"
run_scan 1 "term in a file name blocks" --deny "$T/deny" --range "$BASE..HEAD"
expect_out "file-name hit is labelled without the name" "file name:1"
expect_out "content hit in that file withholds the path" "(name withheld):1"

# 6 term in the branch name
run_scan 1 "term in a branch name blocks" --deny "$T/deny" --ref "feature/${TERM_B}_x9"
expect_out "branch-name hit says only that the branch name matched" "match in branch name"
expect_no "branch-name hit carries no number" 'branch name[^A-Za-z]*[0-9]'

# 7 term in pull request text, case-insensitive, with the line number
printf 'Title ok\n' > "$T/title"
printf 'Summary\n\nMentions %s.\n' "$(printf '%s' "$TERM_A" | tr '[:lower:]' '[:upper:]')" > "$T/body"
run_scan 1 "term in a PR body blocks (case-insensitive)" --deny "$T/deny" \
  --text "pull request title" "$T/title" --text "pull request body" "$T/body"
expect_out "PR-body hit says only that the body matched" "match in pull request body"
expect_no "PR-body hit carries no line number" 'pull request body[^A-Za-z]*[0-9]'
expect_no "PR-body hit does not say which scanner matched" '(deny-list|secret-shaped string|gitleaks).*pull request body'
# two hits on different lines give the same output as one hit (no count, no line)
printf 'Summary\n%s\n\n%s again\n' "$TERM_A" "$TERM_A" > "$T/body2"
run_scan 1 "PR body with two hits blocks" --deny "$T/deny" --text "pull request body" "$T/body2"
two="$LAST_OUT"
run_scan 1 "PR body with one hit blocks" --deny "$T/deny" --text "pull request body" "$T/body"
if [ "$two" = "$LAST_OUT" ]; then ok "PR-body output does not depend on the number or place of hits"
else bad "PR-body output depends on the number or place of hits"; fi
run_scan 0 "clean PR text passes" --deny "$T/deny" --text "pull request title" "$T/title"

# 8 content that only a merge commit introduces
branch_from_base side
echo s > "$R/s.txt"; gitc add s.txt; gitc commit -q -m "side"
branch_from_base mergetest
echo t > "$R/t.txt"; gitc add t.txt; gitc commit -q -m "main side"
gitc merge -q --no-commit side > /dev/null 2>&1
echo "$TERM_A" > "$R/evil.txt"; gitc add evil.txt; gitc commit -q -m "merge side"
run_scan 1 "merge-commit-only content blocks" --deny "$T/deny" --range "$BASE..HEAD"

# 9 an added line that looks like a diff header is still content
branch_from_base hdr
printf '++ b/%s\n' "$TERM_A" > "$R/h.txt"; gitc add h.txt; gitc commit -q -m "hdr"
run_scan 1 "added line shaped like a '+++' header blocks" --deny "$T/deny" --range "$BASE..HEAD"

# 9b content git treats as binary is still scanned: a NUL byte, or a '-diff'
# attribute set by the pushed commit itself
branch_from_base binary
printf 'head\000 %s tail\n' "$TERM_A" > "$R/blob.dat"; gitc add blob.dat; gitc commit -q -m "blob"
run_scan 1 "term in a file with a NUL byte blocks" --deny "$T/deny" --range "$BASE..HEAD"
branch_from_base attr
printf '* -diff\n' > "$R/.gitattributes"; printf 'see %s\n' "$TERM_A" > "$R/plain.txt"
gitc add .gitattributes plain.txt; gitc commit -q -m "attrs"
run_scan 1 "term in a file marked '-diff' blocks" --deny "$T/deny" --range "$BASE..HEAD"
expect_out "'-diff' file hit names file:line" "plain.txt:1"

# 9c bytes that are not valid UTF-8 do not stop the scan
branch_from_base badutf8
printf 'x \377\376 y\n%s\n' "$TERM_A" > "$R/latin.txt"; gitc add latin.txt; gitc commit -q -m "latin"
run_scan 1 "term after invalid UTF-8 bytes blocks" --deny "$T/deny" --range "$BASE..HEAD"
expect_out "invalid-UTF-8 file hit names file:line" "latin.txt:2"

# 10 secret-shaped string (built at run time)
branch_from_base secret
key="AKIA""QWERTYUIOPASDFGH"
printf 'aws = %s\n' "$key" > "$R/conf.txt"; gitc add conf.txt; gitc commit -q -m "conf"
run_scan 1 "secret-shaped string blocks" --deny "$T/deny" --range "$BASE..HEAD"
if printf '%s' "$LAST_OUT" | grep -qF -- "$key"; then bad "secret is not echoed"; else ok "secret is not echoed"; fi

# 11-18 the deny-list fails closed
run_scan 1 "missing deny-list blocks" --deny "$T/nope" --text t "$T/title"
run_scan 1 "no deny-list argument blocks" --text t "$T/title"
printf '# only comments\n\n' > "$T/empty"
run_scan 1 "comments-only deny-list blocks" --deny "$T/empty" --text t "$T/title"
printf 'acme(\n' > "$T/inv1"
run_scan 1 "invalid regex 'acme(' blocks" --deny "$T/inv1" --text t "$T/title"
printf 'ok\n[z-a]\n' > "$T/inv2"
run_scan 1 "invalid range '[z-a]' blocks" --deny "$T/inv2" --text t "$T/title"
expect_no "invalid-regex report does not number the entry" '#[0-9]'
printf '%s\r\n' "$TERM_A" > "$T/crlf"
run_scan 1 "CRLF deny-list blocks" --deny "$T/crlf" --text t "$T/title"
printf '%s\n\000x\n' "$TERM_A" > "$T/nul"
run_scan 1 "NUL in deny-list blocks" --deny "$T/nul" --text t "$T/title"
printf '\357\273\277%s\n' "$TERM_A" > "$T/bom"
run_scan 1 "BOM in deny-list blocks" --deny "$T/bom" --text t "$T/title"
ln -s "$T/deny" "$T/link"
run_scan 1 "symlinked deny-list blocks" --deny "$T/link" --text t "$T/title"

# 19 an unreadable range fails closed
run_scan 1 "unknown commit range blocks" --deny "$T/deny" --range "deadbeef..HEAD"

# 20-21 gitleaks required but absent; gitleaks finds the secret when present
CONTENT_FIREWALL_REQUIRE_GITLEAKS=1 run_scan 1 "gitleaks required but not given blocks" --deny "$T/deny" --text t "$T/title"
if [ -n "$GL" ]; then
  git -C "$R" checkout -q secret
  run_scan 1 "gitleaks path reports the secret" --deny "$T/deny" --range "$BASE..HEAD" --gitleaks "$GL"
  git -C "$R" checkout -q clean
  run_scan 0 "gitleaks path passes a clean range" --deny "$T/deny" --range "$BASE..HEAD" --gitleaks "$GL"
else
  printf 'SKIP gitleaks cases (gitleaks not installed)\n'
fi

# 22-23 the fetch step fails closed without its secrets
out="$(env -u DENY_LIST_REPO -u DENY_LIST_DEPLOY_KEY bash "$FETCH" "$T/fetched" 2>&1)"; rc=$?
if [ "$rc" -eq 1 ] && [ ! -s "$T/fetched" ]; then ok "fetch without secrets blocks (rc=$rc)"; else bad "fetch without secrets (rc=$rc)"; fi
out="$(DENY_LIST_REPO='bad name' DENY_LIST_DEPLOY_KEY=x bash "$FETCH" "$T/fetched" 2>&1)"; rc=$?
if [ "$rc" -eq 1 ]; then ok "fetch with a malformed repo blocks (rc=$rc)"; else bad "fetch with a malformed repo (rc=$rc)"; fi
# the fetch logs nothing derived from the list: no entry count
if grep -nE 'grep -c|wc -l|entries' "$FETCH" > /dev/null; then bad "fetch prints no count of list entries"
else ok "fetch prints no count of list entries"; fi

# 24-28 the event wrapper
git -C "$R" update-ref refs/remotes/origin/main "$BASE"
ci() { # <expect-rc> <name> <event-name> <payload>
  local want="$1" name="$2" rc
  printf '%s' "$4" > "$T/event.json"
  LAST_OUT="$(cd "$R" && GITHUB_EVENT_NAME="$3" GITHUB_EVENT_PATH="$T/event.json" CF_DENY_FILE="$T/deny" \
    bash "$CIRUN" 2>&1)"
  rc=$?
  if [ "$rc" -eq "$want" ]; then ok "$name (rc=$rc)"; else bad "$name (rc=$rc, want $want)"; fi
}
CLEAN="$(git -C "$R" rev-parse clean)"
ADDED="$(git -C "$R" rev-parse added)"
ci 0 "push of a clean branch passes" push \
  "{\"ref\":\"refs/heads/clean\",\"before\":\"0000000000000000000000000000000000000000\",\"after\":\"$CLEAN\",\"deleted\":false,\"repository\":{\"default_branch\":\"main\"}}"
ci 1 "push of a branch carrying a term blocks" push \
  "{\"ref\":\"refs/heads/added\",\"before\":\"0000000000000000000000000000000000000000\",\"after\":\"$ADDED\",\"deleted\":false,\"repository\":{\"default_branch\":\"main\"}}"
ci 0 "pull request with clean commits and text passes" pull_request_target \
  "{\"pull_request\":{\"number\":1,\"author_association\":\"COLLABORATOR\",\"title\":\"Fix\",\"body\":\"Generic fix.\",\"head\":{\"sha\":\"$CLEAN\",\"ref\":\"clean\"},\"base\":{\"sha\":\"$BASE\"}}}"
ci 1 "pull request with a term in its body blocks" pull_request_target \
  "{\"pull_request\":{\"number\":1,\"author_association\":\"COLLABORATOR\",\"title\":\"Fix\",\"body\":\"line one\\nsee $TERM_A\",\"head\":{\"sha\":\"$CLEAN\",\"ref\":\"clean\"},\"base\":{\"sha\":\"$BASE\"}}}"
expect_out "pull request body hit names only the body" "match in pull request body"
expect_no "pull request body hit carries no line number" 'pull request body[^A-Za-z]*[0-9]'
# outside authors: no content-dependent deny result at all (no probing the list)
PR_OUT() { # <association> <body>
  printf '{"pull_request":{"number":1,%s"title":"Fix","body":"%s","head":{"sha":"%s","ref":"clean"},"base":{"sha":"%s"}}}' \
    "$1" "$2" "$CLEAN" "$BASE"
}
ci 1 "outside author, body carries a term: blocked" pull_request_target "$(PR_OUT '"author_association":"NONE",' "see $TERM_A")"
o1="$LAST_OUT"
expect_no "outside author: no location in the output" 'pull request body|branch name|match in'
ci 1 "outside author, clean body: blocked the same way" pull_request_target "$(PR_OUT '"author_association":"NONE",' "Generic fix.")"
if [ "$o1" = "$LAST_OUT" ]; then ok "outside author: output does not depend on the content"
else bad "outside author: output depends on the content"; fi
ci 1 "first-time contributor: blocked" pull_request_target "$(PR_OUT '"author_association":"FIRST_TIME_CONTRIBUTOR",' "Generic fix.")"
ci 1 "no author association: blocked (fail closed)" pull_request_target "$(PR_OUT '' "Generic fix.")"
LAST_OUT="$(cd "$R" && GITHUB_EVENT_NAME=pull_request_target GITHUB_EVENT_PATH="$T/event.json" CF_DENY_FILE="" bash "$CIRUN" 2>&1)"
if [ "$LAST_OUT" = "$o1" ]; then ok "outside author: blocked before the deny-list is read"
else bad "outside author: the result needed the deny-list"; fi
ci 0 "member author with clean text passes" pull_request_target "$(PR_OUT '"author_association":"MEMBER",' "Generic fix.")"
ci 0 "owner author with clean text passes" pull_request_target "$(PR_OUT '"author_association":"OWNER",' "Generic fix.")"
ci 1 "unsupported event blocks" workflow_dispatch "{}"
# commits already public upstream are skipped; without the upstream they block
U="$T/upstream.git"
git init -q --bare "$U"
git -C "$R" push -q "$U" "added:refs/heads/main" > /dev/null 2>&1
SYNC="{\"ref\":\"refs/heads/sync\",\"before\":\"0000000000000000000000000000000000000000\",\"after\":\"$ADDED\",\"deleted\":false,\"repository\":{\"default_branch\":\"main\"}}"
CF_UPSTREAM_URL="$U" ci 0 "push of commits already on upstream main passes" push "$SYNC"
CF_UPSTREAM_URL="$T/missing.git" ci 1 "unreachable upstream: every commit is scanned" push "$SYNC"

# On push the scanner comes from the default branch, not from the pushed
# commit: a branch that edits scan.sh to exit 0 is scanned by main's copy.
# Runs the workflow's own select-scanner block (between its markers).
sel_block=""
if [ -n "$WORKFLOW" ] && [ -r "$WORKFLOW" ]; then
  sel_block="$(sed -n '/# >>> select-scanner/,/# <<< select-scanner/p' "$WORKFLOW" | sed 's/^ *//')"
fi
if [ -z "$sel_block" ]; then
  bad "workflow select-scanner block found (workflow: ${WORKFLOW:-none})"
else
  ok "workflow select-scanner block found"
  R2="$T/r2"
  git init -q -b main "$R2"
  g2() { git -C "$R2" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
  mkdir -p "$R2/.github/content-firewall"
  echo 'echo TRUSTED-COPY' > "$R2/.github/content-firewall/ci-run.sh"
  g2 add .github && g2 commit -q -m trusted
  git -C "$R2" update-ref refs/remotes/origin/main HEAD
  g2 checkout -q -b tampered
  echo 'echo PUSHED-COPY; exit 0' > "$R2/.github/content-firewall/ci-run.sh"
  g2 commit -q -am tampered
  select_run() { # <event> <origin/main has the scanner: yes|no>
    rm -rf "$T/rt" && mkdir -p "$T/rt" && : > "$T/genv"
    printf '{"repository":{"default_branch":"main"}}' > "$T/ev2.json"
    if [ "$2" = no ]; then git -C "$R2" update-ref refs/remotes/origin/main "$(git -C "$R2" rev-list --max-parents=0 HEAD)"
      git -C "$R2" update-ref -d refs/remotes/origin/main; fi
    (cd "$R2" && GITHUB_EVENT_NAME="$1" GITHUB_EVENT_PATH="$T/ev2.json" RUNNER_TEMP="$T/rt" GITHUB_ENV="$T/genv" \
      bash -euo pipefail -c "$sel_block") > "$T/sel.out" 2>&1 || return 1
    d="$(sed -n 's/^CF_DIR=//p' "$T/genv")"
    [ -n "$d" ] && cat "$d/ci-run.sh"
  }
  got="$(select_run push yes)"
  if [ "$got" = "echo TRUSTED-COPY" ]; then ok "push: the scanner comes from the default branch, not the pushed commit"
  else bad "push: the pushed (tampered) scanner was selected"; fi
  got="$(select_run pull_request_target yes)"
  if [ "$got" = "echo PUSHED-COPY; exit 0" ]; then ok "pull_request_target: the scanner is the checked-out base"
  else bad "pull_request_target: unexpected scanner"; fi
  got="$(select_run push no)"
  if [ "$got" = "echo PUSHED-COPY; exit 0" ] && grep -q 'bootstrap' "$T/sel.out"; then
    ok "push before the scanner is on the default branch: pushed copy, with a bootstrap warning"
  else bad "push before the scanner is on the default branch"; fi

  # Workflow hardening invariants:
  # - required `content-firewall` job runs ONLY on pull_request_target in environment `content-firewall`
  # - `push` job is renamed (`content-firewall-push`) and restricted to the default branch in environment `content-firewall`
  if grep -qE '^  content-firewall:$' "$WORKFLOW" \
     && grep -qE "^    if: github\.event_name == 'pull_request_target'" "$WORKFLOW" \
     && [ "$(grep -cE '^    environment: content-firewall$' "$WORKFLOW")" -eq 2 ] \
     && grep -qE '^  content-firewall-push:$' "$WORKFLOW" \
     && grep -qE '^    name: content-firewall-push$' "$WORKFLOW" \
     && grep -qE "^    if: github\.event_name == 'push' && github\.ref == format\('refs/heads/\{0\}', github\.event\.repository\.default_branch\)$" "$WORKFLOW"; then
    ok "workflow isolates required check to pull_request_target and scopes secrets to content-firewall env on main"
  else
    bad "workflow missing pull_request_target / environment / renamed push job isolation"
  fi
fi

# Optional: the real list and its probes (printed by number only)
if [ -n "$REAL" ]; then
  [ -n "$PROBES" ] && [ -r "$PROBES" ] || { bad "--real needs --probes"; REAL=""; }
fi
if [ -n "$REAL" ]; then
  git -C "$R" checkout -q clean
  out="$(cd "$R" && bash "$SCAN" --deny "$REAL" --range "$BASE..HEAD" --ref clean 2>&1)"; rc=$?
  if [ "$rc" -eq 0 ]; then ok "real list: clean commit passes"; else bad "real list: clean commit (rc=$rc)"; fi
  n=0
  while IFS= read -r probe || [ -n "$probe" ]; do
    case "$probe" in '' | '#'*) continue ;; esac
    n=$((n + 1))
    printf 'Summary\n%s\n' "$probe" > "$T/pbody"
    out="$(cd "$R" && bash "$SCAN" --deny "$REAL" --text "pull request body" "$T/pbody" 2>&1)"; rc=$?
    if [ "$rc" -eq 1 ] && ! printf '%s' "$out" | grep -qiF -- "$probe"; then ok "real list: probe #$n blocked, not echoed"
    else bad "real list: probe #$n (rc=$rc)"; fi
  done < "$PROBES"
fi

if [ "$failn" -eq 0 ]; then
  printf 'selftest: ALL %s PASS\n' "$pass"
  exit 0
fi
printf 'selftest: %s FAIL, %s pass\n' "$failn" "$pass"
exit 1
