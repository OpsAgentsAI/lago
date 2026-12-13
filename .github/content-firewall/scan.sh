#!/usr/bin/env bash
# Content firewall for this public fork.
#
# Blocks content that would become public while carrying a secret or a term
# from a private deny-list: the added lines, file names, commit messages and
# author fields of a commit range, a branch name, and free text such as a pull
# request title and body.
#
# Usage:
#   scan.sh --deny FILE [--range "REV-LIST ARGS"] [--ref NAME]...
#           [--text LABEL FILE]... [--gitleaks PATH]
#
#   --deny      deny-list: one extended regex per line, matched
#               case-insensitively; blank lines and '#' comments are ignored.
#   --range     rev-list arguments selecting the commits to scan, split on
#               spaces, e.g. "BASE..HEAD" or "HEAD ^origin/main".
#   --ref       a branch name that becomes public.
#   --text      extra public text; LABEL names it in the report.
#   --gitleaks  path to a gitleaks binary; also runs gitleaks over the range
#               and the texts. Required when CONTENT_FIREWALL_REQUIRE_GITLEAKS=1.
#
# Exit 0: clean. Exit 1: a match, or any error at all (fails closed).
# The report says WHERE a match is in a commit (commit, file, line). For a
# branch name or a --text (pull request title, body) it says only which one
# matched: no line, no count, no scanner name, so repeated edits of a pull
# request cannot probe the list line by line. It never prints the matched
# text, a deny-list term, a count of terms, or a file name that matches.
set -u
umask 077

die() { printf 'content-firewall: %s Blocked (fail closed).\n' "$*" >&2; exit 1; }

DENY="" RANGE="" GITLEAKS=""
REFS=() TEXT_LABELS=() TEXT_FILES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --deny) [ $# -ge 2 ] || die "--deny needs a value."; DENY="$2"; shift 2 ;;
    --range) [ $# -ge 2 ] || die "--range needs a value."; RANGE="$2"; shift 2 ;;
    --ref) [ $# -ge 2 ] || die "--ref needs a value."; REFS+=("$2"); shift 2 ;;
    --text) [ $# -ge 3 ] || die "--text needs a label and a file."
            TEXT_LABELS+=("$2"); TEXT_FILES+=("$3"); shift 3 ;;
    --gitleaks) [ $# -ge 2 ] || die "--gitleaks needs a value."; GITLEAKS="$2"; shift 2 ;;
    *) die "unknown argument #$# (see the usage at the top of this script)." ;;
  esac
done

# ---- deny-list: present, regular, clean bytes, non-empty, every term valid ----
[ -n "$DENY" ] || die "no deny-list given."
[ ! -L "$DENY" ] || die "deny-list is a symlink."
[ -f "$DENY" ] && [ -r "$DENY" ] || die "deny-list missing or unreadable."
# A CRLF list matches nothing ("term\r"); NUL and a BOM corrupt the first or
# any term. Reject these bytes instead of normalising them.
if LC_ALL=C grep -q "$(printf '\r')" "$DENY"; then die "deny-list contains a carriage return."; fi
[ "$(head -c 3 "$DENY" | od -An -tx1 | tr -d ' \n')" != "efbbbf" ] || die "deny-list starts with a byte-order mark."

TMP="$(mktemp -d)" || die "cannot create a temp dir."
trap 'rm -rf "$TMP"' EXIT

LC_ALL=C tr -d '\000' < "$DENY" > "$TMP/nonul" || die "cannot read the deny-list."
cmp -s "$TMP/nonul" "$DENY" || die "deny-list contains a NUL byte."

LC_ALL=C grep -vE '^[[:space:]]*(#|$)' "$DENY" > "$TMP/terms"
rc=$?
[ "$rc" -le 1 ] || die "cannot read the deny-list."
[ -s "$TMP/terms" ] || die "deny-list has no active term."

# grep exits 2 on an invalid regex and then reports no match, which would turn
# the whole check off. Validate each term on its own.
while IFS= read -r term || [ -n "$term" ]; do
  printf 'x\n' | grep -iE -e "$term" >/dev/null 2>&1
  [ $? -le 1 ] || die "the deny-list holds an invalid regex."
done < "$TMP/terms"

# ---- build the corpus: one public line per row, with its location alongside ----
# corpus row i is the text; loc row i is "<commit>\t<path or kind>\t<line>".
: > "$TMP/corpus"
: > "$TMP/loc"
add_row() { # $1 text  $2 commit  $3 path/kind  $4 line
  printf '%s\n' "$1" >> "$TMP/corpus"
  printf '%s\t%s\t%s\n' "$2" "$3" "$4" >> "$TMP/loc"
}

i=0
for r in "${REFS[@]+"${REFS[@]}"}"; do
  i=$((i + 1))
  add_row "$r" "-" "branch name" "$i"
done

i=0
for f in "${TEXT_FILES[@]+"${TEXT_FILES[@]}"}"; do
  label="${TEXT_LABELS[$i]}"
  i=$((i + 1))
  [ -f "$f" ] && [ -r "$f" ] || die "text '$label' is unreadable."
  LC_ALL=C awk -v lab="$label" -v corpus="$TMP/corpus" -v loc="$TMP/loc" \
    '{ print >> corpus; printf "-\t%s\t%d\n", lab, NR >> loc }' "$f" || die "cannot read text '$label'."
done

# Diff parser: in a hunk every '+' row is added content, even one that looks
# like a '+++' header; a header row only counts after 'diff --git'.
# shellcheck disable=SC2016 # awk program, not shell
PATCH_AWK='
  /^diff --git / { hunk = 0; path = "?"; next }
  !hunk && /^\+\+\+ / { p = substr($0, 5); if (p == "/dev/null") p = "?"; else sub(/^b\//, "", p); path = p; next }
  /^@@/ { hunk = 1; s = $0; sub(/^@@+ [^+]*\+/, "", s); sub(/[ ,].*/, "", s); ln = s + 0; next }
  hunk && /^\+/ { print substr($0, 2) >> corpus; printf "%s\t%s\t%d\n", c, path, ln >> loc; ln++; next }
  hunk && /^ / { ln++; next }
'

if [ -n "$RANGE" ]; then
  # shellcheck disable=SC2086 # RANGE is deliberately split into rev-list args
  git rev-list --reverse $RANGE > "$TMP/commits" 2> /dev/null || die "cannot list the commits of the range."
  while IFS= read -r c; do
    short="$(git rev-parse --short=9 "$c")" || die "cannot read commit."
    git log -1 --no-color --format='%an <%ae>%n%cn <%ce>%n%B' "$c" > "$TMP/msg" 2> /dev/null \
      || die "cannot read the message of commit $short."
    LC_ALL=C awk -v c="$short" -v corpus="$TMP/corpus" -v loc="$TMP/loc" \
      '{ print >> corpus; printf "%s\tcommit author, committer or message\t%d\n", c, NR >> loc }' "$TMP/msg" \
      || die "cannot record the message of commit $short."
    git -c core.quotePath=false show --no-color --no-ext-diff --no-textconv --diff-merges=first-parent \
        --format= --name-only -z "$c" > "$TMP/names" 2> /dev/null || die "cannot read the file names of commit $short."
    tr '\000' '\n' < "$TMP/names" | LC_ALL=C awk -v c="$short" -v corpus="$TMP/corpus" -v loc="$TMP/loc" \
      'NF { print >> corpus; printf "%s\tfile name\t%d\n", c, NR >> loc }' || die "cannot record file names."
    # --text: a file git would call binary (a NUL byte, or a '-diff' attribute
    # that the pushed commit itself can set) is still published, so scan it.
    git -c core.quotePath=false show --text --no-color --no-ext-diff --no-textconv --diff-merges=first-parent \
        -U0 --format= "$c" > "$TMP/patch.raw" 2> /dev/null || die "cannot read the patch of commit $short."
    LC_ALL=C tr '\000' ' ' < "$TMP/patch.raw" > "$TMP/patch" || die "cannot read the patch of commit $short."
    LC_ALL=C awk -v c="$short" -v corpus="$TMP/corpus" -v loc="$TMP/loc" "$PATCH_AWK" "$TMP/patch" \
      || die "cannot parse the patch of commit $short."
  done < "$TMP/commits"
fi

[ "$(wc -l < "$TMP/corpus")" -eq "$(wc -l < "$TMP/loc")" ] || die "corpus and locations are out of step."

# ---- report helpers ----
fail=0
: > "$TMP/report"
# emit <commit> <path/kind> <line> <scanner>: one report line into $TMP/report.
# A commit hit is located as commit:file:line (a file name that itself carries
# a term is withheld). A branch name or text hit (commit "-") names only the
# field: same line for one hit or many, on any line, from any scanner.
emit() {
  local where="$2"
  if [ "$1" = "-" ]; then
    printf 'content-firewall: match in %s\n' "$2" >> "$TMP/report"
    return
  fi
  if printf '%s\n' "$2" | grep -qiEf "$TMP/terms" 2> /dev/null; then where="(name withheld)"; fi
  printf 'content-firewall: %s match in %s:%s:%s\n' "$4" "$1" "$where" "$3" >> "$TMP/report"
}

# report <what> <grep args...>: run grep -n over the corpus, report each hit row.
report() {
  local what="$1" rc row
  shift
  grep -a -n "$@" -- "$TMP/corpus" > "$TMP/hits" 2> /dev/null
  rc=$?
  case "$rc" in
    0) ;;
    1) return 0 ;;
    *) die "the $what scan failed (grep exit $rc)." ;;
  esac
  fail=1
  cut -d: -f1 "$TMP/hits" | sort -n | uniq | while IFS= read -r row; do
    IFS="$(printf '\t')" read -r c p l < <(sed -n "${row}p" "$TMP/loc")
    emit "$c" "$p" "$l" "$what"
  done
}

report "deny-list" -iEf "$TMP/terms"

SECRET_RX='AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|(api[_-]?key|secret|token|passwd|password)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9_/+=.-]{16,}["'"'"']'
report "secret-shaped string" -E -e "$SECRET_RX"

# ---- gitleaks (optional locally, required in CI) ----
if [ -z "$GITLEAKS" ] && [ "${CONTENT_FIREWALL_REQUIRE_GITLEAKS:-0}" = "1" ]; then
  die "gitleaks is required but no --gitleaks path was given."
fi
if [ -n "$GITLEAKS" ]; then
  [ -x "$GITLEAKS" ] || die "gitleaks is not executable."
  gl_report() { # $1 report.json  $2 label: prints locations only (never the secret)
    jq -r '.[] | [(if (.Commit // "") == "" then "-" else .Commit[0:9] end), .File, (.StartLine | tostring), .RuleID] | @tsv' "$1" > "$TMP/gl.tsv" \
      || die "cannot read the gitleaks report."
    while IFS="$(printf '\t')" read -r c p l rule; do
      [ -n "$c" ] || continue
      [ -z "$2" ] || p="$2"
      fail=1
      emit "$c" "$p" "$l" "gitleaks ($rule)"
    done < "$TMP/gl.tsv"
  }
  if [ -n "$RANGE" ] && [ -s "$TMP/commits" ]; then
    # gitleaks exits 1 on findings AND on errors, so the report file decides.
    rm -f "$TMP/gl-git.json"
    "$GITLEAKS" git --no-banner --redact --log-level error --exit-code 0 \
      --report-format json --report-path "$TMP/gl-git.json" --log-opts="$RANGE" . > /dev/null 2>&1 \
      || die "gitleaks failed on the commit range."
    [ -s "$TMP/gl-git.json" ] || die "gitleaks wrote no report."
    gl_report "$TMP/gl-git.json" ""
  fi
  i=0
  for f in "${TEXT_FILES[@]+"${TEXT_FILES[@]}"}"; do
    label="${TEXT_LABELS[$i]}"
    i=$((i + 1))
    rm -f "$TMP/gl-text.json"
    if ! mkdir -p "$TMP/text-$i" || ! cp "$f" "$TMP/text-$i/text"; then die "cannot stage text '$label'."; fi
    "$GITLEAKS" dir --no-banner --redact --log-level error --exit-code 0 \
      --report-format json --report-path "$TMP/gl-text.json" "$TMP/text-$i" > /dev/null 2>&1 \
      || die "gitleaks failed on text '$label'."
    [ -s "$TMP/gl-text.json" ] || die "gitleaks wrote no report."
    gl_report "$TMP/gl-text.json" "$label"
  done
fi

ncommits=0
[ -f "$TMP/commits" ] && ncommits="$(wc -l < "$TMP/commits" | tr -d ' ')"
if [ "$fail" -ne 0 ]; then
  LC_ALL=C awk '!seen[$0]++' "$TMP/report"
  printf 'content-firewall: BLOCKED. Remove the content (rewrite the commits, rename the branch or edit the pull request text). Do not bypass.\n'
  exit 1
fi
printf 'content-firewall: clean (%s commit(s) scanned).\n' "$ncommits"
exit 0
