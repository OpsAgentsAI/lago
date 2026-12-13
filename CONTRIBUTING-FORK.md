# Contributing to Lago from this fork (OpsAgentsAI fork policy)

This repository is a public fork of `getlago/lago` (AGPL-3.0). It exists for one
purpose: to prepare generic changes that we send upstream. Everything that is ours
lives in a separate private repository and never touches this one.

## What may go upstream

- Generic bug fixes.
- Tests for existing behavior.
- Documentation corrections and additions.
- Generic features that any Lago user would want.

If a change would make sense to a stranger running Lago for their own business, it is a
candidate. If it only makes sense for us, it is not.

## What never goes upstream (or into this repository)

- Skills, prompts and agent instructions, in any form.
- Internal communications, tickets, notes and conversations, quoted or paraphrased.
- Client names or client data, including test fixtures derived from real data.
- Pricing, plans and commercial terms.
- Credentials, tokens, keys, internal hostnames and internal paths.

Deploy configuration, metering adapters, plan definitions and connectors to our other
systems belong in the private repository, not here.

## Branches

- A branch for an upstream pull request starts from `getlago/lago` `main`, never from this
  fork's `main` or from another of our branches, so it carries no commit of ours:

  ```sh
  git remote add upstream https://github.com/getlago/lago.git   # once per clone
  git fetch upstream
  git switch -c fix-short-generic-name upstream/main
  ```

- Branch and tag names are public the moment they are pushed. Name them after the change
  (`fix-invoice-rounding`), never after an internal ticket, card, person or client. The
  pre-push firewall scans ref names.

## Commit identity

Every commit pushed to this fork, and every upstream pull request, uses the
OpsAgentsAI organization identity, never a person's personal name or email address.
Set it once per clone:

```sh
git config user.name  "OpsAgentsAI"
git config user.email "279314282+OpsAgentsAI@users.noreply.github.com"
```

Commit messages carry no internal ticket ids, session notes or tool trailers.

## Pull request rules

- Upstream pull requests are opened from the organization identity, never from a
  personal account. Which GitHub account opens them is a pending decision; until it is
  recorded here, no upstream pull request is opened.
- A pull request description explains the change on its own merits. It never quotes or
  links internal tickets or conversations, and never names our clients or products.
- Keep each pull request small and generic. Follow the upstream `CONTRIBUTING.md`,
  including its tests and review requirements.

## Licensing check before the first upstream pull request

On 2026-12-08 the upstream `CONTRIBUTING.md` was re-read and contains no CLA and no
sign-off (DCO) requirement. This can change. Before the first upstream pull request,
re-read the upstream `CONTRIBUTING.md` and `LICENSE` again, and record the date here.

## Pre-push firewall

`.githooks/pre-push` blocks a push that carries a secret or an internal term. The list
of internal terms is deliberately not stored in this public repository; it is kept in
the private repository and read from a local file.

### Activate it (once per clone)

Git does not run hooks from a cloned repository by itself. Until you set
`core.hooksPath`, the hook does nothing:

```sh
git config core.hooksPath .githooks
export FORK_DENY_FILE=/path/to/private/deny-terms.txt   # outside this clone
git config --get core.hooksPath   # must print .githooks
```

### What it scans

For every ref being pushed:

- the local and remote ref names (branch and tag names);
- the added lines and file names of every pushed commit, merge commits included (a merge
  is diffed against its first parent, so content that only a merge introduces is seen);
- the author, committer and message of every pushed commit (only commits the destination
  remote lacks are skipped; a commit that came from a different remote is still scanned);
- the full text of annotated tags (message and tagger).

Against the deny-list (one extended regex per line, case-insensitive) and against a
built-in secret regex set, plus `gitleaks` when it is installed.

### Fails closed

The push is blocked when the deny-list is missing, empty or inside this clone, when the
deny-list contains a carriage return (CRLF), when any
deny-list line is not a valid regex (one bad line would otherwise switch the whole
firewall off, so the hook names the line number and refuses), and when any scan step
fails.

### Limits

- `git push --no-verify` skips the hook entirely, and a clone without `core.hooksPath`
  never runs it. This is a client-side guard only. A server-side check on this fork is
  planned; until it lands, treat the hook as the only guard and never bypass it.
- It does not see pull request titles or descriptions; the pull request rules above
  cover those.

Self-test: `.githooks/selftest.sh` (throwaway repo and deny-list; touches no real data).
`.githooks/selftest.sh --real <deny-file> --probes <probe-file>` also runs the real list:
a clean push must pass and every probe string must be blocked.

Do not bypass the hook. A blocked push means the content must be removed.
