# Contributing to Lago from this fork (OpsAgents policy)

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

## Pull request rules

- Upstream pull requests are opened from the identity described below, never from a
  personal account.
- A pull request description explains the change on its own merits. It never quotes or
  links internal tickets or conversations, and never names our clients or products.
- Keep each pull request small and generic. Follow the upstream `CONTRIBUTING.md`,
  including its tests and review requirements.

## Identity for upstream pull requests

Upstream pull requests use one dedicated OpsAgentsAI organization identity (a machine
or bot account owned by the organization), not a person's personal account.
The exact account is a pending decision (see the pull request that introduced this
file); until it is recorded here, no upstream pull request is opened.

## Licensing check before the first upstream pull request

On 2026-12-08 the upstream `CONTRIBUTING.md` was re-read and contains no CLA and no
sign-off (DCO) requirement. This can change. Before the first upstream pull request,
re-read the upstream `CONTRIBUTING.md` and `LICENSE` again, and record the date here.

## Pre-push firewall

`.githooks/pre-push` blocks a push that carries a secret or an internal term. The list
of internal terms is deliberately not stored in this public repository; it is kept in
the private repository and read from a local file.

Install once per clone:

```sh
git config core.hooksPath .githooks
export OPSAGENTS_DENY_FILE=/path/to/private/deny-terms.txt   # outside this clone
```

Behavior:

- Fails closed: if the deny-list is missing, empty or inside this clone, the push is blocked.
- Scans the added lines, commit messages, author fields and file names of every commit
  being pushed against the deny-list (extended regex, case-insensitive).
- Scans for secrets with a built-in regex set, and also with `gitleaks` when it is installed.
- Self-test: `.githooks/selftest.sh` (uses a throwaway deny-list; touches no real data).

Do not bypass the hook (`--no-verify`). A blocked push means the content must be removed.
