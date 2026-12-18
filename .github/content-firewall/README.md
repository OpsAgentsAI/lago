# Content firewall (this fork only)

This fork is public. The `content-firewall` workflow blocks a pull request or
push to `main` that would publish a secret or a term from a private deny-list.
It is the server-side twin of a local pre-push hook: it also runs for edits
made in the web UI, for pushes that skip the hook, and for pull request text.

## What it scans

| Event | Job | Scanned |
|---|---|---|
| `pull_request_target` targeting `main` (opened, edited, synchronize, reopened), author is an owner, member or collaborator | `content-firewall` (required status check) | every commit the pull request adds to its base (added lines, file names, commit messages, author and committer fields, merge commits against their first parent), the head branch name, the title and the body |
| `push` to `main` | `content-firewall-push` | the pushed range `before..after` |
| `pull_request_target`, any other author | `content-firewall` | nothing: blocked before the list is read, with the same output whatever the pull request carries |

Two scanners run: the deny-list (extended regex, case-insensitive) and a secret
scan (a built-in pattern set plus gitleaks, pinned and sha256-verified).

Pull requests use `pull_request_target`, so the workflow and these scripts
always come from the base branch (`main`). A pull request cannot edit them to
switch the check off. The pull request head is fetched as data and never executed.

The push job is named `content-firewall-push` (not `content-firewall`), so only
the base-ref `pull_request_target` job satisfies the required `content-firewall`
status check on `main`. Both jobs use the `content-firewall` GitHub Actions
environment whose deployment-branch policy allows `main` only.

## Fails closed

The job fails (never passes unchecked) when the secrets are missing, the list
cannot be fetched, the list is empty, holds an invalid regex, a carriage
return, a NUL or a byte-order mark, or any git, grep or gitleaks step errors.

## Never prints the list, or anything derived from it

- A commit hit is located as `commit:file:line` or `commit:commit author,
  committer or message:line`. A matched file name is shown as
  `(name withheld)`.
- A branch name, title or body hit prints only `match in branch name`,
  `match in pull request title` or `match in pull request body`: no line, no
  count, no scanner name. One hit and many hits give the same output.
- No count of list entries and no entry number is printed, also not when the
  list holds an invalid regex.
- An outside author's pull request is blocked without reading the list, so the
  check gives an outsider no signal about what the list holds.

The list is written under `$RUNNER_TEMP`, deleted at the end of the job, and
never uploaded.

## Protection model

- `main` accepts changes only through pull requests (`allow_force_pushes` and
  `allow_deletions` disabled, `enforce_admins` enabled).
- `.github/CODEOWNERS` covers `.github/**` and `.github/content-firewall/**`;
  branch protection requires code-owner review, dismisses stale approvals on
  push, and requires approval of the most recent push.
- The deploy key and repository pointer live in the `content-firewall`
  environment (deployment-branch policy: `main` only), not in repository-level
  Actions secrets, so a pushed non-main branch cannot read them.

## Setup (repository admin)

1. In the private repository that holds the list, add a **read-only deploy
   key** (Settings, Deploy keys, "Allow write access" unchecked). Generate it
   with `ssh-keygen -t ed25519 -N '' -C content-firewall -f ./cf_key`.
2. Create the `content-firewall` environment on this repository with a custom
   deployment-branch policy allowing `main` only.
3. Add these secrets to the **`content-firewall` environment** (never as
   repository-level Actions secrets):
   - `DENY_LIST_DEPLOY_KEY`: the private key file content (`cf_key`).
   - `DENY_LIST_REPO`: `owner/name` of the private repository.
   - `DENY_LIST_PATH` (optional): path of the list in that repository; the
     default is `firewall/deny-terms.txt`. The list is read from its default
     branch.
   Then delete the local key files.
4. Make `content-firewall` a required status check on `main`, with PR-only
   merges, code-owner review, stale-approval dismissal, last-push approval, and
   `enforce_admins`.

## Self-test

```sh
bash .github/content-firewall/selftest.sh   # also runs the workflow's select-scanner block
# against a real list (prints probe numbers only, never the probes):
bash .github/content-firewall/selftest.sh --real /path/to/deny-terms.txt --probes /path/to/must-block.txt
```

The workflow runs the synthetic self-test on every run.
