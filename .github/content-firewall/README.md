# Content firewall (this fork only)

This fork is public. The `content-firewall` workflow blocks a branch or pull
request that would publish a secret or a term from a private deny-list. It is
the server-side twin of a local pre-push hook: it also runs for pushes that
skip the hook, for edits made in the web UI, and for pull request text.

## What it scans

| Event | Scanned |
|---|---|
| `pull_request_target` (opened, edited, synchronize, reopened) | every commit the pull request adds to its base (added lines, file names, commit messages, author and committer fields, merge commits against their first parent), the head branch name, the title and the body |
| `push` to the default branch | the pushed range `before..after` |
| `push` to any other branch | every commit the default branch does not have, and the branch name |

Two scanners run: the deny-list (extended regex, case-insensitive) and a secret
scan (a built-in pattern set plus gitleaks, pinned and sha256-verified).

Pull requests use `pull_request_target`, so the workflow and these scripts
always come from the base branch. A pull request cannot edit them to switch the
check off. The pull request head is fetched as data and never executed.

## Fails closed

The job fails (never passes unchecked) when the secrets are missing, the list
cannot be fetched, the list is empty, holds an invalid regex, a carriage
return, a NUL or a byte-order mark, or any git, grep or gitleaks step errors.

## Never prints the list

The log names only where a match is: `commit:file:line`, `commit author,
committer or message:<line>`, `branch name`, or `pull request body:<line>`. A
matched file name is shown as `(name withheld)`. The list is written under
`$RUNNER_TEMP`, deleted at the end of the job, and never uploaded.

## Setup (repository admin)

1. In the private repository that holds the list, add a **read-only deploy
   key** (Settings, Deploy keys, "Allow write access" unchecked). Generate it
   with `ssh-keygen -t ed25519 -N '' -C content-firewall -f ./cf_key`.
2. In this repository, add three Actions secrets (Settings, Secrets and
   variables, Actions):
   - `DENY_LIST_DEPLOY_KEY`: the private key file content (`cf_key`).
   - `DENY_LIST_REPO`: `owner/name` of the private repository.
   - `DENY_LIST_PATH` (optional): path of the list in that repository; the
     default is `firewall/deny-terms.txt`. The list is read from its default
     branch.
   Then delete the local key files.
3. Make `content-firewall` a required status check on `main`.

Note: anyone with write access to this repository can change a workflow on a
pushed branch and read these secrets. The key is read-only on one repository.

## Self-test

```sh
bash .github/content-firewall/selftest.sh
# against a real list (prints probe numbers only, never the probes):
bash .github/content-firewall/selftest.sh --real /path/to/deny-terms.txt --probes /path/to/must-block.txt
```

The workflow runs the synthetic self-test on every run.
