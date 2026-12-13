# Content firewall (this fork only)

This fork is public. The `content-firewall` workflow blocks a branch or pull
request that would publish a secret or a term from a private deny-list. It is
the server-side twin of a local pre-push hook: it also runs for pushes that
skip the hook, for edits made in the web UI, and for pull request text.

## What it scans

| Event | Scanned |
|---|---|
| `pull_request_target` (opened, edited, synchronize, reopened), author is an owner, member or collaborator | every commit the pull request adds to its base (added lines, file names, commit messages, author and committer fields, merge commits against their first parent), the head branch name, the title and the body |
| `push` to the default branch | the pushed range `before..after` |
| `push` to any other branch | every commit the default branch does not have, and the branch name |
| `pull_request_target`, any other author | nothing: blocked before the list is read, with the same output whatever the pull request carries |

Two scanners run: the deny-list (extended regex, case-insensitive) and a secret
scan (a built-in pattern set plus gitleaks, pinned and sha256-verified).

Pull requests use `pull_request_target`, so the workflow and these scripts
always come from the base branch. A pull request cannot edit them to switch the
check off. The pull request head is fetched as data and never executed.

On `push`, the scripts in this directory are taken from the default branch,
not from the pushed commit: a branch that edits `scan.sh` is still scanned by
the default branch's copy. Until the default branch carries the scanner, the
pushed copy runs and the log says `bootstrap`.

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

## What this does not stop

On `push`, GitHub runs the workflow file as it is in the pushed commit. A
writer who edits `.github/workflows/content-firewall.yml`, or adds another
workflow with a job named `content-firewall`, can produce a passing
`content-firewall` check on that commit, and the required check on `main` is
matched by that name and the GitHub Actions app. Taking the scripts from the
default branch stops an edited `scan.sh`; it does not stop an edited workflow.
Closing that needs a setting outside the pushed tree (for example: `main`
accepts changes only through pull requests, with code-owner review of
`.github/**`, or a check that only a credential limited to the default
branch can post). Writers can also read the Actions secrets, including the
deploy key.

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
bash .github/content-firewall/selftest.sh   # also runs the workflow's select-scanner block
# against a real list (prints probe numbers only, never the probes):
bash .github/content-firewall/selftest.sh --real /path/to/deny-terms.txt --probes /path/to/must-block.txt
```

The workflow runs the synthetic self-test on every run.
