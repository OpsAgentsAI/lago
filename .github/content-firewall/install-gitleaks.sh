#!/usr/bin/env bash
# Install a pinned gitleaks release verified by sha256 and add it to PATH.
set -euo pipefail

: "${GITLEAKS_VERSION:?GITLEAKS_VERSION is required}"
: "${GITLEAKS_SHA256:?GITLEAKS_SHA256 is required}"

tarball="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
curl -fsSL -o "$RUNNER_TEMP/$tarball" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${tarball}"
echo "${GITLEAKS_SHA256}  $RUNNER_TEMP/$tarball" | sha256sum -c -
mkdir -p "$RUNNER_TEMP/bin"
tar -xzf "$RUNNER_TEMP/$tarball" -C "$RUNNER_TEMP/bin" gitleaks
"$RUNNER_TEMP/bin/gitleaks" version
# On PATH so the self-test also covers the gitleaks cases.
echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
