#!/usr/bin/env bash
# Publish guard for .github/workflows/publish.yml (build job). Never publishes.
#
# Gathers git facts, then lets scripts/release-check.mjs decide whether the
# tag, apps/local-agent/package.json version and npm dist-tag agree, whether
# the tag points at the checked-out commit, whether the commit is on main,
# whether the release files are complete, and whether the version is free on
# npm (a registry 404 only — any other npm failure fails the guard). Fails if
# any of that does not hold. channel, version and tag are written to
# GITHUB_OUTPUT only after the full guard succeeds.
set -euo pipefail

cd "$(dirname "$0")/.."

git fetch --quiet --tags --force origin
git fetch --quiet origin main

if git merge-base --is-ancestor HEAD origin/main; then
  ON_MAIN=true
else
  ON_MAIN=false
fi
TAGS_AT_HEAD="$(git tag --points-at HEAD)"
export ON_MAIN TAGS_AT_HEAD

if [ -n "${RELEASE_TAG:-}" ]; then
  # Dispatch path: the runner-injected default GITHUB_REF can reach this
  # process as refs/heads/main even with a step-level override, so the tag
  # the prepare job cut is passed explicitly instead (see publish.yml).
  node scripts/release-check.mjs --ci --tag "$RELEASE_TAG"
else
  node scripts/release-check.mjs --ci
fi
