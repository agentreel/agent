# Releasing @agentreel/agent

Releases are cut from git tags on `main`. There are no long-lived release branches, and nothing is ever published from a laptop.

## Channels

| Git tag | `package.json` version | npm dist-tag | GitHub release |
| --- | --- | --- | --- |
| `vX.Y.Z-alpha.N` | `X.Y.Z-alpha.N` | `alpha` | prerelease |
| `vX.Y.Z-beta.N` | `X.Y.Z-beta.N` | `beta` | prerelease |
| `vX.Y.Z` | `X.Y.Z` | `latest` | latest |

`N` starts at 1. No other prerelease ids (`rc`, `next`, `canary`) and no build metadata are allowed. Channels start on the 0.3.0 line: the first prerelease is `0.3.0-alpha.1` or `0.3.0-beta.1`.

## Cutting a release

1. Branch `chore/release-X.Y.Z-beta.N` (or `-alpha.N`, or plain `X.Y.Z`) from current `main`.
2. Set `apps/local-agent/package.json` `version` to that exact string.
3. Move the ready items from `## [Unreleased]` in `CHANGELOG.md` into `## [X.Y.Z-beta.N] - YYYY-MM-DD`, and add its compare link at the bottom (for example `[0.3.0-beta.1]: https://github.com/agentreel/agent/compare/v0.2.9...v0.3.0-beta.1`).
4. Write `.github/release-notes/vX.Y.Z-beta.N.md`. It becomes the GitHub release body.
5. Run `pnpm release:check`. It must pass.
6. Merge to `main` after review and Navjot's yes.
7. On the merge commit, run `pnpm release:check --tag vX.Y.Z-beta.N`, then push the annotated tag `vX.Y.Z-beta.N`.
8. The `publish` workflow's build job runs the channel guard, then typechecks, tests and packs the tarball. The `publish` job waits for Navjot's approval on the `npm-publish` environment, verifies the tarball against the build outputs, rechecks the channel against the tarball version, publishes with `npm publish --tag <channel> --provenance --ignore-scripts`, and a follow-up job creates the GitHub release.
9. For a stable cut, also bump `CLI_VERSION` and `/changelog` on agentreel.dev so the site matches `latest`. The site stays on `latest` only.

## One-run cuts (workflow_dispatch)

A release can also be cut in a single workflow run. Dispatch the `publish`
workflow (Actions → publish → **Run workflow**, or
`gh workflow run publish.yml -f channel=beta -f bump=minor`) from `main`
with two inputs:

| Input | Values | Meaning |
| --- | --- | --- |
| `channel` | `beta`, `alpha`, `latest` | the npm dist-tag to publish to |
| `bump` | `patch`, `minor`, `major` | the version bump level from the current version |

The `prepare` job plans the next version with `scripts/release-plan.mjs`
(a prerelease keeps its line: consecutive betas increment `N`, and a
`latest` cut from a prerelease drops the suffix), applies the release files
with `scripts/release-prepare.mjs` — the `apps/local-agent/package.json`
version, the CHANGELOG `Unreleased` move plus compare links, and
`.github/release-notes/v<version>.md` generated from the moved section —
runs `pnpm release:check`, commits `chore(release): <version>` to `main`
and pushes the annotated `v<version>` tag. The rest of the run then checks
that tag out and runs the exact tag-push pipeline: the same channel guard,
typecheck, test, build, gitleaks and pack, the protected `npm-publish`
approval, and `npm publish --tag <channel> --provenance`. Nothing is ever
published without that approval, on either path.

Everything is fail-closed: a dispatch from any ref other than `main`, an
unknown channel or bump level, a version already tagged or already on npm,
an empty or missing `Unreleased` section, a release-notes file that already
exists, or a `main` that moved since the dispatch all fail the run before
anything is published. Nothing is ever force-pushed and no tag is ever
moved; a failed cut is simply re-dispatched on a fresh checkout. If the cut
itself was pushed but a later job failed (a test flake, an npm conflict),
nothing was published and re-dispatching cuts the next number — but
`Unreleased` must have content again, so add the next notes first, or cut
manually and delete the unused tag by hand.

The generated release notes are the moved CHANGELOG section verbatim. For
hand-written notes, cut manually (above) and push the tag yourself — both
paths end in the same guarded pipeline. The first beta on the 0.3.0 line is
`0.3.0-beta.1`: dispatch with `channel=beta`, `bump=minor` while `main` is
on `0.2.10`.

## What the publish workflow refuses

The build job's ancestor guard plus `scripts/assert-publish-channel.sh` and `scripts/release-check.mjs` (rules in `scripts/release-channel.mjs`) fail the run before anything is published when:

- the run is neither a `v*` tag push nor a `workflow_dispatch` from `main`: branch refs (including `main`) and pull request refs are refused as publish triggers, and a dispatch from any other ref fails in `prepare` before anything is touched;
- the tag is not `vX.Y.Z`, `vX.Y.Z-alpha.N` or `vX.Y.Z-beta.N`, or has no lowercase `v` prefix;
- the tag does not point at the checked-out commit (a moved, deleted or never-existing tag cannot ride a publish run);
- the tag is not exactly `v` plus the `package.json` version, or their channels differ (a beta tag on an alpha version, a plain tag on a prerelease version);
- the tagged commit is not an ancestor of `origin/main`;
- the CHANGELOG section, its link, or the release notes file is missing;
- the version is already on npm;
- the npm registry check for the version fails with anything other than a 404 (a connection reset, timeout, DNS failure or registry 5xx fails the guard instead of being read as "not published yet").

The publish job independently rechecks the channel the build job derived against the version inside the packed tarball, and refuses a prerelease tarball on `latest`. The GitHub release job only runs after a successful publish.

`channel`, `version` and `tag` are written to `GITHUB_OUTPUT` only after the full guard succeeds, so a failed guard never leaves usable outputs behind.

## Promotion and rollback

npm versions are immutable, so promotion is always a new version: `0.3.0-beta.2` after `0.3.0-beta.1`, then `0.3.0` for `latest`. Never point `latest` at a prerelease.

To roll a channel back, Navjot moves the dist-tag onto an already published version of the same channel (`npm dist-tag add @agentreel/agent@<version> <channel>`) and deprecates the bad version (`npm deprecate`) rather than unpublishing. Users then re-run `init` from that channel so their hooks pin the rolled-back version.

## One-time setup (Navjot)

- Create the GitHub Environment `npm-publish` with himself as the required reviewer, and optionally restrict its deployment refs to tags matching `v*`. Do this before the first release tag: GitHub creates a missing environment with no protection on first use.
- On npmjs.com, confirm the trusted publisher for `@agentreel/agent` still points at `agentreel/agent` and `.github/workflows/publish.yml`, with the environment field empty or `npm-publish`.
