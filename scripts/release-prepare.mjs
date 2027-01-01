#!/usr/bin/env node
// Cut a release for a workflow_dispatch run of .github/workflows/publish.yml.
//
// This script never publishes. It plans the next release, applies the release
// files, commits them to main and pushes the annotated release tag; the
// workflow's own channel guard, protected `npm-publish` environment and npm
// trusted publishing (OIDC, no token secret) do the publishing, against the
// tag this script creates.
//
// CI only, like the rest of the release machinery: it requires
// GITHUB_REF=refs/heads/main (the dispatch ref) and a checkout whose git
// credentials can push (the prepare job uses persist-credentials). Nothing
// is ever published or cut from a laptop.
//
//   RELEASE_CHANNEL=beta RELEASE_BUMP=minor node scripts/release-prepare.mjs
//
// Steps, all fail-closed — any failure exits non-zero before the push, and a
// failed push is never retried with force:
//   1. plan the next version (scripts/release-plan.mjs) from the current
//      apps/local-agent/package.json version, the channel and bump inputs and
//      the existing git tags;
//   2. validate the CHANGELOG move, the release notes path and the version
//      field, then apply them — the version bump, the CHANGELOG Unreleased
//      move with its compare links, the SCRIPT_VERSION in scripts/provision.sh
//      (its drift guard in provision.test.sh pins it to the package version),
//      and .github/release-notes/v<version>.md from the moved section.
//      Nothing is written until every check passes;
//   3. run scripts/release-check.mjs (local mode) against the result;
//   4. commit on main, push HEAD to main (non-fast-forward rejected), create
//      the annotated tag and push it. A non-fast-forward push (main moved)
//      fails the run; no tag is ever moved or deleted.
//
// channel, version and tag are written to GITHUB_OUTPUT only after the push
// succeeded, so a failed cut never leaves usable outputs behind.
//
// REPO_ROOT overrides the repo root (used by tests).
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CHANNELS } from "./release-channel.mjs";
import { BUMP_LEVELS, planRelease, renderReleaseNotes, transformChangelog } from "./release-plan.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = process.env.REPO_ROOT ?? join(here, "..");

function fail(message) {
  console.error(`release-prepare: ${message}`);
  process.exit(1);
}

function readText(path, what) {
  if (!existsSync(path)) fail(`${what} not found at ${path}`);
  return readFileSync(path, "utf8");
}

function git(args, what) {
  try {
    return execFileSync("git", args, {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const detail = err instanceof Error ? `${err.stderr ?? ""}${err.message}` : String(err);
    fail(`${what} failed: ${detail.trim()}`);
  }
}

// CI-only guard: a dispatch run of publish.yml always carries the dispatch
// ref, and only a run dispatched from main may cut a release.
if (process.env.GITHUB_REF !== "refs/heads/main") {
  fail(
    `GITHUB_REF must be refs/heads/main for a dispatch cut, got ${JSON.stringify(process.env.GITHUB_REF ?? "")}`,
  );
}

const channel = process.env.RELEASE_CHANNEL ?? "";
const bump = process.env.RELEASE_BUMP ?? "";
if (!CHANNELS.includes(channel)) {
  fail(`RELEASE_CHANNEL ${JSON.stringify(channel)} is not one of ${CHANNELS.join(", ")}`);
}
if (!BUMP_LEVELS.includes(bump)) {
  fail(`RELEASE_BUMP ${JSON.stringify(bump)} is not one of ${BUMP_LEVELS.join(", ")}`);
}

// 1. Plan from the current version and the existing tags.
const pkgPath = join(repoRoot, "apps/local-agent/package.json");
const pkgRaw = readText(pkgPath, "apps/local-agent/package.json");
let pkg;
try {
  pkg = JSON.parse(pkgRaw);
} catch (err) {
  fail(`apps/local-agent/package.json is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
}
if (typeof pkg.version !== "string") {
  fail("apps/local-agent/package.json has no string version");
}

let tagsOut;
try {
  tagsOut = execFileSync("git", ["tag", "-l"], { cwd: repoRoot, encoding: "utf8" });
} catch (err) {
  fail(`git tag -l failed: ${err instanceof Error ? err.message : String(err)}`);
}
const tags = tagsOut.split("\n").map((t) => t.trim()).filter(Boolean);

const plan = planRelease({ currentVersion: pkg.version, channel, bump, tags });
if (!plan.ok) {
  for (const e of plan.errors) console.error(`release-prepare: ${e}`);
  process.exit(1);
}

// 2. Validate everything before writing anything, so a failed cut leaves the
// worktree untouched. The version bump replaces the exact current value;
// anything else (a second occurrence, a drifted file) fails closed.
const changelogPath = join(repoRoot, "CHANGELOG.md");
const changelogRaw = readText(changelogPath, "CHANGELOG.md");
const changelogResult = transformChangelog({
  changelog: changelogRaw,
  version: plan.version,
  date: new Date().toISOString().slice(0, 10),
  compareBase: plan.compareBase,
});
if (!changelogResult.ok) {
  for (const e of changelogResult.errors) console.error(`release-prepare: ${e}`);
  process.exit(1);
}
const notesRel = `.github/release-notes/v${plan.version}.md`;
const notesPath = join(repoRoot, notesRel);
if (existsSync(notesPath)) {
  fail(`release notes file ${notesRel} already exists`);
}
const needle = `"version": "${pkg.version}"`;
const occurrences = pkgRaw.split(needle).length - 1;
if (occurrences !== 1) {
  fail(`expected exactly one ${needle} in apps/local-agent/package.json, found ${occurrences}`);
}
// provision.sh's SCRIPT_VERSION must track the release version too: the
// drift guard in provision.test.sh fails CI on any divergence, and the
// script ships with each release tag.
const provisionPath = join(repoRoot, "scripts/provision.sh");
const provisionRaw = readText(provisionPath, "scripts/provision.sh");
const scriptNeedle = `SCRIPT_VERSION="${pkg.version}"`;
const scriptOccurrences = provisionRaw.split(scriptNeedle).length - 1;
if (scriptOccurrences !== 1) {
  fail(`expected exactly one ${scriptNeedle} in scripts/provision.sh, found ${scriptOccurrences}`);
}

// 3. Apply the release files.
writeFileSync(pkgPath, pkgRaw.replace(needle, `"version": "${plan.version}"`));
writeFileSync(
  provisionPath,
  provisionRaw.replace(scriptNeedle, `SCRIPT_VERSION="${plan.version}"`),
);
writeFileSync(changelogPath, changelogResult.changelog);
writeFileSync(notesPath, renderReleaseNotes({ version: plan.version, section: changelogResult.section }));

// 4. The same local check a hand cut runs: version grammar, CHANGELOG
// section and link, release notes file.
const check = spawnSync(process.execPath, [join(repoRoot, "scripts/release-check.mjs")], {
  cwd: repoRoot,
  stdio: "inherit",
});
if (check.status !== 0) {
  fail(`release-check rejected the cut (exit ${check.status ?? "?"}); nothing was committed`);
}

// 5. Commit, push main, tag, push tag. The push is never forced: if main
// moved since the dispatch checked it out, the run fails and is re-dispatched.
git(["config", "user.name", "github-actions[bot]"], "git config user.name");
git(["config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], "git config user.email");
git(
  ["add", "--", "apps/local-agent/package.json", "CHANGELOG.md", `.github/release-notes/v${plan.version}.md`],
  "git add",
);
git(["commit", "-m", `chore(release): ${plan.version}`], "git commit");
git(["push", "origin", "HEAD:refs/heads/main"], "git push origin HEAD:refs/heads/main");
git(["tag", "-a", plan.tag, "-m", `@agentreel/agent ${plan.version} (${channel} channel)`], `git tag -a ${plan.tag}`);
git(["push", "origin", `refs/tags/${plan.tag}`], `git push origin ${plan.tag}`);

if (process.env.GITHUB_OUTPUT) {
  appendFileSync(
    process.env.GITHUB_OUTPUT,
    `channel=${plan.channel}\nversion=${plan.version}\ntag=${plan.tag}\n`,
  );
}
console.log(
  `release-prepare ok: pushed ${plan.tag} — @agentreel/agent@${plan.version} publishes to dist-tag ${plan.channel} ` +
    `once the npm-publish environment approves the publish job`,
);