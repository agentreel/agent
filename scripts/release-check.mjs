#!/usr/bin/env node
// Validate a release locally or in CI. Never tags, pushes, or publishes.
//
// Local (run on a chore/release-* branch before merge):
//   pnpm release:check
//     Checks that apps/local-agent/package.json has an allowed version, that
//     CHANGELOG.md has its section and link, and that
//     .github/release-notes/v<version>.md exists and is not empty.
//
//   pnpm release:check --tag v0.3.0-beta.1 [--ref refs/tags/v0.3.0-beta.1]
//     Also checks the tag/version/channel rules the publish workflow applies.
//     Whether HEAD is on main is read from git (origin/main). The tag itself
//     is taken as given (the tag may not exist locally yet at check time);
//     the real tag-at-HEAD check runs in CI.
//
// CI (called by scripts/assert-publish-channel.sh):
//   node scripts/release-check.mjs --ci [--tag v0.3.0-beta.1]
//     Reads GITHUB_REF, TAGS_AT_HEAD (newline separated), ON_MAIN
//     ("true" or "false") and optional NPM_TAG from the environment, checks
//     the tag/version/channel rules, requires the tag to point at HEAD, and
//     requires the version to be free on npm: a registry 404 means "not
//     published yet", while any other npm failure (transport error, registry
//     5xx, missing npm) fails the guard instead of being read as "free".
//     An explicit --tag (passed by the wrapper from the RELEASE_TAG env, set
//     by the dispatch path of the publish workflow) names the tag to check
//     and wins over GITHUB_REF. Only after the full guard succeeds does it
//     write channel, version and tag to GITHUB_OUTPUT.
//
// REPO_ROOT overrides the repo root (used by tests).
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  checkPublishChannel,
  checkReleaseFiles,
  PACKAGE_NAME,
  parseReleaseVersion,
} from "./release-channel.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = process.env.REPO_ROOT ?? join(here, "..");

function parseArgs(argv) {
  const out = { ci: false, tag: undefined, ref: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--ci") out.ci = true;
    else if (a === "--tag" || a === "--ref") {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        throw new Error(`${a} requires a value`);
      }
      out[a.slice(2)] = next;
      i++;
    } else throw new Error(`Unknown argument ${a}`);
  }
  return out;
}

function readText(path) {
  return existsSync(path) ? readFileSync(path, "utf8") : null;
}

function headIsOnMain() {
  try {
    execFileSync("git", ["merge-base", "--is-ancestor", "HEAD", "origin/main"], {
      cwd: repoRoot,
      stdio: "ignore",
    });
    return true;
  } catch {
    return false;
  }
}

function fail(errors) {
  for (const e of errors) console.error(`release-check: ${e}`);
  process.exit(1);
}

/**
 * Check that the version is not on the npm registry yet.
 *
 * `npm view pkg@version` exits 0 when the version exists. A registry 404
 * (E404 / "404 Not Found") means the version is free. Anything else —
 * connection reset, timeout, DNS failure, registry 5xx, npm missing — is a
 * transport-class error and must fail the guard: reading it as "free" could
 * let a duplicate or unknown version through during a registry outage.
 */
function checkNotOnNpm(pkgName, version) {
  let result;
  try {
    result = spawnSync("npm", ["view", `${pkgName}@${version}`, "version"], {
      encoding: "utf8",
    });
  } catch (err) {
    return {
      ok: false,
      errors: [`npm view ${pkgName}@${version} could not run: ${err instanceof Error ? err.message : String(err)}`],
    };
  }
  if (result.status === 0) {
    return { ok: false, errors: [`${pkgName}@${version} is already on npm`] };
  }
  const output = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  if (/\bE404\b/.test(output) || /404 Not Found/i.test(output)) {
    return { ok: true };
  }
  return {
    ok: false,
    errors: [
      `npm view ${pkgName}@${version} failed with a non-404 error (exit ${result.status ?? "?"}); ` +
        `refusing to treat it as "not published": ${output.trim() || "(no output)"}`,
    ],
  };
}

let args;
try {
  args = parseArgs(process.argv.slice(2));
} catch (err) {
  fail([err.message]);
}

const pkg = JSON.parse(readFileSync(join(repoRoot, "apps/local-agent/package.json"), "utf8"));
const version = pkg.version;

// Validate the version before it is interpolated into any path, so a
// malformed or hostile version can never steer a file read.
if (!parseReleaseVersion(version)) {
  fail([
    `package.json version ${version} is not X.Y.Z, X.Y.Z-alpha.N or X.Y.Z-beta.N (N is 1-999999999)`,
  ]);
}
const notesRel = `.github/release-notes/v${version}.md`;

const errors = checkReleaseFiles({
  version,
  changelog: readText(join(repoRoot, "CHANGELOG.md")) ?? "",
  notes: readText(join(repoRoot, notesRel)),
  notesPath: notesRel,
});

let channelResult = null;
if (args.ci) {
  // An explicit --tag wins over GITHUB_REF: hosted runners have been observed
  // where the runner-injected default GITHUB_REF (refs/heads/<branch> on a
  // workflow_dispatch) reaches the node process even when a step-level env
  // override is echoed for the step, so the dispatch path passes the tag the
  // prepare job cut as --tag instead of relying on the override. Tag pushes
  // keep using the (correct) default GITHUB_REF.
  channelResult = checkPublishChannel({
    ref: args.tag !== undefined ? `refs/tags/${args.tag}` : (process.env.GITHUB_REF ?? ""),
    version,
    tagsAtHead: (process.env.TAGS_AT_HEAD ?? "").split("\n").map((t) => t.trim()).filter(Boolean),
    onMain: process.env.ON_MAIN === "true",
    npmTag: process.env.NPM_TAG,
  });
  if (channelResult.ok) {
    // Registry check runs before any GITHUB_OUTPUT write: outputs only ever
    // exist for a fully guarded release.
    const npmCheck = checkNotOnNpm(PACKAGE_NAME, version);
    if (!npmCheck.ok) errors.push(...npmCheck.errors);
  }
} else if (args.tag !== undefined || args.ref !== undefined) {
  channelResult = checkPublishChannel({
    ref: args.ref ?? `refs/tags/${args.tag}`,
    version,
    tagsAtHead: args.tag ? [args.tag] : [],
    onMain: headIsOnMain(),
  });
}
if (channelResult && !channelResult.ok) errors.push(...channelResult.errors);

if (errors.length > 0) fail(errors);

if (channelResult) {
  const { channel, tag } = channelResult;
  if (args.ci && process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `channel=${channel}\nversion=${version}\ntag=${tag}\n`);
  }
  console.log(`release-check ok: ${tag} publishes @agentreel/agent@${version} to dist-tag ${channel}`);
} else {
  console.log(`release-check ok: ${version} has its CHANGELOG section, link and ${notesRel}`);
}
