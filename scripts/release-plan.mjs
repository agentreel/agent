// Plan the next release for a workflow_dispatch cut of
// .github/workflows/publish.yml.
//
// Pure functions only — nothing here reads the filesystem, git, npm or the
// environment — so the version arithmetic and the CHANGELOG surgery are unit
// tested in apps/local-agent/test/release-plan.test.ts. The I/O lives in
// scripts/release-prepare.mjs, which the publish workflow's prepare job runs.
//
// Version scheme (same grammar as scripts/release-channel.mjs, whose
// RELEASE_VERSION_RE and CHANNELS are reused so the planner can never propose
// a version the publish guard would reject):
//
//   latest: X.Y.Z            -> npm dist-tag latest,   GitHub release latest
//   alpha:  X.Y.Z-alpha.N    -> npm dist-tag alpha,    GitHub release prerelease
//   beta:   X.Y.Z-beta.N     -> npm dist-tag beta,     GitHub release prerelease
//
// N starts at 1. From a stable current version the `bump` level picks the
// line (patch/minor/major); from a prerelease current version the line is
// taken from that version (consecutive betas stay on the same line, and
// promoting to latest drops the prerelease suffix).

import {
  CHANNELS,
  parseReleaseTag,
  parseReleaseVersion,
  tagForVersion,
} from "./release-channel.mjs";

/** The bump levels a dispatch cut accepts. */
export const BUMP_LEVELS = Object.freeze(["patch", "minor", "major"]);

const PRERELEASE_N_MAX = 999999999;
const COMPARE_BASE = "https://github.com/agentreel/agent/compare";
const DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Bump a plain stable version by one semver level.
 *
 * @param {string} version X.Y.Z with no prerelease suffix
 * @param {string} level one of BUMP_LEVELS
 * @returns {string | null} the bumped version, or null when the input is not
 *   a plain stable release version or the level is unknown
 */
export function bumpStable(version, level) {
  if (!BUMP_LEVELS.includes(level)) return null;
  const parsed = parseReleaseVersion(version);
  if (!parsed || parsed.channel !== "latest" || parsed.prerelease !== null) return null;
  const m = /^([0-9]+)\.([0-9]+)\.([0-9]+)$/.exec(version);
  if (!m) return null;
  const [x, y, z] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (![x, y, z].every(Number.isSafeInteger) || x > 1e15 || y > 1e15 || z > 1e15) return null;
  if (level === "major") return `${x + 1}.0.0`;
  if (level === "minor") return `${x}.${y + 1}.0`;
  return `${x}.${y}.${z + 1}`;
}

/** The highest X.Y.Z stable tag in a tag list, as a tag string, or null. */
function highestStableTag(tags) {
  let best = null;
  for (const tag of tags) {
    const parsed = typeof tag === "string" ? parseReleaseTag(tag) : null;
    if (!parsed || parsed.prerelease !== null) continue;
    if (best === null || compareStable(best, parsed.version) < 0) best = parsed.version;
  }
  return best === null ? null : tagForVersion(best);
}

function compareStable(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

/**
 * Plan the next release for a dispatch cut.
 *
 * @param {{
 *   currentVersion: string,
 *   channel: string,
 *   bump: string,
 *   tags?: readonly string[],
 * }} input tags is the full `git tag -l` output (one tag per entry)
 * @returns {{ ok: true, channel: string, version: string, tag: string, compareBase: string }
 *   | { ok: false, errors: string[] }}
 */
export function planRelease({ currentVersion, channel, bump, tags = [] }) {
  const errors = [];
  if (!CHANNELS.includes(channel)) {
    errors.push(`channel ${JSON.stringify(channel)} is not one of ${CHANNELS.join(", ")}`);
  }
  if (!BUMP_LEVELS.includes(bump)) {
    errors.push(`bump ${JSON.stringify(bump)} is not one of ${BUMP_LEVELS.join(", ")}`);
  }
  const current = parseReleaseVersion(currentVersion);
  if (!current) {
    errors.push(
      `current version ${JSON.stringify(currentVersion)} is not X.Y.Z, X.Y.Z-alpha.N or X.Y.Z-beta.N`,
    );
  }
  if (errors.length > 0) return { ok: false, errors };

  // The release line: a prerelease current version keeps its own line
  // (consecutive betas, and a latest promotion drops the suffix); a stable
  // current version is bumped by the requested level.
  const base = current.prerelease !== null ? current.version.split("-")[0] : bumpStable(current.version, bump);
  if (base === null) {
    return { ok: false, errors: [`could not bump ${currentVersion} by ${bump}`] };
  }

  let version;
  if (channel === "latest") {
    version = base;
  } else {
    // N is one past the highest existing v<base>-<channel>.N, starting at 1.
    const prefix = `${base}-${channel}.`;
    let highestN = 0;
    for (const tag of tags) {
      const parsed = typeof tag === "string" ? parseReleaseTag(tag) : null;
      if (!parsed || parsed.channel !== channel || !parsed.version.startsWith(prefix)) continue;
      const digits = parsed.version.slice(prefix.length);
      if (/^[0-9]+$/.test(digits)) highestN = Math.max(highestN, Number(digits));
    }
    const nextN = highestN + 1;
    if (nextN > PRERELEASE_N_MAX) {
      return {
        ok: false,
        errors: [`no prerelease number left for ${base}-${channel} (N is capped at ${PRERELEASE_N_MAX})`],
      };
    }
    version = `${base}-${channel}.${nextN}`;
  }

  const planned = parseReleaseVersion(version);
  if (!planned || planned.channel !== channel) {
    return { ok: false, errors: [`planned version ${version} is not a valid ${channel} release version`] };
  }
  const tag = tagForVersion(version);
  if (tags.includes(tag)) {
    errors.push(`tag ${tag} already exists`);
  }
  const compareBase = highestStableTag(tags);
  if (compareBase === null) {
    errors.push("no previous stable release tag to compare against for the CHANGELOG link");
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, channel, version, tag, compareBase };
}

/**
 * Move the CHANGELOG `Unreleased` items into a new version section and fix
 * the link references. Pure string surgery over the whole file.
 *
 * The new section lands directly below an (now empty) `## [Unreleased]`
 * heading, the `[<version>]` compare link is inserted below the
 * `[Unreleased]` link, and the `[Unreleased]` link is re-pointed at the new
 * tag. Fails closed when the file does not have exactly the expected shape,
 * when the version section already exists, or when `Unreleased` is empty.
 *
 * @param {{ changelog: string, version: string, date: string, compareBase: string }} input
 *   date is YYYY-MM-DD, compareBase is an existing tag such as `v0.2.10`
 * @returns {{ ok: true, changelog: string, section: string } | { ok: false, errors: string[] }}
 *   section is the moved body, reused for the GitHub release notes file
 */
export function transformChangelog({ changelog, version, date, compareBase }) {
  const errors = [];
  if (!parseReleaseVersion(version)) {
    errors.push(`version ${JSON.stringify(version)} is not a release version`);
  }
  if (!DATE_RE.test(date)) {
    errors.push(`date ${JSON.stringify(date)} is not YYYY-MM-DD`);
  }
  if (!parseReleaseTag(compareBase)) {
    errors.push(`compareBase ${JSON.stringify(compareBase)} is not a vX.Y.Z release tag`);
  }
  if (errors.length > 0) return { ok: false, errors };

  const lines = changelog.split("\n");
  const v = escapeRegExp(version);
  if (new RegExp(`^## \\[${v}\\]`, "m").test(changelog)) {
    errors.push(`CHANGELOG.md already has a '## [${version}]' section`);
  }
  const unreleasedIdx = lines.findIndex((l) => /^## \[Unreleased\][ \t]*$/.test(l));
  if (unreleasedIdx === -1) {
    errors.push("CHANGELOG.md has no '## [Unreleased]' heading");
  }
  let nextIdx = -1;
  if (unreleasedIdx !== -1) {
    for (let i = unreleasedIdx + 1; i < lines.length; i++) {
      if (/^## \[/.test(lines[i])) {
        nextIdx = i;
        break;
      }
    }
    if (nextIdx === -1) {
      errors.push("CHANGELOG.md has no version section after '## [Unreleased]' to anchor the move");
    }
  }
  if (errors.length > 0) return { ok: false, errors };

  // The moved body: everything between the two headings, blank-trimmed.
  const body = lines
    .slice(unreleasedIdx + 1, nextIdx)
    .join("\n")
    .replace(/^\n+/, "")
    .replace(/\n+$/, "");
  if (body.trim() === "") {
    errors.push("'## [Unreleased]' has no content to move into the new section");
    return { ok: false, errors };
  }

  const out = [
    ...lines.slice(0, unreleasedIdx + 1),
    "",
    `## [${version}] - ${date}`,
    "",
    ...body.split("\n"),
    "",
    ...lines.slice(nextIdx),
  ].join("\n");

  // Link references: insert the new compare link below [Unreleased] and
  // re-point [Unreleased] at the new tag.
  const unreleasedLinkRe = /^\[Unreleased\]:[ \t]+\S+[ \t]*$/m;
  const linkMatches = out.match(new RegExp(unreleasedLinkRe.source, "gm")) ?? [];
  if (linkMatches.length !== 1) {
    return {
      ok: false,
      errors: [`expected exactly one '[Unreleased]:' link line, found ${linkMatches.length}`],
    };
  }
  const newVersionLink = `[${version}]: ${COMPARE_BASE}/${compareBase}...${tagForVersion(version)}`;
  const result = out.replace(
    unreleasedLinkRe,
    `[Unreleased]: ${COMPARE_BASE}/${tagForVersion(version)}...HEAD\n${newVersionLink}`,
  );
  return { ok: true, changelog: result, section: body };
}

/**
 * The GitHub release notes body for a generated cut: the moved CHANGELOG
 * section under a title, in the shape of the hand-written notes files.
 *
 * @param {{ version: string, section: string }} input
 */
export function renderReleaseNotes({ version, section }) {
  return `## What's new in ${version}\n\n${section}\n`;
}