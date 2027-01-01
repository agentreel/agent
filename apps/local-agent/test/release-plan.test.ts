import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import * as rp from "../../../scripts/release-plan.mjs";

const repoScripts = join(dirname(fileURLToPath(import.meta.url)), "../../../scripts");

const CHANGELOG_WITH_CONTENT = [
  "# Changelog",
  "",
  "## [Unreleased]",
  "",
  "### Added",
  "",
  "- Release channels machinery.",
  "",
  "### Fixed",
  "",
  "- A fix.",
  "",
  "## [0.2.10] - 2026-12-28",
  "",
  "### Added",
  "",
  "- Previous release.",
  "",
  "[Unreleased]: https://github.com/agentreel/agent/compare/v0.2.10...HEAD",
  "[0.2.10]: https://github.com/agentreel/agent/compare/v0.2.9...v0.2.10",
  "",
].join("\n");

describe("bumpStable", () => {
  it.each([
    ["0.2.10", "patch", "0.2.11"],
    ["0.2.9", "patch", "0.2.10"],
    ["0.2.10", "minor", "0.3.0"],
    ["0.2.99", "minor", "0.3.0"],
    ["0.2.10", "major", "1.0.0"],
    ["0.0.1", "minor", "0.1.0"],
    ["9.9.9", "major", "10.0.0"],
    ["0.2.10", "PATCH", null],
    ["0.2.10", "prerelease", null],
    ["0.2.10", "", null],
    ["0.3.0-beta.1", "minor", null],
    ["dev", "minor", null],
    ["0.2", "minor", null],
    ["v0.2.10", "minor", null],
    ["02.2.10", "minor", null],
    ["", "minor", null],
    [undefined, "minor", null],
  ])("bumpStable(%j, %j) = %j", (version, level, expected) => {
    expect(rp.bumpStable(version, level)).toBe(expected);
  });
});

describe("planRelease", () => {
  const stableTags = ["v0.2.2", "v0.2.3", "v0.2.4", "v0.2.6", "v0.2.7", "v0.2.8", "v0.2.9", "v0.2.10"];

  it("plans the first beta on the 0.3.0 line from 0.2.10 with bump=minor", () => {
    expect(rp.planRelease({ currentVersion: "0.2.10", channel: "beta", bump: "minor", tags: stableTags })).toEqual({
      ok: true,
      channel: "beta",
      version: "0.3.0-beta.1",
      tag: "v0.3.0-beta.1",
      compareBase: "v0.2.10",
    });
  });

  it("plans the first alpha and a latest cut", () => {
    expect(
      rp.planRelease({ currentVersion: "0.2.10", channel: "alpha", bump: "minor", tags: stableTags }),
    ).toMatchObject({ ok: true, version: "0.3.0-alpha.1", tag: "v0.3.0-alpha.1" });
    expect(
      rp.planRelease({ currentVersion: "0.2.10", channel: "latest", bump: "patch", tags: stableTags }),
    ).toMatchObject({ ok: true, version: "0.2.11", tag: "v0.2.11", channel: "latest" });
    expect(
      rp.planRelease({ currentVersion: "0.2.10", channel: "latest", bump: "major", tags: stableTags }),
    ).toMatchObject({ ok: true, version: "1.0.0", tag: "v1.0.0" });
  });

  it("continues the prerelease sequence from the existing tags", () => {
    const tags = [...stableTags, "v0.3.0-beta.1", "v0.3.0-alpha.1"];
    expect(rp.planRelease({ currentVersion: "0.2.10", channel: "beta", bump: "minor", tags })).toMatchObject({
      ok: true,
      version: "0.3.0-beta.2",
    });
    expect(rp.planRelease({ currentVersion: "0.2.10", channel: "alpha", bump: "minor", tags })).toMatchObject({
      ok: true,
      version: "0.3.0-alpha.2",
    });
  });

  it("keeps the prerelease line when the current version is already a prerelease, whatever the bump", () => {
    const tags = [...stableTags, "v0.3.0-beta.1"];
    for (const bump of ["patch", "minor", "major"]) {
      expect(
        rp.planRelease({ currentVersion: "0.3.0-beta.1", channel: "beta", bump, tags }),
      ).toMatchObject({ ok: true, version: "0.3.0-beta.2", tag: "v0.3.0-beta.2", compareBase: "v0.2.10" });
    }
    // Promoting to latest drops the prerelease suffix; a new alpha line starts at 1.
    expect(
      rp.planRelease({ currentVersion: "0.3.0-beta.1", channel: "latest", bump: "patch", tags }),
    ).toMatchObject({ ok: true, version: "0.3.0", tag: "v0.3.0" });
    expect(
      rp.planRelease({ currentVersion: "0.3.0-beta.1", channel: "alpha", bump: "patch", tags }),
    ).toMatchObject({ ok: true, version: "0.3.0-alpha.1" });
  });

  it("bump=patch from a stable version stays on the 0.2.x line", () => {
    expect(rp.planRelease({ currentVersion: "0.2.10", channel: "beta", bump: "patch", tags: stableTags })).toMatchObject(
      { ok: true, version: "0.2.11-beta.1", tag: "v0.2.11-beta.1" },
    );
  });

  it("picks the highest stable tag for the compare link, by semver not lexicographically", () => {
    // Lexicographically "v0.2.9" > "v0.2.10"; numerically v0.2.10 wins.
    const tags = ["v0.2.9", "v0.2.10", "v0.3.0-beta.1", "not-a-release-tag", "vX.Y.Z"];
    expect(rp.planRelease({ currentVersion: "0.2.10", channel: "beta", bump: "minor", tags })).toMatchObject({
      ok: true,
      compareBase: "v0.2.10",
    });
  });

  it("fails closed on bad inputs", () => {
    const bad = [
      { currentVersion: "0.2.10", channel: "next", bump: "minor" },
      { currentVersion: "0.2.10", channel: "beta", bump: "prerelease" },
      { currentVersion: "dev", channel: "beta", bump: "minor" },
      { currentVersion: "0.2", channel: "beta", bump: "minor" },
      { currentVersion: "v0.2.10", channel: "beta", bump: "minor" },
      { currentVersion: 210, channel: "beta", bump: "minor" },
      { currentVersion: undefined, channel: "beta", bump: "minor" },
    ];
    for (const input of bad) {
      const plan = rp.planRelease({ tags: stableTags, ...input });
      expect(plan.ok, JSON.stringify(input)).toBe(false);
      if (!plan.ok) expect(plan.errors.length).toBeGreaterThan(0);
    }
  });

  it("fails closed on a tag collision it cannot plan around", () => {
    // latest promotion whose tag already exists. Prerelease numbers are
    // always planned one past the highest existing tag, so only `latest`
    // can collide.
    const plan = rp.planRelease({ currentVersion: "0.3.0-beta.1", channel: "latest", bump: "patch", tags: [...stableTags, "v0.3.0"] });
    expect(plan.ok).toBe(false);
    if (!plan.ok) expect(plan.errors.join(" ")).toContain("tag v0.3.0 already exists");
  });

  it("fails closed at the prerelease number cap and without a stable tag", () => {
    const capped = rp.planRelease({
      currentVersion: "0.2.10",
      channel: "beta",
      bump: "minor",
      tags: [...stableTags, "v0.3.0-beta.999999999"],
    });
    expect(capped.ok).toBe(false);
    if (!capped.ok) expect(capped.errors.join(" ")).toContain("no prerelease number left");

    const noStable = rp.planRelease({ currentVersion: "0.1.0", channel: "beta", bump: "minor", tags: ["v0.1.0-alpha.1"] });
    expect(noStable.ok).toBe(false);
    if (!noStable.ok) expect(noStable.errors.join(" ")).toContain("no previous stable release tag");
  });
});

describe("transformChangelog", () => {
  const base = { version: "0.3.0-beta.1", date: "2026-12-31", compareBase: "v0.2.10" };

  it("moves the Unreleased items into the new section and fixes the links", () => {
    const result = rp.transformChangelog({ changelog: CHANGELOG_WITH_CONTENT, ...base });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.changelog).toBe(
      [
        "# Changelog",
        "",
        "## [Unreleased]",
        "",
        "## [0.3.0-beta.1] - 2026-12-31",
        "",
        "### Added",
        "",
        "- Release channels machinery.",
        "",
        "### Fixed",
        "",
        "- A fix.",
        "",
        "## [0.2.10] - 2026-12-28",
        "",
        "### Added",
        "",
        "- Previous release.",
        "",
        "[Unreleased]: https://github.com/agentreel/agent/compare/v0.3.0-beta.1...HEAD",
        "[0.3.0-beta.1]: https://github.com/agentreel/agent/compare/v0.2.10...v0.3.0-beta.1",
        "[0.2.10]: https://github.com/agentreel/agent/compare/v0.2.9...v0.2.10",
        "",
      ].join("\n"),
    );
    expect(result.section).toBe(["### Added", "", "- Release channels machinery.", "", "### Fixed", "", "- A fix."].join("\n"));
  });

  it("passes the moved section to renderReleaseNotes as the GitHub release body", () => {
    const result = rp.transformChangelog({ changelog: CHANGELOG_WITH_CONTENT, ...base });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(rp.renderReleaseNotes({ version: "0.3.0-beta.1", section: result.section })).toBe(
      "## What's new in 0.3.0-beta.1\n\n### Added\n\n- Release channels machinery.\n\n### Fixed\n\n- A fix.\n",
    );
  });

  it("fails closed when the shape is not exactly what it expects", () => {
    const bad = [
      // Version section already present.
      { changelog: CHANGELOG_WITH_CONTENT.replace("## [0.2.10]", "## [0.3.0-beta.1] - 2026-12-01\n\n## [0.2.10]"), ...base },
      // No Unreleased heading.
      { changelog: CHANGELOG_WITH_CONTENT.replace("## [Unreleased]", "## [Something else]"), ...base },
      // Empty Unreleased section.
      { changelog: CHANGELOG_WITH_CONTENT.replace("### Added\n\n- Release channels machinery.\n\n### Fixed\n\n- A fix.\n\n", ""), ...base },
      // Bad date.
      { changelog: CHANGELOG_WITH_CONTENT, ...base, date: "2026-12-31 " },
      // Bad compareBase.
      { changelog: CHANGELOG_WITH_CONTENT, ...base, compareBase: "0.2.10" },
      // Bad version.
      { changelog: CHANGELOG_WITH_CONTENT, ...base, version: "0.3.0-beta.0" },
      // No [Unreleased] link line at all.
      { changelog: CHANGELOG_WITH_CONTENT.replace("[Unreleased]: https://github.com/agentreel/agent/compare/v0.2.10...HEAD\n", ""), ...base },
    ];
    for (const input of bad) {
      const result = rp.transformChangelog(input);
      expect(result.ok, JSON.stringify(input.changelog.slice(0, 60))).toBe(false);
      if (!result.ok) expect(result.errors.length).toBeGreaterThan(0);
    }
  });
});

// End-to-end: the real release-prepare.mjs against a throwaway repo layout,
// with git replaced by a stub so nothing touches a remote. The plan, the file
// surgery and release-check.mjs are the real ones.
describe("release-prepare.mjs", () => {
  let root: string;
  afterEach(() => {
    if (root) rmSync(root, { recursive: true, force: true });
  });

  function fixture() {
    root = mkdtempSync(join(tmpdir(), "ar-prepare-"));
    mkdirSync(join(root, "scripts"));
    for (const f of ["release-channel.mjs", "release-plan.mjs", "release-check.mjs", "release-prepare.mjs"]) {
      copyFileSync(join(repoScripts, f), join(root, "scripts", f));
    }
    mkdirSync(join(root, "apps/local-agent"), { recursive: true });
    writeFileSync(
      join(root, "apps/local-agent/package.json"),
      `${JSON.stringify({ name: "@agentreel/agent", version: "0.2.10" }, null, 2)}\n`,
    );
    // provision.sh ships with the release tag; its drift guard in
    // provision.test.sh pins SCRIPT_VERSION to the package version.
    writeFileSync(
      join(root, "scripts/provision.sh"),
      ['#!/usr/bin/env bash', 'SCRIPT_VERSION="0.2.10"', 'printf "%s\\n" "$SCRIPT_VERSION"', ""].join("\n"),
    );
    writeFileSync(join(root, "CHANGELOG.md"), CHANGELOG_WITH_CONTENT);
    mkdirSync(join(root, ".github/release-notes"), { recursive: true });
    writeFileSync(join(root, ".github/release-notes/v0.2.10.md"), "## What's new in 0.2.10\n\n- x\n");

    const bin = join(root, "stub-bin");
    mkdirSync(bin);
    // git stub: records every invocation; `tag -l` answers with the fixture
    // tags; everything else (config/add/commit/push/tag -a) succeeds.
    writeFileSync(
      join(bin, "git"),
      [
        "#!/usr/bin/env bash",
        'echo "git $*" >> "${STUB_GIT_LOG}"',
        'if [ "$1" = tag ] && [ "$2" = -l ]; then',
        '  printf "%s\\n" "${STUB_TAGS}"',
        "  exit 0",
        "fi",
        "exit 0",
        "",
      ].join("\n"),
    );
    chmodSync(join(bin, "git"), 0o755);
    return bin;
  }

  function run(bin: string, env: Record<string, string> = {}) {
    const outputFile = join(root, "gh-output.txt");
    writeFileSync(outputFile, "");
    const gitLog = join(root, "git-log.txt");
    writeFileSync(gitLog, "");
    return spawnSync(
      process.execPath,
      [join(root, "scripts/release-prepare.mjs")],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH ?? ""}`,
          REPO_ROOT: root,
          GITHUB_REF: "refs/heads/main",
          GITHUB_OUTPUT: outputFile,
          STUB_GIT_LOG: gitLog,
          STUB_TAGS: "v0.2.9\nv0.2.10",
          ...env,
        },
      },
    );
  }

  const readGitLog = () => readFileSync(join(root, "git-log.txt"), "utf8");

  it("cuts the first beta in one run: files applied, checked, committed, tagged and pushed", () => {
    const bin = fixture();
    const r = run(bin, { RELEASE_CHANNEL: "beta", RELEASE_BUMP: "minor" });
    expect(r.status, r.stderr).toBe(0);

    const today = new Date().toISOString().slice(0, 10);
    const pkg = JSON.parse(readFileSync(join(root, "apps/local-agent/package.json"), "utf8"));
    expect(pkg.version).toBe("0.3.0-beta.1");

    const changelog = readFileSync(join(root, "CHANGELOG.md"), "utf8");
    expect(changelog).toContain(`## [0.3.0-beta.1] - ${today}`);
    expect(changelog).toContain("[0.3.0-beta.1]: https://github.com/agentreel/agent/compare/v0.2.10...v0.3.0-beta.1");
    expect(changelog).toContain("[Unreleased]: https://github.com/agentreel/agent/compare/v0.3.0-beta.1...HEAD");
    // The Unreleased items moved out; the heading stays for the next cycle.
    expect(changelog).toMatch(/## \[Unreleased\]\n\n## \[0\.3\.0-beta\.1\]/);

    const notes = readFileSync(join(root, ".github/release-notes/v0.3.0-beta.1.md"), "utf8");
    expect(notes).toBe(`## What's new in 0.3.0-beta.1\n\n### Added\n\n- Release channels machinery.\n\n### Fixed\n\n- A fix.\n`);
    // provision.sh's SCRIPT_VERSION tracks the package version (drift guard).
    const provision = readFileSync(join(root, "scripts/provision.sh"), "utf8");
    expect(provision).toContain('SCRIPT_VERSION="0.3.0-beta.1"');

    const outputs = readFileSync(join(root, "gh-output.txt"), "utf8");
    expect(outputs).toContain("channel=beta\n");
    expect(outputs).toContain("version=0.3.0-beta.1\n");
    expect(outputs).toContain("tag=v0.3.0-beta.1\n");

    const gitLog = readGitLog();
    expect(gitLog).toContain("git commit -m chore(release): 0.3.0-beta.1");
    expect(gitLog).toContain("git push origin HEAD:refs/heads/main");
    expect(gitLog).toContain("git tag -a v0.3.0-beta.1");
    expect(gitLog).toContain("git push origin refs/tags/v0.3.0-beta.1");
    // The push order matters: main first, then the tag.
    expect(gitLog.indexOf("HEAD:refs/heads/main")).toBeLessThan(gitLog.indexOf("tag -a v0.3.0-beta.1"));
    expect(gitLog.indexOf("tag -a v0.3.0-beta.1")).toBeLessThan(gitLog.indexOf("refs/tags/v0.3.0-beta.1"));
  });

  it("cuts a latest promotion from a prerelease current version", () => {
    const bin = fixture();
    // Rewrite the fixture to a prerelease current version with its files.
    writeFileSync(
      join(root, "apps/local-agent/package.json"),
      `${JSON.stringify({ name: "@agentreel/agent", version: "0.3.0-beta.1" }, null, 2)}\n`,
    );
    writeFileSync(
      join(root, "scripts/provision.sh"),
      '#!/usr/bin/env bash\nSCRIPT_VERSION="0.3.0-beta.1"\n',
    );
    writeFileSync(
      join(root, "CHANGELOG.md"),
      CHANGELOG_WITH_CONTENT.replace(
        "[Unreleased]: https://github.com/agentreel/agent/compare/v0.2.10...HEAD",
        "[Unreleased]: https://github.com/agentreel/agent/compare/v0.3.0-beta.1...HEAD",
      ),
    );

    const r = run(bin, {
      RELEASE_CHANNEL: "latest",
      RELEASE_BUMP: "patch",
      STUB_TAGS: "v0.2.9\nv0.2.10\nv0.3.0-beta.1",
    });
    expect(r.status, r.stderr).toBe(0);
    const pkg = JSON.parse(readFileSync(join(root, "apps/local-agent/package.json"), "utf8"));
    expect(pkg.version).toBe("0.3.0");
    expect(readFileSync(join(root, "scripts/provision.sh"), "utf8")).toContain('SCRIPT_VERSION="0.3.0"');
    expect(readFileSync(join(root, "gh-output.txt"), "utf8")).toContain("tag=v0.3.0\n");
  });

  it("fails closed, leaving the tree untouched, when the release notes file already exists", () => {
    const bin = fixture();
    // A half-manual state: the notes file for the planned version exists but
    // the CHANGELOG has no section for it yet.
    writeFileSync(join(root, ".github/release-notes/v0.3.0-beta.1.md"), "half-written\n");
    const pkgBefore = readFileSync(join(root, "apps/local-agent/package.json"), "utf8");
    const changelogBefore = readFileSync(join(root, "CHANGELOG.md"), "utf8");
    const r = run(bin, { RELEASE_CHANNEL: "beta", RELEASE_BUMP: "minor" });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("already exists");
    expect(readFileSync(join(root, "apps/local-agent/package.json"), "utf8")).toBe(pkgBefore);
    expect(readFileSync(join(root, "CHANGELOG.md"), "utf8")).toBe(changelogBefore);
    expect(readGitLog()).not.toContain("git commit");
  });

  it("fails closed when provision.sh SCRIPT_VERSION has drifted from the package version", () => {
    const bin = fixture();
    writeFileSync(join(root, "scripts/provision.sh"), '#!/usr/bin/env bash\nSCRIPT_VERSION="0.2.9"\n');
    const pkgBefore = readFileSync(join(root, "apps/local-agent/package.json"), "utf8");
    const r = run(bin, { RELEASE_CHANNEL: "beta", RELEASE_BUMP: "minor" });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("SCRIPT_VERSION");
    expect(readFileSync(join(root, "apps/local-agent/package.json"), "utf8")).toBe(pkgBefore);
    expect(readGitLog()).not.toContain("git commit");
  });
  it("refuses to run from any ref other than main, before touching anything", () => {
    const bin = fixture();
    const before = readFileSync(join(root, "apps/local-agent/package.json"), "utf8");
    const r = run(bin, { RELEASE_CHANNEL: "beta", RELEASE_BUMP: "minor", GITHUB_REF: "refs/heads/feat/x" });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("refs/heads/main");
    expect(readFileSync(join(root, "apps/local-agent/package.json"), "utf8")).toBe(before);
    // The ref check runs before any git call, file write or output.
    expect(readGitLog()).toBe("");
  });

  it("refuses unknown channels and bump levels", () => {
    const bin = fixture();
    const before = readFileSync(join(root, "CHANGELOG.md"), "utf8");
    for (const env of [
      { RELEASE_CHANNEL: "next", RELEASE_BUMP: "minor" },
      { RELEASE_CHANNEL: "beta", RELEASE_BUMP: "prerelease" },
      { RELEASE_CHANNEL: "", RELEASE_BUMP: "minor" },
    ]) {
      const r = run(bin, env);
      expect(r.status, JSON.stringify(env)).toBe(1);
      expect(readFileSync(join(root, "CHANGELOG.md"), "utf8")).toBe(before);
    }
  });

  it("fails closed when the planned version is already tagged", () => {
    const bin = fixture();
    const before = readFileSync(join(root, "apps/local-agent/package.json"), "utf8");
    // A latest cut whose tag already exists. Prerelease cuts always plan one
    // past the highest existing number, so only latest can collide.
    const r = run(bin, {
      RELEASE_CHANNEL: "latest",
      RELEASE_BUMP: "patch",
      STUB_TAGS: "v0.2.9\nv0.2.10\nv0.2.11",
    });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("tag v0.2.11 already exists");
    expect(readFileSync(join(root, "apps/local-agent/package.json"), "utf8")).toBe(before);
    expect(readGitLog()).not.toContain("git commit");
  });
});