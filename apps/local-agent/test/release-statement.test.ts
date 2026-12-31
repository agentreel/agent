/**
 * Tests for the agent side of #73 (server-recorded unlink): verification of
 * signed org release statements, and the two commands that consume one —
 * `logout --release-statement` (clears the user-writable marker copy) and
 * `managed install --release-statement` (clears the root-owned copy).
 * The web producer is a follow-up issue; the contract pinned here is the one
 * that issue specifies (same Ed25519 key material and signing shape as the
 * policy signature, domain-separated context).
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Policy } from "../src/policy/types.js";
import { signReleaseForTest, trustTestKeyA, keysFor, TEST_KEY_A, TEST_KEY_B, signedCacheEntry } from "./policy-signing-helper.js";

const testHome = mkdtempSync(join(tmpdir(), "agentreel-release-"));
process.env.HOME = testHome;

const rel = await import("../src/policy/release-statement.js");
const { policySigningInput } = await import("../src/policy/signature.js");
const sticky = await import("../src/policy/enforcing-org-state.js");
const paths = await import("../src/paths.js");
const cache = await import("../src/policy/cache.js");
const auth = await import("../src/commands/auth.js");
const managedCmd = await import("../src/commands/managed.js");
const { underRoot } = await import("../src/managed/install.js");

const dir = join(testHome, "ar");

function policy(overrides: Partial<Policy> = {}): Policy {
  return {
    version: 1,
    etag: "etag-rel",
    workspace_id: "org_acme",
    org_id: "org_acme",
    org_name: "Acme Corp",
    org_slug: "acme",
    updated_at: "2026-12-30T00:00:00Z",
    mode: "enforce",
    offline: "last_known",
    builtin: {},
    custom: [],
    allow: { commands: [], paths: [], repos: [] },
    ...overrides,
  };
}

function statement(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 1,
    type: "agentreel.org_release",
    org_id: "org_acme",
    org_name: "Acme Corp",
    released_by: { user_id: "u_admin", email: "admin@acme.test" },
    released_at: "2026-12-30T00:00:00.000Z",
    reason: "employee offboarded",
    ...overrides,
  };
}

function writeStatement(name: string, body: unknown): string {
  const p = join(dir, name);
  writeFileSync(p, typeof body === "string" ? body : JSON.stringify(body));
  return p;
}

beforeAll(() => {
  trustTestKeyA();
});

beforeEach(() => {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
});

describe("release statement verification", () => {
  const keys = keysFor(TEST_KEY_A);

  it("verifies a statement signed with a pinned key", () => {
    const raw = signReleaseForTest(statement());
    const check = rel.verifyReleaseStatement(raw, keys);
    expect(check.ok).toBe(true);
    if (check.ok) expect(check.statement.org_id).toBe("org_acme");
  });

  it("rejects a tampered payload (edited reason)", () => {
    const raw = signReleaseForTest(statement());
    (raw as { reason: string }).reason = "let me out";
    expect(rel.verifyReleaseStatement(raw, keys)).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("rejects a statement signed with a key that is not pinned", () => {
    const raw = signReleaseForTest(statement(), { key: TEST_KEY_B });
    expect(rel.verifyReleaseStatement(raw, keys)).toEqual({ ok: false, reason: "unknown_key_id" });
  });

  it("covers every top-level field: an unsigned extra field invalidates the signature", () => {
    const raw = signReleaseForTest(statement());
    (raw as Record<string, unknown>).force_clear = true;
    expect(rel.verifyReleaseStatement(raw, keys)).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("rejects malformed statements", () => {
    const bad: Array<Record<string, unknown>> = [
      { ...statement(), version: 2 },
      { ...statement(), type: "agentreel.something_else" },
      { ...statement(), org_id: "  " },
      { ...statement(), released_at: "not a date" },
      { ...statement(), released_by: "u_admin" },
      { ...statement(), reason: 42 },
      { version: 1 },
      null,
      "statement",
    ];
    for (const body of bad) {
      // Sign it anyway so structural checks are what reject it.
      const raw = body !== null && typeof body === "object" && !Array.isArray(body)
        ? signReleaseForTest(body as object)
        : body;
      expect(rel.verifyReleaseStatement(raw, keys)).toEqual({ ok: false, reason: "malformed_statement" });
    }
  });

  it("rejects malformed signatures", () => {
    const raw = signReleaseForTest(statement());
    const sig = (raw as { signature: Record<string, unknown> }).signature;
    expect(rel.verifyReleaseStatement({ ...raw, signature: { ...sig, alg: "HS256" } }, keys)).toEqual({
      ok: false,
      reason: "malformed_signature",
    });
    expect(rel.verifyReleaseStatement({ ...raw, signature: { ...sig, value: "short" } }, keys)).toEqual({
      ok: false,
      reason: "malformed_signature",
    });
    expect(rel.verifyReleaseStatement({ ...raw, signature: undefined }, keys)).toEqual({
      ok: false,
      reason: "malformed_signature",
    });
  });

  it("verifyReleaseStatementFile reports read and parse failures", () => {
    expect(rel.verifyReleaseStatementFile(join(dir, "missing.json"), keys)).toEqual({
      ok: false,
      reason: "cannot_read",
    });
    const badJson = writeStatement("bad.json", "{not json");
    expect(rel.verifyReleaseStatementFile(badJson, keys)).toEqual({ ok: false, reason: "invalid_json" });
  });

  it("verifyReleaseStatementFile enforces the org match", () => {
    const path = writeStatement("ok.json", signReleaseForTest(statement()));
    expect(rel.verifyReleaseStatementFile(path, keys, { org_id: "org_acme" }).ok).toBe(true);
    expect(rel.verifyReleaseStatementFile(path, keys, { org_id: "org_other" })).toEqual({
      ok: false,
      reason: "org_mismatch",
    });
    expect(rel.verifyReleaseStatementFile(path, keys, { org_id: null })).toEqual({
      ok: false,
      reason: "org_mismatch",
    });
  });

  it("the release context is domain-separated from the policy signature", () => {
    // A policy body signed under the policy context must not verify as a
    // release statement even when the shape is close.
    const raw = signReleaseForTest(statement());
    expect(rel.releaseSigningInput(raw)).not.toContain(policySigningInput(raw));
    expect(rel.RELEASE_STATEMENT_CONTEXT).not.toBe("agentreel-policy-sig-v1");
  });
});

describe("logout --release-statement (#73)", () => {
  function seedLinked(): void {
    mkdirSync(paths.agentreelDir(), { recursive: true });
    writeFileSync(
      paths.configPath(),
      JSON.stringify({ apiBaseUrl: "https://api.agentreel.dev", apiKey: "ar_live_testonly", schemaVersion: 1 }),
    );
    cache.writeCachedPolicyAtomic(signedCacheEntry(policy(), Date.now()), paths.policyPath());
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);
  }

  function cleanupLinked(): void {
    rmSync(paths.agentreelDir(), { recursive: true, force: true });
    rmSync(paths.policyPath(), { force: true });
    rmSync(paths.enforcingOrgStatePath(), { force: true });
  }

  let logSpy: ReturnType<typeof vi.spyOn>;
  let errSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
    cleanupLinked();
  });

  it("a verified release clears the marker and logs out", async () => {
    seedLinked();
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    await auth.logoutCommand({ releaseStatementPath: path });
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(false);
    expect(existsSync(paths.policyPath())).toBe(false);
    const cfg = JSON.parse(readFileSync(paths.configPath(), "utf8"));
    expect(cfg.apiKey).toBeUndefined();
    expect(logSpy.mock.calls.flat().join("\n")).toContain("release verified");
    expect(cache.loadEffectivePolicy().source).not.toBe("enforced_lockdown");
  });

  it("an invalid statement refuses the whole logout and changes nothing", async () => {
    seedLinked();
    const raw = signReleaseForTest(statement());
    (raw as { reason: string }).reason = "tampered";
    const path = writeStatement("bad.json", raw);
    const exitSpy = vi.spyOn(process, "exit").mockImplementation((() => {
      throw new Error("EXIT_CALLED");
    }) as never);
    try {
      await expect(auth.logoutCommand({ releaseStatementPath: path })).rejects.toThrow("EXIT_CALLED");
    } finally {
      exitSpy.mockRestore();
    }
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);
    const cfg = JSON.parse(readFileSync(paths.configPath(), "utf8"));
    expect(cfg.apiKey).toBe("ar_live_testonly");
    expect(errSpy.mock.calls.flat().join("\n")).toContain("bad_signature");
  });

  it("a statement for another org is refused", async () => {
    seedLinked();
    const path = writeStatement("other-org.json", signReleaseForTest(statement({ org_id: "org_other" })));
    const exitSpy = vi.spyOn(process, "exit").mockImplementation((() => {
      throw new Error("EXIT_CALLED");
    }) as never);
    try {
      await expect(auth.logoutCommand({ releaseStatementPath: path })).rejects.toThrow("EXIT_CALLED");
    } finally {
      exitSpy.mockRestore();
    }
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);
    expect(errSpy.mock.calls.flat().join("\n")).toContain("org_mismatch");
  });

  it("a missing statement file refuses the logout", async () => {
    seedLinked();
    const exitSpy = vi.spyOn(process, "exit").mockImplementation((() => {
      throw new Error("EXIT_CALLED");
    }) as never);
    try {
      await expect(auth.logoutCommand({ releaseStatementPath: join(dir, "nope.json") })).rejects.toThrow("EXIT_CALLED");
    } finally {
      exitSpy.mockRestore();
    }
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);
    expect(errSpy.mock.calls.flat().join("\n")).toContain("cannot_read");
  });

  it("with no marker, a valid statement is a no-op and the logout proceeds", async () => {
    mkdirSync(paths.agentreelDir(), { recursive: true });
    writeFileSync(
      paths.configPath(),
      JSON.stringify({ apiBaseUrl: "https://api.agentreel.dev", apiKey: "ar_live_testonly", schemaVersion: 1 }),
    );
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    await auth.logoutCommand({ releaseStatementPath: path });
    expect(logSpy.mock.calls.flat().join("\n")).toContain("nothing to release");
    const cfg = JSON.parse(readFileSync(paths.configPath(), "utf8"));
    expect(cfg.apiKey).toBeUndefined();
  });

  it("without the flag the marker is kept (unchanged behaviour)", async () => {
    seedLinked();
    await auth.logoutCommand();
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);
    expect(logSpy.mock.calls.flat().join("\n")).toContain("high-risk actions stay blocked");
  });
});

describe("managed install --release-statement (#73)", () => {
  const USER = "/home/alice";
  const HOOK = "/usr/local/bin/agentreel";
  let root: string;
  let lines: string[];

  const quiet = () => ({
    log: (l: string) => lines.push(l),
    error: (l: string) => lines.push(l),
    isTTY: true,
    ancestry: () => [],
  });

  const userMarkerPath = () => join(underRoot(root, USER), ".local", "state", "agentreel", "enforcing-org.json");
  const systemMarkerPath = () => join(root, "etc", "agentreel", "enforcing-org.json");

  function seedRootCopy(orgId = "org_acme"): void {
    sticky.writeEnforcingOrgState(systemMarkerPath(), { org_id: orgId, workspace_id: "ws_acme" }, {
      signedAt: "2026-12-01T00:00:00.000Z",
    });
  }

  function seedUserCopy(orgId = "org_acme"): void {
    sticky.writeEnforcingOrgState(userMarkerPath(), { org_id: orgId, workspace_id: "ws_acme" }, {
      signedAt: "2026-12-01T00:00:00.000Z",
    });
  }

  const run = (opts: Record<string, unknown> = {}, env: NodeJS.ProcessEnv = { HOME: USER }) =>
    managedCmd.managedInstallCommand({ root, hookCommand: HOOK, platform: "linux", ...opts }, { ...quiet(), uid: 1000, env });

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "agentreel-release-managed-"));
    lines = [];
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it("a verified release removes the root-owned copy and does not re-stage it", () => {
    seedRootCopy();
    seedUserCopy();
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    expect(run({ releaseStatementPath: path })).toBe(0);
    expect(existsSync(systemMarkerPath())).toBe(false);
    // The user copy is not the installer's to clear, and re-staging it would
    // undo the release, so this run must not stage anything.
    expect(existsSync(userMarkerPath())).toBe(true);
    const out = lines.join("\n");
    expect(out).toContain("removed the root-owned enforcing marker");
    expect(out).toContain("agentreel logout --release-statement");
    // The managed policy files were still installed.
    expect(existsSync(join(root, "etc", "claude-code", "managed-settings.json"))).toBe(true);
  });

  it("a verified release without a user copy leaves nothing behind", () => {
    seedRootCopy();
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    expect(run({ releaseStatementPath: path })).toBe(0);
    expect(existsSync(systemMarkerPath())).toBe(false);
    const out = lines.join("\n");
    expect(out).toContain("removed the root-owned enforcing marker");
    expect(out).not.toContain("agentreel logout --release-statement");
  });

  it("an invalid statement refuses the whole run and writes nothing", () => {
    seedRootCopy();
    const raw = signReleaseForTest(statement());
    (raw as { reason: string }).reason = "tampered";
    const path = writeStatement("bad.json", raw);
    expect(run({ releaseStatementPath: path })).toBe(1);
    expect(existsSync(systemMarkerPath())).toBe(true);
    expect(existsSync(join(root, "etc", "claude-code", "managed-settings.json"))).toBe(false);
    expect(lines.join("\n")).toContain("bad_signature");
  });

  it("a statement for another org is refused", () => {
    seedRootCopy("org_other");
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    expect(run({ releaseStatementPath: path })).toBe(1);
    expect(existsSync(systemMarkerPath())).toBe(true);
    expect(lines.join("\n")).toContain("org_mismatch");
  });

  it("with no root-owned copy, the release is a no-op note and install proceeds", () => {
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    expect(run({ releaseStatementPath: path })).toBe(0);
    expect(existsSync(systemMarkerPath())).toBe(false);
    expect(lines.join("\n")).toContain("nothing to clear");
    expect(existsSync(join(root, "etc", "claude-code", "managed-settings.json"))).toBe(true);
  });

  it("dry run reports the removal and writes nothing", () => {
    seedRootCopy();
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    expect(run({ releaseStatementPath: path, dryRun: true })).toBe(0);
    expect(existsSync(systemMarkerPath())).toBe(true);
    expect(existsSync(join(root, "etc", "claude-code", "managed-settings.json"))).toBe(false);
    expect(lines.join("\n")).toContain("would remove the root-owned enforcing marker");
  });

  it("a later plain run re-stages the root copy from the user's state (two-step release)", () => {
    seedRootCopy();
    seedUserCopy();
    const path = writeStatement("release.json", signReleaseForTest(statement()));
    expect(run({ releaseStatementPath: path })).toBe(0);
    expect(existsSync(systemMarkerPath())).toBe(false);
    // Until the user clears their own copy, a plain installer run would put
    // the root copy straight back — the warning above tells them to run
    // `logout --release-statement` first.
    expect(run()).toBe(0);
    expect(existsSync(systemMarkerPath())).toBe(true);
  });
});