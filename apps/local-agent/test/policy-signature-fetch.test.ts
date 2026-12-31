/**
 * Signed policy test plan (SCOPE.md section 4, cases 1 to 11). Verified paths
 * use suite test keys through setPolicyKeysForTesting, never the shipped table.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as cache from "../src/policy/cache.js";
import * as stickyState from "../src/policy/enforcing-org-state.js";
import { fetchPolicy, type FetchPolicyResult } from "../src/policy/fetch.js";
import { enforcePreExec } from "../src/policy/enforce.js";
import { setPolicyKeysForTesting } from "../src/policy/pinned-keys.js";
import { policyStatusLines } from "../src/policy/signature-status.js";
import { formatDoctorReport, inspectDoctorState } from "../src/commands/doctor.js";
import type { Policy } from "../src/policy/types.js";
import type { AgentConfig } from "../src/config.js";
import { keysFor, signPolicyForTest, TEST_KEY_A, TEST_KEY_B } from "./policy-signing-helper.js";

type Json = Record<string, unknown>;
const root = mkdtempSync(join(tmpdir(), "agentreel-sig-"));
let dir = "";
let cachePath = "";
let guardConfigPath = "";
const T0 = 1_764_600_000_000;
const HOUR = 3_600_000;
const config: AgentConfig = { apiBaseUrl: "https://api.agentreel.dev", apiKey: "ar_live_test", schemaVersion: 1 };

let n = 0;
beforeEach(() => {
  n += 1;
  dir = join(root, `case-${n}`);
  cachePath = join(dir, "policy.json");
  guardConfigPath = join(dir, "guard-config.json");
  setPolicyKeysForTesting(keysFor(TEST_KEY_A));
});
afterAll(() => {
  setPolicyKeysForTesting(null);
  rmSync(root, { recursive: true, force: true });
});

function orgPolicy(overrides: Partial<Policy> = {}): Policy {
  return {
    version: 1,
    etag: "p1-aaaaaaaaaaaaaaaaaaaaaaaa",
    workspace_id: "org_acme",
    org_id: "org_acme",
    org_name: "Acme Corp",
    org_slug: "acme",
    updated_at: "2026-11-27T00:00:00Z",
    mode: "enforce",
    offline: "last_known",
    builtin: { FS001: { enabled: true, action: "block", severity: "critical" } },
    custom: [
      {
        id: "cust_block_sudo",
        name: "Block sudo",
        enabled: true,
        version: 1,
        message: "No sudo",
        when: [{ field: "command", op: "starts_with", value: "sudo " }],
        action: "block",
        severity: "high",
      },
    ],
    allow: { commands: [], paths: [], repos: [] },
    ...overrides,
  };
}

interface Reply {
  status: number;
  body?: unknown;
  etag?: string;
}
const seen: Array<string | undefined> = [];

async function fetchWith(reply: Reply, now = T0): Promise<FetchPolicyResult> {
  return fetchPolicy({
    config,
    cachePath,
    now: () => now,
    log: () => {},
    fetchImpl: (async (_url: string, init: RequestInit) => {
      seen.push((init.headers as Record<string, string>)["if-none-match"]);
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (reply.etag !== undefined) headers.etag = reply.etag;
      return new Response(reply.status === 304 ? null : JSON.stringify(reply.body), {
        status: reply.status,
        headers,
      });
    }) as unknown as typeof fetch,
  });
}

const signed = (p: Policy, opts: Parameters<typeof signPolicyForTest>[1] = {}) => signPolicyForTest(p, opts);
const rawFile = () => JSON.parse(readFileSync(cachePath, "utf8")) as Json;
const marker = () => cache.readEnforcementMarker(cachePath);
const load = () => cache.loadEffectivePolicy({ cachePath, guardConfigPath });
const rejection = () => cache.readPolicyRejection(cachePath);
async function sudoPermitted(command = "sudo ls"): Promise<boolean> {
  const out = await enforcePreExec(
    { sessionId: "s", tool: "claude-code", toolName: "Bash", command },
    { cachePath, guardConfigPath, config, recordDecision: () => {}, log: () => {} },
  );
  return out.permitted;
}
function doctorText(): string {
  return formatDoctorReport(
    inspectDoctorState({
      cachePath,
      guardConfigPath,
      claudeSettingsPath: join(dir, "missing-claude.json"),
      cursorHooksPath: join(dir, "missing-cursor.json"),
      config,
    }),
  );
}
async function installVerifiedEnforce(p = orgPolicy(), signedAt = "2026-12-01T10:00:00.000Z") {
  const r = await fetchWith({ status: 200, body: signed(p, { signedAt }) });
  expect(r.status).toBe("updated");
  return r;
}

describe("1. valid signed policy", () => {
  it("installs a verified enforce policy, caches the signed body, writes a v2 marker", async () => {
    const r = await installVerifiedEnforce();
    expect(r.status === "updated" && r.verified).toBe(true);
    const file = rawFile();
    expect((file.signed as Json).signature).toMatchObject({ key_id: TEST_KEY_A.keyId });
    expect(file.verified_at).toBe(T0);
    expect(marker()).toMatchObject({ version: 2, verified_key_id: TEST_KEY_A.keyId });
    const loaded = load();
    expect(loaded).toMatchObject({ source: "server_cache", verification: "verified", keyId: TEST_KEY_A.keyId });
    expect(await sudoPermitted()).toBe(false);
    expect(doctorText()).toContain(`verified (key ${TEST_KEY_A.keyId}`);
  });
});

describe("2. tampered body", () => {
  it.each([
    ["mode flipped to observe", (b: Json) => { b.mode = "observe"; }],
    ["allow list widened", (b: Json) => { (b.allow as { commands: string[] }).commands.push("sudo ls"); }],
    ["fetched_at changed", (b: Json) => { b.fetched_at = "2030-01-01T00:00:00.000Z"; }],
    ["unknown field added", (b: Json) => { b.extra = true; }],
    ["signed_at changed", (b: Json) => { (b.signature as Json).signed_at = "2030-01-01T00:00:00.000Z"; }],
  ])("%s: rejected, verified cache and marker unchanged, sidecar signature_invalid", async (_n, mutate) => {
    await installVerifiedEnforce();
    const before = readFileSync(cachePath, "utf8");
    const markerBefore = marker();
    const body = signed(orgPolicy({ etag: "p1-bbbbbbbbbbbbbbbbbbbbbbbb" }), { signedAt: "2026-12-01T11:00:00.000Z" });
    mutate(body);
    const r = await fetchWith({ status: 200, body }, T0 + HOUR);
    expect(r.status).toBe("invalid_policy");
    expect(r.status === "invalid_policy" && r.signatureRejected?.reason).toBe("bad_signature");
    expect(readFileSync(cachePath, "utf8")).toBe(before);
    expect(marker()).toEqual(markerBefore);
    expect(rejection()).toMatchObject({ reason: "signature_invalid", signature_reason: "bad_signature" });
    expect(await sudoPermitted()).toBe(false);
  });
});

describe("3. key id problems", () => {
  it("unknown key id, key id swapped to another pinned key, and a bad pin entry are all rejected", async () => {
    await installVerifiedEnforce();
    const before = readFileSync(cachePath, "utf8");
    const byB = signed(orgPolicy({ mode: "observe", etag: "p1-cccccccccccccccccccccccc" }), { key: TEST_KEY_B });
    let r = await fetchWith({ status: 200, body: byB }, T0 + HOUR);
    expect(r.status === "invalid_policy" && r.signatureRejected?.reason).toBe("unknown_key_id");

    setPolicyKeysForTesting(keysFor(TEST_KEY_A, TEST_KEY_B));
    const swapped = signed(orgPolicy({ mode: "observe", etag: "p1-cccccccccccccccccccccccc" }), {
      key: TEST_KEY_B,
      keyId: TEST_KEY_A.keyId,
    });
    r = await fetchWith({ status: 200, body: swapped }, T0 + HOUR);
    expect(r.status === "invalid_policy" && r.signatureRejected?.reason).toBe("bad_signature");

    // A pin entry whose bytes do not hash to its id is dropped, so B is unknown again.
    setPolicyKeysForTesting({ ...keysFor(TEST_KEY_A), [TEST_KEY_B.keyId]: TEST_KEY_A.publicKeyB64url });
    r = await fetchWith({ status: 200, body: byB }, T0 + HOUR);
    expect(r.status === "invalid_policy" && r.signatureRejected?.reason).toBe("unknown_key_id");
    expect(readFileSync(cachePath, "utf8")).toBe(before);
  });
});

describe("4. missing signature", () => {
  it("a forged first-fetch enforce with no cache is never installed and shows in doctor and status", async () => {
    const forged = orgPolicy();
    const r = await fetchWith({ status: 200, body: forged });
    expect(r.status).toBe("invalid_policy");
    expect(r.status === "invalid_policy" && r.signatureRejected).toEqual({
      reason: "missing_signature",
      claimedMode: "enforce",
    });
    expect(existsSync(cachePath)).toBe(false);
    expect(marker()).toBeNull();
    expect(rejection()).toMatchObject({ reason: "signature_invalid", claimed_mode: "enforce", no_cache: true });
    expect(load().source).toBe("none");
    expect(doctorText()).toContain("forged or unverified enforce policy was rejected and NOT installed");
    expect(policyStatusLines(cachePath).join("\n")).toContain(
      "forged or unverified enforce policy was rejected and NOT installed",
    );
    // A forged signature (wrong key) and an unknown mode (read as enforce) behave the same.
    expect((await fetchWith({ status: 200, body: signed(orgPolicy(), { key: TEST_KEY_B }) })).status).toBe(
      "invalid_policy",
    );
    expect((await fetchWith({ status: 200, body: { ...orgPolicy(), mode: "lockdown-everything" } })).status).toBe(
      "invalid_policy",
    );
    expect(existsSync(cachePath)).toBe(false);
  });

  it("agentreel auth with a forged enforce policy exits non-zero, installs nothing, and status shows it", async () => {
    vi.stubGlobal("fetch", async (url: string) =>
      String(url).endsWith("/api/v1/policy")
        ? new Response(JSON.stringify(orgPolicy()), { status: 200, headers: { "content-type": "application/json" } })
        : new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }),
    );
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { linkCommand } = await import("../src/commands/auth.js");
    const { policyPath } = await import("../src/paths.js");
    try {
      process.exitCode = undefined;
      await linkCommand("ar_live_forged_test", { api: "https://api.agentreel.dev" });
      expect(process.exitCode).toBe(1);
      expect(errSpy.mock.calls.flat().join(" ")).toContain("failed signature verification");
      expect(existsSync(policyPath())).toBe(false);
      expect(cache.readEnforcementMarker(policyPath())).toBeNull();
      expect(policyStatusLines(policyPath()).join("\n")).toContain("NOT installed");
    } finally {
      process.exitCode = undefined;
      vi.unstubAllGlobals();
      logSpy.mockRestore();
      errSpy.mockRestore();
    }
  });

  it("an unsigned observe policy is accepted with no cache, marked unsigned", async () => {
    const r = await fetchWith({ status: 200, body: orgPolicy({ mode: "observe" }) });
    expect(r.status === "updated" && r.verified).toBe(false);
    expect(rawFile().signed).toBeUndefined();
    expect(load()).toMatchObject({ source: "server_cache", verification: "unsigned" });
    expect(policyStatusLines(cachePath)[0]).toContain("unsigned (observe only");
  });

  it("an unsigned observe never replaces a verified cache or an enforcing (legacy) cache", async () => {
    await installVerifiedEnforce(orgPolicy({ mode: "observe" }));
    let r = await fetchWith({ status: 200, body: orgPolicy({ mode: "observe", etag: "p1-dddddddddddddddddddddddd" }) });
    expect(r.status).toBe("invalid_policy");

    rmSync(dir, { recursive: true, force: true });
    cache.writeCachedPolicyAtomic({ policy: orgPolicy(), etag: "legacy", fetched_at: T0 }, cachePath);
    r = await fetchWith({ status: 200, body: orgPolicy({ mode: "observe", etag: "p1-dddddddddddddddddddddddd" }) });
    expect(r.status).toBe("invalid_policy");
    expect(load().policy?.mode).toBe("enforce");
    expect(await sudoPermitted()).toBe(false);
  });

  it("an unsigned observe does not lift an enforcement lockdown", async () => {
    await installVerifiedEnforce();
    rmSync(cachePath);
    expect(load().source).toBe("enforced_lockdown");
    const r = await fetchWith({ status: 200, body: orgPolicy({ mode: "observe" }) });
    expect(r.status).toBe("invalid_policy");
    expect(load().source).toBe("enforced_lockdown");
  });

  it("an unsigned observe is refused when only the root-owned copy of the sticky state exists (#72)", async () => {
    // Deliberate tampering: the user-writable copy is gone, but the
    // root-owned copy staged by an installer run still records enforcement.
    // An unsigned observe policy must not be accepted again (#67 fail-open).
    const systemStatePath = join(dir, "system-enforcing-org.json");
    stickyState.writeEnforcingOrgState(systemStatePath, orgPolicy(), {
      signedAt: "2026-12-01T10:00:00.000Z",
      keyId: TEST_KEY_A.keyId,
    });
    const r = await fetchPolicy({
      config,
      cachePath,
      now: () => T0,
      log: () => {},
      systemEnforcingStatePath: systemStatePath,
      fetchImpl: (async () =>
        new Response(JSON.stringify(orgPolicy({ mode: "observe" })), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as unknown as typeof fetch,
    });
    expect(r.status).toBe("invalid_policy");
    expect(existsSync(cachePath)).toBe(false);
  });
});

describe("5. rotation", () => {
  it("both pinned keys verify during overlap; dropping the old pin rejects old-signed bodies", async () => {
    setPolicyKeysForTesting(keysFor(TEST_KEY_A, TEST_KEY_B));
    await installVerifiedEnforce();
    const byB = signed(orgPolicy({ etag: "p1-eeeeeeeeeeeeeeeeeeeeeeee" }), {
      key: TEST_KEY_B,
      signedAt: "2026-12-01T12:00:00.000Z",
    });
    const r = await fetchWith({ status: 200, body: byB }, T0 + HOUR);
    expect(r.status).toBe("updated");
    expect(marker()?.verified_key_id).toBe(TEST_KEY_B.keyId);

    setPolicyKeysForTesting(keysFor(TEST_KEY_B));
    const byA = signed(orgPolicy({ mode: "observe", etag: "p1-ffffffffffffffffffffffff" }), {
      signedAt: "2026-12-01T13:00:00.000Z",
    });
    const r2 = await fetchWith({ status: 200, body: byA }, T0 + 2 * HOUR);
    expect(r2.status === "invalid_policy" && r2.signatureRejected?.reason).toBe("unknown_key_id");
    expect(load()).toMatchObject({ verification: "verified", keyId: TEST_KEY_B.keyId });
  });
});

describe("6. 304", () => {
  it("is honored for a fresh verified cache and leaves the signed body untouched", async () => {
    await installVerifiedEnforce();
    const signedBefore = JSON.stringify(rawFile().signed);
    seen.length = 0;
    const r = await fetchWith({ status: 304 }, T0 + HOUR);
    expect(seen).toEqual(["p1-aaaaaaaaaaaaaaaaaaaaaaaa"]);
    expect(r.status).toBe("not_modified");
    expect(JSON.stringify(rawFile().signed)).toBe(signedBefore);
    expect(rawFile().fetched_at).toBe(T0 + HOUR);
    expect(rawFile().verified_at).toBe(T0);
    expect(load().verification).toBe("verified");
  });

  it("legacy cache: no If-None-Match, and an unsolicited 304 is not honored", async () => {
    cache.writeCachedPolicyAtomic({ policy: orgPolicy(), etag: "p1-legacy", fetched_at: T0 }, cachePath);
    seen.length = 0;
    const r = await fetchWith({ status: 304 }, T0 + HOUR);
    expect(seen).toEqual([undefined]);
    expect(r).toMatchObject({ status: "kept_cache", reason: "http-304 without verified cache" });
    expect(rawFile().fetched_at).toBe(T0);
  });

  it("verified cache older than 24h refetches without If-None-Match", async () => {
    await installVerifiedEnforce();
    seen.length = 0;
    const r = await fetchWith({ status: 304 }, T0 + 25 * HOUR);
    expect(seen).toEqual([undefined]);
    expect(r.status).toBe("kept_cache");
    expect(rawFile().fetched_at).toBe(T0);
  });

  it("a tampered cached signed body is not revalidated by a 304 (and is lockdown)", async () => {
    await installVerifiedEnforce();
    const file = rawFile();
    (file.signed as Json).mode = "observe";
    writeFileSync(cachePath, JSON.stringify(file));
    seen.length = 0;
    const r = await fetchWith({ status: 304 }, T0 + HOUR);
    expect(seen).toEqual([undefined]);
    expect(r.status).toBe("kept_cache");
    expect(load()).toMatchObject({ source: "enforced_lockdown", lockdownReason: "policy_unverified" });
  });

  it("304 with no cache keeps the original no-cache result", async () => {
    const r = await fetchWith({ status: 304 });
    expect(r).toMatchObject({ status: "kept_cache", reason: "http-304 without cached policy", keptCache: false });
  });
});

describe("7. rollback guard and ETag header", () => {
  it("rejects an older signed_at for the same org, accepts equal, ignores other orgs' rules", async () => {
    await installVerifiedEnforce(orgPolicy(), "2026-12-01T10:00:00.000Z");
    const older = signed(orgPolicy({ mode: "observe", etag: "p1-111111111111111111111111" }), {
      signedAt: "2026-12-01T09:59:59.000Z",
    });
    const r = await fetchWith({ status: 200, body: older }, T0 + HOUR);
    expect(r.status).toBe("invalid_policy");
    expect(rejection()).toMatchObject({ reason: "signature_rollback" });
    expect(load().policy?.mode).toBe("enforce");

    const equal = signed(orgPolicy({ etag: "p1-222222222222222222222222" }), { signedAt: "2026-12-01T10:00:00.000Z" });
    expect((await fetchWith({ status: 200, body: equal }, T0 + HOUR)).status).toBe("updated");
    expect(doctorText()).not.toContain("possible replay");
  });

  it("requires the ETag header (after W/ and quote normalization) to equal the signed etag", async () => {
    const body = signed(orgPolicy(), { signedAt: "2026-12-01T10:00:00.000Z" });
    expect((await fetchWith({ status: 200, body, etag: 'W/"p1-aaaaaaaaaaaaaaaaaaaaaaaa"' })).status).toBe("updated");
    const next = signed(orgPolicy({ mode: "observe", etag: "p1-333333333333333333333333" }), {
      signedAt: "2026-12-01T11:00:00.000Z",
    });
    const r = await fetchWith({ status: 200, body: next, etag: '"p1-somethingelse"' }, T0 + HOUR);
    expect(r.status === "invalid_policy" && r.signatureRejected?.reason).toBe("etag_mismatch");
    expect(load().policy?.mode).toBe("enforce");
  });
});

describe("8. GOVERN_ENFORCEMENT=0 kill switch (signed observe)", () => {
  it("a verified enforce cache accepts the newer signed observe body and clears the marker", async () => {
    await installVerifiedEnforce();
    expect(await sudoPermitted()).toBe(false);
    const observe = signed(orgPolicy({ mode: "observe", etag: "p1-444444444444444444444444" }), {
      signedAt: "2026-12-01T10:05:00.000Z",
    });
    const r = await fetchWith({ status: 200, body: observe }, T0 + HOUR);
    expect(r.status).toBe("updated");
    expect(marker()).toBeNull();
    expect(load()).toMatchObject({ verification: "verified" });
    expect(load().policy?.mode).toBe("observe");
    expect(await sudoPermitted()).toBe(true);
  });
});

describe("9. upgrade from a 0.2.5 cache", () => {
  it("legacy enforce cache stays enforced, converts on the first signed 200, then legacy shape is lockdown", async () => {
    // 0.2.5 wrote {policy, etag, fetched_at} and a v1 marker.
    cache.writeCachedPolicyAtomic({ policy: orgPolicy(), etag: "p1-aaaaaaaaaaaaaaaaaaaaaaaa", fetched_at: T0 }, cachePath);
    expect(marker()).toMatchObject({ version: 1 });
    expect(marker()?.verified_key_id).toBeUndefined();
    expect(load()).toMatchObject({ source: "server_cache", verification: "unsigned" });
    expect(await sudoPermitted()).toBe(false);
    expect(policyStatusLines(cachePath)[0]).toContain("unsigned (cache from an older agent");

    seen.length = 0;
    const r = await fetchWith({ status: 200, body: signed(orgPolicy()) }, T0 + HOUR);
    expect(seen).toEqual([undefined]);
    expect(r.status).toBe("updated");
    expect(marker()).toMatchObject({ version: 2, verified_key_id: TEST_KEY_A.keyId });

    // Hand-writing a 0.2.5-shaped cache (no signed body) is now refused.
    const legacy = { policy: orgPolicy({ custom: [] }), etag: "x", fetched_at: T0 };
    writeFileSync(cachePath, JSON.stringify(legacy));
    const m = marker()!;
    writeFileSync(
      cache.enforcementMarkerPath(cachePath),
      JSON.stringify({ ...m, policy_sha256: cache.policySha256(legacy.policy) }),
    );
    expect(load()).toMatchObject({ source: "enforced_lockdown", lockdownReason: "policy_unverified" });
    expect(doctorText()).toContain("unverified");
  });
});

describe("10. edits to a verified cache", () => {
  it("editing the signed body is policy_unverified; editing the policy field is policy_edited", async () => {
    await installVerifiedEnforce();
    const pristine = readFileSync(cachePath, "utf8");
    const a = JSON.parse(pristine) as Json;
    ((a.signed as Json).allow as { commands: string[] }).commands.push("sudo ls");
    writeFileSync(cachePath, JSON.stringify(a));
    expect(load()).toMatchObject({ source: "enforced_lockdown", lockdownReason: "policy_unverified" });
    // Lockdown: every built-in rule blocks (custom rules are dropped).
    expect(await sudoPermitted("rm -rf ~")).toBe(false);

    const b = JSON.parse(pristine) as Json;
    (b.policy as Json).mode = "observe";
    writeFileSync(cachePath, JSON.stringify(b));
    expect(load()).toMatchObject({ source: "enforced_lockdown", lockdownReason: "policy_edited" });
  });

  it("a signed body that fails verification is lockdown even under a pre-signature (v1) marker", async () => {
    cache.writeCachedPolicyAtomic({ policy: orgPolicy(), etag: "p1-legacy", fetched_at: T0 }, cachePath);
    expect(marker()?.version).toBe(1);
    const file = rawFile();
    const forged = signed(orgPolicy({ mode: "observe" }), { key: TEST_KEY_B });
    writeFileSync(cachePath, JSON.stringify({ ...file, signed: forged }));
    expect(load()).toMatchObject({ source: "enforced_lockdown", lockdownReason: "policy_unverified" });
    expect(await sudoPermitted("rm -rf ~")).toBe(false);
  });

  it("the effective policy comes from the signed body, not the plain policy field", async () => {
    await installVerifiedEnforce();
    expect(load().policy?.custom.map((r) => r.id)).toEqual(["cust_block_sudo"]);
  });
});

describe("11. hook decisions end to end", () => {
  it("no tampered, unsigned, foreign-key or replayed response changes a verified enforce decision", async () => {
    await installVerifiedEnforce(orgPolicy(), "2026-12-01T10:00:00.000Z");
    const observe = orgPolicy({ mode: "observe", etag: "p1-555555555555555555555555" });
    const tampered = signed(orgPolicy({ etag: "p1-555555555555555555555555" }), { signedAt: "2026-12-01T11:00:00.000Z" });
    tampered.mode = "observe";
    const attempts: Reply[] = [
      { status: 200, body: observe },
      { status: 200, body: tampered },
      { status: 200, body: signed(observe, { key: TEST_KEY_B }) },
      { status: 200, body: signed(observe, { signedAt: "2026-12-01T09:00:00.000Z" }) },
      { status: 200, body: signed(observe, { signedAt: "2026-12-01T12:00:00.000Z" }), etag: '"p1-mismatch"' },
    ];
    for (const reply of attempts) {
      await fetchWith(reply, T0 + HOUR);
      expect(await sudoPermitted()).toBe(false);
      expect(load().policy?.mode).toBe("enforce");
    }
  });
});
