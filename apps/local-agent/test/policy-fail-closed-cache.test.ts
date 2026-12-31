import { createServer, type Server } from "node:net";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentConfig } from "../src/config.js";
import type { Policy } from "../src/policy/types.js";
import { signedCacheEntry, signedJson, trustTestKeyA } from "./policy-signing-helper.js";

const testHome = mkdtempSync(join(tmpdir(), "agentreel-failclosed-cache-"));
process.env.HOME = testHome;

const cache = await import("../src/policy/cache.js");
const enforce = await import("../src/policy/enforce.js");
const sticky = await import("../src/policy/enforcing-org-state.js");
const approval = await import("../src/policy/approval.js");
const selfProtect = await import("../src/policy/self-protect.js");
const paths = await import("../src/paths.js");
const auth = await import("../src/commands/auth.js");
const claudeHandler = await import("../src/hooks/handler.js");
const cursorRunner = await import("../src/cursor/hook-runner.js");
const db = await import("../src/db.js");
const { RULES } = await import("../src/guard/rules.js");
// Load the module the hook imports lazily, so fake-timer tests don't wait on I/O.
await import("../src/policy/fetch.js");

const dir = join(testHome, "ar");
const cachePath = join(dir, "policy.json");
const guardConfigPath = join(dir, "guard-config.json");
const statePath = join(testHome, "state", "enforcing-org.json");

const FORCE_PUSH = "git push --force origin main";
const API = "http://127.0.0.1:9";
// Not a real key: fixed low-entropy test value.
const TEST_KEY = "ar_live_testonly";

function policy(overrides: Partial<Policy> = {}): Policy {
  return {
    version: 1,
    etag: "etag-fc",
    workspace_id: "org_acme",
    org_id: "org_acme",
    org_name: "Acme Corp",
    org_slug: "acme",
    updated_at: "2026-12-03T00:00:00Z",
    mode: "enforce",
    offline: "last_known",
    builtin: {
      GIT001: { enabled: true, action: "block" },
      FS001: { enabled: true, action: "block" },
    },
    custom: [],
    allow: { commands: [], paths: [], repos: [] },
    ...overrides,
  };
}

function linkedConfig(): AgentConfig {
  return { apiBaseUrl: API, apiKey: TEST_KEY, schemaVersion: 1 } as unknown as AgentConfig;
}
function unlinkedConfig(): AgentConfig {
  return { apiBaseUrl: API, schemaVersion: 1 } as unknown as AgentConfig;
}

function cacheVerified(p: Policy, opts: { signedAt?: string } = {}): void {
  cache.writeCachedPolicyAtomic(signedCacheEntry(p, Date.now(), opts), cachePath, {
    enforcingStatePath: statePath,
  });
}

/** F1 repro: the cache and its policy.json.enforced.json marker both removed. */
function wipeCacheAndMarker(): void {
  rmSync(cachePath, { force: true });
  rmSync(cache.enforcementMarkerPath(cachePath), { force: true });
}

type FetchSpy = ReturnType<typeof vi.fn<typeof fetch>>;

function policyServer(body: () => string | null): FetchSpy {
  return vi.fn<typeof fetch>(async (input) => {
    const url = String(input);
    if (!url.endsWith("/api/v1/policy")) return new Response("not found", { status: 404 });
    const b = body();
    if (b === null) throw new TypeError("fetch failed");
    return new Response(b, { status: 200, headers: { "content-type": "application/json" } });
  });
}

function deps(extra: Partial<Parameters<typeof enforce.enforcePreExec>[1]> = {}) {
  return {
    cachePath,
    guardConfigPath,
    enforcingStatePath: statePath,
    config: linkedConfig(),
    recordDecision: () => {},
    log: () => {},
    ...extra,
  };
}

async function check(command: string, extra: Partial<Parameters<typeof enforce.enforcePreExec>[1]> = {}) {
  return enforce.enforcePreExec(
    { sessionId: "s-fc", tool: "claude-code", toolName: "Bash", command },
    deps(extra),
  );
}

beforeAll(() => {
  trustTestKeyA();
});

beforeEach(() => {
  rmSync(dir, { recursive: true, force: true });
  rmSync(join(testHome, "state"), { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("sticky enforcing-org state", () => {
  it("is written outside the cache when a verified enforcing policy is cached", () => {
    cacheVerified(policy());
    const s = sticky.readEnforcingOrgState(statePath);
    expect(s?.org_id).toBe("org_acme");
    expect(s?.signed_at).toMatch(/^\d{4}-/);
    expect(paths.enforcingOrgStatePath().startsWith(paths.agentreelDir())).toBe(false);
  });

  it("is not written for an unsigned enforcing cache", () => {
    cache.writeCachedPolicyAtomic({ policy: policy(), etag: "etag-fc", fetched_at: Date.now() }, cachePath, {
      enforcingStatePath: statePath,
    });
    expect(existsSync(statePath)).toBe(false);
  });

  it("is cleared by a newer verified observe policy", () => {
    cacheVerified(policy());
    cacheVerified(policy({ mode: "observe" }));
    expect(existsSync(statePath)).toBe(false);
  });

  it("is cleared by a newer verified personal (no-org) policy", () => {
    cacheVerified(policy());
    cacheVerified({
      version: 1,
      etag: "etag-personal",
      workspace_id: "ws_personal",
      org_id: null,
      updated_at: "2026-12-03T00:00:00Z",
      mode: "observe",
      offline: "last_known",
      builtin: {},
      custom: [],
      allow: { commands: [], paths: [], repos: [] },
    });
    expect(existsSync(statePath)).toBe(false);
  });

  it("is NOT cleared by an unsigned observe policy", () => {
    cacheVerified(policy());
    cache.writeCachedPolicyAtomic(
      { policy: policy({ mode: "observe" }), etag: "etag-fc", fetched_at: Date.now() },
      cachePath,
      { enforcingStatePath: statePath },
    );
    expect(existsSync(statePath)).toBe(true);
  });

  it("is NOT cleared by clearCachedPolicy (the logout and auth-staging cleanup)", () => {
    cacheVerified(policy());
    cache.clearCachedPolicy(cachePath);
    expect(existsSync(cachePath)).toBe(false);
    expect(existsSync(cache.enforcementMarkerPath(cachePath))).toBe(false);
    expect(existsSync(statePath)).toBe(true);
  });

  it("is migrated from a verified 0.2.6 marker on load", () => {
    cache.writeCachedPolicyAtomic(signedCacheEntry(policy(), Date.now()), cachePath, {
      enforcingStatePath: null,
    });
    expect(existsSync(statePath)).toBe(false);
    expect(cache.readEnforcementMarker(cachePath)?.verified_key_id).toBeTruthy();
    cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath, linked: true });
    expect(sticky.readEnforcingOrgState(statePath)?.org_id).toBe("org_acme");
  });

  it("is protected by self-protection like ~/.agentreel", () => {
    expect(
      selfProtect.matchSelfProtect({ toolName: "Bash", command: "rm -f ~/.local/state/agentreel/enforcing-org.json" }),
    ).not.toBeNull();
    expect(
      selfProtect.matchSelfProtect({ toolName: "Bash", command: "rm -rf $HOME/.local/state/agentreel" }),
    ).not.toBeNull();
  });
});

describe("F1: marker plus a missing or invalid cache denies pre-exec (fail closed)", () => {
  it("marker + missing cache: force push denied with the refetch reason; git status allowed", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const fetchImpl = policyServer(() => null);
    const res = await check(FORCE_PUSH, { fetchImpl });
    expect(res.permitted).toBe(false);
    expect(res.message).toContain("Force push to main branch");
    expect(res.message).toContain(enforce.POLICY_LOCKDOWN_NOTE);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(String(fetchImpl.mock.calls[0]![0])).toBe(`${API}/api/v1/policy`);
    expect((fetchImpl.mock.calls[0]![1] as RequestInit).method).toBe("GET");
    const loaded = cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath });
    expect(loaded.source).toBe("enforced_lockdown");
    expect(loaded.lockdownReason).toBe("policy_missing");

    const ok = await check("git status", { fetchImpl });
    expect(ok.permitted).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("marker + truncated cache: denied", async () => {
    cacheVerified(policy());
    rmSync(cache.enforcementMarkerPath(cachePath));
    const raw = readFileSync(cachePath, "utf8");
    writeFileSync(cachePath, raw.slice(0, Math.floor(raw.length / 2)));
    expect(cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath }).lockdownReason).toBe(
      "policy_invalid",
    );
    const res = await check(FORCE_PUSH, { fetchImpl: policyServer(() => null) });
    expect(res.permitted).toBe(false);
    expect(res.message).toContain(enforce.POLICY_LOCKDOWN_NOTE);
  });

  it("marker + bad signature: denied", async () => {
    cacheVerified(policy());
    rmSync(cache.enforcementMarkerPath(cachePath));
    const raw = JSON.parse(readFileSync(cachePath, "utf8"));
    const v: string = raw.signed.signature.value;
    raw.signed.signature.value = (v[0] === "A" ? "B" : "A") + v.slice(1);
    writeFileSync(cachePath, JSON.stringify(raw));
    expect(cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath }).lockdownReason).toBe(
      "policy_unverified",
    );
    expect((await check(FORCE_PUSH, { fetchImpl: policyServer(() => null) })).permitted).toBe(false);
  });

  it("marker + tampered observe (mode flipped, signature not redone): denied", async () => {
    cacheVerified(policy());
    rmSync(cache.enforcementMarkerPath(cachePath));
    const raw = JSON.parse(readFileSync(cachePath, "utf8"));
    raw.policy.mode = "observe";
    raw.signed.mode = "observe";
    writeFileSync(cachePath, JSON.stringify(raw));
    expect((await check(FORCE_PUSH, { fetchImpl: policyServer(() => null) })).permitted).toBe(false);
  });

  it("marker + tampered observe with the signature stripped (looks like a legacy cache): denied", async () => {
    cacheVerified(policy());
    rmSync(cache.enforcementMarkerPath(cachePath));
    const raw = JSON.parse(readFileSync(cachePath, "utf8"));
    raw.policy.mode = "observe";
    delete raw.signed;
    delete raw.verified_at;
    writeFileSync(cachePath, JSON.stringify(raw));
    expect((await check(FORCE_PUSH, { fetchImpl: policyServer(() => null) })).permitted).toBe(false);
  });

  it("marker + an older verified observe policy replayed into the cache: denied", async () => {
    const oldObserve = signedCacheEntry(policy({ mode: "observe" }), Date.now(), {
      signedAt: "2026-01-01T00:00:00.000Z",
    });
    cacheVerified(policy());
    rmSync(cache.enforcementMarkerPath(cachePath));
    writeFileSync(cachePath, JSON.stringify(oldObserve));
    expect((await check(FORCE_PUSH, { fetchImpl: policyServer(() => null) })).permitted).toBe(false);
  });

  it("a guard-config in warn mode does not reopen the bypass", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    writeFileSync(guardConfigPath, JSON.stringify({ enabled: true, policyMode: "warn" }));
    expect((await check(FORCE_PUSH, { fetchImpl: policyServer(() => null) })).permitted).toBe(false);
  });
});

describe("in-hook refetch (bounded, 2s or less)", () => {
  it("refetch success with a verified enforcing policy: uses it, and the normal message", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const fetchImpl = policyServer(() => signedJson(policy({ etag: "etag-fresh" })));
    const res = await check(FORCE_PUSH, { fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(res.permitted).toBe(false);
    expect(res.message).not.toContain("refetching");
    expect(cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath }).source).toBe(
      "server_cache",
    );
  });

  it("refetch success with a verified observe policy: allowed, and the sticky state is cleared", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const fetchImpl = policyServer(() => signedJson(policy({ mode: "observe", etag: "etag-obs" })));
    const res = await check(FORCE_PUSH, { fetchImpl });
    expect(res.permitted).toBe(true);
    expect(existsSync(statePath)).toBe(false);
  });

  it("refetch that returns an unsigned observe policy is rejected: still denied", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const fetchImpl = policyServer(() => JSON.stringify(policy({ mode: "observe" })));
    expect((await check(FORCE_PUSH, { fetchImpl })).permitted).toBe(false);
    expect(existsSync(statePath)).toBe(true);
  });

  it("a refetched policy with a bad signature is not used and the action stays denied", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const fetchImpl = policyServer(() => {
      const body = JSON.parse(signedJson(policy({ etag: "etag-forged" }))) as {
        signature: { value: string };
      };
      const v = body.signature.value;
      body.signature.value = (v[0] === "A" ? "B" : "A") + v.slice(1);
      return JSON.stringify(body);
    });
    const res = await check(FORCE_PUSH, { fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(res.permitted).toBe(false);
    expect(res.message).toContain(enforce.POLICY_LOCKDOWN_NOTE);
    const loaded = cache.loadEffectivePolicy({
      cachePath,
      guardConfigPath,
      enforcingStatePath: statePath,
      linked: true,
    });
    expect(loaded.source).toBe("enforced_lockdown");
    expect(existsSync(cachePath)).toBe(false);
  });

  it("hook refetch only GET {apiBaseUrl}/api/v1/policy; any other URL or endpoint fails the test", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      const method = (init as RequestInit | undefined)?.method ?? "GET";
      expect(url).toBe(`${API}/api/v1/policy`);
      expect(method).toBe("GET");
      expect(new URL(url).pathname).toBe("/api/v1/policy");
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    });
    const res = await check(FORCE_PUSH, { fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(res.permitted).toBe(false);
    expect(res.message).toContain(enforce.POLICY_LOCKDOWN_NOTE);
  });

  it("a hanging fetch gives up at the 2s deadline (fake timers), even if a larger deadline is asked for", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    vi.useFakeTimers();
    const hang = vi.fn<typeof fetch>(() => new Promise<Response>(() => {}));
    let settled = false;
    const p = check(FORCE_PUSH, { fetchImpl: hang, policyRefetchDeadlineMs: 60_000 }).then((r) => {
      settled = true;
      return r;
    });
    await vi.advanceTimersByTimeAsync(enforce.POLICY_HOOK_REFETCH_DEADLINE_MS - 1);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const res = await p;
    expect(settled).toBe(true);
    expect(enforce.POLICY_HOOK_REFETCH_DEADLINE_MS).toBeLessThanOrEqual(2000);
    expect(hang).toHaveBeenCalledTimes(1);
    expect(res.permitted).toBe(false);
    expect(res.message).toContain(enforce.POLICY_LOCKDOWN_NOTE);
  });

  it("a real hanging server (accepts, never answers) is cut off within the 2s deadline", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const sockets: import("node:net").Socket[] = [];
    const server: Server = createServer((s) => {
      sockets.push(s);
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as { port: number }).port;
    try {
      const started = Date.now();
      const res = await check(FORCE_PUSH, {
        config: { apiBaseUrl: `http://127.0.0.1:${port}`, apiKey: TEST_KEY, schemaVersion: 1 } as unknown as AgentConfig,
      });
      const elapsed = Date.now() - started;
      expect(res.permitted).toBe(false);
      expect(elapsed).toBeGreaterThanOrEqual(enforce.POLICY_HOOK_REFETCH_DEADLINE_MS - 100);
      expect(elapsed).toBeLessThan(enforce.POLICY_HOOK_REFETCH_DEADLINE_MS + 1000);
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    }
  }, 10_000);
});

describe("logout keeps the sticky state", () => {
  it("after logout the real default paths stay in lockdown and deny force push", async () => {
    const realCache = paths.policyPath();
    mkdirSync(paths.agentreelDir(), { recursive: true });
    writeFileSync(paths.configPath(), JSON.stringify({ apiBaseUrl: API, apiKey: TEST_KEY, schemaVersion: 1 }));
    cache.writeCachedPolicyAtomic(signedCacheEntry(policy(), Date.now()), realCache);
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await auth.logoutCommand();
    } finally {
      logSpy.mockRestore();
    }
    expect(existsSync(realCache)).toBe(false);
    expect(existsSync(paths.enforcingOrgStatePath())).toBe(true);
    expect(cache.loadEffectivePolicy().source).toBe("enforced_lockdown");

    const res = await enforce.enforcePreExec(
      { sessionId: "s-lo", tool: "claude-code", toolName: "Bash", command: FORCE_PUSH },
      { recordDecision: () => {}, log: () => {} },
    );
    expect(res.permitted).toBe(false);
    expect(res.message).toContain(enforce.POLICY_LOCKDOWN_UNLINKED_NOTE);
    rmSync(paths.agentreelDir(), { recursive: true, force: true });
    rmSync(paths.enforcingOrgStatePath(), { force: true });
  });
});

describe("F2: linked machine that never cached a policy", () => {
  it("pins the high-risk list: every critical built-in plus GIT001", () => {
    const expected = [...RULES.filter((r) => r.severity === "critical").map((r) => r.id), "GIT001"].sort();
    expect([...cache.HIGH_RISK_RULE_IDS].sort()).toEqual(expected);
  });

  it("denies high-risk built-ins and allows low-risk ones", async () => {
    const fetchImpl = policyServer(() => null);
    const force = await check(FORCE_PUSH, { fetchImpl });
    expect(force.permitted).toBe(false);
    expect(force.message).toContain(enforce.POLICY_UNFETCHED_NOTE);
    expect((await check("rm -rf ~", { fetchImpl })).permitted).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(2);

    expect((await check("git reset --hard HEAD~1", { fetchImpl })).permitted).toBe(true);
    expect((await check("cat ~/.ssh/id_rsa", { fetchImpl })).permitted).toBe(true);
    expect((await check("git status", { fetchImpl })).permitted).toBe(true);
    // FS002 (recursive delete, severity high) is not in the high-risk list.
    expect((await check("rm -rf ./tmp-out", { fetchImpl })).permitted).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("a successful verified fetch ends the F2 state", async () => {
    const fetchImpl = policyServer(() => signedJson(policy({ mode: "observe", etag: "etag-o" })));
    expect((await check(FORCE_PUSH, { fetchImpl })).permitted).toBe(true);
    expect(cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath, linked: true }).source).toBe(
      "server_cache",
    );
  });

  it("does not make malformed input or internal errors a deny", () => {
    expect(enforce.enforcementExpected(deps()).expected).toBe(false);
  });

  it("a local guard-config in block mode still blocks everything it lists (stricter wins)", async () => {
    writeFileSync(guardConfigPath, JSON.stringify({ enabled: true, policyMode: "block" }));
    expect((await check("git reset --hard HEAD~1", { fetchImpl: policyServer(() => null) })).permitted).toBe(false);
  });
});

describe("no key linked: behaviour unchanged", () => {
  it("no cache, no marker, no sticky state, no key: force push allowed, no network", async () => {
    const fetchImpl = policyServer(() => null);
    const res = await check(FORCE_PUSH, { fetchImpl, config: unlinkedConfig() });
    expect(res.permitted).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath, linked: false }).source).toBe(
      "none",
    );
  });
});

describe("both hook entry points", () => {
  beforeEach(() => {
    db.closeDb();
  });

  const claudeInput = {
    session_id: "s-cl",
    hook_event_name: "PreToolUse",
    cwd: testHome,
    tool_name: "Bash",
    tool_input: { command: FORCE_PUSH },
    tool_use_id: "toolu_fc",
  };
  const cursorInput = {
    conversation_id: "s-cu",
    generation_id: "gen-fc",
    hook_event_name: "beforeShellExecution",
    command: FORCE_PUSH,
    cwd: testHome,
    workspace_roots: [testHome],
  };

  it("Claude PreToolUse: F1 lockdown denies with the reason", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const out = await claudeHandler.handleClaudeHookInput("PreToolUse", claudeInput as never, deps({ fetchImpl: policyServer(() => null) }));
    expect(out.stdout).toContain('"permissionDecision":"deny"');
    expect(out.stdout).toContain(enforce.POLICY_LOCKDOWN_NOTE);
  });

  it("Cursor beforeShellExecution: F1 lockdown denies with the reason", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    const out = await cursorRunner.handleCursorHookInput(
      "beforeShellExecution",
      cursorInput as never,
      deps({ fetchImpl: policyServer(() => null) }),
    );
    expect(out.decision?.permission).toBe("deny");
    expect(JSON.stringify(out.decision)).toContain(enforce.POLICY_LOCKDOWN_NOTE);
  });

  it("Claude PreToolUse: F2 denies force push, allows git status", async () => {
    const d = deps({ fetchImpl: policyServer(() => null) });
    const out = await claudeHandler.handleClaudeHookInput("PreToolUse", claudeInput as never, d);
    expect(out.stdout).toContain(enforce.POLICY_UNFETCHED_NOTE);
    const ok = await claudeHandler.handleClaudeHookInput(
      "PreToolUse",
      { ...claudeInput, tool_input: { command: "git status" } } as never,
      d,
    );
    expect(ok.stdout ?? "").toBe("");
  });

  it("Cursor beforeShellExecution: F2 denies force push, allows git status", async () => {
    const d = deps({ fetchImpl: policyServer(() => null) });
    const out = await cursorRunner.handleCursorHookInput("beforeShellExecution", cursorInput as never, d);
    expect(out.decision?.permission).toBe("deny");
    expect(JSON.stringify(out.decision)).toContain(enforce.POLICY_UNFETCHED_NOTE);
    const ok = await cursorRunner.handleCursorHookInput(
      "beforeShellExecution",
      { ...cursorInput, command: "git status" } as never,
      d,
    );
    expect(ok.decision?.permission).toBe("allow");
  });

  it("both hooks: no key linked and nothing cached still allows (unchanged)", async () => {
    const d = deps({ config: unlinkedConfig(), fetchImpl: policyServer(() => null) });
    const cl = await claudeHandler.handleClaudeHookInput("PreToolUse", claudeInput as never, d);
    expect(cl.stdout ?? "").toBe("");
    const cu = await cursorRunner.handleCursorHookInput("beforeShellExecution", cursorInput as never, d);
    expect(cu.decision?.permission).toBe("allow");
  });
});

describe("approval deny text renders decided_by", () => {
  it("formatDecidedBy prefers name, then email, then id, never [object Object]", () => {
    expect(approval.formatDecidedBy({ user_id: "u_1", name: "Priya Raman" })).toBe("Priya Raman");
    expect(approval.formatDecidedBy({ user_id: "u_1", name: null })).toBe("u_1");
    expect(approval.formatDecidedBy({ email: "admin@acme.test" })).toBe("admin@acme.test");
    expect(approval.formatDecidedBy("admin@acme.test")).toBe("admin@acme.test");
    expect(approval.formatDecidedBy({})).toBeUndefined();
    expect(approval.formatDecidedBy([])).toBeUndefined();
    expect(approval.formatDecidedBy(null)).toBeUndefined();
  });

  it("a denied approval with an ActorSummary decided_by reads 'denied by <name>'", async () => {
    const p = policy({ builtin: { GIT001: { enabled: true, action: "require_approval", approval: { expires_s: 20 } } } });
    cache.writeCachedPolicyAtomic({ policy: p, etag: p.etag, fetched_at: Date.now() }, cachePath, {
      enforcingStatePath: null,
    });
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      new Response(
        JSON.stringify({
          approval_id: "apr_1",
          status: "denied",
          decided_by: { user_id: "u_1", name: "Priya Raman" },
          reason: "not today",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    const res = await check(FORCE_PUSH, { fetchImpl, installedTimeoutS: 130, onWaiting: () => {} });
    expect(res.permitted).toBe(false);
    expect(res.message).toContain("denied by Priya Raman: not today");
    expect(res.message).not.toContain("[object Object]");
    expect(res.decision?.decided_by).toBe("Priya Raman");
  });

  it("an empty decided_by object falls back to 'denied by admin'", async () => {
    const p = policy({ builtin: { GIT001: { enabled: true, action: "require_approval", approval: { expires_s: 20 } } } });
    cache.writeCachedPolicyAtomic({ policy: p, etag: p.etag, fetched_at: Date.now() }, cachePath, {
      enforcingStatePath: null,
    });
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      new Response(JSON.stringify({ approval_id: "apr_2", status: "denied", decided_by: {} }), { status: 200 }),
    );
    const res = await check(FORCE_PUSH, { fetchImpl, installedTimeoutS: 130, onWaiting: () => {} });
    expect(res.message).toContain("denied by admin");
  });
});

describe("root-owned second copy of the sticky state (#72)", () => {
  const systemStatePath = join(testHome, "etc", "agentreel", "enforcing-org.json");

  function writeSystemCopy(p = policy(), signedAt = "2026-12-01T00:00:00.000Z"): void {
    sticky.writeEnforcingOrgState(systemStatePath, p, { signedAt, keyId: "key_a" });
  }

  function bothCopies(): Partial<Parameters<typeof enforce.enforcePreExec>[1]> {
    return { enforcingStatePath: statePath, systemEnforcingStatePath: systemStatePath };
  }

  beforeEach(() => {
    rmSync(join(testHome, "etc"), { recursive: true, force: true });
  });

  it("deleting the user-writable copy, cache and marker still loads lockdown from the system copy", () => {
    cacheVerified(policy());
    writeSystemCopy();
    wipeCacheAndMarker();
    unlinkSync(statePath); // deliberate local tampering: remove the user-writable copy
    const loaded = cache.loadEffectivePolicy({ cachePath, guardConfigPath, ...bothCopies(), linked: true });
    expect(loaded.source).toBe("enforced_lockdown");
    expect(loaded.lockdownReason).toBe("policy_missing");
  });

  it("pre-exec denies force push when only the root-owned copy remains", async () => {
    cacheVerified(policy());
    writeSystemCopy();
    wipeCacheAndMarker();
    unlinkSync(statePath);
    const res = await check(FORCE_PUSH, { systemEnforcingStatePath: systemStatePath });
    expect(res.permitted).toBe(false);
    expect(res.message).toContain("Acme Corp");
  });

  it("the user-writable copy wins when both copies exist (it is the fresher one)", () => {
    cacheVerified(policy()); // user copy: Acme, current
    // A stale snapshot left by an installer run, from a different org.
    sticky.writeEnforcingOrgState(
      systemStatePath,
      { org_id: "org_other", workspace_id: "ws_other", org_name: "Other Org", org_slug: "other" },
      { signedAt: "2026-11-01T00:00:00.000Z" },
    );
    wipeCacheAndMarker();
    const loaded = cache.loadEffectivePolicy({ cachePath, guardConfigPath, ...bothCopies(), linked: true });
    expect(loaded.source).toBe("enforced_lockdown");
    expect(loaded.policy!.org_name).toBe("Acme Corp");
  });

  it("falls back to the root-owned copy when the user-writable copy is deleted", () => {
    cacheVerified(policy());
    sticky.writeEnforcingOrgState(
      systemStatePath,
      { org_id: "org_other", workspace_id: "ws_other", org_name: "Other Org", org_slug: "other" },
      { signedAt: "2026-11-01T00:00:00.000Z" },
    );
    wipeCacheAndMarker();
    unlinkSync(statePath);
    const loaded = cache.loadEffectivePolicy({ cachePath, guardConfigPath, ...bothCopies(), linked: true });
    expect(loaded.source).toBe("enforced_lockdown");
    expect(loaded.policy!.org_name).toBe("Other Org");
  });

  it("a verified non-enforcing cache clears the user copy but never the system copy", () => {
    cacheVerified(policy());
    writeSystemCopy();
    cacheVerified(policy({ mode: "observe" })); // legitimate release clears the user copy
    expect(existsSync(statePath)).toBe(false);
    expect(existsSync(systemStatePath)).toBe(true);
  });

  it("after a legitimate release the cache stays observe while the system copy remains", async () => {
    cacheVerified(policy());
    writeSystemCopy();
    cacheVerified(policy({ mode: "observe" }));
    const loaded = cache.loadEffectivePolicy({ cachePath, guardConfigPath, ...bothCopies(), linked: true });
    expect(loaded.source).toBe("server_cache");
    expect(loaded.policy!.mode).toBe("observe");
    expect((await check(FORCE_PUSH, { systemEnforcingStatePath: systemStatePath })).permitted).toBe(true);
  });

  it("after a legitimate release, deleting the observe cache re-locks through the system copy", async () => {
    cacheVerified(policy());
    writeSystemCopy();
    cacheVerified(policy({ mode: "observe" }));
    wipeCacheAndMarker();
    const res = await check(FORCE_PUSH, { systemEnforcingStatePath: systemStatePath });
    expect(res.permitted).toBe(false);
  });

  it("with no system copy, deleting the user copy still reopens allow (unchanged behaviour)", async () => {
    cacheVerified(policy());
    wipeCacheAndMarker();
    unlinkSync(statePath);
    const loaded = cache.loadEffectivePolicy({ cachePath, guardConfigPath, enforcingStatePath: statePath, linked: true });
    expect(loaded.source).not.toBe("enforced_lockdown");
    // Unlinked, with nothing recorded: the #67 fail-open behaviour is back
    // for this machine (a linked machine would instead sit in F2 first-fetch).
    expect((await check(FORCE_PUSH, { config: unlinkedConfig() })).permitted).toBe(true);
  });
});

