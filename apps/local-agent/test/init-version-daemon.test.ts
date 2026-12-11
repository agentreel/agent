import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/policy/fetch.js", () => ({ fetchPolicy: vi.fn(async () => ({ status: "unlinked" as const })) }));

const home = mkdtempSync(join(tmpdir(), "ar-init-version-"));
process.env.HOME = home;

const uc = await import("../src/update-check.js");
const { initCommand } = await import("../src/commands/init.js");
const { statusCommand, versionStatusLine } = await import("../src/commands/status.js");
const { startDaemonDetached, runningDaemonPid } = await import("../src/commands/daemon.js");
const db = await import("../src/db.js");

type FetchFn = NonNullable<import("../src/update-check.js").UpdateCheckDeps["fetch"]>;
const okFetch = (version: unknown, calls: Array<{ url: string; init: Parameters<FetchFn>[1] }> = []): FetchFn =>
  (async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 200, json: async () => ({ version }) };
  }) as FetchFn;

let out: string[] = [];
let logSpy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  out = [];
  logSpy = vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => {
    out.push(a.map(String).join(" "));
  });
});
afterEach(() => {
  logSpy.mockRestore();
  rmSync(join(home, ".agentreel"), { recursive: true, force: true });
});
afterAll(() => db.closeDb());

const ANSI = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");
const text = (): string => out.join("\n").replace(ANSI, "");

describe("compareSemver", () => {
  it("orders releases and prereleases", () => {
    expect(uc.compareSemver("0.2.7", "0.2.8")).toBe(-1);
    expect(uc.compareSemver("0.10.0", "0.9.9")).toBe(1);
    expect(uc.compareSemver("1.0.0", "1.0.0")).toBe(0);
    expect(uc.compareSemver("1.0.0-rc.1", "1.0.0")).toBe(-1);
    expect(uc.compareSemver("dev", "1.0.0")).toBeNull();
  });
});

describe("checkForUpdate", () => {
  const cachePath = (): string => join(mkdtempSync(join(tmpdir(), "ar-uc-")), "update-check.json");

  it("sends one plain GET with no key, path or identifiers", async () => {
    const calls: Array<{ url: string; init: Parameters<FetchFn>[1] }> = [];
    const r = await uc.checkForUpdate("0.2.7", { env: {}, fetch: okFetch("0.2.8", calls), cachePath: cachePath() });
    expect(r).toEqual({ kind: "outdated", current: "0.2.7", latest: "0.2.8" });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe("https://registry.npmjs.org/@agentreel%2Fagent/latest");
    expect(calls[0]!.init.method).toBe("GET");
    expect(calls[0]!.init.headers).toEqual({ accept: "application/json" });
    expect(calls[0]!.url).not.toContain("?");
    expect(JSON.stringify(calls[0])).not.toContain(home);
  });

  it("reports current when equal or ahead", async () => {
    expect((await uc.checkForUpdate("0.2.8", { env: {}, fetch: okFetch("0.2.8"), cachePath: cachePath() })).kind).toBe("current");
    expect((await uc.checkForUpdate("0.3.0", { env: {}, fetch: okFetch("0.2.8"), cachePath: cachePath() })).kind).toBe("current");
  });

  it("caches for a day", async () => {
    const path = cachePath();
    const calls: Array<{ url: string; init: Parameters<FetchFn>[1] }> = [];
    const f = okFetch("0.2.8", calls);
    await uc.checkForUpdate("0.2.7", { env: {}, fetch: f, cachePath: path, now: () => 1_000 });
    await uc.checkForUpdate("0.2.7", { env: {}, fetch: f, cachePath: path, now: () => 1_000 + uc.UPDATE_CHECK_TTL_MS - 1 });
    expect(calls).toHaveLength(1);
    await uc.checkForUpdate("0.2.7", { env: {}, fetch: f, cachePath: path, now: () => 1_000 + uc.UPDATE_CHECK_TTL_MS });
    expect(calls).toHaveLength(2);
  });

  it("fails open on timeout, non-200, bad JSON and network errors", async () => {
    const hang: FetchFn = (_u, init) =>
      new Promise((_res, rej) => init.signal.addEventListener("abort", () => rej(init.signal.reason)));
    const t0 = Date.now();
    const slow = await uc.checkForUpdate("0.2.7", { env: {}, fetch: hang, cachePath: cachePath(), timeoutMs: 50 });
    expect(slow).toMatchObject({ kind: "unknown", reason: "timed out" });
    expect(Date.now() - t0).toBeLessThan(2000);
    const e500: FetchFn = async () => ({ ok: false, status: 500, json: async () => ({}) });
    expect(await uc.checkForUpdate("0.2.7", { env: {}, fetch: e500, cachePath: cachePath() })).toMatchObject({ kind: "unknown" });
    expect(await uc.checkForUpdate("0.2.7", { env: {}, fetch: okFetch(42), cachePath: cachePath() })).toMatchObject({ kind: "unknown" });
    const boom: FetchFn = async () => {
      throw new TypeError("fetch failed");
    };
    expect(await uc.checkForUpdate("0.2.7", { env: {}, fetch: boom, cachePath: cachePath() })).toMatchObject({ kind: "unknown", reason: "network error" });
  });

  it("is off with AGENTREEL_NO_UPDATE_CHECK=1 and skipped for dev builds", async () => {
    const f = vi.fn(okFetch("9.9.9"));
    expect((await uc.checkForUpdate("0.2.7", { env: { AGENTREEL_NO_UPDATE_CHECK: "1" }, fetch: f, cachePath: cachePath() })).kind).toBe("disabled");
    expect((await uc.checkForUpdate("dev", { env: {}, fetch: f, cachePath: cachePath() })).kind).toBe("unknown");
    expect(f).not.toHaveBeenCalled();
  });
});

function paths(): { claudeSettingsPath: string; cursorHooksPath: string; systemCursorHooksPath: string; cachePath: string; guardConfigPath: string } {
  const d = mkdtempSync(join(tmpdir(), "ar-init-paths-"));
  return {
    claudeSettingsPath: join(d, "claude-settings.json"),
    cursorHooksPath: join(d, "cursor-hooks.json"),
    systemCursorHooksPath: join(d, "no-system-hooks.json"),
    cachePath: join(d, "policy.json"),
    guardConfigPath: join(d, "guard-config.json"),
  };
}
const link = (): void => {
  mkdirSync(join(home, ".agentreel"), { recursive: true });
  writeFileSync(
    join(home, ".agentreel", "config.json"),
    JSON.stringify({ apiBaseUrl: "http://127.0.0.1:1", apiKey: "ar_live_" + "FAKEfakeFAKEfake0000", schemaVersion: 1 }),
  );
};
const outdated = async (): Promise<import("../src/update-check.js").UpdateStatus> => ({ kind: "outdated", current: "0.2.7", latest: "0.2.8" });
const current = async (): Promise<import("../src/update-check.js").UpdateStatus> => ({ kind: "current", current: "0.2.8", latest: "0.2.8" });

describe("agentreel init", () => {
  it("prints the running version and both hook lines", async () => {
    const startDaemon = vi.fn();
    await initCommand({ ...paths(), deps: { version: "0.2.8", checkForUpdate: current, startDaemon } });
    const t = text();
    expect(t).toContain("agentreel 0.2.8");
    expect(t).toMatch(/Installed \d+ Claude Code hooks/);
    expect(t).toMatch(/Installed 14 Cursor hooks/);
    expect(t).not.toContain("NOT installed");
    expect(startDaemon).not.toHaveBeenCalled(); // not linked
  });

  it("warns loudly when npm has a newer release", async () => {
    await initCommand({ ...paths(), deps: { version: "0.2.7", checkForUpdate: outdated } });
    expect(text()).toContain("agentreel 0.2.7 is older than the latest release, 0.2.8");
    expect(text()).toContain("npm i -g @agentreel/agent@latest");
  });

  it("finishes when the update check fails or throws", async () => {
    await initCommand({ ...paths(), deps: { version: "0.2.7", checkForUpdate: async () => { throw new Error("x"); } } });
    expect(text()).toContain("could not check npm");
    expect(text()).toMatch(/Installed 14 Cursor hooks/);
  });

  it("warns loudly when Cursor hooks are skipped by --no-cursor", async () => {
    await initCommand({ ...paths(), cursor: false, deps: { checkForUpdate: current } });
    expect(text()).toContain("Cursor hooks NOT installed: skipped by --no-cursor");
    expect(text()).toContain("will not be recorded");
  });

  it("warns loudly when ~/.cursor/hooks.json is refused", async () => {
    const p = paths();
    const target = join(mkdtempSync(join(tmpdir(), "ar-target-")), "real.json");
    writeFileSync(target, "{}");
    symlinkSync(target, p.cursorHooksPath);
    await initCommand({ ...p, deps: { checkForUpdate: current } });
    expect(text()).toContain("Cursor hooks NOT installed");
  });

  it("starts the uploader when linked and it is not running", async () => {
    link();
    const startDaemon = vi.fn(() => ({ started: true as const, pid: 4242 }));
    await initCommand({ ...paths(), deps: { checkForUpdate: current, runningDaemonPid: () => null, startDaemon } });
    expect(startDaemon).toHaveBeenCalledTimes(1);
    expect(text()).toContain("Started the background uploader (pid 4242)");
  });

  it("does nothing when the uploader is already running", async () => {
    link();
    const startDaemon = vi.fn();
    await initCommand({ ...paths(), deps: { checkForUpdate: current, runningDaemonPid: () => 777, startDaemon } });
    expect(startDaemon).not.toHaveBeenCalled();
    expect(text()).toContain("already running (pid 777)");
  });

  it("does not start it with --no-daemon", async () => {
    link();
    const startDaemon = vi.fn();
    await initCommand({ ...paths(), daemon: false, deps: { checkForUpdate: current, runningDaemonPid: () => null, startDaemon } });
    expect(startDaemon).not.toHaveBeenCalled();
    expect(text()).toContain("--no-daemon");
    expect(text()).toContain("agentreel daemon --detach");
  });

  it("reports, but survives, a failed start", async () => {
    link();
    await initCommand({ ...paths(), deps: { checkForUpdate: current, runningDaemonPid: () => null, startDaemon: () => { throw new Error("EACCES"); } } });
    expect(text()).toContain("Could not start the uploader (EACCES)");
  });
});

describe("agentreel status", () => {
  it("shows the version and a loud upgrade note", async () => {
    expect(versionStatusLine("0.2.7", { kind: "outdated", current: "0.2.7", latest: "0.2.8" }).replace(ANSI, "")).toContain(
      "0.2.7, older than latest 0.2.8",
    );
    await statusCommand({ version: "0.2.7", checkForUpdate: outdated });
    expect(text()).toContain("older than latest 0.2.8");
    expect(text()).toContain("npm i -g @agentreel/agent@latest");
  });
});

describe("startDaemonDetached", () => {
  it("does not spawn when a live daemon holds the pid file", () => {
    mkdirSync(join(home, ".agentreel"), { recursive: true });
    writeFileSync(join(home, ".agentreel", "daemon.pid"), String(process.pid));
    expect(runningDaemonPid()).toBe(process.pid);
    expect(startDaemonDetached("/nonexistent/should-not-run.js")).toEqual({ started: false, pid: process.pid });
  });
});
