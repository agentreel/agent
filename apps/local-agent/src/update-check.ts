import { readFileSync, writeFileSync } from "node:fs";
import { ensureAgentreelDir, updateCheckPath } from "./paths.js";
import { PACKAGE_NAME } from "./version.js";

/**
 * "Is this the latest @agentreel/agent?" for `agentreel init` and `status`.
 *
 * One plain HTTPS GET of the public npm registry document for the package.
 * No API key, no local path, no install or machine id, no query string: the
 * only header we set is Accept. The answer is cached for a day in
 * ~/.agentreel/update-check.json. Any failure (offline, timeout, non-200,
 * bad JSON) is returned as `unknown` and never stops the command.
 * AGENTREEL_NO_UPDATE_CHECK=1 turns it off.
 */

export const REGISTRY_LATEST_URL = `https://registry.npmjs.org/${PACKAGE_NAME.replace("/", "%2F")}/latest`;
export const UPDATE_CHECK_TIMEOUT_MS = 1500;
export const UPDATE_CHECK_TTL_MS = 24 * 60 * 60 * 1000;

export type UpdateStatus =
  | { kind: "outdated"; current: string; latest: string }
  | { kind: "current"; current: string; latest: string }
  | { kind: "unknown"; current: string; reason: string }
  | { kind: "disabled"; current: string };

export interface UpdateCheckDeps {
  fetch?: (url: string, init: { method: "GET"; headers: Record<string, string>; signal: AbortSignal; redirect: "error" }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;
  now?: () => number;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  cachePath?: string;
}

interface Cache {
  checkedAt: number;
  latest: string;
}

const SEMVER = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

/** -1, 0 or 1; null when either side is not semver. Prereleases sort before their release. */
export function compareSemver(a: string, b: string): number | null {
  const x = SEMVER.exec(a.trim());
  const y = SEMVER.exec(b.trim());
  if (!x || !y) return null;
  for (let i = 1; i <= 3; i++) {
    const d = Number(x[i]) - Number(y[i]);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  const pa = x[4];
  const pb = y[4];
  if (pa === pb) return 0;
  if (pa === undefined) return 1;
  if (pb === undefined) return -1;
  return pa < pb ? -1 : 1;
}

function readCache(path: string): Cache | null {
  try {
    const v = JSON.parse(readFileSync(path, "utf8")) as Partial<Cache>;
    if (typeof v.checkedAt === "number" && typeof v.latest === "string" && SEMVER.test(v.latest)) return v as Cache;
  } catch {
    // Missing or corrupt: ask the registry.
  }
  return null;
}

function writeCache(path: string, c: Cache): void {
  try {
    ensureAgentreelDir();
    writeFileSync(path, JSON.stringify(c) + "\n", { mode: 0o600 });
  } catch {
    // A cache we can't write only costs one more request next time.
  }
}

function verdict(current: string, latest: string): UpdateStatus {
  const c = compareSemver(current, latest);
  if (c === null) return { kind: "unknown", current, reason: "not a release version" };
  return c < 0 ? { kind: "outdated", current, latest } : { kind: "current", current, latest };
}

export function updateCheckDisabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const v = env.AGENTREEL_NO_UPDATE_CHECK?.trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

export async function checkForUpdate(current: string, deps: UpdateCheckDeps = {}): Promise<UpdateStatus> {
  const env = deps.env ?? process.env;
  if (updateCheckDisabled(env)) return { kind: "disabled", current };
  if (!SEMVER.test(current)) return { kind: "unknown", current, reason: "development build" };
  const now = (deps.now ?? Date.now)();
  const cachePath = deps.cachePath ?? updateCheckPath();
  const cached = readCache(cachePath);
  if (cached && now - cached.checkedAt >= 0 && now - cached.checkedAt < UPDATE_CHECK_TTL_MS) return verdict(current, cached.latest);

  const doFetch = deps.fetch ?? (globalThis.fetch as unknown as NonNullable<UpdateCheckDeps["fetch"]>);
  if (typeof doFetch !== "function") return { kind: "unknown", current, reason: "no fetch" };
  try {
    const res = await doFetch(REGISTRY_LATEST_URL, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(deps.timeoutMs ?? UPDATE_CHECK_TIMEOUT_MS),
      redirect: "error",
    });
    if (!res.ok) return { kind: "unknown", current, reason: `registry answered ${res.status}` };
    const body = (await res.json()) as { version?: unknown };
    const latest = typeof body?.version === "string" ? body.version : "";
    if (!SEMVER.test(latest)) return { kind: "unknown", current, reason: "registry answer had no version" };
    writeCache(cachePath, { checkedAt: now, latest });
    return verdict(current, latest);
  } catch (err) {
    const name = err instanceof Error ? err.name : "";
    return { kind: "unknown", current, reason: name === "TimeoutError" || name === "AbortError" ? "timed out" : "network error" };
  }
}

/** The upgrade command we print. */
export const UPGRADE_COMMAND = `npm i -g ${PACKAGE_NAME}@latest`;
