import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { enforcingOrgStatePath, policyPath } from "../paths.js";
import type { Policy } from "./types.js";

/**
 * Sticky record that this machine's linked key belonged to an org that
 * enforced its policy. Unlike the policy.json.enforced.json marker it lives
 * outside ~/.agentreel, and nothing on the logout, auth-staging or cache-clear
 * paths removes it. It is cleared only when a signature-verified policy that
 * is not an enforcing org policy (observe, or a personal/no-org policy) and
 * that is not older than the recorded enforcing one is cached.
 *
 * While it exists, a missing, unreadable, unsigned or unverifiable cache
 * loads the lockdown policy instead of failing open.
 */
export interface EnforcingOrgState {
  version: 1;
  org_id: string | null;
  workspace_id: string | null;
  org_name?: string;
  org_slug?: string;
  /** First time this machine saw the org enforcing (ms). */
  since: number;
  /** Last time a verified enforcing policy was cached (ms). */
  last_seen_enforce_at: number;
  /** signed_at of the last verified enforcing policy, when known. */
  signed_at?: string;
  key_id?: string;
}

/**
 * Where the sticky state lives for a given cache path. An explicit path (or
 * null to disable) wins. Otherwise only the real policy cache uses the
 * default location, so `auth` staging files and tests with their own cache
 * path never read or write the real sticky state.
 */
export function resolveEnforcingOrgStatePath(
  cachePath: string,
  explicit?: string | null,
): string | null {
  if (explicit !== undefined) return explicit;
  return cachePath === policyPath() ? enforcingOrgStatePath() : null;
}

/**
 * Platform-relative location of the root-owned second copy of the sticky
 * state (#72): a copy in a root-owned directory that a normal user cannot
 * remove, so deleting the user-writable copy does not by itself restore the
 * #67 fail-open state. Null on platforms without a root-owned system tree
 * (managed install refuses those platforms anyway).
 */
export function systemEnforcingOrgRelPath(platform: NodeJS.Platform): string | null {
  if (platform === "linux") return join("/etc", "agentreel", "enforcing-org.json");
  if (platform === "darwin") {
    return join("/Library", "Application Support", "agentreel", "enforcing-org.json");
  }
  return null;
}

/**
 * The root-owned copy of the sticky state for a platform and install root.
 * `root` mirrors managed install's staging root: "/" means the real system,
 * anything else places the path under it (image builds and tests).
 */
export function systemEnforcingOrgStatePath(root = "/", platform: NodeJS.Platform = process.platform): string | null {
  const rel = systemEnforcingOrgRelPath(platform);
  if (rel === null) return null;
  if (root === "/") return rel;
  return join(resolve(root), rel);
}

/**
 * Where the root-owned copy is consulted for a given cache path. An explicit
 * path (or null to disable) wins. Like the user-writable copy, only the real
 * policy cache consults the real system location, so `auth` staging files and
 * tests with their own cache path never read a stray system copy.
 */
export function resolveSystemEnforcingOrgStatePath(
  cachePath: string,
  explicit?: string | null,
  root = "/",
): string | null {
  if (explicit !== undefined) return explicit;
  if (cachePath !== policyPath()) return null;
  return systemEnforcingOrgStatePath(root);
}

/**
 * The sticky state the runtime trusts: the user-writable copy when it exists,
 * otherwise the root-owned copy. Both copies mean "was enforcing" merely by
 * existing; the user copy is the fresher one whenever it is present (the
 * root-owned copy is a snapshot staged by an installer run), so it wins.
 * Trusting the union is deliberate (#72): a user who deletes the
 * user-writable copy still inherits the root-owned one's "enforcing".
 */
export function readEffectiveEnforcingOrgState(
  statePath: string | null,
  systemStatePath: string | null,
): EnforcingOrgState | null {
  return readEnforcingOrgState(statePath) ?? readEnforcingOrgState(systemStatePath);
}

const UNREADABLE: EnforcingOrgState = {
  version: 1,
  org_id: null,
  workspace_id: null,
  since: 0,
  last_seen_enforce_at: 0,
};

/** Never throws. A file that exists but can't be parsed still means "was enforcing". */
export function readEnforcingOrgState(statePath: string | null): EnforcingOrgState | null {
  if (!statePath) return null;
  try {
    if (!existsSync(statePath)) return null;
    const parsed = JSON.parse(readFileSync(statePath, "utf8")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ...UNREADABLE };
    return {
      version: 1,
      org_id: typeof parsed.org_id === "string" ? parsed.org_id : null,
      workspace_id: typeof parsed.workspace_id === "string" ? parsed.workspace_id : null,
      ...(typeof parsed.org_name === "string" ? { org_name: parsed.org_name } : {}),
      ...(typeof parsed.org_slug === "string" ? { org_slug: parsed.org_slug } : {}),
      since: typeof parsed.since === "number" ? parsed.since : 0,
      last_seen_enforce_at:
        typeof parsed.last_seen_enforce_at === "number" ? parsed.last_seen_enforce_at : 0,
      ...(typeof parsed.signed_at === "string" ? { signed_at: parsed.signed_at } : {}),
      ...(typeof parsed.key_id === "string" ? { key_id: parsed.key_id } : {}),
    };
  } catch {
    try {
      return existsSync(statePath) ? { ...UNREADABLE } : null;
    } catch {
      return null;
    }
  }
}

export function writeEnforcingOrgState(
  statePath: string,
  policy: Pick<Policy, "org_id" | "workspace_id" | "org_name" | "org_slug">,
  info: { signedAt?: string; keyId?: string; now?: number } = {},
): void {
  const now = info.now ?? Date.now();
  const existing = readEnforcingOrgState(statePath);
  const state: EnforcingOrgState = {
    version: 1,
    org_id: typeof policy.org_id === "string" ? policy.org_id : null,
    workspace_id: policy.workspace_id ?? null,
    ...(policy.org_name ? { org_name: policy.org_name } : {}),
    ...(policy.org_slug ? { org_slug: policy.org_slug } : {}),
    since: existing && existing.since > 0 ? existing.since : now,
    last_seen_enforce_at: now,
    ...(info.signedAt ? { signed_at: info.signedAt } : {}),
    ...(info.keyId ? { key_id: info.keyId } : {}),
  };
  const dir = dirname(statePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${statePath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  try {
    writeFileSync(tmp, JSON.stringify(state, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    try {
      chmodSync(tmp, 0o600);
    } catch {
      // Best effort on non-Unix filesystems.
    }
    renameSync(tmp, statePath);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      // Ignore cleanup failures.
    }
    throw err;
  }
}

export function clearEnforcingOrgState(statePath: string | null): void {
  if (!statePath) return;
  try {
    if (existsSync(statePath)) unlinkSync(statePath);
  } catch {
    // Never throw on cleanup.
  }
}

/** True when `signedAt` is not earlier than the recorded enforcing policy. */
export function isNotOlderThanState(
  state: EnforcingOrgState,
  signedAt: string | undefined,
): boolean {
  if (!state.signed_at) return true;
  if (!signedAt) return false;
  const a = Date.parse(signedAt);
  const b = Date.parse(state.signed_at);
  if (!Number.isFinite(a)) return false;
  if (!Number.isFinite(b)) return true;
  return a >= b;
}
