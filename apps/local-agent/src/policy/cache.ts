import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { RULES } from "../guard/rules.js";
import type { GuardConfig } from "../guard/types.js";
import { readConfig } from "../config.js";
import { guardConfigPath as defaultGuardConfigPath, policyPath } from "../paths.js";
import {
  clearEnforcingOrgState,
  isNotOlderThanState,
  readEffectiveEnforcingOrgState,
  readEnforcingOrgState,
  resolveEnforcingOrgStatePath,
  resolveSystemEnforcingOrgStatePath,
  writeEnforcingOrgState,
  type EnforcingOrgState,
} from "./enforcing-org-state.js";
import { trustedPolicyKeys } from "./pinned-keys.js";
import { verifyPolicySignature, type PolicyPublicKeys } from "./signature.js";
import {
  isNoOrgPolicy,
  isValidSeverity,
  validateCachedPolicyFile,
  validatePolicy,
  type BuiltinRuleOverride,
  type CachedPolicyFile,
  type Policy,
} from "./types.js";

export const POLICY_REFRESH_INTERVAL_MS = 5 * 60_000;
export const POLICY_STALE_MS = 24 * 60 * 60_000;

export type PolicySource =
  | "server_cache"
  | "local_fallback"
  | "none"
  /** The org enforces, but its cached policy is missing, unreadable, invalid or edited. */
  | "enforced_lockdown"
  /**
   * A key is linked but no verified org policy was ever cached on this machine
   * (and nothing says it was enforcing): only HIGH_RISK_RULE_IDS block until
   * the first successful fetch.
   */
  | "linked_unfetched";

export interface LoadedPolicy {
  source: PolicySource;
  policy: Policy | null;
  etag: string | null;
  fetchedAt: number | null;
  /** Why the lockdown policy is in force (source "enforced_lockdown" only). */
  lockdownReason?: LockdownReason;
  /**
   * Signature state of a server cache (source "server_cache" only): "verified"
   * when the cached signed body verified against a pinned key on this load,
   * "unsigned" for a 0.2.5-era cache or an unsigned observe policy.
   */
  verification?: CachedPolicyVerification;
  keyId?: string;
  signedAt?: string;
}

/**
 * policy_unverified: the org enforces, but the cached policy's signature no
 * longer verifies, or a cache without a signature replaced a verified one.
 */
export type LockdownReason =
  | "policy_missing"
  | "policy_invalid"
  | "policy_edited"
  | "policy_unverified";

export type CachedPolicyVerification = "verified" | "unsigned";

/**
 * Built-in rules that block on a linked machine that has not cached its org
 * policy yet (source "linked_unfetched"). Every built-in rule with severity
 * "critical" in guard/rules.ts plus GIT001 (force push to main): destructive,
 * hard to undo, and rare in normal work. Everything else keeps running so a
 * linked personal or observe user is never blocked by a first-run fetch
 * failure. test/policy-fail-closed-cache.test.ts pins this list against the
 * catalog.
 */
export const HIGH_RISK_RULE_IDS: readonly string[] = Object.freeze([
  "FS001",
  "DB001",
  "DB002",
  "CLOUD001",
  "CLOUD002",
  "CLOUD003",
  "CLOUD004",
  "CLOUD005",
  "MULTI001",
  "GIT001",
]);

export interface PolicyAgeInfo {
  ageMs: number;
  clockSkewed: boolean;
}

export type PolicyRejectionReason =
  | "unsupported_regex"
  | "invalid_policy"
  | "no_org_ignored"
  | "org_mismatch_ignored"
  /** A 200 whose Ed25519 signature is missing, malformed, unpinned or wrong (or whose etag disagrees). */
  | "signature_invalid"
  /** A verified 200 signed earlier than the cached verified policy for the same org. */
  | "signature_rollback";

export interface PolicyRejectionRecord {
  ts: number;
  error: string;
  rule_id?: string;
  condition_index?: number;
  cached_org_id?: string;
  incoming_org_id?: string | null;
  /** Signature failure code (signature_invalid only), e.g. "bad_signature". */
  signature_reason?: string;
  /** The mode the rejected, unverified body claimed. */
  claimed_mode?: string;
  /** True when no usable policy was cached at the time of the rejection. */
  no_cache?: boolean;
  reason: PolicyRejectionReason;
}

const POLICY_REJECTION_REASONS = new Set<string>([
  "unsupported_regex",
  "invalid_policy",
  "no_org_ignored",
  "org_mismatch_ignored",
  "signature_invalid",
  "signature_rollback",
]);

export function policyRejectionPath(cachePath: string = policyPath()): string {
  return `${cachePath}.rejected.json`;
}

export function readPolicyRejection(
  cachePath: string = policyPath(),
): PolicyRejectionRecord | null {
  try {
    const p = policyRejectionPath(cachePath);
    if (!existsSync(p)) return null;
    const parsed = JSON.parse(readFileSync(p, "utf8")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    if (
      typeof parsed.ts !== "number" ||
      typeof parsed.error !== "string" ||
      typeof parsed.reason !== "string" ||
      !POLICY_REJECTION_REASONS.has(parsed.reason)
    ) {
      return null;
    }
    return {
      ts: parsed.ts,
      error: parsed.error,
      reason: parsed.reason as PolicyRejectionReason,
      ...(typeof parsed.rule_id === "string" ? { rule_id: parsed.rule_id } : {}),
      ...(typeof parsed.condition_index === "number"
        ? { condition_index: parsed.condition_index }
        : {}),
      ...(typeof parsed.cached_org_id === "string"
        ? { cached_org_id: parsed.cached_org_id }
        : {}),
      ...(typeof parsed.incoming_org_id === "string" ||
      parsed.incoming_org_id === null
        ? { incoming_org_id: parsed.incoming_org_id }
        : {}),
      ...(typeof parsed.signature_reason === "string"
        ? { signature_reason: parsed.signature_reason }
        : {}),
      ...(typeof parsed.claimed_mode === "string" ? { claimed_mode: parsed.claimed_mode } : {}),
      ...(parsed.no_cache === true ? { no_cache: true } : {}),
    };
  } catch {
    return null;
  }
}

export function writePolicyRejectionAtomic(
  record: PolicyRejectionRecord,
  cachePath: string = policyPath(),
): void {
  const target = policyRejectionPath(cachePath);
  const dir = dirname(target);
  mkdirSync(dir, { recursive: true });
  const suffix = randomBytes(6).toString("hex");
  const tmpPath = `${target}.tmp.${process.pid}.${suffix}`;
  const serialized = JSON.stringify(record, null, 2) + "\n";
  try {
    writeFileSync(tmpPath, serialized, { encoding: "utf8", mode: 0o600 });
    try {
      chmodSync(tmpPath, 0o600);
    } catch {
      // Best effort on non-Unix filesystems.
    }
    renameSync(tmpPath, target);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failures.
    }
    throw err;
  }
}

export function clearPolicyRejection(cachePath: string = policyPath()): void {
  try {
    const target = policyRejectionPath(cachePath);
    if (existsSync(target)) {
      unlinkSync(target);
    }
  } catch {
    // Never throw on rejection sidecar cleanup.
  }
}

/**
 * Clears payload-rejection sidecars (invalid_policy, unsupported_regex) after
 * a successful 304 or same-org 200. Leaves org_mismatch_ignored and
 * no_org_ignored in place until explicit auth or logout.
 */
export function clearTransientPolicyRejection(
  cachePath: string = policyPath(),
): void {
  const existing = readPolicyRejection(cachePath);
  if (
    existing &&
    (existing.reason === "org_mismatch_ignored" ||
      existing.reason === "no_org_ignored")
  ) {
    return;
  }
  clearPolicyRejection(cachePath);
}

/**
 * Removes the cache, its rejection sidecar and the policy.json.enforced.json
 * marker. It never touches the sticky enforcing-org state
 * (enforcing-org-state.ts), so `logout` cannot switch enforcement off.
 */
export function clearCachedPolicy(cachePath: string = policyPath()): void {
  try {
    if (existsSync(cachePath)) {
      unlinkSync(cachePath);
    }
  } catch {
    // Never throw on cache cleanup.
  }
  clearPolicyRejection(cachePath);
  clearEnforcementMarker(cachePath);
}

/**
 * Sticky "this org enforces" marker, next to the policy cache. It is written
 * whenever the agent itself caches an enforcing org policy and records a hash
 * of that policy. While it exists, a missing, unreadable, invalid or edited
 * policy.json loads a lockdown policy (every built-in rule blocks) instead of
 * silently falling back to observe. Explicit `auth`/`logout` (through
 * clearCachedPolicy) or a fetched non-enforcing policy removes it; the sticky
 * enforcing-org state (enforcing-org-state.ts) keeps lockdown in force after
 * either until a verified non-enforcing policy is cached.
 */
export interface EnforcementMarker {
  /** 2 once the cached enforcing policy was signature-verified. */
  version: 1 | 2;
  org_id?: string | null;
  workspace_id: string | null;
  org_name?: string;
  org_slug?: string;
  policy_sha256: string;
  since: number;
  /**
   * Key id of the last verified enforcing policy. While set, a cache without a
   * verifying signature is not trusted (lockdown "policy_unverified"), so a
   * hand-written 0.2.5-shaped cache cannot replace a verified one.
   */
  verified_key_id?: string;
}

export function enforcementMarkerPath(cachePath: string = policyPath()): string {
  return `${cachePath}.enforced.json`;
}

/** Stable JSON: object keys sorted, so the hash doesn't depend on key order. */
function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

export function policySha256(policy: unknown): string {
  return createHash("sha256").update(canonicalJson(policy)).digest("hex");
}

export function readEnforcementMarker(
  cachePath: string = policyPath(),
): EnforcementMarker | null {
  try {
    const p = enforcementMarkerPath(cachePath);
    if (!existsSync(p)) return null;
    const parsed = JSON.parse(readFileSync(p, "utf8")) as Record<string, unknown>;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      typeof parsed.policy_sha256 !== "string"
    ) {
      // A marker file that exists but can't be read still means "enforcing":
      // treat it as a marker whose hash matches nothing.
      return { version: 1, workspace_id: "unknown", policy_sha256: "", since: 0 };
    }
    return parsed as unknown as EnforcementMarker;
  } catch {
    return existsSync(enforcementMarkerPath(cachePath))
      ? { version: 1, workspace_id: "unknown", policy_sha256: "", since: 0 }
      : null;
  }
}

export function clearEnforcementMarker(cachePath: string = policyPath()): void {
  try {
    const p = enforcementMarkerPath(cachePath);
    if (existsSync(p)) unlinkSync(p);
  } catch {
    // Never throw on marker cleanup.
  }
}

function isEnforcingOrgPolicy(policy: Policy): boolean {
  return policy.mode === "enforce" && !isNoOrgPolicy(policy);
}

function writeEnforcementMarkerAtomic(
  policy: Policy,
  rawPolicy: unknown,
  cachePath: string,
  verifiedKeyId?: string,
): void {
  const existing = readEnforcementMarker(cachePath);
  // Once verified, stay verified: an unsigned write never lowers the bar.
  const keyId =
    verifiedKeyId ??
    (existing && typeof existing.verified_key_id === "string" ? existing.verified_key_id : undefined);
  const marker: EnforcementMarker = {
    version: keyId ? 2 : 1,
    ...(policy.org_id !== undefined ? { org_id: policy.org_id } : {}),
    workspace_id: policy.workspace_id,
    ...(policy.org_name !== undefined ? { org_name: policy.org_name } : {}),
    ...(policy.org_slug !== undefined ? { org_slug: policy.org_slug } : {}),
    policy_sha256: policySha256(rawPolicy),
    since: existing && existing.since > 0 ? existing.since : Date.now(),
    ...(keyId ? { verified_key_id: keyId } : {}),
  };
  const target = enforcementMarkerPath(cachePath);
  const tmp = `${target}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  try {
    writeFileSync(tmp, JSON.stringify(marker, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    renameSync(tmp, target);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      // Ignore cleanup failures.
    }
    throw err;
  }
}

/** Keeps the marker in step with a policy the agent itself just cached. */
function syncEnforcementMarker(entry: CachedPolicyFile, cachePath: string): void {
  const policy = entry.policy;
  if (isEnforcingOrgPolicy(policy)) {
    writeEnforcementMarkerAtomic(policy, policy, cachePath, signedKeyId(entry.signed));
  } else {
    clearEnforcementMarker(cachePath);
  }
}

/**
 * Keeps the sticky enforcing-org state in step with a cache the agent just
 * wrote. Re-verifies the written file rather than trusting the caller: only a
 * verified enforcing org policy records the state, and only a verified
 * non-enforcing policy (observe, personal, no-org) that is not older than the
 * recorded enforcing one clears it. Unsigned caches change nothing.
 */
function syncEnforcingOrgState(cachePath: string, statePath: string | null): void {
  if (!statePath) return;
  try {
    const state = readCachedPolicyState(cachePath);
    if (!state || state.verification !== "verified") return;
    const policy = state.entry.policy;
    if (isEnforcingOrgPolicy(policy)) {
      writeEnforcingOrgState(statePath, policy, { signedAt: state.signedAt, keyId: state.keyId });
      return;
    }
    const sticky = readEnforcingOrgState(statePath);
    if (sticky && isNotOlderThanState(sticky, state.signedAt)) {
      clearEnforcingOrgState(statePath);
    }
  } catch {
    // Never fail a cache write over the sticky state; loads re-check it.
  }
}

function stateAsMarker(state: EnforcingOrgState): EnforcementMarker {
  return {
    version: 1,
    org_id: state.org_id,
    workspace_id: state.workspace_id,
    ...(state.org_name ? { org_name: state.org_name } : {}),
    ...(state.org_slug ? { org_slug: state.org_slug } : {}),
    policy_sha256: "",
    since: state.since,
  };
}

/**
 * The policy for a linked machine that has not cached an org policy yet:
 * enforce mode, only HIGH_RISK_RULE_IDS enabled (block), nothing else.
 */
export function linkedUnfetchedPolicy(info: {
  workspaceId?: string | null;
  orgName?: string;
  orgSlug?: string;
} = {}): Policy {
  const builtin: Record<string, BuiltinRuleOverride> = {};
  for (const id of HIGH_RISK_RULE_IDS) builtin[id] = { enabled: true, action: "block" };
  return {
    version: 1,
    etag: "linked-unfetched",
    workspace_id: info.workspaceId ?? null,
    ...(info.orgName ? { org_name: info.orgName } : {}),
    ...(info.orgSlug ? { org_slug: info.orgSlug } : {}),
    updated_at: 0,
    mode: "enforce",
    offline: "last_known",
    builtin,
    custom: [],
    allow: { commands: [], paths: [], repos: [] },
  };
}

/**
 * The policy used while the org enforces but its cached policy can't be
 * trusted: every built-in Guard rule enabled with action "block", no custom
 * rules and no allow-list, in enforce mode. `agentreel auth` fetches a fresh
 * policy and lifts it.
 */
export function lockdownPolicy(marker: EnforcementMarker): Policy {
  const builtin: Record<string, BuiltinRuleOverride> = {};
  for (const rule of RULES) builtin[rule.id] = { enabled: true, action: "block" };
  return {
    version: 1,
    etag: "enforced-lockdown",
    workspace_id: marker.workspace_id,
    ...(marker.org_id ? { org_id: marker.org_id } : {}),
    ...(marker.org_name ? { org_name: marker.org_name } : {}),
    ...(marker.org_slug ? { org_slug: marker.org_slug } : {}),
    updated_at: 0,
    mode: "enforce",
    offline: "last_known",
    builtin,
    custom: [],
    allow: { commands: [], paths: [], repos: [] },
  };
}

/**
 * Reads and validates ~/.agentreel/policy.json.
 * Corrupt, invalid, or unreadable cache files are treated as no cache and never throw.
 */
export function readCachedPolicy(
  cachePath: string = policyPath(),
): CachedPolicyFile | null {
  try {
    if (!existsSync(cachePath)) return null;
    const raw = readFileSync(cachePath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    const validated = validateCachedPolicyFile(parsed);
    return validated.ok ? validated.value : null;
  } catch {
    return null;
  }
}

/** The raw `policy` object in the cache file, as written (for hashing). */
function rawCachedPolicy(cachePath: string): unknown {
  try {
    const parsed = JSON.parse(readFileSync(cachePath, "utf8")) as { policy?: unknown };
    return parsed?.policy;
  } catch {
    return undefined;
  }
}

function signedKeyId(signed: Record<string, unknown> | undefined): string | undefined {
  const sig = signed?.signature;
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) return undefined;
  const keyId = (sig as Record<string, unknown>).key_id;
  return typeof keyId === "string" ? keyId : undefined;
}

export interface CachedPolicyState {
  /** For "verified", `policy` and `etag` come from the re-verified signed body. */
  entry: CachedPolicyFile;
  verification: CachedPolicyVerification | "invalid_signature";
  keyId?: string;
  signedAt?: string;
}

/**
 * Reads the cache and re-verifies its signed body. "verified": the signed body
 * verified and `entry.policy` is derived from it (the plain `policy` field is
 * not trusted). "unsigned": a 0.2.5-era cache or an unsigned observe policy.
 * "invalid_signature": a signed body that no longer verifies (edited, or its
 * key was unpinned). Never throws.
 */
export function readCachedPolicyState(
  cachePath: string = policyPath(),
  keys?: PolicyPublicKeys,
): CachedPolicyState | null {
  const entry = readCachedPolicy(cachePath);
  if (!entry) return null;
  if (!entry.signed) return { entry, verification: "unsigned" };
  let trusted: PolicyPublicKeys;
  try {
    trusted = keys ?? trustedPolicyKeys();
  } catch {
    return { entry, verification: "invalid_signature" };
  }
  const check = verifyPolicySignature(entry.signed, trusted);
  if (!check.ok) return { entry, verification: "invalid_signature" };
  const fromSigned = validatePolicy(entry.signed, { skipRegexValidation: true });
  if (!fromSigned.ok) return { entry, verification: "invalid_signature" };
  return {
    entry: { ...entry, policy: fromSigned.value, etag: fromSigned.value.etag },
    verification: "verified",
    keyId: check.keyId,
    signedAt: check.signedAt,
  };
}

/**
 * Atomically writes the cached policy file with 0600 permissions (temp file then rename).
 * Callers set `signed` only for a body whose signature they just verified.
 */
export function writeCachedPolicyAtomic(
  entry: CachedPolicyFile,
  cachePath: string = policyPath(),
  opts: { enforcingStatePath?: string | null } = {},
): void {
  const dir = dirname(cachePath);
  mkdirSync(dir, { recursive: true });
  const suffix = randomBytes(6).toString("hex");
  const tmpPath = `${cachePath}.tmp.${process.pid}.${suffix}`;
  const serialized = JSON.stringify(entry, null, 2) + "\n";

  try {
    writeFileSync(tmpPath, serialized, { encoding: "utf8", mode: 0o600 });
    try {
      chmodSync(tmpPath, 0o600);
    } catch {
      // Non-Unix filesystem without mode bits: best effort.
    }
    renameSync(tmpPath, cachePath);
    syncEnforcementMarker(entry, cachePath);
    syncEnforcingOrgState(cachePath, resolveEnforcingOrgStatePath(cachePath, opts.enforcingStatePath));
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failures.
    }
    throw err;
  }
}

function toStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((item): item is string => typeof item === "string");
}

/**
 * Converts a local guard-config.json object into an observe-mode Policy.
 */
/**
 * Converts local guard-config.json into a policy.
 *
 * policyMode "warn" (the default) keeps observe mode: listed rules only flag.
 * policyMode "block" makes the local config actually block: the policy runs in
 * enforce mode and every built-in rule is set to block unless the config
 * disables it (built-ins missing from `rules` stay enabled).
 */
export function guardConfigToPolicy(guardConfig: Partial<GuardConfig>): Policy {
  const blocking = guardConfig.policyMode === "block";
  const builtin: Record<string, BuiltinRuleOverride> = {};
  if (blocking) {
    for (const rule of RULES) {
      builtin[rule.id] = { enabled: true, action: "block" };
    }
  }
  if (
    guardConfig.rules &&
    typeof guardConfig.rules === "object" &&
    !Array.isArray(guardConfig.rules)
  ) {
    for (const [ruleId, ruleCfg] of Object.entries(guardConfig.rules)) {
      if (!ruleId.trim() || !ruleCfg || typeof ruleCfg !== "object") continue;
      if (typeof ruleCfg.enabled !== "boolean") continue;
      builtin[ruleId] = {
        enabled: ruleCfg.enabled,
        action: blocking ? "block" : "flag",
        ...(isValidSeverity(ruleCfg.severity)
          ? { severity: ruleCfg.severity }
          : {}),
      };
    }
  }

  return {
    version: 1,
    etag: blocking ? "local-guard-config-block" : "local-guard-config",
    workspace_id: "local",
    updated_at: 0,
    mode: blocking ? "enforce" : "observe",
    offline: "last_known",
    ...(blocking ? { org_name: "your local Guard config" } : {}),
    builtin,
    custom: [],
    allow: {
      commands: toStringArray(guardConfig.allowlists?.commands),
      paths: toStringArray(guardConfig.allowlists?.paths),
      repos: [],
    },
  };
}

function readLocalGuardFallback(guardConfigPath: string): Policy | null {
  try {
    if (!existsSync(guardConfigPath)) return null;
    const raw = readFileSync(guardConfigPath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return null;
    }
    const cfg = parsed as Partial<GuardConfig>;
    if (cfg.enabled === false || cfg.policyMode === "off") {
      return null;
    }
    return guardConfigToPolicy(cfg);
  } catch {
    return null;
  }
}

export interface LoadPolicyOptions {
  cachePath?: string;
  guardConfigPath?: string;
  /**
   * Sticky enforcing-org state file. Default: the real location for the real
   * cache path, disabled (null) for any other cache path.
   */
  enforcingStatePath?: string | null;
  /**
   * Root-owned second copy of the sticky state (#72). Default: the real
   * system location for the real cache path, disabled (null) for any other
   * cache path. The runtime trusts the user-writable copy when it exists and
   * the root-owned copy otherwise, so deleting the user-writable copy alone
   * does not reopen the #67 fail-open state.
   */
  systemEnforcingStatePath?: string | null;
  /** Whether an API key is linked. Default: read from config.json. */
  linked?: boolean;
  /** Org display fields for the linked_unfetched policy. Default: config.json. */
  linkedInfo?: { workspaceId?: string | null; orgName?: string; orgSlug?: string };
}

function readLinkedInfo(): {
  linked: boolean;
  info: { workspaceId?: string | null; orgName?: string; orgSlug?: string };
} {
  try {
    const cfg = readConfig();
    return {
      linked: typeof cfg.apiKey === "string" && cfg.apiKey.trim().length > 0,
      info: {
        workspaceId: cfg.workspaceId ?? null,
        ...(cfg.orgName ? { orgName: cfg.orgName } : {}),
        ...(cfg.orgSlug ? { orgSlug: cfg.orgSlug } : {}),
      },
    };
  } catch {
    return { linked: false, info: {} };
  }
}

/**
 * Loads the active policy from the server cache, falling back to local
 * guard-config.json in observe mode when no valid server policy is cached.
 * Never throws.
 */
export function loadEffectivePolicy(
  opts: LoadPolicyOptions = {},
): LoadedPolicy {
  const cachePath = opts.cachePath ?? policyPath();
  const guardConfigPath = opts.guardConfigPath ?? defaultGuardConfigPath();

  const state = readCachedPolicyState(cachePath);
  const marker = readEnforcementMarker(cachePath);
  const statePath = resolveEnforcingOrgStatePath(cachePath, opts.enforcingStatePath);
  const systemStatePath = resolveSystemEnforcingOrgStatePath(cachePath, opts.systemEnforcingStatePath);
  // Trust the user-writable copy when it exists, the root-owned copy
  // otherwise (#72): deleting the user-writable copy alone does not bring
  // the #67 fail-open state back. Clearing only ever removes the
  // user-writable copy; the root-owned copy is refreshed or removed by an
  // installer run, never by the user's agent.
  const sticky = readEffectiveEnforcingOrgState(statePath, systemStatePath);
  if (marker && !sticky && statePath && typeof marker.verified_key_id === "string") {
    // Upgrade from a marker-only agent: a marker that recorded a verified
    // enforcing policy carries "this org enforces" over to the sticky state,
    // so deleting the marker later cannot drop enforcement. Unverified (v1)
    // markers do not: the sticky state only ever reflects verified policies.
    try {
      const verified = state?.verification === "verified" && isEnforcingOrgPolicy(state.entry.policy);
      writeEnforcingOrgState(
        statePath,
        verified ? state.entry.policy : { ...lockdownPolicy(marker) },
        verified ? { signedAt: state.signedAt, keyId: state.keyId } : {},
      );
    } catch {
      // Best effort; the next verified fetch writes it.
    }
  }
  if (marker) {
    const lockdown = (lockdownReason: LockdownReason): LoadedPolicy => ({
      source: "enforced_lockdown",
      policy: lockdownPolicy(marker),
      etag: null,
      fetchedAt: null,
      lockdownReason,
    });
    if (!state) {
      return lockdown(existsSync(cachePath) ? "policy_invalid" : "policy_missing");
    }
    if (policySha256(rawCachedPolicy(cachePath)) !== marker.policy_sha256) {
      return lockdown("policy_edited");
    }
    if (state.verification === "invalid_signature") {
      return lockdown("policy_unverified");
    }
    if (marker.verified_key_id && state.verification !== "verified") {
      return lockdown("policy_unverified");
    }
  } else if (
    state &&
    state.verification !== "invalid_signature" &&
    isEnforcingOrgPolicy(state.entry.policy)
  ) {
    // First load of an enforcing policy cached before this agent version
    // wrote markers: record it now (trust on first use).
    try {
      writeEnforcementMarkerAtomic(
        state.entry.policy,
        rawCachedPolicy(cachePath),
        cachePath,
        state.verification === "verified" ? state.keyId : undefined,
      );
    } catch {
      // Best effort; the next policy refresh writes it too.
    }
  }
  if (!marker && sticky) {
    // The policy.json.enforced.json marker is gone, but this machine was bound
    // to an enforcing org: only a verified cache is trusted, and a verified
    // non-enforcing one only when it is not older than the enforcing one.
    const lockdown = (lockdownReason: LockdownReason): LoadedPolicy => ({
      source: "enforced_lockdown",
      policy: lockdownPolicy(stateAsMarker(sticky)),
      etag: null,
      fetchedAt: null,
      lockdownReason,
    });
    if (!state) {
      return lockdown(existsSync(cachePath) ? "policy_invalid" : "policy_missing");
    }
    if (state.verification !== "verified") {
      return lockdown("policy_unverified");
    }
    if (!isEnforcingOrgPolicy(state.entry.policy)) {
      if (!isNotOlderThanState(sticky, state.signedAt)) {
        return lockdown("policy_unverified");
      }
      clearEnforcingOrgState(statePath);
    }
  } else if (
    !sticky &&
    statePath &&
    state?.verification === "verified" &&
    isEnforcingOrgPolicy(state.entry.policy)
  ) {
    // A verified enforcing cache from before the sticky state existed.
    try {
      writeEnforcingOrgState(statePath, state.entry.policy, {
        signedAt: state.signedAt,
        keyId: state.keyId,
      });
    } catch {
      // Best effort.
    }
  }
  // A signed cache that no longer verifies, with no enforcement marker, is
  // treated as no server cache at all.
  if (state && state.verification !== "invalid_signature") {
    const cached = state.entry;
    return {
      source: "server_cache",
      policy: cached.policy,
      etag: cached.etag,
      fetchedAt: cached.fetched_at,
      verification: state.verification,
      ...(state.keyId ? { keyId: state.keyId } : {}),
      ...(state.signedAt ? { signedAt: state.signedAt } : {}),
    };
  }

  const fallback = readLocalGuardFallback(guardConfigPath);
  const linked = opts.linked !== undefined ? { linked: opts.linked, info: opts.linkedInfo ?? {} } : readLinkedInfo();
  if (linked.linked && !(fallback && fallback.mode === "enforce")) {
    // Linked, but no usable server policy and nothing recorded that the org
    // enforces: block the high-risk built-ins until the first fetch.
    return {
      source: "linked_unfetched",
      policy: linkedUnfetchedPolicy(opts.linkedInfo ?? linked.info),
      etag: null,
      fetchedAt: null,
    };
  }
  if (fallback) {
    return {
      source: "local_fallback",
      policy: fallback,
      etag: null,
      fetchedAt: null,
    };
  }

  return {
    source: "none",
    policy: null,
    etag: null,
    fetchedAt: null,
  };
}

/**
 * Returns non-negative cache age and whether fetched_at lies in the future.
 */
export function getPolicyCacheAgeMs(
  fetchedAt: number,
  now: number = Date.now(),
): PolicyAgeInfo {
  if (!Number.isFinite(fetchedAt)) {
    return { ageMs: 0, clockSkewed: true };
  }
  if (fetchedAt > now) {
    return { ageMs: 0, clockSkewed: true };
  }
  return { ageMs: now - fetchedAt, clockSkewed: false };
}

/**
 * Returns true if the cached policy is missing, stale, or skewed into the future.
 */
export function shouldRefreshPolicy(
  cached: CachedPolicyFile | null,
  now: number = Date.now(),
  intervalMs: number = POLICY_REFRESH_INTERVAL_MS,
): boolean {
  if (!cached) return true;
  if (!Number.isFinite(cached.fetched_at)) return true;
  if (cached.fetched_at > now) return true;
  return now - cached.fetched_at >= intervalMs;
}

export function isPolicyCacheStale(
  fetchedAt: number | null,
  now: number = Date.now(),
  staleMs: number = POLICY_STALE_MS,
): boolean {
  if (fetchedAt === null || !Number.isFinite(fetchedAt)) return true;
  const { ageMs } = getPolicyCacheAgeMs(fetchedAt, now);
  return ageMs > staleMs;
}
