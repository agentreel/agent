import { appendFileSync } from "node:fs";
import { readConfig, type AgentConfig } from "../config.js";
import { ensureAgentreelDir, logPath, policyPath } from "../paths.js";
import {
  clearTransientPolicyRejection,
  POLICY_REFRESH_INTERVAL_MS,
  POLICY_STALE_MS,
  readCachedPolicy,
  readCachedPolicyState,
  readEnforcementMarker,
  shouldRefreshPolicy,
  writeCachedPolicyAtomic,
  writePolicyRejectionAtomic,
} from "./cache.js";
import {
  readEnforcingOrgState,
  resolveEnforcingOrgStatePath,
  resolveSystemEnforcingOrgStatePath,
} from "./enforcing-org-state.js";
import { trustedPolicyKeys } from "./pinned-keys.js";
import { normalizeEtagToken, verifyPolicySignature } from "./signature.js";
import {
  getPolicyOrgId,
  repoSlugFromRemoteUrl,
  validatePolicy,
  type Policy,
} from "./types.js";

export { POLICY_REFRESH_INTERVAL_MS, repoSlugFromRemoteUrl, shouldRefreshPolicy };

export const POLICY_FETCH_TIMEOUT_MS = 10_000;

export type FetchPolicyResult =
  | { status: "unlinked" }
  | {
      status: "updated";
      policy: Policy;
      etag: string;
      fetchedAt: number;
      /** False only for an unsigned observe policy (it can never block). */
      verified: boolean;
      /** The verified signed body, to be cached as is. */
      signed?: Record<string, unknown>;
      verifiedAt?: number;
    }
  | { status: "not_modified"; policy: Policy; etag: string; fetchedAt: number }
  | {
      status: "invalid_policy";
      error: string;
      keptCache: boolean;
      /** Set when the body was rejected for its signature (or as a signed rollback). */
      signatureRejected?: { reason: string; claimedMode: string | null };
    }
  | {
      status: "kept_cache";
      reason: string;
      httpStatus?: number;
      keptCache: boolean;
    };

export interface FetchPolicyOptions {
  config?: AgentConfig;
  cachePath?: string;
  cwd?: string;
  repo?: string | null;
  timeoutMs?: number;
  now?: () => number;
  fetchImpl?: typeof fetch;
  log?: (message: string) => void;
  /** Sticky enforcing-org state file (see enforcing-org-state.ts). */
  enforcingStatePath?: string | null;
  /** Root-owned second copy of the sticky state (#72, see enforcing-org-state.ts). */
  systemEnforcingStatePath?: string | null;
}

function defaultLog(message: string): void {
  try {
    ensureAgentreelDir();
    appendFileSync(
      logPath(),
      `[${new Date().toISOString()}] policy: ${message}\n`,
    );
  } catch {
    // Logging must never crash the daemon or CLI.
  }
}

/**
 * Fetches GET ${apiBaseUrl}/api/v1/policy using the linked API key and cached ETag.
 * Keeps the last-known cache on any error, non-200/304 status, or invalid payload.
 * Never throws.
 */
export async function fetchPolicy(
  opts: FetchPolicyOptions = {},
): Promise<FetchPolicyResult> {
  const log = opts.log ?? defaultLog;
  const cachePath = opts.cachePath ?? policyPath();
  const nowFn = opts.now ?? Date.now;
  const timeoutMs = opts.timeoutMs ?? POLICY_FETCH_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;

  try {
    const cfg = opts.config ?? readConfig();
    if (!cfg.apiKey) {
      return { status: "unlinked" };
    }

    const keys = trustedPolicyKeys(cfg);
    const state = readCachedPolicyState(cachePath, keys);
    // A signed cache that no longer verifies is not a usable cache.
    const cached = state && state.verification !== "invalid_signature" ? state.entry : null;
    const cachedVerified = state?.verification === "verified";
    const statePath = resolveEnforcingOrgStatePath(cachePath, opts.enforcingStatePath);
    const systemStatePath = resolveSystemEnforcingOrgStatePath(cachePath, opts.systemEnforcingStatePath);
    // The enforcement marker gate below must see the root-owned copy too
    // (#72): deleting the user-writable sticky state alone must not make an
    // unsigned observe policy acceptable again.
    const marker =
      readEnforcementMarker(cachePath) ??
      readEnforcingOrgState(statePath) ??
      readEnforcingOrgState(systemStatePath);
    const writeOpts = { enforcingStatePath: statePath };
    // Do not send ?repo= until the policy cache is per-repo; a single global
    // cache cannot safely mix repo-scoped responses across working directories.
    const url = `${cfg.apiBaseUrl.replace(/\/$/, "")}/api/v1/policy`;
    const headers: Record<string, string> = {
      accept: "application/json",
      authorization: `Bearer ${cfg.apiKey}`,
    };
    // Only a verified cache may be revalidated with a 304 (a 304 carries no
    // signature). A legacy or unsigned cache fetches the full signed body,
    // otherwise a 0.2.5 etag would 304 forever. A verified cache older than
    // POLICY_STALE_MS also refetches in full, so endless 304s cannot pin it.
    const verifiedAt = cached?.verified_at;
    const sentIfNoneMatch =
      cachedVerified &&
      !!cached?.etag &&
      typeof verifiedAt === "number" &&
      verifiedAt <= nowFn() &&
      nowFn() - verifiedAt <= POLICY_STALE_MS;
    if (sentIfNoneMatch && cached) {
      headers["if-none-match"] = cached.etag;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let res: Response;
    try {
      res = await fetchImpl(url, {
        method: "GET",
        headers,
        signal: controller.signal,
      });
    } catch (err) {
      const e = err as Error;
      const reason =
        e?.name === "AbortError"
          ? `timeout after ${timeoutMs}ms`
          : e?.message || "network error";
      log(`fetch failed (${reason}); keeping last-known cache`);
      return { status: "kept_cache", reason, keptCache: cached !== null };
    } finally {
      clearTimeout(timer);
    }

    if (res.status === 304) {
      if (!cached) {
        log("received 304 Not Modified without a valid cached policy");
        return {
          status: "kept_cache",
          reason: "http-304 without cached policy",
          httpStatus: 304,
          keptCache: false,
        };
      }
      if (!sentIfNoneMatch) {
        log("received 304 Not Modified for an unconditional request; keeping last-known cache");
        return {
          status: "kept_cache",
          reason: "http-304 without verified cache",
          httpStatus: 304,
          keptCache: true,
        };
      }
      const fetchedAt = nowFn();
      // Keep the signed body exactly as cached; only the local fetch time moves.
      writeCachedPolicyAtomic(
        {
          policy: cached.policy,
          etag: cached.etag,
          fetched_at: fetchedAt,
          ...(cached.signed ? { signed: cached.signed } : {}),
          ...(cached.verified_at !== undefined ? { verified_at: cached.verified_at } : {}),
        },
        cachePath,
        writeOpts,
      );
      clearTransientPolicyRejection(cachePath);
      return {
        status: "not_modified",
        policy: cached.policy,
        etag: cached.etag,
        fetchedAt,
      };
    }

    if (res.status === 200) {
      let body: unknown;
      try {
        body = await res.json();
      } catch {
        log(
          cached
            ? "received invalid JSON from policy endpoint; keeping last-known cache"
            : "received invalid JSON from policy endpoint; no cached policy available, org enforcement is off until a valid policy is cached",
        );
        try {
          writePolicyRejectionAtomic(
            {
              ts: nowFn(),
              error: "invalid JSON body",
              reason: "invalid_policy",
            },
            cachePath,
          );
        } catch {
          // Never fail fetch on sidecar write error.
        }
        return {
          status: "invalid_policy",
          error: "invalid JSON body",
          keptCache: cached !== null,
        };
      }

      // Verify before validatePolicy: validation rebuilds the object and drops
      // the signature, so it cannot be checked afterwards.
      const sig = verifyPolicySignature(body, keys);
      const validated = validatePolicy(body);
      if (!validated.ok) {
        log(
          cached
            ? `rejected invalid policy (${validated.error}); keeping last-known cache`
            : `rejected invalid policy (${validated.error}); the rejected policy was not installed and org enforcement is off until a valid policy is cached`,
        );
        try {
          writePolicyRejectionAtomic(
            {
              ts: nowFn(),
              error: validated.error,
              reason:
                validated.rejectedReason === "unsupported_regex"
                  ? "unsupported_regex"
                  : "invalid_policy",
              ...(validated.rejectedRuleId
                ? { rule_id: validated.rejectedRuleId }
                : {}),
              ...(validated.rejectedConditionIndex !== undefined
                ? { condition_index: validated.rejectedConditionIndex }
                : {}),
            },
            cachePath,
          );
        } catch {
          // Never fail fetch on sidecar write error.
        }
        return {
          status: "invalid_policy",
          error: validated.error,
          keptCache: cached !== null,
        };
      }

      const policy = validated.value;

      const rejectSignature = (
        reason: "signature_invalid" | "signature_rollback",
        code: string,
        msg: string,
      ): FetchPolicyResult => {
        log(msg);
        try {
          writePolicyRejectionAtomic(
            {
              ts: nowFn(),
              error: msg,
              reason,
              signature_reason: code,
              claimed_mode: policy.mode,
              ...(cached === null ? { no_cache: true } : {}),
            },
            cachePath,
          );
        } catch {
          // Never fail fetch on sidecar write error.
        }
        return {
          status: "invalid_policy",
          error: msg,
          keptCache: cached !== null,
          signatureRejected: { reason: code, claimedMode: policy.mode },
        };
      };

      if (!sig.ok) {
        // The body's mode is untrusted. An unsigned observe policy can never
        // block, so it is accepted only where it replaces nothing that
        // enforces or verified (servers that do not sign yet, self-hosted).
        // Anything else (enforce, an unknown mode read as enforce, or a body
        // that would replace an enforcing or verified cache) is not installed.
        const replaceable =
          cached === null ||
          (state?.verification === "unsigned" && cached.policy.mode !== "enforce");
        const acceptUnsigned = policy.mode === "observe" && marker === null && replaceable;
        if (!acceptUnsigned) {
          const what =
            cached === null
              ? marker
                ? "the enforcement lockdown stays in force"
                : "it was not installed and org enforcement is off until a verified policy is cached"
              : "keeping last-known cache";
          return rejectSignature(
            "signature_invalid",
            sig.reason,
            `rejected ${policy.mode} policy: signature did not verify (${sig.reason}); ${what}`,
          );
        }
        log(
          `installing an unsigned observe policy (${sig.reason}); it can only flag, never block`,
        );
      } else {
        const headerEtag = normalizeEtagToken(res.headers.get("etag"));
        if (headerEtag !== null && headerEtag !== policy.etag) {
          return rejectSignature(
            "signature_invalid",
            "etag_mismatch",
            `rejected ${policy.mode} policy: ETag header does not match the signed etag; ${
              cached ? "keeping last-known cache" : "it was not installed"
            }`,
          );
        }
      }

      const cachedOrgId = getPolicyOrgId(cached?.policy);
      const incomingOrgId = getPolicyOrgId(policy);

      if (cachedOrgId !== null && incomingOrgId === null) {
        const msg = `no-org response ignored; keeping cached org policy ${cachedOrgId}`;
        log(msg);
        try {
          writePolicyRejectionAtomic(
            {
              ts: nowFn(),
              error: msg,
              reason: "no_org_ignored",
              cached_org_id: cachedOrgId,
              incoming_org_id: null,
            },
            cachePath,
          );
        } catch {
          // Never fail fetch on sidecar write error.
        }
        return {
          status: "kept_cache",
          reason: "no_org_ignored",
          httpStatus: 200,
          keptCache: true,
        };
      }

      if (
        cachedOrgId !== null &&
        incomingOrgId !== null &&
        incomingOrgId !== cachedOrgId
      ) {
        const msg = `policy for org ${incomingOrgId} ignored; keeping cached org ${cachedOrgId}`;
        log(msg);
        try {
          writePolicyRejectionAtomic(
            {
              ts: nowFn(),
              error: msg,
              reason: "org_mismatch_ignored",
              cached_org_id: cachedOrgId,
              incoming_org_id: incomingOrgId,
            },
            cachePath,
          );
        } catch {
          // Never fail fetch on sidecar write error.
        }
        return {
          status: "kept_cache",
          reason: "org_mismatch_ignored",
          httpStatus: 200,
          keptCache: true,
        };
      }

      if (
        sig.ok &&
        cachedVerified &&
        cached !== null &&
        state?.signedAt !== undefined &&
        getPolicyOrgId(cached.policy) === incomingOrgId
      ) {
        const incomingTs = Date.parse(sig.signedAt);
        const cachedTs = Date.parse(state.signedAt);
        if (!Number.isFinite(incomingTs) || (Number.isFinite(cachedTs) && incomingTs < cachedTs)) {
          return rejectSignature(
            "signature_rollback",
            "signed_at_rollback",
            `rejected policy signed at ${sig.signedAt}, older than the cached policy signed at ${state.signedAt}; keeping last-known cache`,
          );
        }
      }

      const etag = policy.etag;
      const fetchedAt = nowFn();
      const signed = sig.ok ? (body as Record<string, unknown>) : undefined;
      writeCachedPolicyAtomic(
        {
          policy,
          etag,
          fetched_at: fetchedAt,
          ...(signed ? { signed, verified_at: fetchedAt } : {}),
        },
        cachePath,
        writeOpts,
      );
      clearTransientPolicyRejection(cachePath);
      return {
        status: "updated",
        policy,
        etag,
        fetchedAt,
        verified: sig.ok,
        ...(signed ? { signed, verifiedAt: fetchedAt } : {}),
      };
    }

    log(`policy endpoint returned HTTP ${res.status}; keeping last-known cache`);
    return {
      status: "kept_cache",
      reason: `http-${res.status}`,
      httpStatus: res.status,
      keptCache: cached !== null,
    };
  } catch (err) {
    const e = err as Error;
    const reason = e?.message || "unexpected error";
    log(`unexpected policy fetch error (${reason})`);
    const hasCache = readCachedPolicy(cachePath) !== null;
    return { status: "kept_cache", reason, keptCache: hasCache };
  }
}
