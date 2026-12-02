import { readConfig, type AgentConfig } from "../config.js";
import { usablePolicyKeys, type PolicyPublicKeys } from "./signature.js";

/**
 * Production policy signing keys, keyed by key id. The value is the raw
 * 32-byte Ed25519 public key as unpadded base64url (the 43 character `jwk.x`).
 * Public keys only. Never put a private key here.
 *
 * Rotation (web docs/policy-signing-key-plan.md): ship a release that pins the
 * old and new keys, switch the server signer once that release is the
 * supported minimum, then drop the old entry in a later release. Revoking a
 * key is a release that removes its entry.
 *
 * An entry whose bytes do not hash to its key id is ignored at runtime and
 * fails test/policy-pinned-keys.test.ts.
 */
export const POLICY_PUBLIC_KEYS: Readonly<Record<string, string>> = {
  // Production AgentReel signing key (raw 32-byte Ed25519 public key, jwk.x).
  "ed25519-1091560a744b8a9e": "p9YDgiP5XFmVGoNtZDc4Ea70zAmt_fIDptdAlaF-cXo",
};

/** The production host. Extra keys from config.json are never trusted for it. */
export const DEFAULT_POLICY_HOST = "api.agentreel.dev";

// Kept on globalThis so the seam survives test module resets.
const TEST_OVERRIDE = Symbol.for("agentreel.policyKeysForTesting");
type OverrideHolder = { [TEST_OVERRIDE]?: PolicyPublicKeys | null };

/**
 * Test seam: replaces the trusted key set for this process (pass null to
 * restore). Not reachable from config, env or the CLI.
 */
export function setPolicyKeysForTesting(keys: PolicyPublicKeys | null): void {
  (globalThis as OverrideHolder)[TEST_OVERRIDE] = keys ? { ...keys } : null;
}

function hostOf(apiBaseUrl: string | undefined): string | null {
  if (typeof apiBaseUrl !== "string") return null;
  try {
    return new URL(apiBaseUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Keys trusted for policy signatures: the shipped table, plus
 * `policyPublicKeys` from config.json only when `apiBaseUrl` is not the
 * production host (self-hosted servers sign with their own key; whoever can
 * edit config.json can already point apiBaseUrl elsewhere). Entries that fail
 * the key id self-check are dropped.
 */
export function trustedPolicyKeys(cfg?: AgentConfig): PolicyPublicKeys {
  const testOverride = (globalThis as OverrideHolder)[TEST_OVERRIDE];
  if (testOverride) return usablePolicyKeys(testOverride);
  const shipped = usablePolicyKeys(POLICY_PUBLIC_KEYS);
  let config: AgentConfig | undefined = cfg;
  if (!config) {
    try {
      config = readConfig();
    } catch {
      config = undefined;
    }
  }
  const host = hostOf(config?.apiBaseUrl);
  const extra = config?.policyPublicKeys;
  if (!host || host === DEFAULT_POLICY_HOST || !extra || typeof extra !== "object" || Array.isArray(extra)) {
    return shipped;
  }
  return { ...usablePolicyKeys(extra), ...shipped };
}
