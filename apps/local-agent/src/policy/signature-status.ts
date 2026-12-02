import { policyPath } from "../paths.js";
import {
  loadEffectivePolicy,
  readPolicyRejection,
  type LoadedPolicy,
  type PolicyRejectionRecord,
} from "./cache.js";

/** One-line signature state of the loaded policy, for doctor, status and `policy`. */
export function describePolicySignature(loaded: LoadedPolicy): string {
  if (loaded.source === "enforced_lockdown") {
    return loaded.lockdownReason === "policy_unverified"
      ? "cached policy no longer verifies (lockdown)"
      : "none (lockdown)";
  }
  if (loaded.source !== "server_cache") return "none";
  if (loaded.verification === "verified") {
    return `verified (key ${loaded.keyId ?? "?"}, signed ${loaded.signedAt ?? "?"})`;
  }
  return loaded.policy?.mode === "enforce"
    ? "unsigned (cache from an older agent; the next fetch replaces it with a signed policy)"
    : "unsigned (observe only, can never block)";
}

/** User-facing text for a signature rejection record, or null for other reasons. */
export function describeSignatureRejection(record: PolicyRejectionRecord | null): string | null {
  if (!record) return null;
  if (record.reason === "signature_rollback") {
    return "policy rejected: it was signed earlier than the cached policy (possible replay); kept the last verified policy";
  }
  if (record.reason !== "signature_invalid") return null;
  const code = record.signature_reason ?? "invalid";
  if (record.no_cache && record.claimed_mode === "enforce") {
    return `a forged or unverified enforce policy was rejected and NOT installed (signature: ${code}); org enforcement is off until a verified policy is cached. Run \`npx @agentreel/agent auth\` and contact your admin if this repeats`;
  }
  return `policy rejected: its signature did not verify (${code}); ${
    record.no_cache ? "nothing was installed" : "kept the last verified policy"
  }`;
}

/** Lines for `agentreel status`. Never throws. */
export function policyStatusLines(cachePath: string = policyPath()): string[] {
  try {
    const loaded = loadEffectivePolicy({ cachePath });
    const lines = [`  policy sig:    ${describePolicySignature(loaded)}`];
    const rejection = describeSignatureRejection(readPolicyRejection(cachePath));
    if (rejection) lines.push(`  policy alert:  ${rejection}`);
    return lines;
  } catch {
    return ["  policy sig:    unknown"];
  }
}
