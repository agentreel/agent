/**
 * Verifies a real production policy body against the shipped pin table.
 * Does not use setPolicyKeysForTesting: this is the production verify path.
 */
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { POLICY_PUBLIC_KEYS, setPolicyKeysForTesting, trustedPolicyKeys } from "../src/policy/pinned-keys.js";
import { verifyPolicySignature } from "../src/policy/signature.js";

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/prod-signed-policy.json", import.meta.url), "utf8"),
) as { signed_policy: Record<string, unknown> };

const PRODUCTION_KEY_ID = "ed25519-1091560a744b8a9e";

beforeEach(() => {
  // Production path: no test-key override.
  setPolicyKeysForTesting(null);
});
afterEach(() => setPolicyKeysForTesting(null));

function flipOneByte(s: string): string {
  const last = s.charCodeAt(s.length - 1);
  return s.slice(0, -1) + String.fromCharCode(last === 120 ? 121 : 120); // x or y
}

/** One-byte change in a rule if the body has one, otherwise in a signed policy field. */
function mutateOneByteInRule(body: Record<string, unknown>): Record<string, unknown> {
  const copy = JSON.parse(JSON.stringify(body)) as Record<string, unknown>;
  const custom = Array.isArray(copy.custom) ? copy.custom : [];
  const firstCustom = custom[0] as Record<string, unknown> | undefined;
  if (firstCustom && typeof firstCustom.name === "string" && firstCustom.name.length > 0) {
    firstCustom.name = flipOneByte(firstCustom.name);
    return copy;
  }
  if (firstCustom && typeof firstCustom.id === "string" && firstCustom.id.length > 0) {
    firstCustom.id = flipOneByte(firstCustom.id);
    return copy;
  }
  const builtin = copy.builtin && typeof copy.builtin === "object" && !Array.isArray(copy.builtin)
    ? (copy.builtin as Record<string, Record<string, unknown>>)
    : null;
  const firstId = builtin ? Object.keys(builtin)[0] : undefined;
  if (firstId && builtin) {
    const rule = builtin[firstId];
    if (rule && typeof rule.action === "string" && rule.action.length > 0) {
      rule.action = flipOneByte(rule.action);
      return copy;
    }
    // Rename the builtin rule id by one byte.
    builtin[flipOneByte(firstId)] = rule;
    delete builtin[firstId];
    return copy;
  }
  // This production fixture has empty builtin and custom, so flip one byte of
  // a signed field that travels with the rules (`mode`).
  if (typeof copy.mode === "string" && copy.mode.length > 0) {
    copy.mode = flipOneByte(copy.mode);
    return copy;
  }
  throw new Error("no signed field available to mutate");
}

describe("production signed policy fixture", () => {
  it("verifies against the shipped pin table and trustedPolicyKeys, not the test seam", () => {
    const body = fixture.signed_policy;
    const sig = body.signature as { key_id: string };
    expect(sig.key_id).toBe(PRODUCTION_KEY_ID);
    expect(POLICY_PUBLIC_KEYS[PRODUCTION_KEY_ID]).toBeTypeOf("string");
    expect(POLICY_PUBLIC_KEYS[PRODUCTION_KEY_ID]).not.toMatch(/PLACEHOLDER/);

    const shipped = verifyPolicySignature(body, POLICY_PUBLIC_KEYS);
    expect(shipped).toEqual({
      ok: true,
      keyId: PRODUCTION_KEY_ID,
      signedAt: (body.signature as { signed_at: string }).signed_at,
    });

    const prodKeys = trustedPolicyKeys({
      apiBaseUrl: "https://api.agentreel.dev",
      schemaVersion: 1,
    });
    expect(prodKeys).toEqual(POLICY_PUBLIC_KEYS);
    expect(verifyPolicySignature(body, prodKeys).ok).toBe(true);
  });

  it("fails verification after a one-byte change in a rule (or a signed field when the fixture has no rules)", () => {
    const mutated = mutateOneByteInRule(fixture.signed_policy);
    expect(mutated).not.toEqual(fixture.signed_policy);
    expect(verifyPolicySignature(mutated, POLICY_PUBLIC_KEYS)).toEqual({
      ok: false,
      reason: "bad_signature",
    });
    // The original body is still valid.
    expect(verifyPolicySignature(fixture.signed_policy, POLICY_PUBLIC_KEYS).ok).toBe(true);
  });
});
