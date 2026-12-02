import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { POLICY_PUBLIC_KEYS } from "../src/policy/pinned-keys.js";
import { derivePolicyKeyId, pinnedKeyBytes, POLICY_KEY_ID_RE } from "../src/policy/signature.js";
import { TEST_KEY_A, TEST_KEY_B } from "./policy-signing-helper.js";

const vector = JSON.parse(
  readFileSync(new URL("./fixtures/policy-signature-vector.json", import.meta.url), "utf8"),
) as { key_id: string; public_key_b64url: string };
const webFixture = JSON.parse(
  readFileSync(new URL("./fixtures/web-signpolicy-signed.json", import.meta.url), "utf8"),
) as { key_id: string };

const PRODUCTION_KEY_ID = "ed25519-1091560a744b8a9e";

describe("pinned policy signing keys", () => {
  // This is the one test that fails until the real production jwk.x is pasted
  // into src/policy/pinned-keys.ts (POLICY_PUBLIC_KEYS["ed25519-1091560a744b8a9e"]).
  it("PINNED KEY SELF-CHECK: ed25519-1091560a744b8a9e must hold the real 32-byte jwk.x whose sha256[:16] is 1091560a744b8a9e (fails while the PLACEHOLDER is in place)", () => {
    const value = POLICY_PUBLIC_KEYS[PRODUCTION_KEY_ID];
    expect(value, "no entry for the production key id").toBeTypeOf("string");
    expect(value, "still the PLACEHOLDER: paste the real jwk.x").not.toMatch(/PLACEHOLDER/);
    expect(pinnedKeyBytes(PRODUCTION_KEY_ID, value), "bytes do not hash to the key id").not.toBeNull();
  });

  it("every shipped entry has a well-formed key id", () => {
    for (const keyId of Object.keys(POLICY_PUBLIC_KEYS)) {
      expect(keyId).toMatch(POLICY_KEY_ID_RE);
    }
    expect(Object.keys(POLICY_PUBLIC_KEYS)).toContain(PRODUCTION_KEY_ID);
  });

  it("never ships a test key (web vector, web signPolicy fixture, suite keys)", () => {
    const shippedIds = Object.keys(POLICY_PUBLIC_KEYS);
    const shippedValues = Object.values(POLICY_PUBLIC_KEYS);
    for (const id of [vector.key_id, webFixture.key_id, TEST_KEY_A.keyId, TEST_KEY_B.keyId]) {
      expect(shippedIds).not.toContain(id);
    }
    for (const x of [vector.public_key_b64url, TEST_KEY_A.publicKeyB64url, TEST_KEY_B.publicKeyB64url]) {
      expect(shippedValues).not.toContain(x);
    }
  });

  it("derives key ids exactly like the web server (derivePolicyKeyId over the raw key)", () => {
    expect(derivePolicyKeyId(Buffer.from(vector.public_key_b64url, "base64url"))).toBe(vector.key_id);
    expect(pinnedKeyBytes(vector.key_id, vector.public_key_b64url)).not.toBeNull();
  });

  it("rejects pin entries whose bytes do not match the id, or that are not 32-byte keys", () => {
    expect(pinnedKeyBytes(vector.key_id, TEST_KEY_A.publicKeyB64url)).toBeNull();
    expect(pinnedKeyBytes(PRODUCTION_KEY_ID, "PLACEHOLDER")).toBeNull();
    expect(pinnedKeyBytes(vector.key_id, vector.public_key_b64url.slice(0, 42))).toBeNull();
    expect(pinnedKeyBytes("ed25519-XYZ", vector.public_key_b64url)).toBeNull();
  });
});
