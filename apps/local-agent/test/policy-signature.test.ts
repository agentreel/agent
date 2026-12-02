import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { POLICY_PUBLIC_KEYS, setPolicyKeysForTesting, trustedPolicyKeys } from "../src/policy/pinned-keys.js";
import {
  canonicalPolicyJson,
  normalizeEtagToken,
  policySigningInput,
  POLICY_SIGNATURE_CONTEXT,
  usablePolicyKeys,
  verifyPolicySignature,
} from "../src/policy/signature.js";
import type { AgentConfig } from "../src/config.js";
import { keysFor, signPolicyForTest, TEST_KEY_A, TEST_KEY_B } from "./policy-signing-helper.js";

type Json = Record<string, unknown>;
const vector = JSON.parse(
  readFileSync(new URL("./fixtures/policy-signature-vector.json", import.meta.url), "utf8"),
) as { key_id: string; public_key_b64url: string; signing_input: string; signed_policy: Json };
const web = JSON.parse(
  readFileSync(new URL("./fixtures/web-signpolicy-signed.json", import.meta.url), "utf8"),
) as { key_id: string; public_key_b64url: string; enforce: Json; observe: Json };

const VECTOR_KEYS = { [vector.key_id]: vector.public_key_b64url };
const WEB_KEYS = { [web.key_id]: web.public_key_b64url };
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

afterEach(() => setPolicyKeysForTesting(null));

describe("canonicalPolicyJson (mirrors web contract.ts)", () => {
  it("sorts keys by UTF-16 code units at every depth, no whitespace", () => {
    expect(canonicalPolicyJson({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } })).toBe(
      '{"a":{"c":null,"d":[3,{"y":2,"z":1}]},"b":1}',
    );
    expect(canonicalPolicyJson({ z: 1, "\u00e9": 2, a: 3, A: 4 })).toBe('{"A":4,"a":3,"z":1,"\u00e9":2}');
  });

  it("serializes numbers and strings the ECMAScript way and rejects unsafe values", () => {
    expect(canonicalPolicyJson([1, 1.5, -0, 1e21, 120])).toBe("[1,1.5,0,1e+21,120]");
    expect(canonicalPolicyJson({ a: undefined, b: true })).toBe('{"b":true}');
    expect(() => canonicalPolicyJson({ a: Number.NaN })).toThrow(RangeError);
    expect(() => canonicalPolicyJson(["\ud800"])).toThrow(RangeError);
    expect(() => canonicalPolicyJson({ d: new Date(0) })).toThrow(TypeError);
    let deep: unknown = 1;
    for (let i = 0; i < 70; i += 1) deep = [deep];
    expect(() => canonicalPolicyJson(deep)).toThrow(RangeError);
  });
});

describe("policySigningInput and verifyPolicySignature", () => {
  it("rebuilds the web test vector's signing input byte for byte and verifies it", () => {
    expect(policySigningInput(vector.signed_policy)).toBe(vector.signing_input);
    expect(vector.signing_input.startsWith(`${POLICY_SIGNATURE_CONTEXT}\n`)).toBe(true);
    expect(verifyPolicySignature(vector.signed_policy, VECTOR_KEYS)).toEqual({
      ok: true,
      keyId: vector.key_id,
      signedAt: "2026-11-27T23:05:00.000Z",
    });
  });

  it("verifies bodies produced by the web server's own signPolicy, in any key order", () => {
    expect(verifyPolicySignature(web.enforce, WEB_KEYS).ok).toBe(true);
    expect(verifyPolicySignature(web.observe, WEB_KEYS).ok).toBe(true);
    const reversed = (o: unknown): unknown =>
      Array.isArray(o)
        ? o.map(reversed)
        : o && typeof o === "object"
          ? Object.fromEntries(Object.entries(o).reverse().map(([k, v]) => [k, reversed(v)]))
          : o;
    expect(verifyPolicySignature(JSON.parse(JSON.stringify(reversed(web.enforce))), WEB_KEYS).ok).toBe(true);
  });

  it.each([
    ["mode flipped", (b: Json) => { b.mode = "observe"; }],
    ["allow list widened", (b: Json) => { (b.allow as { commands: string[] }).commands.push("rm -rf /"); }],
    ["fetched_at changed", (b: Json) => { b.fetched_at = "2030-01-01T00:00:00.000Z"; }],
    ["unknown field added", (b: Json) => { b.future = 1; }],
    ["signed_at changed", (b: Json) => { (b.signature as Json).signed_at = "2030-01-01T00:00:00.000Z"; }],
    ["etag changed", (b: Json) => { b.etag = "p1-ffffffffffffffffffffffff"; }],
  ])("rejects a tampered body (%s) as bad_signature", (_name, mutate) => {
    const body = clone(web.enforce);
    mutate(body);
    expect(verifyPolicySignature(body, WEB_KEYS)).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("reports missing, malformed, unknown, mismatched and swapped keys", () => {
    const missing = clone(web.enforce);
    delete missing.signature;
    expect(verifyPolicySignature(missing, WEB_KEYS)).toEqual({ ok: false, reason: "missing_signature" });
    const malformed = clone(web.enforce);
    (malformed.signature as Json).value = "short";
    expect(verifyPolicySignature(malformed, WEB_KEYS)).toEqual({ ok: false, reason: "malformed_signature" });
    expect(verifyPolicySignature(web.enforce, VECTOR_KEYS)).toEqual({ ok: false, reason: "unknown_key_id" });
    expect(verifyPolicySignature(web.enforce, { [web.key_id]: vector.public_key_b64url })).toEqual({
      ok: false,
      reason: "pin_mismatch",
    });
    const swapped = clone(web.enforce);
    (swapped.signature as Json).key_id = vector.key_id;
    expect(verifyPolicySignature(swapped, { ...WEB_KEYS, ...VECTOR_KEYS })).toEqual({
      ok: false,
      reason: "bad_signature",
    });
    expect(verifyPolicySignature(null, WEB_KEYS)).toEqual({ ok: false, reason: "missing_signature" });
  });

  it("normalizes weak and quoted ETag headers", () => {
    expect(normalizeEtagToken('W/"p1-abc"')).toBe("p1-abc");
    expect(normalizeEtagToken('"p1-abc"')).toBe("p1-abc");
    expect(normalizeEtagToken("p1-abc")).toBe("p1-abc");
    expect(normalizeEtagToken("")).toBeNull();
  });
});

describe("trusted key set", () => {
  const cfg = (apiBaseUrl: string, extra?: Record<string, string>): AgentConfig => ({
    apiBaseUrl,
    schemaVersion: 1,
    ...(extra ? { policyPublicKeys: extra } : {}),
  });

  it("drops pin entries that fail the self-check, and trusts the shipped production key on the production host", () => {
    expect(usablePolicyKeys({ [TEST_KEY_A.keyId]: TEST_KEY_B.publicKeyB64url })).toEqual({});
    const prod = trustedPolicyKeys(cfg("https://api.agentreel.dev"));
    expect(prod).toHaveProperty("ed25519-1091560a744b8a9e");
    expect(prod["ed25519-1091560a744b8a9e"]).toBe(POLICY_PUBLIC_KEYS["ed25519-1091560a744b8a9e"]);
  });

  it("honors config.json policyPublicKeys only for a self-hosted apiBaseUrl", () => {
    const extra = keysFor(TEST_KEY_A);
    expect(trustedPolicyKeys(cfg("https://agentreel.internal.example", extra))).toHaveProperty(TEST_KEY_A.keyId);
    expect(trustedPolicyKeys(cfg("https://api.agentreel.dev", extra))).not.toHaveProperty(TEST_KEY_A.keyId);
    expect(trustedPolicyKeys(cfg("https://API.AgentReel.dev/", extra))).not.toHaveProperty(TEST_KEY_A.keyId);
  });

  it("the test seam replaces the set and can be restored", () => {
    setPolicyKeysForTesting(keysFor(TEST_KEY_B));
    expect(Object.keys(trustedPolicyKeys(cfg("https://api.agentreel.dev")))).toEqual([TEST_KEY_B.keyId]);
    setPolicyKeysForTesting(null);
    expect(trustedPolicyKeys(cfg("https://api.agentreel.dev"))).not.toHaveProperty(TEST_KEY_B.keyId);
  });

  it("signPolicyForTest output verifies with the matching test key only", () => {
    const body = signPolicyForTest({ version: 1, etag: "e" });
    expect(verifyPolicySignature(body, keysFor(TEST_KEY_A)).ok).toBe(true);
    expect(verifyPolicySignature(body, keysFor(TEST_KEY_B))).toEqual({ ok: false, reason: "unknown_key_id" });
  });
});
