/**
 * TEST KEYS ONLY. Signs policies the way agentreel/web `signPolicy` does
 * (apps/web/lib/govern/policy-signing.ts) so tests can exercise the verified
 * path through the setPolicyKeysForTesting seam, never the shipped table.
 */
import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { setPolicyKeysForTesting } from "../src/policy/pinned-keys.js";
import { releaseSigningInput } from "../src/policy/release-statement.js";
import { derivePolicyKeyId, policySigningInput } from "../src/policy/signature.js";
import type { CachedPolicyFile, Policy } from "../src/policy/types.js";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export interface TestSigningKey {
  keyId: string;
  publicKeyB64url: string;
  privateKey: KeyObject;
}

/** Deterministic Ed25519 test key from a one-byte fill seed. Never use outside tests. */
export function testSigningKey(fill: number): TestSigningKey {
  const seed = Buffer.alloc(32, fill);
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const jwk = createPublicKey(privateKey).export({ format: "jwk" }) as { x: string };
  return {
    keyId: derivePolicyKeyId(Buffer.from(jwk.x, "base64url")),
    publicKeyB64url: jwk.x,
    privateKey,
  };
}

export const TEST_KEY_A = testSigningKey(0x41);
export const TEST_KEY_B = testSigningKey(0x42);

export function keysFor(...keys: TestSigningKey[]): Record<string, string> {
  return Object.fromEntries(keys.map((k) => [k.keyId, k.publicKeyB64url]));
}

/** Pins TEST_KEY_A for this process (the default test trust set). */
export function trustTestKeyA(): void {
  setPolicyKeysForTesting(keysFor(TEST_KEY_A));
}

let clock = Date.parse("2026-12-01T00:00:00.000Z");

/** A monotonically increasing ISO signed_at, so ordinary tests never trip the rollback guard. */
export function nextSignedAt(): string {
  clock += 1000;
  return new Date(clock).toISOString();
}

export function signPolicyForTest(
  policy: object,
  opts: { key?: TestSigningKey; signedAt?: string; keyId?: string } = {},
): Record<string, unknown> {
  const key = opts.key ?? TEST_KEY_A;
  const unsigned = {
    ...policy,
    signature: { alg: "Ed25519", key_id: opts.keyId ?? key.keyId, signed_at: opts.signedAt ?? nextSignedAt() },
  };
  const value = sign(null, Buffer.from(policySigningInput(unsigned), "utf8"), key.privateKey).toString(
    "base64url",
  );
  return { ...unsigned, signature: { ...unsigned.signature, value } };
}

export function signedJson(policy: object, opts: Parameters<typeof signPolicyForTest>[1] = {}): string {
  return JSON.stringify(signPolicyForTest(policy, opts));
}

/** A cache entry as fetch writes it after a verified 200. */
export function signedCacheEntry(
  policy: Policy,
  fetchedAt: number,
  opts: Parameters<typeof signPolicyForTest>[1] = {},
): CachedPolicyFile {
  return {
    policy,
    etag: policy.etag,
    fetched_at: fetchedAt,
    signed: signPolicyForTest(policy, opts),
    verified_at: fetchedAt,
  };
}

/**
 * Signs a server-recorded org release statement (#73) the way the web
 * producer will: every field except `signature.value`, over the
 * `agentreel-org-release-v1` context, with the same Ed25519 test key.
 */
export function signReleaseForTest(
  statement: object,
  opts: { key?: TestSigningKey; signedAt?: string } = {},
): Record<string, unknown> {
  const key = opts.key ?? TEST_KEY_A;
  const unsigned = {
    ...statement,
    signature: { alg: "Ed25519", key_id: key.keyId, signed_at: opts.signedAt ?? nextSignedAt() },
  };
  const value = sign(null, Buffer.from(releaseSigningInput(unsigned), "utf8"), key.privateKey).toString(
    "base64url",
  );
  return { ...unsigned, signature: { ...unsigned.signature, value } };
}
