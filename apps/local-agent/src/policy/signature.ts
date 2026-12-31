import { createHash, createPublicKey, verify } from "node:crypto";

/**
 * Agent-side verification of the server's Ed25519 policy signature.
 *
 * Mirrors agentreel/web `apps/web/lib/govern/contract.ts` (`canonicalPolicyJson`,
 * `policySigningInput`) and `apps/web/lib/govern/policy-signing.ts`
 * (`derivePolicyKeyId`, `signPolicy`). Contract: web `docs/govern-api.md` 7.2.
 * Any change on either side breaks every agent, so the web test vector is
 * pinned in test/fixtures/policy-signature-vector.json.
 */

/** Domain separation prefix. Signed bytes are UTF-8 of `${CONTEXT}\n${canonical}`. */
export const POLICY_SIGNATURE_CONTEXT = "agentreel-policy-sig-v1";
export const POLICY_SIGNATURE_ALG = "Ed25519";
export const POLICY_KEY_ID_RE = /^ed25519-[0-9a-f]{16}$/;
const SIGNATURE_VALUE_RE = /^[A-Za-z0-9_-]{86}$/;
/** DER SPKI header for a raw 32-byte Ed25519 public key. */
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const CANONICAL_MAX_DEPTH = 64;

/** Raw 32-byte Ed25519 public keys as unpadded base64url (`jwk.x`), keyed by key id. */
export type PolicyPublicKeys = Readonly<Record<string, string>>;

export type SignatureFailureReason =
  | "missing_signature"
  | "malformed_signature"
  | "unknown_key_id"
  | "pin_mismatch"
  | "uncanonicalizable"
  | "bad_signature";

export type SignatureCheck =
  | { ok: true; keyId: string; signedAt: string }
  | { ok: false; reason: SignatureFailureReason };

function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      return true;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

/** Exported for release-statement.ts (#73): the same own-property read the policy verifier uses. */
export function ownDataProp(obj: object, key: PropertyKey): unknown {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc && "value" in desc ? desc.value : undefined;
}

function canonicalizeValue(value: unknown, depth: number): string {
  if (depth > CANONICAL_MAX_DEPTH) throw new RangeError("canonicalPolicyJson: nesting too deep.");
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new RangeError("canonicalPolicyJson: non-finite number.");
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) throw new RangeError("canonicalPolicyJson: lone surrogate in string.");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      if (!Object.hasOwn(value, i)) throw new RangeError("canonicalPolicyJson: sparse array.");
      const item = ownDataProp(value, i);
      if (item === undefined) throw new RangeError("canonicalPolicyJson: undefined array item.");
      parts.push(canonicalizeValue(item, depth + 1));
    }
    return `[${parts.join(",")}]`;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError("canonicalPolicyJson: only plain objects are allowed.");
    }
    // RFC 8785: member names sorted by UTF-16 code units (default JS sort).
    const keys = Object.keys(value).sort();
    const parts: string[] = [];
    for (const key of keys) {
      if (hasLoneSurrogate(key)) throw new RangeError("canonicalPolicyJson: lone surrogate in key.");
      const item = ownDataProp(value, key);
      if (item === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalizeValue(item, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`canonicalPolicyJson: unsupported type ${typeof value}.`);
}

/** RFC 8785 (JCS) canonical JSON for JSON-parsed data, byte-identical to the web server. */
export function canonicalPolicyJson(value: unknown): string {
  return canonicalizeValue(value, 0);
}

/**
 * The exact string whose UTF-8 bytes the server signed: every top-level member
 * of the parsed body, with `signature` reduced to `{alg, key_id, signed_at}`.
 */
export function policySigningInput(rawPolicy: unknown): string {
  if (rawPolicy === null || typeof rawPolicy !== "object" || Array.isArray(rawPolicy)) {
    throw new TypeError("policySigningInput: policy must be an object.");
  }
  const sig = ownDataProp(rawPolicy, "signature");
  if (sig === null || typeof sig !== "object" || Array.isArray(sig)) {
    throw new TypeError("policySigningInput: policy.signature must be an object.");
  }
  const payload: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(rawPolicy)) {
    if (key === "signature") continue;
    payload[key] = ownDataProp(rawPolicy, key);
  }
  payload.signature = {
    alg: ownDataProp(sig, "alg"),
    key_id: ownDataProp(sig, "key_id"),
    signed_at: ownDataProp(sig, "signed_at"),
  };
  return `${POLICY_SIGNATURE_CONTEXT}\n${canonicalPolicyJson(payload)}`;
}

/** `ed25519-` plus the first 16 lowercase hex chars of SHA-256 over the raw public key (web `derivePolicyKeyId`). */
export function derivePolicyKeyId(rawPublicKey: Uint8Array): string {
  return `ed25519-${createHash("sha256").update(rawPublicKey).digest("hex").slice(0, 16)}`;
}

/** Raw key bytes for a pin entry, or null when the entry is not a 32-byte key whose derived id equals `keyId`. */
export function pinnedKeyBytes(keyId: string, value: unknown): Buffer | null {
  if (!POLICY_KEY_ID_RE.test(keyId)) return null;
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) return null;
  const raw = Buffer.from(value, "base64url");
  if (raw.length !== 32) return null;
  return derivePolicyKeyId(raw) === keyId ? raw : null;
}

/** Only the entries of a pin table that pass the key id self-check. */
export function usablePolicyKeys(table: Readonly<Record<string, unknown>>): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  for (const [keyId, value] of Object.entries(table)) {
    if (pinnedKeyBytes(keyId, value)) out[keyId] = value as string;
  }
  return out;
}

/**
 * Verifies a parsed policy body against pinned keys. Never throws.
 * The caller must keep using this same object (never re-parse) afterwards.
 */
export function verifyPolicySignature(body: unknown, keys: PolicyPublicKeys): SignatureCheck {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, reason: "missing_signature" };
  }
  const sig = ownDataProp(body, "signature");
  if (sig === undefined) return { ok: false, reason: "missing_signature" };
  if (sig === null || typeof sig !== "object" || Array.isArray(sig)) {
    return { ok: false, reason: "malformed_signature" };
  }
  const alg = ownDataProp(sig, "alg");
  const keyId = ownDataProp(sig, "key_id");
  const signedAt = ownDataProp(sig, "signed_at");
  const value = ownDataProp(sig, "value");
  if (
    alg !== POLICY_SIGNATURE_ALG ||
    typeof keyId !== "string" ||
    !POLICY_KEY_ID_RE.test(keyId) ||
    typeof signedAt !== "string" ||
    signedAt.length === 0 ||
    typeof value !== "string" ||
    !SIGNATURE_VALUE_RE.test(value)
  ) {
    return { ok: false, reason: "malformed_signature" };
  }
  if (!Object.hasOwn(keys, keyId)) return { ok: false, reason: "unknown_key_id" };
  const raw = pinnedKeyBytes(keyId, keys[keyId]);
  if (!raw) return { ok: false, reason: "pin_mismatch" };
  let input: string;
  try {
    input = policySigningInput(body);
  } catch {
    return { ok: false, reason: "uncanonicalizable" };
  }
  try {
    const publicKey = createPublicKey({
      key: Buffer.concat([SPKI_ED25519_PREFIX, raw]),
      format: "der",
      type: "spki",
    });
    const good = verify(null, Buffer.from(input, "utf8"), publicKey, Buffer.from(value, "base64url"));
    return good ? { ok: true, keyId, signedAt } : { ok: false, reason: "bad_signature" };
  } catch {
    return { ok: false, reason: "bad_signature" };
  }
}

/** Strips a weak `W/` prefix and surrounding quotes from an ETag header value. */
export function normalizeEtagToken(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  let t = raw.trim();
  if (t.startsWith("W/")) t = t.slice(2);
  if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) t = t.slice(1, -1);
  return t.length > 0 ? t : null;
}
