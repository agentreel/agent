import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  POLICY_KEY_ID_RE,
  POLICY_SIGNATURE_ALG,
  canonicalPolicyJson,
  ownDataProp,
  pinnedKeyBytes,
  type PolicyPublicKeys,
} from "./signature.js";

/**
 * Agent-side verification of server-recorded org release statements (#73).
 *
 * A release statement is the org's signed proof that it released a machine
 * (or a key): an org admin records the release server-side, the server signs
 * a statement with the same Ed25519 key it signs policies with, and the agent
 * verifies the statement against its pinned org keys before clearing the
 * sticky enforcing-org marker. Without such a statement, deleting the
 * user-writable marker would reopen the #67 fail-open state, so `logout` and
 * `managed install` only clear their copy of the marker when this verification
 * passes.
 *
 * The signing pattern mirrors the policy signature (`signature.ts`): the
 * signed bytes are the UTF-8 of `${CONTEXT}\n${canonical(payload)}` where the
 * payload is every top-level own property of the parsed statement with
 * `signature` reduced to `{alg, key_id, signed_at}` (only `signature.value`
 * is excluded). The producer lives in agentreel/web; the web follow-up issue
 * pins the exact shape and test vector.
 */

/** Domain separation prefix. Signed bytes are UTF-8 of `${CONTEXT}\n${canonical}`. */
export const RELEASE_STATEMENT_CONTEXT = "agentreel-org-release-v1";
export const RELEASE_STATEMENT_TYPE = "agentreel.org_release";
const SIGNATURE_VALUE_RE = /^[A-Za-z0-9_-]{86}$/;
/** DER SPKI header for a raw 32-byte Ed25519 public key (same as signature.ts). */
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface ReleaseStatementSignature {
  alg: string;
  key_id: string;
  signed_at: string;
  value: string;
}

export interface ReleaseStatement {
  version: 1;
  type: string;
  /** The org that released the machine. Must match the marker being cleared. */
  org_id: string;
  org_name?: string;
  /** Who recorded the release server-side. Shape is the producer's; only "is an object" is required here. */
  released_by: Record<string, unknown>;
  /** ISO-8601 time the release was recorded. */
  released_at: string;
  reason?: string;
  signature: ReleaseStatementSignature;
}

export type ReleaseStatementFailureReason =
  | "cannot_read"
  | "invalid_json"
  | "malformed_statement"
  | "malformed_signature"
  | "unknown_key_id"
  | "pin_mismatch"
  | "org_mismatch"
  | "uncanonicalizable"
  | "bad_signature";

export type ReleaseStatementCheck =
  | { ok: true; statement: ReleaseStatement }
  | { ok: false; reason: ReleaseStatementFailureReason };

/**
 * The exact string the server signed: every top-level own property of the
 * parsed statement, with `signature` reduced to `{alg, key_id, signed_at}`.
 * Throws on a non-object or a missing/malformed `signature`, like
 * `policySigningInput`.
 */
export function releaseSigningInput(raw: unknown): string {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new TypeError("releaseSigningInput: statement must be an object.");
  }
  const sig = ownDataProp(raw, "signature");
  if (sig === null || typeof sig !== "object" || Array.isArray(sig)) {
    throw new TypeError("releaseSigningInput: statement.signature must be an object.");
  }
  const payload: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(raw)) {
    if (key === "signature") continue;
    payload[key] = ownDataProp(raw, key);
  }
  payload.signature = {
    alg: ownDataProp(sig, "alg"),
    key_id: ownDataProp(sig, "key_id"),
    signed_at: ownDataProp(sig, "signed_at"),
  };
  return `${RELEASE_STATEMENT_CONTEXT}\n${canonicalPolicyJson(payload)}`;
}

/** Structural checks only: is this shape a well-formed release statement? */
function checkStructure(raw: unknown): raw is ReleaseStatement {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return false;
  if (ownDataProp(raw, "version") !== 1) return false;
  if (ownDataProp(raw, "type") !== RELEASE_STATEMENT_TYPE) return false;
  const orgId = ownDataProp(raw, "org_id");
  if (typeof orgId !== "string" || orgId.trim().length === 0) return false;
  const releasedBy = ownDataProp(raw, "released_by");
  if (releasedBy === null || typeof releasedBy !== "object" || Array.isArray(releasedBy)) return false;
  const releasedAt = ownDataProp(raw, "released_at");
  if (typeof releasedAt !== "string" || !Number.isFinite(Date.parse(releasedAt))) return false;
  for (const key of ["org_name", "reason"]) {
    const v = ownDataProp(raw, key);
    if (v !== undefined && typeof v !== "string") return false;
  }
  return true;
}

/**
 * Verifies a parsed release statement against pinned org keys. Never throws.
 * The caller must keep using this same object (never re-parse) afterwards.
 */
export function verifyReleaseStatement(raw: unknown, keys: PolicyPublicKeys): ReleaseStatementCheck {
  if (!checkStructure(raw)) {
    return { ok: false, reason: "malformed_statement" };
  }
  const sig = ownDataProp(raw, "signature");
  if (sig === undefined) return { ok: false, reason: "malformed_signature" };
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
  const rawKey = pinnedKeyBytes(keyId, keys[keyId]);
  if (!rawKey) return { ok: false, reason: "pin_mismatch" };
  let input: string;
  try {
    input = releaseSigningInput(raw);
  } catch {
    return { ok: false, reason: "uncanonicalizable" };
  }
  try {
    const publicKey = createPublicKey({
      key: Buffer.concat([SPKI_ED25519_PREFIX, rawKey]),
      format: "der",
      type: "spki",
    });
    const good = verify(null, Buffer.from(input, "utf8"), publicKey, Buffer.from(value, "base64url"));
    return good ? { ok: true, statement: raw as ReleaseStatement } : { ok: false, reason: "bad_signature" };
  } catch {
    return { ok: false, reason: "bad_signature" };
  }
}

/**
 * Reads a release statement file, verifies its signature against pinned keys,
 * and (when `expected` is given) requires the statement's org to match the
 * org whose marker would be cleared. Never throws; every failure is a reason.
 */
export function verifyReleaseStatementFile(
  path: string,
  keys: PolicyPublicKeys,
  expected?: { org_id: string | null } | null,
): ReleaseStatementCheck {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return { ok: false, reason: "cannot_read" };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
  const check = verifyReleaseStatement(raw, keys);
  if (!check.ok) return check;
  if (expected !== undefined) {
    // A null/blank expected org can never match: a statement only releases the
    // marker of the org it names.
    const want = expected?.org_id;
    if (!want || check.statement.org_id !== want) {
      return { ok: false, reason: "org_mismatch" };
    }
  }
  return check;
}