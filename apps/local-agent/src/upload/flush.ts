import { getMeta, holdEvents, holdSessions, setMeta } from "../db.js";
import { readConfig, type AgentConfig } from "../config.js";
import {
  IngestError,
  logUpload,
  postIngest,
  type IngestEvent,
  type IngestResponse,
  type IngestSession,
} from "./client.js";
import { summarizeGuardFindingsResults } from "./guard-findings-v2.js";
import { ScanBudget } from "../guard/scanner.js";
import {
  MAX_BATCH_BYTES,
  MAX_BATCH_EVENTS,
  markUploaded,
  takePendingBatch,
  takePendingBatchByIds,
  type PendingBatch,
} from "./queue.js";

export const META_LAST_SYNC_AT = "last_sync_at";
export const META_LAST_ERROR_AT = "last_error_at";
export const META_LAST_ERROR_MSG = "last_error_msg";
export const META_CONSECUTIVE_FAILS = "consecutive_failures";
export const META_NEXT_ATTEMPT_AT = "next_attempt_at";
export const META_LAST_LIMIT_MSG = "last_limit_msg";
export const META_LAST_LIMIT_AT = "last_limit_at";
export const META_PAYLOAD_ONLY_FLUSH_STREAK = "payload_only_flush_streak";

/** How long a refused session or payload-rejected event waits before retry. */
export const DEFAULT_HOLD_MS = 6 * 60 * 60_000;

/**
 * Upper bound on ingest requests while bisecting one rejected batch. One bad
 * event in a full 500-event batch needs roughly 18 requests; the cap keeps a
 * server-side schema break from turning into hundreds of retries. Any subset
 * left when the cap is reached is parked locally instead of blocking the queue.
 */
export const MAX_ISOLATION_ATTEMPTS = 64;

/**
 * Drain-level circuit breaker: after this many consecutive batches park
 * events without uploading any, stop draining and back off. This bounds a
 * global schema/account failure instead of bisecting and parking the whole
 * queue in one push or daemon drain.
 */
export const MAX_CONSECUTIVE_PAYLOAD_ONLY_FLUSHES = 3;

const BACKOFF_BASE_MS = 1_000;
const BACKOFF_MAX_MS = 5 * 60_000;
const MIN_HOLD_MS = 60_000;
const MAX_HOLD_MS = 24 * 60 * 60_000;

export interface FlushResult {
  uploadedEvents: number;
  uploadedSessions: number;
  /** Sessions the server refused this round (parked locally, not retried in a loop). */
  heldSessions: string[];
  /** Individual events parked after payload-rejection isolation. */
  heldEvents: string[];
  /** Server's explanation when sessions were refused. */
  limitMessage?: string;
  /** Explanation when individual events were parked. */
  heldMessage?: string;
  /** True if there are still events pending after this flush (hit batch cap, more to do). */
  moreAvailable: boolean;
}

type IngestPoster = (
  cfg: AgentConfig,
  body: { sessions: IngestSession[]; events: IngestEvent[] },
) => Promise<IngestResponse>;

export interface FlushDeps {
  config?: AgentConfig;
  poster?: IngestPoster;
  now?: () => number;
  maxIsolationAttempts?: number;
  maxBatchEvents?: number;
  maxBatchBytes?: number;
  scanBudget?: ScanBudget;
}

/** Compute the wall-clock time the next attempt is allowed to start. */
export function nextAttemptAt(): number {
  const raw = getMeta(META_NEXT_ATTEMPT_AT);
  return raw ? Number(raw) : 0;
}

export function consecutiveFailures(): number {
  const raw = getMeta(META_CONSECUTIVE_FAILS);
  return raw ? Number(raw) : 0;
}

function recordSuccess(now: number) {
  setMeta(META_LAST_SYNC_AT, String(now));
  setMeta(META_LAST_ERROR_AT, null);
  setMeta(META_LAST_ERROR_MSG, null);
  setMeta(META_CONSECUTIVE_FAILS, "0");
  setMeta(META_NEXT_ATTEMPT_AT, "0");
  setMeta(META_PAYLOAD_ONLY_FLUSH_STREAK, "0");
}

function recordFailure(err: Error, permanent: boolean, now: number) {
  const fails = consecutiveFailures() + 1;
  setMeta(META_LAST_ERROR_AT, String(now));
  setMeta(META_LAST_ERROR_MSG, truncate(err.message, 500));
  setMeta(META_CONSECUTIVE_FAILS, String(fails));
  setMeta(META_PAYLOAD_ONLY_FLUSH_STREAK, "0");
  if (permanent) {
    // Permanent errors (4xx like bad-prefix, plan-limit) — back off the
    // longest window so we don't hammer the server, but don't give up
    // forever; user may upgrade plan or re-link, and we want the next
    // tick to recover within minutes.
    setMeta(META_NEXT_ATTEMPT_AT, String(now + BACKOFF_MAX_MS));
    return;
  }
  // Exponential: 1s, 2s, 4s, ..., capped at 5min, with 0–25% jitter.
  const exp = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** (fails - 1));
  const jitter = exp * 0.25 * Math.random();
  setMeta(META_NEXT_ATTEMPT_AT, String(now + exp + jitter));
}

function payloadOnlyFlushStreak(): number {
  const raw = Number(getMeta(META_PAYLOAD_ONLY_FLUSH_STREAK) ?? "0");
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0;
}

function recordHeldFailure(err: Error, now: number): boolean {
  // The poison item is parked, so initially do not schedule a global backoff
  // that would delay unrelated events behind it. If several consecutive
  // batches park events without uploading any, open the circuit breaker:
  // this is more likely a global schema/account failure than isolated poison.
  const streak = payloadOnlyFlushStreak() + 1;
  const circuitOpen = streak >= MAX_CONSECUTIVE_PAYLOAD_ONLY_FLUSHES;
  setMeta(META_LAST_ERROR_AT, String(now));
  setMeta(META_LAST_ERROR_MSG, truncate(err.message, 500));
  setMeta(META_CONSECUTIVE_FAILS, String(consecutiveFailures() + 1));
  setMeta(META_PAYLOAD_ONLY_FLUSH_STREAK, String(streak));
  setMeta(META_NEXT_ATTEMPT_AT, circuitOpen ? String(now + BACKOFF_MAX_MS) : "0");
  return circuitOpen;
}

const PAYLOAD_ERROR_CODES = new Set([
  "bad-request",
  "bad_request",
  "entity-too-large",
  "entity_too_large",
  "field-too-long",
  "field_too_long",
  "invalid-payload",
  "invalid_payload",
  "invalid-request",
  "invalid_request",
  "payload-too-large",
  "payload_too_large",
  "schema-validation-failed",
  "schema_validation_failed",
  "validation-error",
  "validation_error",
]);

function ingestErrorCode(err: IngestError): string | undefined {
  const code: unknown = err.body?.error;
  return typeof code === "string" && code.trim() ? code.trim().toLowerCase() : undefined;
}

/**
 * True when retrying the same bytes cannot help, but a smaller subset might.
 * Only known payload codes are isolated. Auth, plan, account and
 * configuration failures are deliberately excluded: splitting those would
 * only park innocent events. A 413 is always worth splitting.
 */
export function isPayloadRejection(err: unknown): err is IngestError {
  if (!(err instanceof IngestError)) return false;
  if (err.status === 413) return true;
  if (err.status !== 400 && err.status !== 422 && err.status !== 200) return false;
  const code = ingestErrorCode(err);
  return code !== undefined && PAYLOAD_ERROR_CODES.has(code);
}

function payloadRejectionReason(err: IngestError): string {
  const code = ingestErrorCode(err) ?? `http-${err.status}`;
  return truncate(`payload-rejected:${code}`, 200);
}

/**
 * Mark accepted events as uploaded and park sessions the server refused.
 * Refused sessions keep their events locally (nothing is lost) and are
 * retried after the hold, or immediately with `agentreel push --retry-held`.
 * Returns the ids of the sessions that were parked.
 */
export function applyIngestResponse(
  batch: { eventIds: string[]; eventSessionIds: string[] },
  res: IngestResponse,
  now = Date.now(),
): string[] {
  const batchSessionIds = new Set(batch.eventSessionIds);
  const rejected = new Set(
    (res.rejected_sessions ?? []).map((r) => r.id).filter((id) => batchSessionIds.has(id)),
  );
  const accepted = batch.eventIds.filter((_, i) => !rejected.has(batch.eventSessionIds[i] ?? ""));
  markUploaded(accepted);
  if (rejected.size === 0) return [];
  const retrySeconds = res.plan_limit?.retry_after_seconds;
  const retryMs =
    typeof retrySeconds === "number" && Number.isFinite(retrySeconds)
      ? Math.min(MAX_HOLD_MS, Math.max(MIN_HOLD_MS, retrySeconds * 1000))
      : DEFAULT_HOLD_MS;
  const reason =
    res.rejected_sessions?.find((r) => rejected.has(r.id))?.reason ?? "rejected";
  holdSessions([...rejected], now + retryMs, reason);
  setMeta(META_LAST_LIMIT_AT, String(now));
  setMeta(META_LAST_LIMIT_MSG, truncate(res.plan_limit?.message ?? res.message ?? reason, 500));
  return [...rejected];
}

function truncate(s: string, n: number) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

interface FlushAccumulator {
  uploadedEvents: number;
  uploadedSessions: number;
  heldSessions: Set<string>;
  heldEvents: Set<string>;
  limitMessage?: string;
  heldMessage?: string;
  lastPayloadError?: IngestError;
}

interface FlushContext {
  cfg: AgentConfig;
  poster: IngestPoster;
  now: () => number;
  attempts: number;
  maxAttempts: number;
  scanBudget: ScanBudget;
}

function parkEvents(
  eventIds: string[],
  err: IngestError,
  ctx: FlushContext,
  acc: FlushAccumulator,
): void {
  const held = holdEvents(eventIds, ctx.now() + DEFAULT_HOLD_MS, payloadRejectionReason(err));
  for (const id of held) acc.heldEvents.add(id);
  acc.lastPayloadError = err;
  if (acc.heldEvents.size > 0) {
    acc.heldMessage =
      acc.heldEvents.size === 1
        ? "1 event was parked locally after an invalid-payload rejection"
        : `${acc.heldEvents.size} events were parked locally after invalid-payload rejections`;
  }
}

async function processBatch(
  batch: PendingBatch,
  ctx: FlushContext,
  acc: FlushAccumulator,
): Promise<void> {
  if (batch.events.length === 0) return;

  if (ctx.attempts >= ctx.maxAttempts) {
    // We already know an ancestor of this subset was payload-rejected. Park
    // the remainder rather than spending unbounded requests or leaving it at
    // the head of the queue. Nothing is marked uploaded, so nothing is lost.
    const err = acc.lastPayloadError;
    if (err) parkEvents(batch.eventIds, err, ctx, acc);
    return;
  }

  ctx.attempts++;
  let res: IngestResponse;
  try {
    res = await ctx.poster(ctx.cfg, { sessions: batch.sessions, events: batch.events });
  } catch (err) {
    if (!isPayloadRejection(err)) throw err;
    acc.lastPayloadError = err;
    if (batch.eventIds.length === 1) {
      parkEvents(batch.eventIds, err, ctx, acc);
      return;
    }

    const mid = Math.ceil(batch.eventIds.length / 2);
    const left = takePendingBatchByIds(batch.eventIds.slice(0, mid), ctx.now(), {
      scanBudget: ctx.scanBudget,
    });
    await processBatch(left, ctx, acc);
    const right = takePendingBatchByIds(batch.eventIds.slice(mid), ctx.now(), {
      scanBudget: ctx.scanBudget,
    });
    await processBatch(right, ctx, acc);
    return;
  }

  const held = applyIngestResponse(batch, res, ctx.now());
  for (const id of held) acc.heldSessions.add(id);
  if (held.length > 0) acc.limitMessage = res.plan_limit?.message ?? res.message;

  const rejected = new Set(held);
  const acceptedEventCount = batch.eventIds.filter(
    (_, i) => !rejected.has(batch.eventSessionIds[i] ?? ""),
  ).length;
  const acceptedSessionCount = new Set(
    batch.eventSessionIds.filter((id) => !rejected.has(id)),
  ).size;
  acc.uploadedEvents += res.events_written ?? acceptedEventCount;
  acc.uploadedSessions += res.sessions_written ?? acceptedSessionCount;

  const findingsLine = summarizeGuardFindingsResults(res.guard_findings_results);
  if (findingsLine) logUpload(findingsLine);
}

/**
 * Flush a single batch. Returns moreAvailable=true if the queue still has
 * events the daemon should pick up on the next tick (we hit the byte/event
 * cap mid-flush, or parked an item that may have later events behind it).
 * Throws on failures that cannot be isolated to a payload subset.
 */
export async function flushOnce(deps: FlushDeps = {}): Promise<FlushResult> {
  const cfg = deps.config ?? readConfig();
  if (!cfg.apiKey) {
    throw new Error("Not linked. Run: agentreel link <api-key>");
  }
  const now = deps.now ?? Date.now;
  const scanBudget = deps.scanBudget ?? new ScanBudget();
  const maxBatchEvents =
    typeof deps.maxBatchEvents === "number" &&
    Number.isFinite(deps.maxBatchEvents) &&
    deps.maxBatchEvents >= 1
      ? Math.floor(deps.maxBatchEvents)
      : MAX_BATCH_EVENTS;
  const maxBatchBytes =
    typeof deps.maxBatchBytes === "number" &&
    Number.isFinite(deps.maxBatchBytes) &&
    deps.maxBatchBytes >= 1
      ? Math.floor(deps.maxBatchBytes)
      : MAX_BATCH_BYTES;
  const batch = takePendingBatch(maxBatchEvents, maxBatchBytes, now(), { scanBudget });
  if (batch.events.length === 0) {
    // Nothing to do isn't an error — but don't stamp last_sync, since
    // we didn't actually round-trip anything.
    return {
      uploadedEvents: 0,
      uploadedSessions: 0,
      heldSessions: [],
      heldEvents: [],
      moreAvailable: false,
    };
  }

  const requestedMaxAttempts = deps.maxIsolationAttempts;
  const maxAttempts =
    typeof requestedMaxAttempts === "number" &&
    Number.isFinite(requestedMaxAttempts) &&
    requestedMaxAttempts >= 1
      ? Math.floor(requestedMaxAttempts)
      : MAX_ISOLATION_ATTEMPTS;
  const acc: FlushAccumulator = {
    uploadedEvents: 0,
    uploadedSessions: 0,
    heldSessions: new Set(),
    heldEvents: new Set(),
  };
  const ctx: FlushContext = {
    cfg,
    poster: deps.poster ?? postIngest,
    now,
    attempts: 0,
    maxAttempts,
    scanBudget,
  };

  try {
    await processBatch(batch, ctx, acc);
  } catch (err) {
    const permanent = err instanceof IngestError && err.isPermanent;
    recordFailure(err as Error, permanent, now());
    throw err;
  }

  let circuitOpen = false;
  if (acc.uploadedEvents > 0 || acc.uploadedSessions > 0 || acc.heldEvents.size === 0) {
    recordSuccess(now());
  } else if (acc.lastPayloadError) {
    circuitOpen = recordHeldFailure(acc.lastPayloadError, now());
  }

  return {
    uploadedEvents: acc.uploadedEvents,
    uploadedSessions: acc.uploadedSessions,
    heldSessions: [...acc.heldSessions],
    heldEvents: [...acc.heldEvents],
    limitMessage: acc.limitMessage,
    heldMessage: acc.heldMessage,
    // If we parked anything, there may be other events waiting behind it in
    // the queue; let the caller drain those now unless the payload circuit
    // breaker has opened.
    moreAvailable:
      !circuitOpen &&
      (batch.truncated || acc.heldSessions.size > 0 || acc.heldEvents.size > 0),
  };
}
