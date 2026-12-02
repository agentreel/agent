/**
 * guard_findings v2 upload payload (agent >= 0.2.7).
 *
 * Wire shape, parsed by the web ingest (apps/web lib/govern/guard-findings/wire.ts):
 *   { version: 2, risk_score, scanned_events, unscanned_events, dropped,
 *     findings: [{ finding_id, event_id, rule_id, severity, category, ts,
 *                  evidence, reason?, occurrences? }] }
 *
 * - finding_id: first 32 hex chars of sha256(session_id|event_id|rule_id|reason),
 *   reason empty when absent. Deterministic, so a retried or re-scanned batch
 *   sends the same id and the server dedups it.
 * - Fail-closed findings (scan_timeout, scan_budget_exceeded) collapse per
 *   session, rule and reason into one finding with `occurrences`; the first
 *   event (by time) is the one the id and ts point at.
 * - At most 200 findings per session per batch, most severe first; the rest
 *   are counted in `dropped`.
 * - Evidence is scrubbed again and capped at 500 chars. The server redacts
 *   again before storing; it never trusts this.
 * - risk_score is kept for older servers and for the session risk column.
 */
import { createHash } from "node:crypto";
import type { Finding, SessionSummary } from "../guard/types.js";
import { scrubString } from "../redact/scrubber.js";

export const GUARD_FINDINGS_V2_VERSION = 2 as const;
export const MAX_GUARD_FINDINGS_PER_SESSION = 200;
export const MAX_GUARD_EVIDENCE_CHARS = 500;
export const MAX_GUARD_OCCURRENCES = 100_000;

export interface GuardFindingV2 {
  finding_id: string;
  event_id: string | null;
  rule_id: string;
  severity: Finding["severity"];
  category: Finding["category"];
  ts: number;
  evidence: string;
  reason?: NonNullable<Finding["reason"]>;
  occurrences?: number;
}

export interface GuardFindingsV2 {
  version: 2;
  risk_score: number;
  scanned_events: number;
  unscanned_events: number;
  dropped: number;
  findings: GuardFindingV2[];
}

const SEVERITY_RANK: Record<Finding["severity"], number> = { critical: 3, high: 2, warn: 1, info: 0 };

export function guardFindingId(
  sessionId: string,
  eventId: string | null,
  ruleId: string,
  reason?: string,
): string {
  return createHash("sha256")
    .update(`${sessionId}|${eventId ?? ""}|${ruleId}|${reason ?? ""}`)
    .digest("hex")
    .slice(0, 32);
}

function evidenceOf(f: Finding): string {
  // Do not end on a lone high surrogate after the cut.
  let s = scrubString(f.evidence ?? "").slice(0, MAX_GUARD_EVIDENCE_CHARS);
  const last = s.charCodeAt(s.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) s = s.slice(0, -1);
  return s;
}

function tsOf(f: Finding): number {
  const t = f.eventTs ?? f.timestamp;
  return Number.isFinite(t) && t >= 0 ? Math.trunc(t) : 0;
}

/**
 * Build the v2 container from one scanSession summary. `scannedEvents` is the
 * number of non-decision events handed to the scanner for this session.
 */
export function buildGuardFindingsV2(
  sessionId: string,
  summary: Pick<SessionSummary, "findings" | "riskScore" | "unscannedEvents">,
  scannedEvents: number,
): GuardFindingsV2 {
  const unscanned = summary.unscannedEvents ?? 0;
  const plain: GuardFindingV2[] = [];
  const collapsed = new Map<string, { first: Finding; count: number }>();

  for (const f of summary.findings) {
    if (f.reason) {
      const key = `${f.ruleId}|${f.reason}`;
      const cur = collapsed.get(key);
      if (!cur) {
        collapsed.set(key, { first: f, count: 1 });
      } else {
        cur.count += 1;
        if (tsOf(f) < tsOf(cur.first)) cur.first = f;
      }
      continue;
    }
    plain.push({
      finding_id: guardFindingId(sessionId, f.eventId ?? null, f.ruleId),
      event_id: f.eventId ?? null,
      rule_id: f.ruleId,
      severity: f.severity,
      category: f.category,
      ts: tsOf(f),
      evidence: evidenceOf(f),
    });
  }
  for (const { first, count } of collapsed.values()) {
    const reason = first.reason!;
    plain.push({
      finding_id: guardFindingId(sessionId, first.eventId ?? null, first.ruleId, reason),
      event_id: first.eventId ?? null,
      rule_id: first.ruleId,
      severity: first.severity,
      category: first.category,
      ts: tsOf(first),
      evidence: evidenceOf(first),
      reason,
      occurrences: Math.min(count, MAX_GUARD_OCCURRENCES),
    });
  }

  // One finding per id (the same rule on the same event twice is one finding).
  const unique = new Map<string, GuardFindingV2>();
  for (const f of plain) if (!unique.has(f.finding_id)) unique.set(f.finding_id, f);
  const ordered = [...unique.values()].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.ts - b.ts ||
      a.finding_id.localeCompare(b.finding_id),
  );
  const kept = ordered.slice(0, MAX_GUARD_FINDINGS_PER_SESSION);
  return {
    version: GUARD_FINDINGS_V2_VERSION,
    risk_score: summary.riskScore,
    scanned_events: Math.max(0, scannedEvents - unscanned),
    unscanned_events: unscanned,
    dropped: ordered.length - kept.length,
    findings: kept,
  };
}

/**
 * Findings only travel over TLS or to this machine. True for https URLs and
 * for http to a loopback host (localhost, 127.0.0.0/8, ::1).
 */
export function isSecureIngestUrl(rawUrl: string): boolean {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.protocol === "https:") return true;
  if (u.protocol !== "http:") return false;
  const host = u.hostname.toLowerCase();
  if (host === "localhost" || host === "[::1]" || host === "::1") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Copy of the sessions with every v2 findings list emptied (risk_score and
 * counts kept, stripped findings added to `dropped`). Returns the number
 * stripped. v1 containers are left alone (older code path).
 */
export function stripGuardFindingsForInsecureTransport<
  S extends { guard_findings?: unknown },
>(sessions: readonly S[]): { sessions: S[]; stripped: number } {
  let stripped = 0;
  const out = sessions.map((s) => {
    const gf = s.guard_findings as Partial<GuardFindingsV2> | undefined;
    if (!gf || gf.version !== GUARD_FINDINGS_V2_VERSION || !Array.isArray(gf.findings) || gf.findings.length === 0) {
      return s;
    }
    stripped += gf.findings.length;
    return {
      ...s,
      guard_findings: { ...gf, dropped: (gf.dropped ?? 0) + gf.findings.length, findings: [] },
    };
  });
  return { sessions: out, stripped };
}

export interface GuardFindingsResultRow {
  session_id: string;
  status: string;
  stored: number;
  duplicates: number;
  dropped: number;
  reason?: string;
}

/**
 * One agent.log line for a flush whose findings were skipped by the server
 * (flag off, personal session, rate limited, ...). Counts and reasons only,
 * never evidence. Null when nothing was skipped.
 */
export function summarizeGuardFindingsResults(
  results: readonly GuardFindingsResultRow[] | undefined,
): string | null {
  if (!Array.isArray(results) || results.length === 0) return null;
  const skipped = new Map<string, number>();
  let stored = 0;
  let duplicates = 0;
  let dropped = 0;
  for (const r of results) {
    stored += Number(r.stored) || 0;
    duplicates += Number(r.duplicates) || 0;
    dropped += Number(r.dropped) || 0;
    if (r.status === "skipped") {
      const key = typeof r.reason === "string" && /^[a-z_]{1,40}$/.test(r.reason) ? r.reason : "unknown";
      skipped.set(key, (skipped.get(key) ?? 0) + 1);
    }
  }
  if (skipped.size === 0) return null;
  const parts = [...skipped.entries()].map(([k, n]) => `${k}=${n}`).join(", ");
  return `guard findings: stored ${stored}, duplicates ${duplicates}, dropped ${dropped}; skipped sessions: ${parts}`;
}
