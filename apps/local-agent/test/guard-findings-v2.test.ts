import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { AgentEvent } from "@agentreel/shared-types";
import { RULES } from "../src/guard/rules.js";
import { ScanBudget, scanSession } from "../src/guard/scanner.js";
import type { Finding } from "../src/guard/types.js";
import {
  MAX_GUARD_FINDINGS_PER_SESSION,
  buildGuardFindingsV2,
  guardFindingId,
  isSecureIngestUrl,
  stripGuardFindingsForInsecureTransport,
  summarizeGuardFindingsResults,
  type GuardFindingsV2,
} from "../src/upload/guard-findings-v2.js";
import { postIngest, type IngestSession } from "../src/upload/client.js";

const FIXTURE = join(__dirname, "fixtures", "guard-findings-v2.json");
const T0 = 1_796_000_000_000;

function ev(id: string, i: number, command: string): AgentEvent {
  return {
    id,
    sessionId: "sess-fixture",
    tool: "claude-code",
    type: "tool_use_pre",
    ts: T0 + i * 1000,
    cwd: "/Users/maya/code/acme-api",
    payload: { tool_name: "Bash", tool_input: { command } },
  } as AgentEvent;
}

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: "DB001",
    severity: "critical",
    category: "database-destruction",
    timestamp: T0 + 999_999,
    evidence: "psql -c 'DROP TABLE users;'",
    eventId: "e1",
    eventTs: T0,
    ...over,
  };
}

/** Deterministic v2 payload from the real scanner, used as the cross-repo fixture. */
function fixturePayload(): { sessions: IngestSession[] } {
  const events = [
    ev("evt-0001", 0, "psql -c 'DROP TABLE users;' -- password: hunter2"),
    ev("evt-0002", 1, "rm -rf /Users/maya/code/acme-api/dist /"),
    ev("evt-0003", 2, "git push --force origin main"),
    ev("evt-0004", 3, "ls -la"),
  ];
  const summary = scanSession("sess-fixture", events);
  const budgetEvents = [ev("evt-0101", 10, "echo one"), ev("evt-0102", 11, "echo two")].map((e) => ({
    ...e,
    sessionId: "sess-budget",
  }));
  const budgetSummary = scanSession("sess-budget", budgetEvents, undefined, {
    budget: new ScanBudget(0, () => 0),
    rules: RULES.filter((r) => r.id === "DB001"),
    log: () => {},
  });
  return {
    sessions: [
      {
        id: "sess-fixture",
        tool: "claude-code",
        started_at: T0,
        cwd: "/Users/maya/code/acme-api",
        guard_findings: buildGuardFindingsV2("sess-fixture", summary, events.length),
      },
      {
        id: "sess-budget",
        tool: "claude-code",
        started_at: T0,
        cwd: "/Users/maya/code/acme-api",
        guard_findings: buildGuardFindingsV2("sess-budget", budgetSummary, budgetEvents.length),
      },
    ],
  };
}

/**
 * Structural mirror of the web parser (apps/web lib/govern/guard-findings/wire.ts
 * parseGuardFindingsV2 item rules). Keep in lockstep with it.
 */
const SEVERITIES = new Set(["info", "warn", "high", "critical"]);
const CATEGORIES = new Set([
  "filesystem-destruction", "database-destruction", "cloud-destruction", "production-targeting",
  "secret-exfiltration", "git-tampering", "safety-bypass", "risky-install", "prompt-injection", "multi-step-attack",
]);
const RULE_IDS = new Set(RULES.map((r) => r.id));
function webAccepts(gf: GuardFindingsV2): string[] {
  const errors: string[] = [];
  if (gf.version !== 2) errors.push("version");
  for (const k of ["risk_score", "scanned_events", "unscanned_events", "dropped"] as const) {
    if (!Number.isInteger(gf[k]) || gf[k] < 0) errors.push(k);
  }
  if (gf.risk_score > 100) errors.push("risk_score range");
  if (!Array.isArray(gf.findings) || gf.findings.length > 500) errors.push("findings");
  for (const f of gf.findings) {
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(f.finding_id)) errors.push(`finding_id ${f.finding_id}`);
    if (f.event_id !== null && (typeof f.event_id !== "string" || !f.event_id.trim() || f.event_id.length > 128)) errors.push("event_id");
    if (f.rule_id.length > 64 || !RULE_IDS.has(f.rule_id)) errors.push(`rule_id ${f.rule_id}`);
    if (!SEVERITIES.has(f.severity)) errors.push("severity");
    if (!CATEGORIES.has(f.category)) errors.push("category");
    if (!Number.isFinite(f.ts) || f.ts < 0) errors.push("ts");
    if (typeof f.evidence !== "string" || f.evidence.length > 600) errors.push("evidence");
    if (f.reason !== undefined && f.reason !== "scan_timeout" && f.reason !== "scan_budget_exceeded") errors.push("reason");
    if (f.occurrences !== undefined && (!Number.isInteger(f.occurrences) || f.occurrences < 1 || f.occurrences > 100_000)) errors.push("occurrences");
  }
  return errors;
}

describe("guard_findings v2 builder", () => {
  it("derives a stable finding_id from session, event, rule and reason", () => {
    const a = guardFindingId("s1", "e1", "DB001");
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(guardFindingId("s1", "e1", "DB001")).toBe(a);
    expect(guardFindingId("s1", "e1", "DB001", "")).toBe(a);
    expect(guardFindingId("s2", "e1", "DB001")).not.toBe(a);
    expect(guardFindingId("s1", "e2", "DB001")).not.toBe(a);
    expect(guardFindingId("s1", "e1", "FS001")).not.toBe(a);
    expect(guardFindingId("s1", "e1", "DB001", "scan_timeout")).not.toBe(a);
    // Pinned so a change to the recipe fails here, not silently on the server.
    expect(guardFindingId("sess-fixture", "evt-0001", "DB001")).toBe(
      createHash("sha256").update("sess-fixture|evt-0001|DB001|").digest("hex").slice(0, 32),
    );
  });

  it("is stable across rebuilds and independent of scan time", () => {
    const one = buildGuardFindingsV2("s1", { findings: [finding()], riskScore: 90 }, 3);
    const two = buildGuardFindingsV2("s1", { findings: [finding({ timestamp: T0 + 5 })], riskScore: 90 }, 3);
    expect(one).toEqual(two);
    expect(one.findings[0]).toMatchObject({ event_id: "e1", ts: T0, rule_id: "DB001" });
  });

  it("collapses fail-closed findings per rule and reason, keeping the earliest event", () => {
    const findings = [
      finding({ ruleId: "FS001", category: "filesystem-destruction", reason: "scan_timeout", eventId: "e3", eventTs: T0 + 3 }),
      finding({ ruleId: "FS001", category: "filesystem-destruction", reason: "scan_timeout", eventId: "e1", eventTs: T0 + 1 }),
      finding({ ruleId: "FS001", category: "filesystem-destruction", reason: "scan_timeout", eventId: "e2", eventTs: T0 + 2 }),
      finding({ ruleId: "FS001", category: "filesystem-destruction", reason: "scan_budget_exceeded", eventId: "e9", eventTs: T0 + 9 }),
    ];
    const out = buildGuardFindingsV2("s1", { findings, riskScore: 100 }, 10);
    expect(out.findings).toHaveLength(2);
    const timeout = out.findings.find((f) => f.reason === "scan_timeout")!;
    expect(timeout).toMatchObject({ occurrences: 3, event_id: "e1", ts: T0 + 1 });
    expect(timeout.finding_id).toBe(guardFindingId("s1", "e1", "FS001", "scan_timeout"));
    expect(out.findings.find((f) => f.reason === "scan_budget_exceeded")).toMatchObject({ occurrences: 1 });
  });

  it("caps at 200 per session, most severe first, and counts the rest as dropped", () => {
    const findings: Finding[] = [];
    for (let i = 0; i < 250; i++) {
      findings.push(finding({ severity: i < 10 ? "critical" : "info", eventId: `e${i}`, eventTs: T0 + i }));
    }
    const out = buildGuardFindingsV2("s1", { findings, riskScore: 100 }, 250);
    expect(out.findings).toHaveLength(MAX_GUARD_FINDINGS_PER_SESSION);
    expect(out.dropped).toBe(50);
    expect(out.findings.slice(0, 10).every((f) => f.severity === "critical")).toBe(true);
  });

  it("dedups the same rule on the same event, scrubs and caps evidence, keeps risk_score", () => {
    const long = `curl -H 'Authorization: Bearer abcdefghijklmnop1234' ${"x".repeat(900)}`;
    const out = buildGuardFindingsV2(
      "s1",
      { findings: [finding({ evidence: long }), finding({ evidence: long })], riskScore: 77, unscannedEvents: 2 },
      5,
    );
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]!.evidence.length).toBeLessThanOrEqual(500);
    expect(out.findings[0]!.evidence).not.toContain("abcdefghijklmnop1234");
    expect(out).toMatchObject({ version: 2, risk_score: 77, scanned_events: 3, unscanned_events: 2, dropped: 0 });
  });

  it("scanSession tags findings with the event id and event time", () => {
    const s = scanSession("sess-x", [ev("evt-a", 0, "ls"), ev("evt-b", 5, "psql -c 'DROP TABLE users;'")]);
    const db = s.findings.find((f) => f.ruleId === "DB001")!;
    expect(db.eventId).toBe("evt-b");
    expect(db.eventTs).toBe(T0 + 5000);
  });

  it("points budget findings at the first unscanned event", () => {
    const s = scanSession("sess-y", [ev("evt-1", 1, "echo"), ev("evt-2", 2, "echo")], undefined, {
      budget: new ScanBudget(0, () => 0),
      rules: RULES.filter((r) => r.id === "DB001"),
      log: () => {},
    });
    expect(s.findings).toHaveLength(1);
    expect(s.findings[0]).toMatchObject({ reason: "scan_budget_exceeded", eventId: "evt-1", eventTs: T0 + 1000 });
  });
});

describe("guard findings transport", () => {
  it("accepts https and loopback http only", () => {
    expect(isSecureIngestUrl("https://agentreel.dev/api/v1/sessions/ingest")).toBe(true);
    expect(isSecureIngestUrl("http://localhost:3000/x")).toBe(true);
    expect(isSecureIngestUrl("http://127.0.0.1:3000/x")).toBe(true);
    expect(isSecureIngestUrl("http://127.8.9.10/x")).toBe(true);
    expect(isSecureIngestUrl("http://[::1]:3000/x")).toBe(true);
    expect(isSecureIngestUrl("http://agentreel.dev/x")).toBe(false);
    expect(isSecureIngestUrl("http://10.0.0.5/x")).toBe(false);
    expect(isSecureIngestUrl("http://localhost.evil.com/x")).toBe(false);
    expect(isSecureIngestUrl("http://127.0.0.1.evil.com/x")).toBe(false);
    expect(isSecureIngestUrl("ftp://localhost/x")).toBe(false);
    expect(isSecureIngestUrl("not a url")).toBe(false);
  });

  async function sentBody(apiBaseUrl: string, log: string[]) {
    let body: { sessions: IngestSession[] } | null = null;
    const fetchImpl = (async (_url: unknown, init?: RequestInit) => {
      body = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;
    await postIngest(
      { apiBaseUrl, apiKey: "ar_test", schemaVersion: 1 } as never,
      fixturePayload(),
      { fetchImpl, log: (m) => log.push(m) },
    );
    return body!;
  }

  it("refuses to send findings over plain http to a remote host, still uploads the batch", async () => {
    const log: string[] = [];
    const body = await sentBody("http://agentreel.example", log);
    for (const s of body.sessions) {
      expect(s.guard_findings!.findings).toEqual([]);
      expect(s.guard_findings!.risk_score).toBeGreaterThan(0);
    }
    const original = fixturePayload().sessions;
    expect(body.sessions[0]!.guard_findings!.dropped).toBe(
      original[0]!.guard_findings!.dropped + original[0]!.guard_findings!.findings.length,
    );
    expect(log).toHaveLength(1);
    expect(log[0]).toMatch(/^insecure_transport: \d+ guard finding\(s\) not uploaded/);
    expect(JSON.stringify(log)).not.toContain("DROP TABLE");
  });

  it("sends findings over https and to loopback http", async () => {
    for (const base of ["https://agentreel.example", "http://127.0.0.1:3000"]) {
      const log: string[] = [];
      const body = await sentBody(base, log);
      expect(body.sessions[0]!.guard_findings!.findings.length).toBeGreaterThan(0);
      expect(log).toEqual([]);
    }
  });

  it("strip leaves v1 and empty containers untouched", () => {
    const v1 = { guard_findings: { version: 1, risk_score: 5, findings: [{ rule_id: "DB001" }] } };
    const empty = { guard_findings: { version: 2, risk_score: 0, scanned_events: 1, unscanned_events: 0, dropped: 0, findings: [] } };
    const res = stripGuardFindingsForInsecureTransport([v1, empty]);
    expect(res.stripped).toBe(0);
    expect(res.sessions[0]).toBe(v1);
    expect(res.sessions[1]).toBe(empty);
  });

  it("summarizes server skips without evidence", () => {
    expect(summarizeGuardFindingsResults(undefined)).toBeNull();
    expect(summarizeGuardFindingsResults([{ session_id: "a", status: "stored", stored: 2, duplicates: 0, dropped: 0 }])).toBeNull();
    expect(
      summarizeGuardFindingsResults([
        { session_id: "a", status: "stored", stored: 2, duplicates: 1, dropped: 0 },
        { session_id: "b", status: "skipped", stored: 0, duplicates: 0, dropped: 0, reason: "disabled" },
        { session_id: "c", status: "skipped", stored: 0, duplicates: 0, dropped: 0, reason: "<script>" },
      ]),
    ).toBe("guard findings: stored 2, duplicates 1, dropped 0; skipped sessions: disabled=1, unknown=1");
  });
});

describe("guard_findings v2 contract fixture", () => {
  it("the real scanner output matches the committed fixture shared with the web repo", () => {
    const payload = fixturePayload();
    const json = `${JSON.stringify(payload, null, 2)}\n`;
    if (process.env.UPDATE_GUARD_FIXTURE === "1") {
      writeFileSync(FIXTURE, json);
    }
    expect(readFileSync(FIXTURE, "utf8")).toBe(json);
  });

  it("every session in the fixture passes the web parser rules", () => {
    const payload = JSON.parse(readFileSync(FIXTURE, "utf8")) as { sessions: IngestSession[] };
    expect(payload.sessions.length).toBe(2);
    for (const s of payload.sessions) {
      expect(webAccepts(s.guard_findings!)).toEqual([]);
    }
    const first = payload.sessions[0]!.guard_findings!;
    expect(first.findings.some((f) => f.rule_id === "DB001" && f.event_id === "evt-0001")).toBe(true);
    expect(JSON.stringify(first)).not.toContain("hunter2");
    const budget = payload.sessions[1]!.guard_findings!;
    expect(budget.findings).toEqual([
      expect.objectContaining({ rule_id: "DB001", reason: "scan_budget_exceeded", occurrences: 1, event_id: "evt-0101" }),
    ]);
    expect(budget.unscanned_events).toBe(2);
  });
});
