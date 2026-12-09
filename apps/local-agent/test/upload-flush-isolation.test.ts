import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import Database from "better-sqlite3";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { IngestEvent, IngestResponse, IngestSession } from "../src/upload/client.js";

// Give this file its own HOME before anything opens the database.
const home = mkdtempSync(join(tmpdir(), "agentreel-upload-isolation-"));
process.env.HOME = home;

type Db = typeof import("../src/db.js");
type Queue = typeof import("../src/upload/queue.js");
type Flush = typeof import("../src/upload/flush.js");
type Client = typeof import("../src/upload/client.js");
type Scanner = typeof import("../src/guard/scanner.js");

let db: Db;
let queue: Queue;
let flush: Flush;
let client: Client;
let scanner: Scanner;

const config = {
  apiBaseUrl: "https://ingest.example.invalid",
  apiKey: "test-key",
  schemaVersion: 1,
} as const;

interface SeedEvent {
  id: string;
  ts?: number;
  type?: string;
  cwd?: string;
  payload?: Record<string, unknown>;
}

interface SeedSessionOptions {
  endedAt?: number;
  cwd?: string;
  totalCostCents?: number;
  totalTokens?: number;
}

beforeAll(async () => {
  db = await import("../src/db.js");
  queue = await import("../src/upload/queue.js");
  flush = await import("../src/upload/flush.js");
  client = await import("../src/upload/client.js");
  scanner = await import("../src/guard/scanner.js");
});

beforeEach(() => {
  db.getDb().exec("DELETE FROM events; DELETE FROM sessions; DELETE FROM meta;");
});

afterAll(() => {
  db.closeDb();
  rmSync(home, { recursive: true, force: true });
});

function seedSession(
  sessionId: string,
  startedAt: number,
  events: SeedEvent[],
  opts: SeedSessionOptions = {},
): void {
  db.upsertSession({
    id: sessionId,
    tool: "claude-code",
    startedAt,
    endedAt: opts.endedAt,
    cwd: opts.cwd,
    totalCostCents: opts.totalCostCents,
    totalTokens: opts.totalTokens,
  } as never);
  events.forEach((event, index) => {
    db.insertEvent({
      id: event.id,
      sessionId,
      tool: "claude-code",
      type: event.type ?? "tool_use_pre",
      ts: event.ts ?? startedAt + index,
      cwd: event.cwd,
      payload: event.payload ?? {
        tool_name: "Bash",
        tool_input: { command: `echo ${event.id}` },
      },
    } as never);
  });
}

function seedEvents(count: number, poisonIndexes = new Set<number>()): string[] {
  const ids: string[] = [];
  for (let i = 0; i < count; i++) {
    const id = `event-${i}`;
    ids.push(id);
    seedSession(`session-${Math.floor(i / 3)}`, 1_000 + Math.floor(i / 3) * 100, [
      {
        id,
        ts: 1_000 + i,
        payload: {
          tool_name: "Bash",
          tool_input: { command: `echo ${id}` },
          ...(poisonIndexes.has(i) ? { poison: true } : {}),
        },
      },
    ]);
  }
  return ids;
}

type PosterBody = { sessions: IngestSession[]; events: IngestEvent[] };

function makePoster(
  shouldReject: (body: PosterBody) => boolean,
  error: () => Error = () =>
    new client.IngestError("invalid-payload", 400, {
      ok: false,
      error: "invalid-payload",
    }),
  respond: (body: PosterBody) => IngestResponse = (body) => ({
    ok: true,
    events_written: body.events.length,
    sessions_written: body.sessions.length,
  }),
) {
  const calls: PosterBody[] = [];
  const poster = async (_cfg: unknown, body: PosterBody): Promise<IngestResponse> => {
    calls.push(structuredClone(body));
    if (shouldReject(body)) throw error();
    return respond(body);
  };
  return { calls, poster: poster as never };
}

function hasPoisonEvent(body: PosterBody): boolean {
  return body.events.some(
    (event) =>
      typeof event.payload === "object" &&
      event.payload !== null &&
      (event.payload as Record<string, unknown>).poison === true,
  );
}

describe("upload payload normalization", () => {
  it("omits every unknown optional field instead of sending explicit nulls", () => {
    seedSession("open", 1_000, [{ id: "open-event", ts: 1_000 }]);
    db.getDb()
      .prepare(
        "UPDATE sessions SET attribution = 'null', ended_at = 9e999, total_tokens = 9e999 WHERE id = ?",
      )
      .run("open");
    seedSession(
      "closed",
      2_000,
      [{ id: "closed-event", ts: 2_000, cwd: "/repo" }],
      {
        endedAt: 3_000,
        cwd: "/repo",
        totalCostCents: 123,
        totalTokens: 456,
      },
    );
    seedSession("zero", 4_000, [{ id: "zero-event", ts: 4_000 }], {
      endedAt: 4_000,
      totalCostCents: 0,
      totalTokens: 0,
    });

    const batch = queue.takePendingBatch(500, 1024 * 1024, 10_000);
    const open = batch.sessions.find((session) => session.id === "open")!;
    const closed = batch.sessions.find((session) => session.id === "closed")!;
    const zero = batch.sessions.find((session) => session.id === "zero")!;
    const openEvent = batch.events.find((event) => event.id === "open-event")!;
    const closedEvent = batch.events.find((event) => event.id === "closed-event")!;

    expect(open).not.toHaveProperty("ended_at");
    expect(open).not.toHaveProperty("cwd");
    expect(open).not.toHaveProperty("total_cost_cents");
    expect(open).not.toHaveProperty("total_tokens");
    expect(open).not.toHaveProperty("attribution");
    expect(openEvent).not.toHaveProperty("cwd");
    expect(closed).toMatchObject({
      ended_at: 3_000,
      cwd: "/repo",
      total_cost_cents: 123,
      total_tokens: 456,
    });
    expect(closedEvent.cwd).toBe("/repo");
    expect(zero).toMatchObject({ total_cost_cents: 0, total_tokens: 0 });
    expect(JSON.stringify(batch)).not.toContain('"ended_at":null');
    expect(JSON.stringify(batch)).not.toContain('"total_cost_cents":null');
    expect(JSON.stringify(batch)).not.toContain('"total_tokens":null');
  });

  it("uses a deterministic order when events share a timestamp", () => {
    seedSession("same-time", 1_000, [
      { id: "b-event", ts: 1_000 },
      { id: "a-event", ts: 1_000 },
    ]);

    expect(queue.takePendingBatch().eventIds).toEqual(["a-event", "b-event"]);
  });
});

describe("payload-rejection isolation", () => {
  it.each([0, 4, 8])(
    "uploads around one poison event at position %i and lets later events drain",
    async (poisonIndex) => {
      const ids = seedEvents(9, new Set([poisonIndex]));
      const { calls, poster } = makePoster(hasPoisonEvent);

      const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

      expect(result.uploadedEvents).toBe(8);
      expect(result.heldEvents).toEqual([ids[poisonIndex]]);
      expect(result.moreAvailable).toBe(true);
      expect(calls.length).toBeLessThanOrEqual(10);
      expect(db.countEvents(10_001)).toMatchObject({ total: 9, pending: 1, held: 1 });
      expect(queue.takePendingBatch(500, 1024 * 1024, 10_001).eventIds).toEqual([]);

      seedSession("later", 5_000, [{ id: "later-event", ts: 5_000 }]);
      const later = makePoster(() => false);
      const laterResult = await flush.flushOnce({
        config,
        poster: later.poster,
        now: () => 10_002,
      });
      expect(laterResult.uploadedEvents).toBe(1);
      expect(later.calls[0]?.events.map((event) => event.id)).toEqual(["later-event"]);
    },
  );

  it("isolates multiple poison events across sessions", async () => {
    const ids = seedEvents(12, new Set([1, 5, 10]));
    const { poster } = makePoster(hasPoisonEvent);

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(9);
    expect(new Set(result.heldEvents)).toEqual(new Set([ids[1], ids[5], ids[10]]));
    expect(db.countEvents(10_001)).toMatchObject({ pending: 3, held: 3 });
  });

  it("parks every event from a session whose derived payload is rejected", async () => {
    seedSession("bad-session", 1_000, [
      { id: "bad-1", ts: 1_000 },
      { id: "bad-2", ts: 1_001 },
      { id: "bad-3", ts: 1_002 },
    ]);
    seedSession("good-session", 2_000, [
      { id: "good-1", ts: 2_000 },
      { id: "good-2", ts: 2_001 },
    ]);
    const { poster } = makePoster((body) =>
      body.sessions.some((session) => session.id === "bad-session"),
    );

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(2);
    expect(new Set(result.heldEvents)).toEqual(new Set(["bad-1", "bad-2", "bad-3"]));
  });

  it("rebuilds policy decisions for subsets so one bad decision does not poison the rest", async () => {
    const decision = (id: string, reason: string) => ({
      id,
      ts: 1_000,
      session_id: "decisions",
      rule_id: "R1",
      rule_ids: ["R1"],
      action: "flag",
      enforced: false,
      downgraded: false,
      policy_etag: null,
      tool: "claude-code",
      reason,
    });
    seedSession("decisions", 1_000, [
      {
        id: "decision-good-event",
        ts: 1_000,
        type: "policy_decision",
        payload: decision("decision-good", "ok"),
      },
      {
        id: "decision-bad-event",
        ts: 1_001,
        type: "policy_decision",
        payload: decision("decision-bad", "poison"),
      },
      { id: "normal-event", ts: 1_002 },
    ]);
    const { poster } = makePoster((body) =>
      body.sessions.some((session) =>
        session.policy_decisions?.decisions.some((item) => item.reason === "poison"),
      ),
    );

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(2);
    expect(result.heldEvents).toEqual(["decision-bad-event"]);
  });

  it("rebuilds guard findings for subsets", async () => {
    seedSession("guarded", 1_000, [
      { id: "guard-good", ts: 1_000 },
      {
        id: "guard-bad",
        ts: 1_001,
        payload: {
          tool_name: "Bash",
          tool_input: { command: "rm -rf /tmp/poison-marker" },
        },
      },
      { id: "guard-later", ts: 1_002 },
    ]);
    const { poster } = makePoster((body) =>
      body.sessions.some((session) =>
        session.guard_findings?.findings.some((finding) =>
          finding.evidence.includes("poison-marker"),
        ),
      ),
    );

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(2);
    expect(result.heldEvents).toEqual(["guard-bad"]);
  });

  it("holds an event whose session row is missing without blocking other sessions", async () => {
    db.insertEvent({
      id: "ghost-event",
      sessionId: "ghost-session",
      tool: "claude-code",
      type: "tool_use_pre",
      ts: 1_000,
      payload: { poison: true },
    } as never);
    seedSession("real", 2_000, [{ id: "real-event", ts: 2_000 }]);
    const { poster } = makePoster(hasPoisonEvent);

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(1);
    expect(result.heldEvents).toEqual(["ghost-event"]);
  });

  it("parks the whole batch when every event is rejected, then stops retrying it", async () => {
    const ids = seedEvents(6, new Set([0, 1, 2, 3, 4, 5]));
    const { calls, poster } = makePoster(hasPoisonEvent);

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(0);
    expect(new Set(result.heldEvents)).toEqual(new Set(ids));
    expect(flush.nextAttemptAt()).toBe(0);
    expect(db.getMeta(flush.META_LAST_ERROR_MSG)).toContain("invalid-payload");

    const second = makePoster(hasPoisonEvent);
    const secondResult = await flush.flushOnce({
      config,
      poster: second.poster,
      now: () => 10_001,
    });
    expect(secondResult).toMatchObject({ uploadedEvents: 0, heldEvents: [], moreAvailable: false });
    expect(second.calls).toHaveLength(0);
    expect(calls.length).toBeLessThanOrEqual(11);
  });

  it("bounds isolation requests and parks the unisolated remainder", async () => {
    const ids = seedEvents(16, new Set(Array.from({ length: 16 }, (_, i) => i)));
    const { calls, poster } = makePoster(hasPoisonEvent);

    const result = await flush.flushOnce({
      config,
      poster,
      now: () => 10_000,
      maxIsolationAttempts: 3,
    });

    expect(calls).toHaveLength(3);
    expect(result.uploadedEvents).toBe(0);
    expect(new Set(result.heldEvents)).toEqual(new Set(ids));
    expect(db.countEvents(10_001)).toMatchObject({ pending: 16, held: 16 });
  });

  it("preserves progress when a transient failure interrupts isolation", async () => {
    seedEvents(4, new Set([3]));
    const calls: PosterBody[] = [];
    const poster = (async (_cfg: unknown, body: PosterBody) => {
      calls.push(structuredClone(body));
      if (hasPoisonEvent(body) && body.events.length === 1) {
        throw new client.IngestError("unavailable", 503, {
          ok: false,
          error: "unavailable",
        });
      }
      if (hasPoisonEvent(body)) {
        throw new client.IngestError("invalid-payload", 400, {
          ok: false,
          error: "invalid-payload",
        });
      }
      return {
        ok: true,
        events_written: body.events.length,
        sessions_written: body.sessions.length,
      };
    }) as never;

    await expect(
      flush.flushOnce({ config, poster, now: () => 10_000 }),
    ).rejects.toThrow("unavailable");
    expect(db.countEvents(10_001)).toMatchObject({ pending: 1, held: 0 });
    expect(queue.takePendingBatch(500, 1024 * 1024, 10_001).eventIds).toEqual(["event-3"]);

    const retry = makePoster(hasPoisonEvent);
    const result = await flush.flushOnce({
      config,
      poster: retry.poster,
      now: () => 10_002,
    });
    expect(result.heldEvents).toEqual(["event-3"]);
    expect(calls.length).toBeGreaterThan(1);
  });

  it.each([
    ["400 invalid payload", 400, "invalid-payload"],
    ["422 validation error", 422, "validation-error"],
    ["413 too large", 413, "payload-too-large"],
    ["200 logical rejection", 200, "invalid-payload"],
  ])("isolates a %s response", async (_label, status, code) => {
    seedEvents(3, new Set([1]));
    const { poster } = makePoster(hasPoisonEvent, () =>
      new client.IngestError(code, status, { ok: false, error: code }),
    );

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(2);
    expect(result.heldEvents).toEqual(["event-1"]);
  });

  it.each([
    ["401 unauthorized", () => new client.IngestError("unauthorized", 401, { ok: false, error: "unauthorized" })],
    ["403 forbidden", () => new client.IngestError("forbidden", 403, { ok: false, error: "forbidden" })],
    ["400 bad prefix", () => new client.IngestError("bad-prefix", 400, { ok: false, error: "bad-prefix" })],
    ["404 not found", () => new client.IngestError("not-found", 404, { ok: false, error: "not-found" })],
    ["409 conflict", () => new client.IngestError("conflict", 409, { ok: false, error: "conflict" })],
    ["429 rate limited", () => new client.IngestError("rate-limited", 429, { ok: false, error: "rate-limited" })],
    ["503 unavailable", () => new client.IngestError("unavailable", 503, { ok: false, error: "unavailable" })],
    ["400 workspace missing", () => new client.IngestError("workspace_not_found", 400, { ok: false, error: "workspace_not_found" })],
    ["400 account disabled", () => new client.IngestError("account_disabled", 400, { ok: false, error: "account_disabled" })],
    ["422 quota exceeded", () => new client.IngestError("quota_exceeded", 422, { ok: false, error: "quota_exceeded" })],
    ["400 missing code", () => new client.IngestError("bad request", 400, { ok: false })],
    ["400 malformed code", () => new client.IngestError("bad request", 400, { ok: false, error: { code: "invalid-payload" } as never })],
    ["network error", () => new TypeError("fetch failed")],
  ])("does not isolate or park events for %s", async (_label, makeError) => {
    seedEvents(3, new Set([1]));
    const { calls, poster } = makePoster(() => true, makeError);

    await expect(
      flush.flushOnce({ config, poster, now: () => 10_000 }),
    ).rejects.toThrow();
    expect(calls).toHaveLength(1);
    expect(db.countEvents(10_001)).toMatchObject({ pending: 3, held: 0 });
  });

  it("opens a drain circuit breaker after consecutive payload-only batches", async () => {
    const results = [];
    for (let i = 0; i < flush.MAX_CONSECUTIVE_PAYLOAD_ONLY_FLUSHES; i++) {
      seedSession(`poison-${i}`, 1_000 + i * 1_000, [
        {
          id: `poison-event-${i}`,
          ts: 1_000 + i * 1_000,
          payload: { poison: true },
        },
      ]);
      const { poster } = makePoster(hasPoisonEvent);
      results.push(
        await flush.flushOnce({ config, poster, now: () => 10_000 + i }),
      );
    }

    expect(results.slice(0, -1).every((result) => result.moreAvailable)).toBe(true);
    expect(results.at(-1)?.moreAvailable).toBe(false);
    expect(flush.nextAttemptAt()).toBeGreaterThan(10_000);
    expect(db.getMeta(flush.META_PAYLOAD_ONLY_FLUSH_STREAK)).toBe(
      String(flush.MAX_CONSECUTIVE_PAYLOAD_ONLY_FLUSHES),
    );
  });

  it("reports more work when the byte cap truncates a batch", async () => {
    seedSession("large", 1_000, [
      { id: "large-1", ts: 1_000, payload: { text: "x".repeat(100) } },
      { id: "large-2", ts: 1_001, payload: { text: "y".repeat(100) } },
    ]);
    const { poster } = makePoster(() => false);

    const result = await flush.flushOnce({
      config,
      poster,
      now: () => 10_000,
      maxBatchBytes: 50,
    });

    expect(result.uploadedEvents).toBe(1);
    expect(result.moreAvailable).toBe(true);
    expect(queue.takePendingBatch(500, 1024 * 1024, 10_001).eventIds).toEqual([
      "large-2",
    ]);
  });

  it("shares one guard-scan budget across isolation subsets", async () => {
    seedEvents(3, new Set([1]));
    const scanBudget = new scanner.ScanBudget(0);
    const { poster } = makePoster(hasPoisonEvent);

    const result = await flush.flushOnce({
      config,
      poster,
      now: () => 10_000,
      scanBudget,
    });

    expect(result.uploadedEvents).toBe(2);
    expect(result.heldEvents).toEqual(["event-1"]);
    expect(scanBudget.unscannedEvents).toBeGreaterThan(3);
  });
});

describe("held upload items", () => {
  it("expires and releases held events, and excludes them from pending bytes", async () => {
    seedEvents(2, new Set([0]));
    const { poster } = makePoster(hasPoisonEvent);
    await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(db.listHeldEvents(10_001).map((event) => event.id)).toEqual(["event-0"]);
    expect(db.pendingByteSize(10_001)).toBe(0);
    expect(queue.takePendingBatch(500, 1024 * 1024, 10_001).eventIds).toEqual([]);

    const afterHold = 10_000 + flush.DEFAULT_HOLD_MS + 1;
    expect(queue.takePendingBatch(500, 1024 * 1024, afterHold).eventIds).toEqual(["event-0"]);

    expect(db.releaseHeldEvents()).toBe(1);
    expect(db.listHeldEvents(10_001)).toEqual([]);
    expect(queue.takePendingBatch(500, 1024 * 1024, 10_001).eventIds).toEqual(["event-0"]);
  });

  it("ignores unknown rejected session ids and sanitizes invalid retry delays", () => {
    seedSession("allowed", 1_000, [{ id: "allowed-event", ts: 1_000 }]);
    seedSession("limited", 2_000, [{ id: "limited-event", ts: 2_000 }]);
    const batch = queue.takePendingBatch(500, 1024 * 1024, 10_000);

    const held = flush.applyIngestResponse(
      batch,
      {
        ok: true,
        rejected_sessions: [
          { id: "unknown", reason: "plan-limit" },
          { id: "limited", reason: "plan-limit" },
        ],
        plan_limit: {
          plan: "free",
          limit: 1,
          active_sessions: 1,
          retry_after_seconds: Number.NaN,
          message: "limit",
        },
      },
      10_000,
    );

    expect(held).toEqual(["limited"]);
    expect(db.listHeldSessions(10_001)[0]?.held_until).toBe(
      10_000 + flush.DEFAULT_HOLD_MS,
    );
    expect(db.countEvents(10_001)).toMatchObject({ pending: 1, held: 1 });
  });

  it.each([
    [0, 60_000],
    [1, 60_000],
    [90, 90_000],
    [999_999, 24 * 60 * 60_000],
  ])("clamps retry_after_seconds %i to %i ms", (retryAfterSeconds, expectedMs) => {
    seedSession("limited", 1_000, [{ id: "limited-event", ts: 1_000 }]);
    const batch = queue.takePendingBatch(500, 1024 * 1024, 10_000);

    flush.applyIngestResponse(
      batch,
      {
        ok: true,
        rejected_sessions: [{ id: "limited", reason: "plan-limit" }],
        plan_limit: {
          plan: "free",
          limit: 1,
          active_sessions: 1,
          retry_after_seconds: retryAfterSeconds,
          message: "limit",
        },
      },
      10_000,
    );

    expect(db.listHeldSessions(10_001)[0]?.held_until).toBe(10_000 + expectedMs);
  });

  it("falls back to accepted counts when the server omits write counts", async () => {
    seedEvents(3);
    const { poster } = makePoster(
      () => false,
      undefined,
      () => ({ ok: true }),
    );

    const result = await flush.flushOnce({ config, poster, now: () => 10_000 });

    expect(result.uploadedEvents).toBe(3);
    expect(result.uploadedSessions).toBe(1);
  });

  it("migrates a pre-patch database with existing rows", () => {
    const oldHome = mkdtempSync(join(tmpdir(), "agentreel-upload-old-db-"));
    const oldDir = join(oldHome, ".agentreel");
    mkdirSync(oldDir, { recursive: true });
    const oldDb = new Database(join(oldDir, "sessions.db"));
    oldDb.exec(`
      CREATE TABLE sessions (
        id TEXT PRIMARY KEY,
        tool TEXT NOT NULL,
        started_at INTEGER NOT NULL,
        ended_at INTEGER,
        cwd TEXT,
        total_cost_cents INTEGER,
        total_tokens INTEGER
      );
      CREATE TABLE events (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        type TEXT NOT NULL,
        ts INTEGER NOT NULL,
        cwd TEXT,
        payload TEXT NOT NULL,
        uploaded_at INTEGER
      );
      INSERT INTO sessions (id, tool, started_at) VALUES ('old-session', 'claude-code', 1000);
      INSERT INTO events (id, session_id, tool, type, ts, payload)
        VALUES ('old-event', 'old-session', 'claude-code', 'tool_use_pre', 1000, '{}');
    `);
    oldDb.close();

    db.closeDb();
    process.env.HOME = oldHome;
    try {
      const migrated = db.getDb();
      const eventCols = (
        migrated.prepare("PRAGMA table_info(events)").all() as Array<{ name: string }>
      ).map((col) => col.name);
      expect(eventCols).toContain("held_until");
      expect(eventCols).toContain("held_reason");
      expect(db.countEvents(10_000)).toMatchObject({ total: 1, pending: 1, held: 0 });
      expect(queue.takePendingBatch(500, 1024 * 1024, 10_000).eventIds).toEqual([
        "old-event",
      ]);
    } finally {
      db.closeDb();
      process.env.HOME = home;
      rmSync(oldHome, { recursive: true, force: true });
    }
  });
});
