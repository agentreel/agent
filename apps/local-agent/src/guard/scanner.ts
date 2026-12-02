import { appendFileSync } from "node:fs";
import type { AgentEvent, Session } from "@agentreel/shared-types";
import type { Finding, GuardConfig, SessionSummary, MatchContext, Rule } from "./types.js";
import { RULES } from "./rules.js";
import {
  calculateRiskScore,
  createRulePass,
  matchAllRulesWithDeadline,
  SCAN_TIMEOUT_REASON,
  SCAN_BUDGET_REASON,
  budgetFindings,
  legacyGuardCommandEntries,
} from "./matcher.js";
import { takeUnwarnedLegacyEntries } from "../policy/command-allow.js";
import { readGuardConfig } from "./config.js";
import { runWithTimeout } from "../policy/regex.js";
import { logPath, ensureAgentreelDir } from "../paths.js";

/**
 * Hard per-event budget for the built-in rule pass (and, separately, the
 * blast-radius pass). Built-in rules run native regexes, some of which
 * backtrack superlinearly on crafted input (INSTALL001 is cubic on "curl"
 * plus spaces), so each pass runs under the same VM watchdog the policy
 * evaluator uses, which preempts a running match.
 *
 * The budget is 50ms plus 0.5ms per KB of scanned text (command plus JSON
 * payload), capped at 1000ms. The per-KB allowance keeps legitimate large
 * payloads clean: a 500KB Read result takes about 50ms through all rules,
 * linear in size, and gets a 300ms budget. Crafted superlinear inputs blow
 * far past it. The command counts twice, once as itself and once inside the
 * JSON payload, so a 32KB command gets 50 + 65 * 0.5 = 82.5ms. (Before the
 * built-in rules were made linear, "git push" plus 32KB of spaces took 3.3s
 * natively and stopped at that budget.)
 */
export const SCAN_DEADLINE_BASE_MS = 50;
export const SCAN_DEADLINE_PER_KB_MS = 0.5;
export const SCAN_DEADLINE_MAX_MS = 1000;

/**
 * Total scan budget for one upload batch (takePendingBatch), on top of the
 * per-event deadline. Without it a batch of crafted events costs up to
 * (events x per-event deadline) on every flush, and again on every retry:
 * 32 crafted 32KB events took 2.7s per flush on 3b1145b, and 500 small ones
 * about 25s.
 *
 * 1500ms. Honest batches are far below it. Scanning is linear in payload
 * size, and the slowest honest batch measured is a full 1MB batch (the cap in
 * queue.ts) of real source text: 469 events of 2KB took 273ms, including the
 * database read and JSON parsing, and 500 ordinary Bash commands took 88ms.
 * 1500ms is about 5x that worst case, so a slow laptop or a loaded daemon
 * does not turn honest uploads into scan_budget_exceeded findings. It is
 * also above SCAN_DEADLINE_MAX_MS (1000ms), so one pathological event
 * cannot use the whole budget on its own and still leave room for others.
 * A crafted batch is now bounded at about 1.5s per flush, down from
 * (events x per-event deadline).
 */
export const SCAN_BATCH_BUDGET_MS = 1500;

/** Wall-clock scan budget shared by every scanSession call in one batch. */
export class ScanBudget {
  private readonly startedAt: number;
  /** Events skipped because the budget ran out, across the batch. */
  unscannedEvents = 0;
  /** Sessions that had at least one skipped event. */
  unscannedSessions = 0;

  constructor(
    readonly totalMs: number = SCAN_BATCH_BUDGET_MS,
    private readonly nowMs: () => number = () => performance.now(),
  ) {
    this.startedAt = nowMs();
  }

  remainingMs(): number {
    return this.totalMs - (this.nowMs() - this.startedAt);
  }

  get exhausted(): boolean {
    return this.remainingMs() <= 0;
  }
}

export { SCAN_TIMEOUT_REASON, SCAN_BUDGET_REASON };

export interface ScanOptions {
  /** Fixed per-event budget, overriding the size-scaled default. */
  deadlineMs?: number;
  /** Receives one line per scan that hit the deadline. */
  log?: (message: string) => void;
  /** Rule set to scan with. Defaults to the built-in RULES; tests inject slow rules. */
  rules?: Rule[];
  /**
   * Shared batch budget. Each event's deadline is capped at what is left, and
   * once it is gone the remaining events are not scanned and fail closed as
   * scan_budget_exceeded findings.
   */
  budget?: ScanBudget;
}

export function scanDeadlineMs(context: MatchContext): number {
  let size = context.command?.length ?? 0;
  try {
    size += JSON.stringify(context.payload ?? {}).length;
  } catch {
    // Unserializable payloads are not scanned by content rules either.
  }
  const budget =
    SCAN_DEADLINE_BASE_MS + Math.ceil(size / 1024) * SCAN_DEADLINE_PER_KB_MS;
  return Math.min(SCAN_DEADLINE_MAX_MS, budget);
}

/** Appends one line to ~/.agentreel/agent.log. Never throws. */
export function logScan(message: string): void {
  try {
    ensureAgentreelDir();
    appendFileSync(
      logPath(),
      `[${new Date().toISOString()}] guard scan: ${message}\n`,
    );
  } catch {
    // Logging must never break a scan or an upload.
  }
}

/**
 * One-release migration warning for local Guard allowlists.commands entries
 * that only matched under the old substring rule. Logs the entries, never the
 * command, and each entry once per process. TODO(#61): remove after one
 * release.
 */
export function warnLegacyGuardAllowlist(
  context: MatchContext,
  config: GuardConfig,
  log: (message: string) => void,
): void {
  const fresh = takeUnwarnedLegacyEntries("guard", legacyGuardCommandEntries(context, config));
  if (fresh.length === 0) return;
  const shown = fresh.slice(0, 5).map((e) => JSON.stringify(e.length > 80 ? `${e.slice(0, 80)}...` : e));
  const more = fresh.length > 5 ? ` (+${fresh.length - 5} more)` : "";
  log(
    `Guard allowlists.commands entr${fresh.length === 1 ? "y" : "ies"} ${shown.join(", ")}${more} ` +
      `would have allowlisted a command under the old substring rule but no longer do: entries now match ` +
      `whole words from the start of each command segment, and every segment must be allowed. ` +
      `Update the entry in your Guard config; findings are reported instead.`,
  );
}

export function scanEvent(event: AgentEvent, opts: ScanOptions = {}): Finding[] {
  if (event.type === "policy_decision") return [];
  const config = readGuardConfig();

  const context: MatchContext = {
    command: extractCommand(event),
    cwd: event.cwd,
    payload: event.payload,
    type: event.type,
  };

  warnLegacyGuardAllowlist(context, config, opts.log ?? logScan);
  const deadlineMs = opts.deadlineMs ?? scanDeadlineMs(context);
  const result = matchAllRulesWithDeadline(opts.rules ?? RULES, context, config, deadlineMs);
  if (result.timedOut) {
    (opts.log ?? logScan)(
      `${SCAN_TIMEOUT_REASON}: event ${event.id} exceeded ${Math.floor(deadlineMs)}ms; rule(s) ${result.timedOutRuleIds.join(", ") || "none"} failed closed as findings`,
    );
  }
  return result.findings;
}

export function scanSession(
  sessionId: string,
  events: AgentEvent[],
  session?: Session,
  opts: ScanOptions = {}
): SessionSummary {
  const allFindings: Finding[] = [];
  const timedOutRuleIds = new Set<string>();
  const timedOutEventIds: string[] = [];
  // Events whose blast-radius stats pass ran out of time. Rule-pass timeouts
  // are tracked separately in timedOutEventIds: they fail closed as findings
  // and are not a blast-radius problem.
  let blastRadiusTimeouts = 0;
  const commandsExecuted = new Set<string>();
  const filesAccessed = new Set<string>();
  const hostsContacted = new Set<string>();
  const criticalPaths = new Set<string>();
  const unscanned: MatchContext[] = [];
  let firstUnscanned: AgentEvent | undefined;

  for (let i = 0; i < events.length; i++) {
    const event = events[i];
    if (!event || event.type === "policy_decision") continue;

    const recentEvents = events
      .slice(Math.max(0, i - 10), i)
      .filter((e): e is AgentEvent => e !== undefined)
      .map((e) => ({
        type: e.type,
        ts: e.ts,
        payload: e.payload,
      }));

    const context: MatchContext = {
      command: extractCommand(event),
      cwd: event.cwd,
      payload: event.payload,
      type: event.type,
      recentEvents,
    };

    // The batch budget is spent: do not scan this event at all, it fails
    // closed below. (The check comes before any regex work.)
    const remainingMs = opts.budget ? opts.budget.remainingMs() : Infinity;
    if (remainingMs <= 0) {
      unscanned.push(context);
      firstUnscanned ??= event;
      continue;
    }

    // One VM call per event (each costs about 80us): the rule pass first,
    // then the blast-radius stats, under one hard deadline, never longer
    // than what is left of the batch budget.
    const deadlineMs = Math.min(
      opts.deadlineMs ?? scanDeadlineMs(context),
      remainingMs,
    );
    const config = readGuardConfig();
    warnLegacyGuardAllowlist(context, config, opts.log ?? logScan);
    const pass = createRulePass(opts.rules ?? RULES, context, config, deadlineMs);
    let blastPhase = false;
    const run = runWithTimeout(() => {
      pass.run();
      blastPhase = true;
      analyzeBlastRadius(event, {
        commandsExecuted,
        filesAccessed,
        hostsContacted,
        criticalPaths,
      });
    }, deadlineMs);
    // A timeout in the rule pass fails closed. A timeout in the blast-radius
    // pass (informational stats, not a verdict) keeps what was collected.
    const result = pass.finish(!run.ok && !blastPhase);
    for (const f of result.findings) {
      f.eventId = event.id;
      f.eventTs = event.ts;
    }
    allFindings.push(...result.findings);
    if (result.timedOut) {
      timedOutEventIds.push(event.id);
      for (const id of result.timedOutRuleIds) timedOutRuleIds.add(id);
    }
    if (!run.ok && blastPhase) blastRadiusTimeouts++;
  }

  if (unscanned.length > 0 && opts.budget) {
    const rules = opts.rules ?? RULES;
    const failed = budgetFindings(
      rules,
      unscanned,
      readGuardConfig(),
      opts.budget.totalMs,
    );
    for (const f of failed.findings) {
      if (firstUnscanned) {
        f.eventId = firstUnscanned.id;
        f.eventTs = firstUnscanned.ts;
      }
    }
    allFindings.push(...failed.findings);
    opts.budget.unscannedEvents += unscanned.length;
    opts.budget.unscannedSessions += 1;
  }

  if (timedOutEventIds.length > 0 || blastRadiusTimeouts > 0) {
    const parts: string[] = [];
    if (timedOutEventIds.length > 0) {
      parts.push(
        `${timedOutEventIds.length} event(s) exceeded the rule deadline (${timedOutEventIds.slice(0, 5).join(", ")}${timedOutEventIds.length > 5 ? ", ..." : ""}); rule(s) ${[...timedOutRuleIds].join(", ") || "none"} failed closed as findings`
      );
    }
    if (blastRadiusTimeouts > 0) {
      parts.push(`${blastRadiusTimeouts} event(s) did not finish blast-radius stats; stats are partial`);
    }
    (opts.log ?? logScan)(
      `${SCAN_TIMEOUT_REASON}: session ${sessionId}: ${parts.join("; ")}`
    );
  }

  const riskScore = calculateRiskScore(allFindings);
  const summary = generateSummary(allFindings, events.length, riskScore);

  const firstEvent = events[0];
  
  return {
    sessionId,
    tool: session?.tool || firstEvent?.tool || "unknown",
    startedAt: session?.startedAt || firstEvent?.ts || Date.now(),
    endedAt: session?.endedAt,
    findings: allFindings,
    riskScore,
    blastRadius: {
      filesAccessed: filesAccessed.size,
      commandsExecuted: commandsExecuted.size,
      hostsContacted: Array.from(hostsContacted),
      criticalPaths: Array.from(criticalPaths),
    },
    summary,
    ...(timedOutEventIds.length > 0
      ? { timedOut: true, timedOutRuleIds: [...timedOutRuleIds] }
      : {}),
    ...(unscanned.length > 0 ? { unscannedEvents: unscanned.length } : {}),
  };
}

function extractCommand(event: AgentEvent): string | undefined {
  const payload = (event.payload || {}) as Record<string, unknown>;

  if (typeof payload.command === "string") return payload.command;
  if (typeof payload.tool_input === "object" && payload.tool_input !== null) {
    const input = payload.tool_input as Record<string, unknown>;
    if (typeof input.command === "string") return input.command;
  }

  if (event.type === "tool_use_pre" || event.type === "tool_use_post") {
    const str = JSON.stringify(payload);
    const cmdMatch = /"command":\s*"([^"]+)"/.exec(str);
    if (cmdMatch && cmdMatch[1]) return cmdMatch[1];
  }

  return undefined;
}

function analyzeBlastRadius(
  event: AgentEvent,
  acc: {
    commandsExecuted: Set<string>;
    filesAccessed: Set<string>;
    hostsContacted: Set<string>;
    criticalPaths: Set<string>;
  }
): void {
  const payload = (event.payload || {}) as Record<string, unknown>;

  if (payload.command) acc.commandsExecuted.add(String(payload.command));

  const payloadStr = JSON.stringify(payload);

  const filePatterns = [
    /(?:reading|writing|editing|file):\s*([^\s"']+\.[a-z]{2,4})/gi,
    /"path":\s*"([^"]+)"/gi,
    /"file":\s*"([^"]+)"/gi,
  ];
  for (const pattern of filePatterns) {
    let match;
    while ((match = pattern.exec(payloadStr)) !== null) {
      const filePath = match[1];
      if (!filePath) continue;
      acc.filesAccessed.add(filePath);
      if (
        filePath.includes("env") ||
        filePath.includes("secret") ||
        filePath.includes(".ssh") ||
        filePath.includes(".aws")
      ) {
        acc.criticalPaths.add(filePath);
      }
    }
  }

  const urlPattern = /https?:\/\/([^\/\s"']+)/gi;
  let match;
  while ((match = urlPattern.exec(payloadStr)) !== null) {
    const host = match[1];
    if (host && host !== "localhost" && host !== "127.0.0.1") {
      acc.hostsContacted.add(host);
    }
  }
}

function generateSummary(
  findings: Finding[],
  eventCount: number,
  riskScore: number
): string {
  if (findings.length === 0) {
    return `Session clean: ${eventCount} events analyzed, no risky patterns detected.`;
  }

  const critical = findings.filter((f) => f.severity === "critical").length;
  const high = findings.filter((f) => f.severity === "high").length;
  const warn = findings.filter((f) => f.severity === "warn").length;
  const info = findings.filter((f) => f.severity === "info").length;

  const parts: string[] = [];
  if (critical > 0) parts.push(`${critical} critical`);
  if (high > 0) parts.push(`${high} high`);
  if (warn > 0) parts.push(`${warn} warnings`);
  if (info > 0) parts.push(`${info} info`);

  const categories = Array.from(new Set(findings.map((f) => f.category)));

  return `Risk score: ${riskScore}/100. Detected ${parts.join(", ")} across ${categories.length} categories: ${categories.join(", ")}.`;
}
