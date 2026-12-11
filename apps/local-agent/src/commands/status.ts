import pc from "picocolors";
import { existsSync, readFileSync } from "node:fs";
import {
  claudeSettingsPath,
  cursorHooksPath,
  dbPath,
  configPath,
  daemonPidPath,
} from "../paths.js";
import {
  countEvents,
  getMeta,
  listHeldEvents,
  listHeldSessions,
  listRecentSessions,
  pendingByteSize,
} from "../db.js";
import { isCaptureDisabledByEnv, readConfig } from "../config.js";
import { policyStatusLines } from "../policy/signature-status.js";
import { nativeCursorHooksInstalled } from "../cursor/hook-runner.js";
import { resolveHostnameMode } from "../attribution.js";
import { checkForUpdate, UPGRADE_COMMAND, type UpdateStatus } from "../update-check.js";
import { VERSION } from "../version.js";
import { describeHeartbeatReason, heartbeatDecision, heartbeatHealth } from "../heartbeat/heartbeat.js";
import { countUnreportedGaps, getWatcherTotals, watcherHealth } from "../watcher/transcript.js";
import {
  META_LAST_ERROR_AT,
  META_LAST_ERROR_MSG,
  META_LAST_SYNC_AT,
  META_NEXT_ATTEMPT_AT,
  META_LAST_LIMIT_MSG,
  consecutiveFailures,
} from "../upload/flush.js";

function fmtDuration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function fmtAgo(ms: number): string {
  return fmtDuration(Date.now() - ms) + " ago";
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function daemonStatus(): { running: boolean; pid: number | null } {
  if (!existsSync(daemonPidPath())) return { running: false, pid: null };
  try {
    const pid = Number(readFileSync(daemonPidPath(), "utf8").trim());
    if (!Number.isFinite(pid) || pid <= 0) return { running: false, pid: null };
    process.kill(pid, 0);
    return { running: true, pid };
  } catch {
    return { running: false, pid: null };
  }
}

export interface StatusDeps {
  checkForUpdate?: (current: string) => Promise<UpdateStatus>;
  version?: string;
}

/** The `version:` line for status, with a loud note when npm has a newer release. */
export function versionStatusLine(version: string, status: UpdateStatus): string {
  if (status.kind === "outdated") {
    return "  version:       " + pc.yellow(pc.bold(`${version}, older than latest ${status.latest}`)) + pc.dim(`  (${UPGRADE_COMMAND}, then agentreel init)`);
  }
  if (status.kind === "current") return "  version:       " + version + pc.dim(" (latest)");
  if (status.kind === "unknown") return "  version:       " + version + pc.dim(` (could not check npm: ${status.reason})`);
  return "  version:       " + version;
}

export async function statusCommand(deps: StatusDeps = {}): Promise<void> {
  const cfg = readConfig();
  const version = deps.version ?? VERSION;
  const update = await (deps.checkForUpdate ?? ((v: string) => checkForUpdate(v)))(version).catch(
    (): UpdateStatus => ({ kind: "unknown", current: version, reason: "check failed" }),
  );
  console.log(pc.bold(pc.cyan("AgentReel status\n")));
  console.log(versionStatusLine(version, update));
  console.log("  config:        " + (existsSync(configPath()) ? configPath() : pc.red("missing")));
  console.log("  database:      " + (existsSync(dbPath()) ? dbPath() : pc.red("not initialized")));
  console.log(
    "  claude hooks:  " +
      (existsSync(claudeSettingsPath()) ? claudeSettingsPath() : pc.red("not installed")),
  );
  console.log(
    "  cursor hooks:  " +
      (nativeCursorHooksInstalled() ? cursorHooksPath() : pc.yellow("not installed (run `agentreel init`)")),
  );
  console.log(
    "  attribution:   " +
      (cfg.attribution === false ? pc.yellow("off") : `on, hostname ${resolveHostnameMode(cfg)}`),
  );
  console.log("  api base:      " + cfg.apiBaseUrl);
  console.log("  authenticated: " + (cfg.apiKey ? pc.green("yes") : pc.yellow("no")));
  for (const line of policyStatusLines()) {
    console.log(line.includes("policy alert:") ? pc.red(line) : line);
  }

  // Capture state — surfaced at the top so the privacy switch is impossible to miss.
  if (cfg.paused) {
    const since = cfg.pausedAt ? new Date(cfg.pausedAt).toLocaleString() : "?";
    console.log("  capture:       " + pc.yellow(`paused (since ${since}; org policy still enforced)`));
    console.log(pc.dim("                 run `agentreel resume` to capture again"));
  } else if (isCaptureDisabledByEnv()) {
    console.log("  capture:       " + pc.yellow("disabled (AGENTREEL_DISABLE in env; org policy still enforced)"));
  } else {
    console.log("  capture:       " + pc.green("active"));
  }

  const d = daemonStatus();
  console.log(
    "  daemon:        " +
      (d.running ? pc.green(`running (pid ${d.pid})`) : pc.dim("stopped")),
  );
  if (existsSync(dbPath())) {
    for (const line of watcherStatusLines(d.running)) console.log(line);
  }
  console.log();

  if (!existsSync(dbPath())) {
    console.log(pc.yellow("Run `agentreel init` to install hooks."));
    return;
  }

  const { total, pending, held } = countEvents();
  const pendingBytes = pendingByteSize();
  console.log(`  events captured:  ${total}`);
  console.log(`  pending upload:   ${pending - held}` + (pending - held > 0 ? pc.dim(` (${fmtBytes(pendingBytes)})`) : ""));
  if (held > 0) {
    const sessionsHeld = listHeldSessions();
    const eventsHeld = listHeldEvents();
    const limitMsg = getMeta(META_LAST_LIMIT_MSG);
    const heldParts = [
      ...(sessionsHeld.length > 0 ? [`${sessionsHeld.length} session(s)`] : []),
      ...(eventsHeld.length > 0 ? [`${eventsHeld.length} event(s)`] : []),
    ];
    const heldReason =
      eventsHeld[0]?.held_reason ?? sessionsHeld[0]?.held_reason ?? "rejected";
    console.log(
      `  held (not sent):  ` +
        pc.yellow(`${held} events${heldParts.length > 0 ? ` (${heldParts.join(", ")})` : ""}`) +
        pc.dim(` · ${heldReason}`),
    );
    if (limitMsg) console.log(pc.dim(`    ${limitMsg}`));
    console.log(
      pc.dim(
        "    retried automatically; run `agentreel push --retry-held` after fixing the cause",
      ),
    );
  }

  const lastSync = numMeta(META_LAST_SYNC_AT);
  const lastErr = numMeta(META_LAST_ERROR_AT);
  const lastErrMsg = getMeta(META_LAST_ERROR_MSG);
  const fails = consecutiveFailures();
  const nextAt = numMeta(META_NEXT_ATTEMPT_AT);

  console.log(
    `  last sync:        ` +
      (lastSync ? pc.green(fmtAgo(lastSync)) : pc.dim("never")),
  );
  if (lastErr) {
    console.log(
      `  last error:       ` +
        pc.red(fmtAgo(lastErr)) +
        pc.dim(` · ${fails} consecutive`),
    );
    if (lastErrMsg) console.log(pc.dim(`    ${lastErrMsg}`));
    if (nextAt && nextAt > Date.now()) {
      console.log(
        pc.dim(`    next attempt in ${fmtDuration(nextAt - Date.now())}`),
      );
    }
  }
  console.log();

  const sessions = listRecentSessions(5);
  if (sessions.length === 0) {
    console.log(pc.dim("  no sessions yet — start a Claude Code session to capture one."));
    return;
  }
  console.log(pc.bold("recent sessions:"));
  for (const s of sessions) {
    const dur = s.ended_at ? fmtDuration(s.ended_at - s.started_at) : pc.dim("active");
    const ts = new Date(s.started_at).toLocaleString();
    console.log(`  ${pc.dim(s.id.slice(0, 8))}  ${s.tool.padEnd(11)}  ${ts}  ${dur}`);
  }
}

function numMeta(key: string): number | null {
  const v = getMeta(key);
  if (!v) return null;
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : null;
}

/** Lines for `agentreel status` about the transcript watcher and hook gaps. */
export function watcherStatusLines(daemonRunning: boolean, now = Date.now()): string[] {
  const h = watcherHealth(now);
  const totals = getWatcherTotals();
  const lines: string[] = [];
  if (h.freshness === "never") {
    lines.push(
      "  transcript watch: " +
        (daemonRunning ? pc.dim("waiting for the first scan") : pc.dim("not running (start the daemon)")),
    );
  } else if (h.freshness === "stale") {
    lines.push(
      "  transcript watch: " +
        pc.red(`stale, last scan ${fmtDuration(h.ageMs ?? 0)} ago`) +
        pc.dim(daemonRunning ? " (daemon is up but not scanning)" : " (daemon is not running)"),
    );
  } else {
    const st = h.status!;
    const note = st.reason ? pc.dim(` (${st.reason})`) : "";
    lines.push(
      "  transcript watch: " +
        (st.state === "running" ? pc.green("running") : pc.yellow(st.state)) +
        pc.dim(` · ${st.files_watched} file(s)`) +
        note,
    );
  }
  lines.push(...heartbeatStatusLines(daemonRunning, now));
  const open = countUnreportedGaps();
  if (totals.hook_gaps_total > 0) {
    lines.push(
      "  hook gaps:        " +
        (open > 0 ? pc.red(`${open} unreported`) : pc.yellow("0 unreported")) +
        pc.dim(` · ${totals.hook_gaps_total} total (tool calls the hooks never saw)`),
    );
  }
  return lines;
}

/** Lines for `agentreel status` about the daemon heartbeat. */
export function heartbeatStatusLines(daemonRunning: boolean, now = Date.now()): string[] {
  const h = heartbeatHealth(now);
  const label = "  heartbeat:        ";
  const decision = heartbeatDecision();
  if (!decision.enabled && decision.reason !== "not_linked") {
    return [label + pc.dim(describeHeartbeatReason(decision))];
  }
  if (h.liveness === "never") {
    return [label + pc.dim(daemonRunning ? "none sent yet" : "never sent (start the daemon)")];
  }
  const ago = fmtDuration(h.ageMs ?? 0) + " ago";
  if (h.liveness === "live") {
    return [label + pc.green(`ok, last ${ago}`) + (h.failures > 0 ? pc.dim(` · ${h.failures} failed since`) : "")];
  }
  const why = daemonRunning ? "daemon is up but the server is unreachable or rejecting" : "daemon is not running";
  const out = [label + pc.red(`${h.liveness}, last ok ${ago}`) + pc.dim(` (${why}; the server shows this device as uncovered)`)];
  if (h.lastError) out.push(pc.dim(`                    last error: ${h.lastError}`));
  return out;
}
