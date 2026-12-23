import pc from "picocolors";
import { spawn } from "node:child_process";
import {
  existsSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import {
  daemonLogPath,
  daemonPidPath,
  ensureAgentreelDir,
} from "../paths.js";
import { pendingByteSize } from "../db.js";
import { flushOnce, nextAttemptAt } from "../upload/flush.js";
import { MAX_BATCH_BYTES } from "../upload/queue.js";
import { IngestError } from "../upload/client.js";
import { isCapturePaused, readConfig } from "../config.js";
import { TranscriptWatcher, getWatcherTotals } from "../watcher/transcript.js";
import { HeartbeatScheduler } from "../heartbeat/heartbeat.js";
import {
  fetchPolicy,
  POLICY_REFRESH_INTERVAL_MS,
  type FetchPolicyResult,
} from "../policy/fetch.js";

const TICK_INTERVAL_MS = 30_000;
const EARLY_FLUSH_BYTES = MAX_BATCH_BYTES; // flush early once pending crosses 1 MB

export function createPolicyRefresher(
  intervalMs: number = POLICY_REFRESH_INTERVAL_MS,
  fetchFn: () => Promise<FetchPolicyResult> = () => fetchPolicy(),
  monoNow: () => number = () => performance.now(),
): () => Promise<FetchPolicyResult | null> {
  let lastAttemptMono: number | null = null;
  return async () => {
    const current = monoNow();
    if (lastAttemptMono !== null && current - lastAttemptMono < intervalMs) {
      return null;
    }
    lastAttemptMono = current;
    try {
      return await fetchFn();
    } catch {
      return null;
    }
  };
}

/**
 * One transcript-watcher pass for the daemon loop. Never throws: a watcher
 * problem must not stop uploads or policy refresh. Returns the number of hook
 * gaps found in this pass.
 */
export function runTranscriptScan(
  watcher: TranscriptWatcher,
  log: (line: string) => void = (l) => console.log(l),
): number {
  try {
    const before = getWatcherTotals().hook_gaps_total;
    watcher.scan();
    const found = getWatcherTotals().hook_gaps_total - before;
    if (found > 0) {
      log(
        pc.dim(`  [${ts()}]`) +
          pc.yellow(" ! ") +
          `${found} tool call(s) in the transcript had no hook event (hook gap)`,
      );
    }
    return found;
  } catch {
    return 0;
  }
}

/**
 * One heartbeat step for the daemon loop. Never throws and never waits longer
 * than the heartbeat timeout, so a slow or dead server cannot stall uploads.
 */
export async function runHeartbeatTick(
  scheduler: HeartbeatScheduler,
): Promise<void> {
  try {
    await scheduler.tick();
  } catch {
    // tick() already contains its own failures; this is a last backstop.
  }
}

export interface DaemonOpts {
  detach?: boolean;
}

export async function daemonCommand(opts: DaemonOpts = {}): Promise<void> {
  const cfg = readConfig();
  if (!cfg.apiKey) {
    console.error(pc.red("✗ Not linked. Run ") + pc.cyan("agentreel link <api-key>"));
    process.exit(1);
  }

  if (opts.detach) {
    spawnDetached();
    return;
  }

  if (!claimPidFile()) {
    process.exit(1);
  }

  const release = () => {
    try {
      unlinkSync(daemonPidPath());
    } catch {
      /* ignore */
    }
  };

  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    console.log(pc.dim("\n  daemon stopping…"));
    release();
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  process.on("beforeExit", release);

  console.log(pc.green("●") + " agentreel daemon running");
  console.log(pc.dim(`  api: ${cfg.apiBaseUrl}`));
  console.log(pc.dim(`  tick: every ${TICK_INTERVAL_MS / 1000}s, early flush at ${(EARLY_FLUSH_BYTES / 1024).toFixed(0)} KB`));
  console.log(pc.dim("  Ctrl-C to stop"));

  const maybeRefreshPolicy = createPolicyRefresher();
  const heartbeat = new HeartbeatScheduler({
    log: (line) => console.log(pc.dim(`  [${ts()}]`) + pc.yellow(" · ") + line),
  });
  const transcriptWatcher = new TranscriptWatcher({
    isPaused: () => isCapturePaused(),
    hooksExpected: () => readConfig().hooksInstalled === true,
  });

  // Loop until killed. Each iteration:
  //   0. scan transcripts for tool calls the hooks never saw (hook gaps),
  //      then send the heartbeat when it is due (carries any new gaps)
  //   1. refresh cached org policy every 5 minutes (quiet on failure)
  //   2. honor backoff (next_attempt_at) before uploading
  //   3. drain the queue in batches as long as moreAvailable
  //   4. sleep up to 30s, but wake early if pending bytes cross 1 MB
  for (;;) {
    if (stopping) return;

    runTranscriptScan(transcriptWatcher);
    await runHeartbeatTick(heartbeat);

    const policyRes = await maybeRefreshPolicy();
    if (policyRes?.status === "updated") {
      console.log(
        pc.dim(`  [${ts()}]`) +
          pc.green(" ✓") +
          ` policy updated (${policyRes.policy.mode}, etag ${policyRes.etag})`,
      );
    }

    // Backoff: if a prior failure scheduled a retry in the future, wait.
    const nextAt = nextAttemptAt();
    const now = Date.now();
    if (nextAt > now) {
      await sleepInterruptible(Math.min(nextAt - now, TICK_INTERVAL_MS), () => stopping);
      continue;
    }

    // Drain.
    try {
      for (;;) {
        const res = await flushOnce();
        if (res.uploadedEvents > 0) {
          console.log(
            pc.dim(`  [${ts()}]`) +
              pc.green(" ✓") +
              ` ${res.uploadedEvents} events · ${res.uploadedSessions} sessions`,
          );
        }
        if (res.heldSessions.length > 0) {
          console.log(
            pc.dim(`  [${ts()}]`) +
              pc.yellow(" · ") +
              `${res.heldSessions.length} new session(s) not uploaded: ${res.limitMessage ?? "plan limit"}` +
              pc.dim(" (kept locally, retried later)"),
          );
        }
        if (res.heldEvents.length > 0) {
          console.log(
            pc.dim(`  [${ts()}]`) +
              pc.yellow(" · ") +
              `${res.heldEvents.length} event(s) not uploaded: ${res.heldMessage ?? "invalid payload"}` +
              pc.dim(" (kept locally, retried later)"),
          );
        }
        if (!res.moreAvailable) break;
      }
    } catch (err) {
      const e = err as Error;
      if (err instanceof IngestError && err.isPermanent) {
        console.error(
          pc.dim(`  [${ts()}]`) + pc.red(" ✗ ") + e.message + pc.dim(" (5min backoff)"),
        );
      } else {
        console.error(pc.dim(`  [${ts()}]`) + pc.yellow(" · ") + e.message);
      }
      // flushOnce already recorded the backoff window.
    }

    // Wait for the next tick, but wake early if the queue hits 1 MB.
    await waitForTickOrPressure(TICK_INTERVAL_MS, EARLY_FLUSH_BYTES, () => stopping);
  }
}

function claimPidFile(): boolean {
  ensureAgentreelDir();
  if (existsSync(daemonPidPath())) {
    const raw = readFileSync(daemonPidPath(), "utf8").trim();
    const pid = Number(raw);
    if (Number.isFinite(pid) && pid > 0 && isAlive(pid)) {
      console.error(pc.red(`✗ daemon already running (pid ${pid})`));
      console.error(pc.dim(`  if this is wrong, remove ${daemonPidPath()}`));
      return false;
    }
    // Stale pid file — overwrite.
  }
  writeFileSync(daemonPidPath(), String(process.pid), { encoding: "utf8", mode: 0o600 });
  return true;
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function sleepInterruptible(ms: number, shouldStop: () => boolean): Promise<void> {
  return new Promise((resolve) => {
    if (ms <= 0) return resolve();
    const start = Date.now();
    const t = setInterval(() => {
      if (shouldStop() || Date.now() - start >= ms) {
        clearInterval(t);
        resolve();
      }
    }, 250);
  });
}

/** Pid of the running daemon from the pid file, or null when none is alive. */
export function runningDaemonPid(): number | null {
  if (!existsSync(daemonPidPath())) return null;
  try {
    const pid = Number(readFileSync(daemonPidPath(), "utf8").trim());
    return Number.isFinite(pid) && pid > 0 && isAlive(pid) ? pid : null;
  } catch {
    return null;
  }
}

export type StartDaemonResult = { started: true; pid: number | undefined } | { started: false; pid: number };

/**
 * Fork `agentreel daemon` into the background, logging to daemon.log.
 * Does nothing and returns the pid when a live daemon already holds the pid
 * file. Never exits the process; callers decide what to print.
 */
export function startDaemonDetached(entry: string = process.argv[1]!): StartDaemonResult {
  ensureAgentreelDir();
  const running = runningDaemonPid();
  if (running) return { started: false, pid: running };
  // Open the log in append mode so child stdout/stderr persist across
  // restarts. argv[0] is the same node binary; pass `daemon` (no
  // --detach) so the child runs the foreground loop.
  const out = openSync(daemonLogPath(), "a");
  const err = openSync(daemonLogPath(), "a");
  const child = spawn(process.execPath, [entry, "daemon"], {
    detached: true,
    stdio: ["ignore", out, err],
    env: process.env,
  });
  // Don't keep the parent alive waiting on the child; let it become
  // an orphan adopted by init.
  child.unref();
  return { started: true, pid: child.pid };
}

function spawnDetached(): void {
  const r = startDaemonDetached();
  if (!r.started) {
    // Refuse a second daemon: the child would hit claimPidFile and lose stderr to the log.
    console.error(pc.red(`✗ daemon already running (pid ${r.pid})`));
    console.error(pc.dim("  use ") + pc.cyan("agentreel stop") + pc.dim(" first"));
    process.exit(1);
  }
  console.log(pc.green("●") + ` daemon started (pid ${r.pid})`);
  console.log(pc.dim(`  log: ${daemonLogPath()}`));
  console.log(pc.dim(`  stop: agentreel stop`));
}

export function stopCommand(): void {
  if (!existsSync(daemonPidPath())) {
    console.log(pc.dim("· daemon not running"));
    return;
  }
  const raw = readFileSync(daemonPidPath(), "utf8").trim();
  const pid = Number(raw);
  if (!Number.isFinite(pid) || pid <= 0) {
    try {
      unlinkSync(daemonPidPath());
    } catch {
      /* ignore */
    }
    console.log(pc.dim("· cleared stale pid file"));
    return;
  }
  if (!isAlive(pid)) {
    try {
      unlinkSync(daemonPidPath());
    } catch {
      /* ignore */
    }
    console.log(pc.dim(`· no live daemon for pid ${pid} — cleared stale pid file`));
    return;
  }
  try {
    process.kill(pid, "SIGTERM");
    console.log(pc.green("✓") + ` sent SIGTERM to pid ${pid}`);
  } catch (err) {
    console.error(pc.red("✗ ") + (err as Error).message);
    process.exit(1);
  }
}

function waitForTickOrPressure(
  tickMs: number,
  pressureBytes: number,
  shouldStop: () => boolean,
): Promise<void> {
  return new Promise((resolve) => {
    const start = Date.now();
    const t = setInterval(() => {
      if (shouldStop()) {
        clearInterval(t);
        return resolve();
      }
      if (Date.now() - start >= tickMs) {
        clearInterval(t);
        return resolve();
      }
      // Pressure check: cheap COUNT/SUM query on the indexed pending column.
      try {
        if (pendingByteSize() >= pressureBytes) {
          clearInterval(t);
          return resolve();
        }
      } catch {
        // db locked / not initialized — let the tick handle it.
      }
    }, 1_000);
  });
}

function ts(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}
