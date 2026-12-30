import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { sep } from "node:path";
import pc from "picocolors";
import { installClaudeCodeHooks, pinNodePrefix } from "../hooks/install.js";
import { normalizeHookCommandOverride } from "../hooks/normalize-hook-command.js";
import { tokenize } from "../hooks/hook-command.js";
import { installCursorHooks } from "../cursor/hooks-install.js";
import { readConfig, writeConfig } from "../config.js";
import { getDb } from "../db.js";
import { ensureAgentreelDir } from "../paths.js";
import { loadEffectivePolicy } from "../policy/cache.js";
import { fetchPolicy } from "../policy/fetch.js";
import { computePreExecTimeoutS } from "../policy/types.js";
import { daemonLogPath } from "../paths.js";
import { checkForUpdate, UPGRADE_COMMAND, type UpdateStatus } from "../update-check.js";
import { PACKAGE_NAME, VERSION } from "../version.js";
import { runningDaemonPid, startDaemonDetached, type StartDaemonResult } from "./daemon.js";

interface ResolvedBinary {
  absolutePath: string;
  isEphemeral: boolean; // true when running from an npx temp dir
}

function resolveAgentBinary(): ResolvedBinary {
  // tsup builds to dist/cli.js with a node shebang; npm symlinks it to
  // <prefix>/bin/agentreel. The realpath through that symlink is stable for
  // npm i -g and for in-tree development. For `npx` installs it points
  // inside ~/.npm/_npx/<hash>/ which gets cleaned eventually — we detect
  // that and fall back to an `npx -y …` hook command instead.
  const here = fileURLToPath(import.meta.url);
  const real = realpathSync(here);
  const isEphemeral = real.includes(`${sep}_npx${sep}`) || real.includes("/_npx/");
  return { absolutePath: real, isEphemeral };
}

function chooseHookPrefix(bin: ResolvedBinary): { prefix: string; mode: "absolute" | "npx" } {
  if (process.env.AGENTREEL_HOOK_COMMAND) {
    // Same slot as the default binary path, or as the ephemeral
    // `npx -y @agentreel/agent` prefix. quotePath the value when it is a
    // path; refuse unquoted metacharacters in a multi-token prefix.
    const prefix = normalizeHookCommandOverride(
      process.env.AGENTREEL_HOOK_COMMAND,
      "AGENTREEL_HOOK_COMMAND",
    );
    const first = tokenize(prefix)[0] ?? "";
    const base = first.replace(/\\/g, "/").split("/").pop() ?? "";
    const mode = /^(npx|bunx)(\.cmd|\.exe)?$/i.test(base) ? "npx" : "absolute";
    return { prefix, mode };
  }
  if (bin.isEphemeral) {
    return { prefix: `npx -y ${PACKAGE_NAME}`, mode: "npx" };
  }
  return { prefix: pinNodePrefix(bin.absolutePath), mode: "absolute" };
}

export interface InitOptions {
  /** commander maps --no-claude / --no-cursor to claude:false / cursor:false */
  claude?: boolean;
  cursor?: boolean;
  claudeSettingsPath?: string;
  cursorHooksPath?: string;
  /** System Cursor hooks file (default /etc/cursor/hooks.json); injectable for tests. */
  systemCursorHooksPath?: string;
  cachePath?: string;
  guardConfigPath?: string;
  /** commander maps --no-daemon to daemon:false. Default: start it when linked. */
  daemon?: boolean;
  deps?: InitDeps;
}

export interface InitDeps {
  checkForUpdate?: (current: string) => Promise<UpdateStatus>;
  runningDaemonPid?: () => number | null;
  startDaemon?: () => StartDaemonResult;
  version?: string;
}

/** One line about the running version, and a loud one when npm has a newer release. */
export function printVersionStatus(version: string, status: UpdateStatus): void {
  if (status.kind === "outdated") {
    console.log(
      pc.yellow(pc.bold("!")) +
        pc.yellow(pc.bold(` agentreel ${version} is older than the latest release, ${status.latest}.`)),
    );
    console.log(pc.yellow("  Older copies can skip hooks (for example Cursor). Upgrade, then run init again:"));
    console.log("  " + pc.cyan(UPGRADE_COMMAND) + pc.dim("  then  ") + pc.cyan("agentreel init"));
  } else if (status.kind === "unknown") {
    console.log(pc.dim(`  (could not check npm for a newer release: ${status.reason})`));
  }
}

function printCursorNotInstalled(reason: string, fix: string): void {
  console.log();
  console.log(pc.red(pc.bold("✗ Cursor hooks NOT installed: ")) + pc.red(reason));
  console.log(pc.red("  Cursor sessions (the editor and the agent CLI) will not be recorded on this machine."));
  console.log("  " + pc.dim("Fix: ") + pc.cyan(fix));
  console.log();
}

export async function initCommand(opts: InitOptions = {}): Promise<void> {
  ensureAgentreelDir();
  const deps = opts.deps ?? {};
  const version = deps.version ?? VERSION;
  // Fail open: the check has its own timeout and never throws.
  const updateStatus = await (deps.checkForUpdate ?? ((v: string) => checkForUpdate(v)))(version).catch(
    (): UpdateStatus => ({ kind: "unknown", current: version, reason: "check failed" }),
  );

  // Touch the DB so the file exists and migrations run.
  getDb();

  const cfg = readConfig();
  if (!cfg.installedAt) cfg.installedAt = Date.now();
  cfg.hooksInstalled = true;
  writeConfig(cfg);

  if (cfg.apiKey) {
    await fetchPolicy({ config: cfg, cachePath: opts.cachePath });
  }

  const loadedPolicy = loadEffectivePolicy({
    cachePath: opts.cachePath,
    guardConfigPath: opts.guardConfigPath,
  });
  const preExecTimeoutS = computePreExecTimeoutS(loadedPolicy.policy);

  const binary = resolveAgentBinary();
  const { prefix, mode } = chooseHookPrefix(binary);
  const result =
    opts.claude === false
      ? null
      : installClaudeCodeHooks(prefix, {
          settingsPath: opts.claudeSettingsPath,
          preExecTimeoutS,
        });
  let cursorError: string | null = null;
  let cursor: ReturnType<typeof installCursorHooks> | null = null;
  if (opts.cursor !== false) {
    try {
      cursor = installCursorHooks(prefix, opts.cursorHooksPath, {
        preExecTimeoutS,
        ...(opts.systemCursorHooksPath ? { systemHooksPath: opts.systemCursorHooksPath } : {}),
      });
    } catch (err) {
      cursorError = err instanceof Error ? err.message : String(err);
    }
  }

  const cursorInstalled = cursor && !cursor.skipped && !cursor.refused ? cursor : null;
  if (result || cursorInstalled) {
    const nextTimeouts = { ...(cfg.installedHookTimeouts ?? {}) };
    if (result) nextTimeouts.claude = preExecTimeoutS;
    if (cursorInstalled) nextTimeouts.cursor = preExecTimeoutS;
    cfg.installedHookTimeouts = nextTimeouts;
    writeConfig(cfg);
  }

  console.log(pc.bold(pc.cyan("\n  AgentReel  ")) + pc.dim("Loom for AI coding sessions\n"));
  console.log(pc.dim("  ") + `agentreel ${version}` + pc.dim(` (${PACKAGE_NAME})`));
  printVersionStatus(version, updateStatus);
  console.log();
  console.log(pc.green("✓") + " Created ~/.agentreel/sessions.db");
  console.log(pc.green("✓") + " Wrote ~/.agentreel/config.json");
  if (result) {
    console.log(
      pc.green("✓") +
        ` Installed ${result.installedEvents.length} Claude Code hooks → ~/.claude/settings.json`,
    );
    if (result.backup) console.log(pc.dim(`  (backup: ${result.backup})`));
  }
  if (cursor?.skipped) {
    console.log(
      pc.green("✓") +
        ` Cursor hooks are owned by the managed pack (${cursor.managedPath}); skipped ~/.cursor/hooks.json so nothing is captured twice`,
    );
    if (cursor.warning) console.log(pc.yellow("!") + ` ${cursor.warning}`);
  } else if (cursor && cursor.refused === true) {
    printCursorNotInstalled(cursor.warning, "fix or remove ~/.cursor/hooks.json, then run agentreel init");
  } else if (cursor) {
    console.log(
      pc.green("✓") +
        ` Installed ${cursor.installedEvents.length} Cursor hooks → ~/.cursor/hooks.json` +
        pc.dim(" (commands, tool calls, MCP, edits, prompts)"),
    );
    if (cursor.backup) console.log(pc.dim(`  (backup: ${cursor.backup})`));
  }
  if (opts.cursor === false) {
    printCursorNotInstalled("skipped by --no-cursor", "agentreel init");
  } else if (cursorError) {
    printCursorNotInstalled(cursorError, "agentreel doctor, then agentreel init");
  }
  console.log();
  console.log(pc.dim("  Hook commands: ") + pc.dim(`${prefix} hook <Event>` + (cursorInstalled ? `, ${prefix} cursor-hook <event>` : "")));
  if (mode === "npx") {
    console.log(
      pc.dim("  ") +
        pc.yellow("•") +
        pc.dim(
          ` Hooks resolve via npx every time Claude Code fires an event.\n  ` +
            `  For faster cold starts, run: npm i -g ${PACKAGE_NAME}`,
        ),
    );
  }
  console.log();
  if (!cfg.apiKey) {
    console.log(pc.bold("Next steps:"));
    console.log(
      "  " + pc.dim("1.") + " " + pc.cyan("agentreel link <key>") +
        pc.dim("   (get a key from https://agentreel.dev/dashboard/settings)"),
    );
    console.log(
      "  " + pc.dim("2.") + " " + pc.cyan("agentreel daemon --detach") +
        pc.dim("  (start the background uploader; init starts it for you once linked)"),
    );
    console.log(
      "  " + pc.dim("3.") + " open Claude Code or Cursor and work as normal.",
    );
  } else if (opts.daemon === false) {
    console.log(pc.yellow("!") + " Uploader not started (--no-daemon). Nothing reaches your workspace until you run:");
    console.log("  " + pc.cyan("agentreel daemon --detach"));
  } else {
    const running = (deps.runningDaemonPid ?? runningDaemonPid)();
    if (running) {
      console.log(pc.green("●") + ` Uploader already running (pid ${running})`);
    } else {
      try {
        const r = (deps.startDaemon ?? (() => startDaemonDetached()))();
        if (r.started) {
          console.log(pc.green("●") + ` Started the background uploader (pid ${r.pid ?? "?"})` + pc.dim(`, log: ${daemonLogPath()}`));
          console.log(pc.dim("  stop it with ") + pc.cyan("agentreel stop"));
        } else {
          console.log(pc.green("●") + ` Uploader already running (pid ${r.pid})`);
        }
      } catch (err) {
        console.log(
          pc.yellow("!") +
            ` Could not start the uploader (${err instanceof Error ? err.message : String(err)}). Run: ` +
            pc.cyan("agentreel daemon --detach"),
        );
      }
    }
  }
  console.log(
    "\n" + pc.dim("Anything: ") + pc.cyan("agentreel status") + pc.dim(" shows queue, last sync, last error."),
  );
  console.log(
    pc.dim("Privacy: ") +
      pc.cyan("agentreel pause") +
      pc.dim(" to stop recording temporarily (org policy is still enforced), ") +
      pc.cyan("agentreel forget --all") +
      pc.dim(" to wipe local sessions."),
  );
  console.log(
    pc.dim("         Or set ") +
      pc.cyan("AGENTREEL_DISABLE=1") +
      pc.dim(" before launching Claude Code to skip recording a single session (org policy is still enforced).\n"),
  );
}
