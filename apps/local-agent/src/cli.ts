import { Command, CommanderError } from "commander";
import { initCommand } from "./commands/init.js";
import { flushCliTelemetry, runCliTelemetry } from "./telemetry.js";

import { VERSION } from "./version.js";
import { statusCommand } from "./commands/status.js";
import { linkCommand, logoutCommand, uninstallCommand } from "./commands/auth.js";
import { watchCommand } from "./commands/watch.js";
import { pushCommand } from "./commands/push.js";
import { daemonCommand, stopCommand } from "./commands/daemon.js";
import {
  forgetCommand,
  pauseCommand,
  resumeCommand,
} from "./commands/privacy.js";
import { runHook } from "./hooks/handler.js";
import { runCursorHook } from "./cursor/hook-runner.js";
import { configCommand } from "./commands/config.js";
import { scanCommand } from "./commands/scan.js";
import { policyCommand } from "./commands/policy.js";
import { heartbeatCommand } from "./commands/heartbeat.js";
import { doctorCommand } from "./commands/doctor.js";
import { managedInstallCommand } from "./commands/managed.js";

const program = new Command();

program
  .name("agentreel")
  .description("AgentReel: capture Claude Code and Cursor sessions locally")
  .version(VERSION);

program
  .command("init")
  .description("install Claude Code and Cursor hooks and create the local SQLite buffer")
  .option("--no-claude", "skip the Claude Code hooks")
  .option("--no-cursor", "skip the Cursor hooks (~/.cursor/hooks.json)")
  .option("--no-daemon", "do not start the background uploader, even when linked")
  .action(async (opts: { claude?: boolean; cursor?: boolean; daemon?: boolean }) => {
    await initCommand(opts);
  });

program
  .command("status")
  .description("show local capture status, recent sessions, queue depth")
  .action(async () => {
    await statusCommand();
  });

program
  .command("watch")
  .description("watch Cursor's local history and capture edits as events")
  .action(async () => {
    await watchCommand();
  });

program
  .command("link [api-key]")
  .alias("auth")
  .description("authenticate the local agent with agentreel.dev")
  .option("--api <url>", "override the API base URL (default https://api.agentreel.dev)")
  .action(async (apiKey: string | undefined, opts: { api?: string }) => {
    await linkCommand(apiKey, opts);
  });

program
  .command("push")
  .description("upload pending events to agentreel.dev")
  .option("--retry-held", "retry sessions and events held earlier (e.g. after upgrading or fixing a payload)")
  .action(async (opts: { retryHeld?: boolean }) => {
    await pushCommand(opts);
  });

program
  .command("daemon")
  .description("run the background uploader (30s ticks, 1MB early-flush, exponential backoff)")
  .option("--detach", "fork into the background and return immediately; logs to ~/.agentreel/daemon.log")
  .action(async (opts: { detach?: boolean }) => {
    await daemonCommand({ detach: opts.detach });
  });

program
  .command("stop")
  .description("stop the running background uploader")
  .action(() => {
    stopCommand();
  });

program
  .command("pause")
  .description("pause local capture (stops recording until `resume`; org policy is still enforced)")
  .action(() => {
    pauseCommand();
  });

program
  .command("resume")
  .description("resume local capture after `pause`")
  .action(() => {
    resumeCommand();
  });

program
  .command("forget [session-ids...]")
  .description("delete captured sessions from the local SQLite buffer")
  .option("--all", "wipe every session (asks for confirmation)")
  .option("--force", "skip the confirmation prompt (use with care)")
  .action(async (ids: string[], opts: { all?: boolean; force?: boolean }) => {
    await forgetCommand(ids ?? [], opts);
  });

program
  .command("logout")
  .description("clear local credentials")
  .option(
    "--release-statement <path>",
    "server-recorded org release statement (#73): a signed file that clears the enforcing marker; an unverified one refuses the logout",
  )
  .action(async (opts: { releaseStatement?: string }) => {
    await logoutCommand(
      opts.releaseStatement !== undefined ? { releaseStatementPath: opts.releaseStatement } : {},
    );
  });

program
  .command("uninstall")
  .description("remove AgentReel hooks from ~/.claude/settings.json and ~/.cursor/hooks.json")
  .action(async () => {
    await uninstallCommand();
  });

program
  .command("hook <event>")
  .description("internal: hook handler invoked by Claude Code (reads JSON from stdin)")
  .action(async (event: string) => {
    // Measure hook deadline from Node process start (earliest available timestamp).
    await runHook(event, { hookStartMs: Math.floor(performance.timeOrigin) });
  });

program
  .command("cursor-hook <event>")
  .description("internal: hook handler invoked by Cursor (reads JSON from stdin)")
  .action(async (event: string) => {
    // Measure hook deadline from Node process start (earliest available timestamp).
    await runCursorHook(event, { hookStartMs: Math.floor(performance.timeOrigin) });
  });

program
  .command("config [key] [value]")
  .description("show or change settings: hostname <plain|hash|omit>, attribution <on|off>, cursor-transcript <on|off>")
  .action((key?: string, value?: string) => {
    configCommand(key, value);
  });

program
  .command("scan [session-id]")
  .description("scan a session for risky agent behavior patterns (local, no network calls)")
  .action(async (sessionId?: string) => {
    await scanCommand(sessionId ? [sessionId] : []);
  });

program
  .command("policy")
  .description("show cached policy source, etag, age, mode, offline setting, and rule counts")
  .action(() => {
    policyCommand();
  });

program
  .command("heartbeat [action]")
  .description("daemon heartbeat: on | off | status (default on for org-linked devices, opt-in otherwise; AGENTREEL_HEARTBEAT=0 always disables)")
  .action((action?: string) => {
    heartbeatCommand(action);
  });

program
  .command("doctor")
  .description("check policy enforcement state, etag age, and pre-exec hook timeouts")
  .action(() => {
    doctorCommand();
  });

const managed = program
  .command("managed")
  .description("enterprise managed policy: system-wide Claude Code managed settings and Cursor hooks");

managed
  .command("install")
  .description("write /etc/claude-code/managed-settings.json and /etc/cursor/hooks.json (needs sudo; no network calls)")
  .option("--dry-run", "print the diff and write nothing")
  .option("--root <dir>", "write under this directory instead of / (staging, images, tests)")
  .option("--hook-command <path>", "absolute path to a root-owned agentreel binary (default: this binary)")
  .option("--platform <name>", "linux or darwin (default: this machine)")
  .option("--user-home <dir>", "home whose ~/.cursor/hooks.json loses AgentReel's entries (default: the sudo user's home)")
  .option("--no-claude", "skip the Claude Code managed settings file")
  .option("--no-cursor", "skip the Cursor enterprise hooks file")
  .option("--yes", "allow a real run when stdin is not a terminal (never overrides the agent-session checks)")
  .option("--allow-user-writable-hook", "install even if the hook binary or a parent directory is writable by a non-root user (prints a warning)")
  .option(
    "--release-statement <path>",
    "server-recorded org release statement (#73): a signed file that removes the root-owned enforcing marker; an unverified one refuses the run",
  )
  .action((opts: { dryRun?: boolean; root?: string; hookCommand?: string; platform?: string; userHome?: string; allowUserWritableHook?: boolean; yes?: boolean; claude?: boolean; cursor?: boolean; releaseStatement?: string }) => {
    const code = managedInstallCommand(
      opts.releaseStatement !== undefined ? { ...opts, releaseStatementPath: opts.releaseStatement } : opts,
    );
    if (code !== 0) process.exitCode = code;
  });

program.exitOverride();

async function main(): Promise<void> {
  void runCliTelemetry(VERSION);
  let exitCode = 0;
  try {
    await program.parseAsync(process.argv);
  } catch (err) {
    if (err instanceof CommanderError) {
      exitCode = err.exitCode;
    } else {
      const cmd = process.argv[2];
      if (cmd === "hook" || cmd === "cursor-hook") {
        exitCode = 0;
      } else {
        console.error(err);
        exitCode = 1;
      }
    }
  } finally {
    await flushCliTelemetry();
  }
  if (exitCode !== 0) {
    process.exit(exitCode);
  }
}

void main();
