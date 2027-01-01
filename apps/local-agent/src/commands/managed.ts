import { execFileSync } from "node:child_process";
import { existsSync, realpathSync, unlinkSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import pc from "picocolors";
import { pinNodePrefix } from "../hooks/install.js";
import { HookCommandOverrideError, normalizeHookCommandOverride } from "../hooks/normalize-hook-command.js";
import {
  applyManagedInstall,
  ManagedInstallError,
  planManagedInstall,
  resolveManagedPlatform,
  syncEnforcingMarkerCopy,
  underRoot,
} from "../managed/install.js";
import { enforcingOrgStatePathForHome } from "../paths.js";
import {
  readEnforcingOrgState,
  systemEnforcingOrgStatePath,
} from "../policy/enforcing-org-state.js";
import { verifyReleaseStatementFile } from "../policy/release-statement.js";
import { trustedPolicyKeys } from "../policy/pinned-keys.js";
import type { ManagedPlatform } from "../managed/pack.js";
import { agentSessionMarker, findAgentAncestor, readProcessAncestry, type AncestorProcess } from "../managed/agent-guard.js";
import {
  hookPathRefusalMessage,
  hookPathWarningMessage,
  inspectHookCommandPath,
  type RealpathFn,
  type StatPath,
} from "../managed/hook-path.js";

export interface ManagedInstallCliOptions {
  dryRun?: boolean;
  root?: string;
  hookCommand?: string;
  platform?: string;
  /** Home directory whose ~/.cursor/hooks.json loses AgentReel's entries. Used as given, not placed under --root. */
  userHome?: string;
  allowUserWritableHook?: boolean;
  /** Run without a terminal. Needed when stdin is not a TTY. Never overrides the agent checks. */
  yes?: boolean;
  /** commander maps --no-claude / --no-cursor to claude:false / cursor:false */
  claude?: boolean;
  cursor?: boolean;
  /**
   * Path to a server-recorded org release statement (#73). Verified before
   * any write: a valid statement removes the root-owned copy of the
   * enforcing marker and skips re-staging it this run; an invalid one
   * refuses the whole run.
   */
  releaseStatementPath?: string;
}

export interface ManagedInstallDeps {
  env?: NodeJS.ProcessEnv;
  uid?: number | null;
  log?: (line: string) => void;
  error?: (line: string) => void;
  now?: Date;
  /** Test seam: replaces the writer so a test can prove nothing is written. */
  apply?: typeof applyManagedInstall;
  /** Test seam: looks up a user's home directory (default: getent on Linux, dscl on macOS). */
  lookupHome?: (user: string, platform: ManagedPlatform) => string | null;
  /** Test seam: ownership checks must not touch the real filesystem. */
  stat?: StatPath;
  realpath?: RealpathFn;
  /** Test seam: the parent process chain, nearest parent first. May throw; that is treated as unknown. */
  ancestry?: () => AncestorProcess[];
  /** Test seam: whether stdin is a terminal (default: process.stdin.isTTY). */
  isTTY?: boolean;
}

const SAFE_USER = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;

function systemLookupHome(user: string, platform: ManagedPlatform): string | null {
  try {
    if (platform === "darwin") {
      const out = execFileSync("/usr/bin/dscl", [".", "-read", `/Users/${user}`, "NFSHomeDirectory"], {
        encoding: "utf8",
        timeout: 3000,
        stdio: ["ignore", "pipe", "ignore"],
      });
      return out.match(/NFSHomeDirectory:\s*(\S.*)$/m)?.[1]?.trim() ?? null;
    }
    const out = execFileSync("getent", ["passwd", user], {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return out.trim().split(":")[5] ?? null;
  } catch {
    return null;
  }
}

/**
 * The invoking user's home. Under sudo that is SUDO_USER's home from the
 * account database, never root's. With a staging root the home is placed under it.
 */
export function resolveInvokingUserHome(
  opts: { root: string; userHome?: string; platform: ManagedPlatform },
  env: NodeJS.ProcessEnv,
  uid: number | null,
  lookup: (user: string, platform: ManagedPlatform) => string | null,
): { home: string | null; warning?: string } {
  if (opts.userHome !== undefined) {
    if (!isAbsolute(opts.userHome)) throw new ManagedInstallError(`--user-home must be an absolute path, got ${opts.userHome}`);
    return { home: resolve(opts.userHome) };
  }
  let home: string | null;
  const sudoUser = env.SUDO_USER;
  if (uid === 0 && sudoUser && sudoUser !== "root") {
    if (!SAFE_USER.test(sudoUser)) {
      return { home: null, warning: "SUDO_USER is not a valid user name, so ~/.cursor/hooks.json was left alone. Use --user-home." };
    }
    home = lookup(sudoUser, opts.platform);
    if (!home || !isAbsolute(home) || resolve(home) === "/") {
      return { home: null, warning: `Could not find ${sudoUser}'s home directory, so ~/.cursor/hooks.json was left alone. Use --user-home.` };
    }
  } else {
    home = env.HOME || homedir();
  }
  home = resolve(home);
  return { home: opts.root === "/" ? home : underRoot(opts.root, home) };
}

export { agentSessionMarker };

export function defaultHookCommand(): string {
  const real = realpathSync(fileURLToPath(import.meta.url));
  if (real.includes(`${sep}_npx${sep}`) || real.includes("/_npx/")) {
    throw new ManagedInstallError(
      "agentreel is running from an npx cache, which the agent can overwrite. Install it as root (sudo npm i -g @agentreel/agent) or pass --hook-command <absolute path to a root-owned agentreel>.",
    );
  }
  return pinNodePrefix(real);
}

function parsePlatform(value: string | undefined): ManagedPlatform {
  if (value === undefined) return resolveManagedPlatform();
  if (value === "linux" || value === "darwin") return value;
  throw new ManagedInstallError(`--platform must be linux or darwin, got ${value}`);
}

/**
 * `agentreel managed install`: write the system-wide Claude Code managed
 * settings and Cursor enterprise hooks. Returns the process exit code.
 */
export function managedInstallCommand(opts: ManagedInstallCliOptions, deps: ManagedInstallDeps = {}): number {
  const env = deps.env ?? process.env;
  const uid = deps.uid !== undefined ? deps.uid : typeof process.getuid === "function" ? process.getuid() : null;
  const log = deps.log ?? ((l: string) => console.log(l));
  const error = deps.error ?? ((l: string) => console.error(l));
  const root = opts.root ?? "/";
  const dryRun = opts.dryRun === true;

  try {
    if (!dryRun) {
      const marker = agentSessionMarker(env);
      if (marker) {
        throw new ManagedInstallError(
          `Refusing to write managed policy from inside an agent session (${marker} is set). Run this from a normal terminal. --dry-run is allowed.`,
        );
      }
      // sudo clears the variables above, so also look at who started this process.
      // If the ancestry cannot be read this check passes and the TTY check below decides.
      let ancestors: AncestorProcess[] = [];
      try {
        ancestors = (deps.ancestry ?? (() => readProcessAncestry()))();
      } catch {
        error(pc.yellow("agentreel managed install: could not read the parent process chain, relying on the terminal check."));
      }
      const agentAncestor = findAgentAncestor(ancestors);
      if (agentAncestor) {
        throw new ManagedInstallError(
          `Refusing to write managed policy: an agent is an ancestor of this command (${agentAncestor}). Run this from a normal terminal, not from inside a Claude Code or Cursor session. --dry-run is allowed.`,
        );
      }
      const isTTY = deps.isTTY !== undefined ? deps.isTTY : process.stdin.isTTY === true;
      if (!isTTY && opts.yes !== true) {
        throw new ManagedInstallError(
          "Refusing to write managed policy: stdin is not a terminal. Run this from an interactive terminal, or pass --yes if a person is running it from a script. --dry-run is allowed.",
        );
      }
      if (root === "/" && uid !== 0) {
        throw new ManagedInstallError(
          "Writing system policy files needs root. Re-run with sudo: sudo agentreel managed install. Use --dry-run to preview, or --root <dir> to stage the files into a directory.",
        );
      }
    }

    const platform = parsePlatform(opts.platform);
    const hookCommandExplicit = opts.hookCommand !== undefined;
    let hookCommand: string;
    try {
      hookCommand = hookCommandExplicit
        ? normalizeHookCommandOverride(opts.hookCommand!, "--hook-command")
        : defaultHookCommand();
    } catch (err) {
      if (err instanceof HookCommandOverrideError) {
        throw new ManagedInstallError(err.message);
      }
      throw err;
    }
    const warnings: string[] = [];
    const inspection = inspectHookCommandPath(hookCommand, {
      platform,
      root,
      stat: deps.stat,
      realpath: deps.realpath,
    });
    if (inspection.missing && inspection.issues.length === 0) {
      warnings.push(
        `${inspection.checkedPath ?? hookCommand} was not found. Hooks that block on failure will block every tool call until it exists.`,
      );
    }
    if (inspection.issues.length > 0) {
      const allowed = hookCommandExplicit || opts.allowUserWritableHook === true || dryRun;
      if (!allowed) {
        throw new ManagedInstallError(hookPathRefusalMessage(inspection.issues));
      }
      const detail = hookPathWarningMessage(inspection.issues);
      warnings.push(
        opts.allowUserWritableHook
          ? `WARNING: installing a hook binary a non-root user can replace (--allow-user-writable-hook).
${detail}`
          : hookCommandExplicit
            ? `${detail}
The path was set with --hook-command, so install continues. Point it at a root-owned binary to silence this.`
            : `${detail}
This is a dry run, so install was not refused. A real run needs --hook-command <root-owned path>, or --allow-user-writable-hook to accept the risk.`,
      );
    }
    // The invoking user's home serves two things: removing AgentReel's
    // entries from ~/.cursor/hooks.json, and the root-owned copy of the
    // sticky enforcing-org state staged from it (#72).
    const user = resolveInvokingUserHome(
      { root, userHome: opts.userHome, platform },
      env,
      uid,
      deps.lookupHome ?? systemLookupHome,
    );
    if (user.warning) warnings.push(user.warning);
    let cursorUserHooksPath: string | undefined;
    if (opts.cursor !== false && user.home) cursorUserHooksPath = join(user.home, ".cursor", "hooks.json");

    // --release-statement (#73): a verified server-recorded release removes
    // the root-owned copy of the enforcing marker. Verification is read-only
    // and runs before anything is written: an invalid statement refuses the
    // whole run. A verified release also skips re-staging the marker from
    // the user's state this run, so the release is not undone immediately.
    let releaseNote: string | null = null;
    let releaseApplied = false;
    if (opts.releaseStatementPath !== undefined) {
      const target = systemEnforcingOrgStatePath(root, platform);
      if (target === null) {
        releaseNote = "release statement given, but this platform has no root-owned marker path; nothing to clear";
      } else if (!existsSync(target)) {
        releaseNote = `release statement given, but no root-owned marker at ${pc.dim(target)}; nothing to clear`;
      } else {
        const rootCopy = readEnforcingOrgState(target);
        if (rootCopy === null) {
          throw new ManagedInstallError(
            `--release-statement cannot be verified: the root-owned marker at ${target} exists but cannot be read as enforcing state. Nothing was changed.`,
          );
        }
        const outcome = verifyReleaseStatementFile(opts.releaseStatementPath, trustedPolicyKeys(), rootCopy);
        if (!outcome.ok) {
          throw new ManagedInstallError(
            `--release-statement was not accepted (${outcome.reason}); the root-owned enforcing marker at ${target} stays. Nothing was changed.`,
          );
        }
        releaseApplied = true;
        if (!dryRun) unlinkSync(target);
        releaseNote = `${dryRun ? "would remove" : "removed"} the root-owned enforcing marker at ${pc.dim(target)}`;
        if (user.home && readEnforcingOrgState(enforcingOrgStatePathForHome(user.home))) {
          releaseNote +=
            "\n  The user-writable copy still records enforcement: the user must run `agentreel logout --release-statement <file>` to clear it, or this machine stays locked down.";
        }
      }
    }

    const plans = planManagedInstall({
      root,
      platform,
      hookCommand,
      claude: opts.claude,
      cursor: opts.cursor,
      cursorUserHooksPath,
      onWarning: (w) => warnings.push(w),
    });

    log(pc.bold(dryRun ? "agentreel managed install (dry run, nothing is written)" : "agentreel managed install"));
    log(pc.dim(`  Hook command: ${hookCommand}`));
    if (root !== "/") log(pc.dim(`  Root: ${root}`));

    for (const w of warnings) log(pc.yellow(`  Warning: ${w}`));

    const results = dryRun ? plans.map((p) => ({ ...p, backup: null })) : (deps.apply ?? applyManagedInstall)(plans, deps.now);
    for (const r of results) {
      const verb =
        r.action === "unchanged"
          ? "unchanged"
          : dryRun
            ? r.action === "create"
              ? "would create"
              : "would update"
            : r.action === "create"
              ? "created"
              : "updated";
      log("");
      const label =
        r.target === "claude"
          ? "Claude Code"
          : r.target === "cursor"
            ? "Cursor"
            : "Cursor user hooks (removing AgentReel's entries; the managed file replaces them)";
      log(`${pc.bold(label)}: ${r.systemPath} ${pc.dim(`(${verb})`)}`);
      if (r.path !== r.systemPath) log(pc.dim(`  written at ${r.path}`));
      if (r.backup) log(pc.dim(`  backup: ${r.backup}`));
      if (r.diff) log(r.diff.trimEnd());
    }

    if (releaseNote !== null) {
      log("");
      log(releaseApplied ? `${pc.green("Enforcing marker:")} ${releaseNote}` : pc.dim(`Enforcing marker: ${releaseNote}`));
    }
    // Root-owned second copy of the sticky enforcing-org state (#72), staged
    // from the invoking user's state so deleting the user-writable copy does
    // not by itself reopen the #67 fail-open state. The user-writable copy
    // remains the runtime fallback; only an installer run can refresh or
    // clear the root-owned copy. A verified server-recorded release (#73)
    // removed the root copy this run and must not have it staged straight
    // back from the user's state.
    if (!releaseApplied) {
      try {
        const markerSync = syncEnforcingMarkerCopy({
          root,
          platform,
          sourcePath: user.home ? enforcingOrgStatePathForHome(user.home) : null,
          dryRun,
        });
        if (markerSync.action !== "skipped") {
          log("");
          log(
            markerSync.action === "staged"
              ? `${pc.green("Enforcing marker:")} staged root-owned copy at ${pc.dim(markerSync.targetPath)} (a normal user cannot remove it; the user-writable copy stays as fallback)`
              : `${pc.dim(`Enforcing marker: would stage a root-owned copy at ${markerSync.targetPath}`)}`,
          );
        } else if (markerSync.reason === "no-source-state") {
          log(pc.dim(`Enforcing marker: no sticky state at ${markerSync.sourcePath}; nothing staged`));
        } else if (markerSync.reason === "no-invoking-user-home") {
          log(pc.dim("Enforcing marker: invoking user's home unresolved; nothing staged"));
        }
      } catch (err) {
        // The managed files are already applied; a marker write failure is
        // reported, not fatal. It weakens the #72 hardening, nothing else.
        log(
          pc.yellow(
            `Warning: the root-owned enforcing marker copy was not staged: ${err instanceof Error ? err.message : String(err)}`,
          ),
        );
      }
    }

    if (!dryRun && results.some((r) => r.action !== "unchanged")) {
      log("");
      log(pc.dim("Next: open a new Claude Code session and run /status. Setting sources should list Enterprise managed settings (file)."));
    }
    return 0;
  } catch (err) {
    if (err instanceof ManagedInstallError) {
      error(pc.red(`agentreel managed install: ${err.message}`));
      return 1;
    }
    throw err;
  }
}
