/**
 * Builds the command string (and, for Claude Code, the `shell` field)
 * installed into Claude Code and Cursor hook files, including the managed
 * pack (src/managed/pack.ts).
 *
 * Every installed hook command starts by removing NODE_OPTIONS,
 * npm_config_node_options, LD_PRELOAD, DYLD_INSERT_LIBRARIES and BASH_ENV
 * from the environment of the process that runs AgentReel, in a program
 * that is not Node:
 *
 *   POSIX / Claude on Windows (shell: "bash"):
 *     env -u NODE_OPTIONS -u npm_config_node_options -u NPM_CONFIG_NODE_OPTIONS
 *       -u LD_PRELOAD -u DYLD_INSERT_LIBRARIES -u BASH_ENV <prefix> <sub> <event>
 *     When <prefix> starts with npx, bunx, npm exec or pnpm dlx, also pass
 *     --node-options= so npm/pnpm/bun cannot inject NODE_OPTIONS from
 *     ~/.npmrc or npm_config_node_options after the env -u. yarn dlx is
 *     deliberately not scrubbed: yarn berry rejects --node-options (exit 1,
 *     clipanion "Invalid option name") and never reads a node-options config
 *     from .npmrc, so there is nothing to neutralize and the flag would only
 *     break the command. See docs/threat-model.md.
 *
 *   Cursor on Windows (Cursor runs hook commands through PowerShell; it
 *   has no shell field):
 *     Remove-Item Env:NODE_OPTIONS / Env:npm_config_node_options /
 *     Env:NPM_CONFIG_NODE_OPTIONS / Env:LD_PRELOAD / Env:DYLD_INSERT_LIBRARIES
 *     / Env:BASH_ENV, then the prefix and subcommand.
 *
 * The LD_PRELOAD, DYLD_INSERT_LIBRARIES and BASH_ENV unsets (issue #57)
 * stop those variables reaching the hook process and anything it starts.
 * They cannot undo an injection that already happened before the wrapper
 * runs: LD_PRELOAD and DYLD_INSERT_LIBRARIES load into `env` itself (and
 * into the host shell that started it), and a hostile BASH_ENV is sourced
 * by the host shell before it runs the hook command line at all. Those
 * earlier stages stay out of scope, as documented in docs/threat-model.md.
 *
 * This is the only place the preload bypass can be closed. Node applies
 * NODE_OPTIONS (--require, -r, --import, --loader) before any application
 * code runs, so nothing inside the AgentReel process can stop a preload,
 * and a preload can `delete process.env.NODE_OPTIONS` to blind the
 * in-process check (see policy/node-options-runtime.ts, which is detection
 * only).
 *
 * Claude Code on Windows defaults to Git Bash for shell-form hooks. A
 * cmd.exe form is mis-tokenized there, so Claude entries set
 * `"shell": "bash"` and use the POSIX env -u form. Cursor's desktop app
 * on Windows runs hooks through PowerShell, so Cursor entries use the
 * PowerShell form.
 *
 * Failure is closed: if `env` (or PowerShell) cannot be started, the hook
 * command fails. Claude PreToolUse entries carry `onFailure: "block"` and
 * Cursor pre-exec entries carry `failClosed: true`, so the tool call is
 * denied.
 */

export const SCRUBBED_ENV_VAR = "NODE_OPTIONS";
export const SCRUBBED_NPM_CONFIG_VAR = "npm_config_node_options";

/**
 * The wrapper before the LD_PRELOAD / DYLD_INSERT_LIBRARIES / BASH_ENV
 * unsets (issue #57). Installed commands that use it are missing those
 * unsets: doctor flags them and users must re-run `agentreel init`.
 */
const POSIX_WRAPPER_NODE_OPTIONS = `env -u ${SCRUBBED_ENV_VAR} -u ${SCRUBBED_NPM_CONFIG_VAR} -u NPM_CONFIG_NODE_OPTIONS `;
const POSIX_WRAPPER = `${POSIX_WRAPPER_NODE_OPTIONS}-u LD_PRELOAD -u DYLD_INSERT_LIBRARIES -u BASH_ENV `;
const POSIX_WRAPPER_LEGACY = `env -u ${SCRUBBED_ENV_VAR} `;
const WINDOWS_CMD_WRAPPER_HEAD = `cmd /d /s /c "set ${SCRUBBED_ENV_VAR}=&& `;
/** UTF-8 with no BOM, so non-ASCII hook JSON is not decoded as the system ANSI code page. */
const PS_ENCODING =
  "$OutputEncoding = [Console]::InputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; ";
const PS_UNSET_NODE_OPTIONS =
  "Remove-Item Env:NODE_OPTIONS -ErrorAction SilentlyContinue; Remove-Item Env:npm_config_node_options -ErrorAction SilentlyContinue; Remove-Item Env:NPM_CONFIG_NODE_OPTIONS -ErrorAction SilentlyContinue; ";
const PS_UNSET =
  `${PS_UNSET_NODE_OPTIONS}Remove-Item Env:LD_PRELOAD -ErrorAction SilentlyContinue; Remove-Item Env:DYLD_INSERT_LIBRARIES -ErrorAction SilentlyContinue; Remove-Item Env:BASH_ENV -ErrorAction SilentlyContinue; `;
const PS_UNSET_LEGACY =
  "Remove-Item Env:NODE_OPTIONS -ErrorAction SilentlyContinue; Remove-Item Env:npm_config_node_options -ErrorAction SilentlyContinue; ";
const PS_WRAPPER = `${PS_ENCODING}${PS_UNSET}`;

export type HookPlatform = NodeJS.Platform;
export type HookHost = "claude" | "cursor";
export type ClaudeHookShell = "bash" | "powershell";

export interface HookInvocation {
  command: string;
  /** Claude Code only. Set on Windows so Git Bash (the default) runs the POSIX form. */
  shell?: ClaudeHookShell;
}

export function hookHostForSubcommand(subcommand: string): HookHost {
  return subcommand === "cursor-hook" ? "cursor" : "claude";
}

/** End index of the first token in the original string, including quotes. */
export function firstTokenEnd(input: string): number {
  return tokenEnd(input, 0);
}

/** End index of the token at or after `from` in the original string. */
function tokenEnd(input: string, from: number): number {
  let i = from;
  while (i < input.length && /\s/.test(input[i]!)) i++;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (; i < input.length; i++) {
    const ch = input[i]!;
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inDouble && /\s/.test(ch)) break;
  }
  return i;
}

/** End index of the second token in the original string, including quotes. */
function secondTokenEnd(input: string): number {
  return tokenEnd(input, firstTokenEnd(input));
}

/**
 * How many leading tokens form the launcher prefix of a package that takes
 * `--node-options=`: 1 for `npx` / `bunx`, 2 for `npm exec` / `pnpm dlx`,
 * 0 for anything else. `yarn dlx` is deliberately absent: yarn berry
 * rejects --node-options (clipanion "Invalid option name", exit 1) and does
 * not read a node-options config from .npmrc at all, so the flag would
 * break the command without neutralizing anything.
 */
function launcherPrefixTokens(tokens: string[]): number {
  if (tokens.length === 0) return 0;
  const base = basename(tokens[0]!);
  if (/^(npx|bunx)(\.cmd|\.exe)?$/i.test(base)) return 1;
  if (tokens.length >= 2) {
    const sub = tokens[1]!.toLowerCase();
    if (/^npm(\.cmd|\.exe)?$/i.test(base) && sub === "exec") return 2;
    if (/^pnpm(\.cmd|\.exe)?$/i.test(base) && sub === "dlx") return 2;
  }
  return 0;
}

/** Insert `--node-options=` after the launcher prefix, keeping its quoting. */
export function applyNpxNodeOptionsFlag(prefix: string): string {
  const tokens = tokenize(prefix);
  if (tokens.length === 0) return prefix;
  if (tokens.some((t) => t === "--node-options=" || t.startsWith("--node-options="))) return prefix;
  const n = launcherPrefixTokens(tokens);
  if (n === 0) return prefix;
  const end = n === 1 ? firstTokenEnd(prefix) : secondTokenEnd(prefix);
  return `${prefix.slice(0, end)} --node-options=${prefix.slice(end)}`;
}

function basename(p: string): string {
  const cleaned = p.replace(/\\/g, "/");
  const i = cleaned.lastIndexOf("/");
  return i >= 0 ? cleaned.slice(i + 1) : cleaned;
}

export type TokenizeSingleQuotes = "posix" | "powershell";

/** True when a command uses PowerShell '' doubling inside a single-quoted
 * token, not POSIX '\'' concatenation. Existing Cursor-on-Windows installs
 * use the PowerShell form; new quotePath output uses the POSIX form. */
export function usesPowerShellSingleQuotes(input: string): boolean {
  const t = input.trimStart();
  if (t.includes("'\\''")) return false;
  return t.startsWith("'") && t.includes("''");
}

/** Split a hook prefix on whitespace, respecting quotes and escapes.
 * POSIX single quotes (including '\''), legacy double quotes with
 * backslash escapes, and optional PowerShell '' doubling are all
 * understood so doctor, path inspection and wrappers still recognize
 * existing and new installs. */
export function tokenize(input: string, opts?: { singleQuotes?: TokenizeSingleQuotes }): string[] {
  const powershell = opts?.singleQuotes === "powershell";
  const out: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (inSingle) {
      if (ch === "'") {
        if (powershell && input[i + 1] === "'") {
          cur += "'";
          i++;
        } else {
          inSingle = false;
        }
      } else {
        cur += ch;
      }
      continue;
    }
    if (escaped) {
      // Keep a backslash that is not escaping a quoting character so
      // Windows paths like "C:\Program Files\..." stay intact. Legacy
      // quotePath wrote \\ for a real backslash, which still collapses
      // to \. \' is used in POSIX '\'' concatenation.
      if (ch !== "\\" && ch !== '"' && ch !== "$" && ch !== "`" && ch !== "'") cur += "\\";
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inDouble && /\s/.test(ch)) {
      if (cur) out.push(cur);
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (escaped) cur += "\\";
  if (cur) out.push(cur);
  return out;
}

/** PowerShell single-quote a string. ASCII and typographic single quotes
 * (U+2018, U+2019, U+201A, U+201B) are doubled because PowerShell treats
 * them all as string delimiters. */
export function psSingleQuote(s: string): string {
  return `'${s.replace(/['\u2018\u2019\u201A\u201B]/g, (ch) => ch + ch)}'`;
}

function toPowerShellCommand(prefix: string, subcommand: string, event: string): string {
  const launched = applyNpxNodeOptionsFlag(prefix);
  const tokens = tokenize(launched);
  if (tokens.length === 0) return `${PS_WRAPPER}$input | ${subcommand} ${event}`;
  const base = basename(tokens[0]!);
  const isLauncher = /^(npx|bunx)(\.cmd|\.exe)?$/i.test(base);
  // Launchers stay a command line; everything else is invoked with & and
  // single-quoted so spaces and PowerShell metacharacters are literal.
  // `& node` does not inherit PowerShell's stdin, so pipe `$input` into
  // the process. Run this string with pwsh 7 -File (or a runspace) and
  // a real stdin (the windows-latest job opens the hook JSON as a file
  // descriptor). Windows PowerShell 5.1 hangs when stdin is redirected
  // until the hook timeout (130s for pre-exec), then fails closed.
  // `powershell -Command` and Node `spawnSync` `input` hang too.
  // Always single-quote every token. Leaving "safe" characters unquoted
  // is the same class of bug as quotePath's old conditional quoting:
  // ; & * | and other PowerShell metacharacters can still split or expand.
  const head = isLauncher
    ? tokens.map((t) => psSingleQuote(t)).join(" ")
    : tokens.map((t, i) => (i === 0 ? `& ${psSingleQuote(t)}` : psSingleQuote(t))).join(" ");
  return `${PS_WRAPPER}$input | ${head} ${subcommand} ${event}`;
}

function toPosixCommand(prefix: string, subcommand: string, event: string): string {
  const inner = `${applyNpxNodeOptionsFlag(prefix)} ${subcommand} ${event}`;
  if (isScrubbedHookCommand(inner)) return inner;
  return `${POSIX_WRAPPER}${inner}`;
}

/**
 * The command (and optional Claude `shell` field) installed for one hook
 * event. `host` defaults from the subcommand (`cursor-hook` -> cursor).
 */
export function buildHookInvocation(
  prefix: string,
  subcommand: string,
  event: string,
  platform: HookPlatform = process.platform,
  host: HookHost = hookHostForSubcommand(subcommand),
): HookInvocation {
  if (platform === "win32" && host === "cursor") {
    return { command: toPowerShellCommand(prefix, subcommand, event) };
  }
  // Claude on Windows uses Git Bash by default; set shell: "bash" so a
  // machine without Git Bash does not silently fall back to PowerShell and
  // misread the POSIX form. PreToolUse carries onFailure: "block", so a
  // missing bash fails closed.
  const command = toPosixCommand(prefix, subcommand, event);
  if (platform === "win32" && host === "claude") {
    return { command, shell: "bash" };
  }
  return { command };
}

/** `<prefix> <subcommand> <event>` wrapped so NODE_OPTIONS is dropped first. */
export function buildHookCommand(
  prefix: string,
  subcommand: string,
  event: string,
  platform: HookPlatform = process.platform,
  host: HookHost = hookHostForSubcommand(subcommand),
): string {
  return buildHookInvocation(prefix, subcommand, event, platform, host).command;
}

function isPowerShellScrub(command: string): boolean {
  const c = command.replace(/^\s+/, "");
  return (
    c.startsWith(PS_ENCODING) &&
    c.includes("UTF8Encoding") &&
    c.includes("Remove-Item Env:NODE_OPTIONS") &&
    c.includes("Remove-Item Env:npm_config_node_options") &&
    c.includes("Remove-Item Env:NPM_CONFIG_NODE_OPTIONS") &&
    c.includes("Remove-Item Env:LD_PRELOAD") &&
    c.includes("Remove-Item Env:DYLD_INSERT_LIBRARIES") &&
    c.includes("Remove-Item Env:BASH_ENV")
  );
}

function isPosixScrub(command: string): boolean {
  const c = command.trimStart();
  // Must drop NODE_OPTIONS, npm_config_node_options, the uppercase
  // NPM_CONFIG_NODE_OPTIONS form, and the LD_PRELOAD / DYLD_INSERT_LIBRARIES
  // / BASH_ENV unsets (issue #57). Legacy wrappers without the uppercase
  // unset are not enough on case-sensitive hosts; wrappers without the
  // preload-variable unsets are flagged for migration.
  return c.startsWith(POSIX_WRAPPER);
}

function commandTokens(command: string): string[] {
  const inner = stripHookScrubWrapper(command);
  const style = usesPowerShellSingleQuotes(inner) ? "powershell" : "posix";
  return tokenize(inner, { singleQuotes: style });
}

function isNpxPrefixCommand(command: string): boolean {
  // A command whose prefix is a launcher that takes --node-options= must
  // carry the flag to count as scrubbed (see launcherPrefixTokens). yarn
  // dlx is not a launcher here: the flag is rejected by yarn berry and
  // yarn does not read node-options from .npmrc, so a yarn dlx hook
  // command with the env wrapper is already as scrubbed as it can be.
  return launcherPrefixTokens(commandTokens(command)) > 0;
}

function hasNodeOptionsFlag(command: string): boolean {
  return commandTokens(command).some(
    (t) => t === "--node-options=" || t.startsWith("--node-options="),
  );
}

/** True when the command drops NODE_OPTIONS and npm_config_node_options first. */
export function isScrubbedHookCommand(command: string): boolean {
  if (!isPosixScrub(command) && !isPowerShellScrub(command)) return false;
  if (isNpxPrefixCommand(command) && !hasNodeOptionsFlag(command)) return false;
  return true;
}

/**
 * The command without the scrub wrapper, so callers that look for the hook
 * binary (self-protect, managed path checks) see the program path first.
 * Commands that are not wrapped are returned unchanged. Wrapper generations
 * are checked longest first: every older wrapper is a prefix of the current
 * one, so an older installed command still strips down to its program (the
 * binary is still protected until the user re-runs `agentreel init`).
 */
export function stripHookScrubWrapper(command: string): string {
  const raw = command.trimStart();
  const posixHeads = [
    POSIX_WRAPPER,
    POSIX_WRAPPER_NODE_OPTIONS,
    `env -u ${SCRUBBED_ENV_VAR} -u ${SCRUBBED_NPM_CONFIG_VAR} `,
    `env -u ${SCRUBBED_NPM_CONFIG_VAR} -u ${SCRUBBED_ENV_VAR} `,
    POSIX_WRAPPER_LEGACY,
  ];
  for (const head of posixHeads) {
    if (raw.startsWith(head)) return raw.slice(head.length);
  }
  if (raw.startsWith(WINDOWS_CMD_WRAPPER_HEAD)) {
    const rest = raw.slice(WINDOWS_CMD_WRAPPER_HEAD.length);
    return rest.endsWith('"') ? rest.slice(0, -1) : rest;
  }
  let rest = raw;
  if (rest.startsWith(PS_ENCODING)) rest = rest.slice(PS_ENCODING.length);
  for (const head of [PS_UNSET, PS_UNSET_NODE_OPTIONS, PS_UNSET_LEGACY]) {
    if (rest.startsWith(head)) {
      return rest
        .slice(head.length)
        .replace(/^\$input\s*\|\s*/, "")
        .replace(/^&\s+/, "");
    }
  }
  return command;
}
