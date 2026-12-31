import { isBareSecretName, isSecretFileResolved } from "../guard/secret-paths.js";
import { isSecretPath as isSecretShellWord } from "../guard/shell-normalize.js";

/**
 * Capture-side skip for credential files, shared by the Claude Code and
 * Cursor hooks (the Cursor watcher skips before reading, in watcher.ts).
 * Guard uses the same list (guard/secret-paths.ts) for policy; this only
 * changes what is recorded.
 *
 * The event is kept as a content-free stub so the Govern timeline still
 * shows that the agent touched the path. Every field that can carry file
 * contents or command output is replaced with a mark.
 */

export const SECRET_FILE_SKIP_MARK = "[SKIPPED:secret-file]";

/** Fields that can carry file contents or tool output. */
const CONTENT_KEYS = [
  "content",
  "contents",
  "old_string",
  "new_string",
  "new_source",
  "edits",
  "output",
  "stdout",
  "stderr",
  "tool_output",
  "tool_response",
  "result_json",
] as const;

/** Path keys Claude Code and Cursor tools use. */
const PATH_KEYS = ["file_path", "notebook_path", "path", "target_file", "filePath", "file"] as const;

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

function collectPaths(obj: Obj | undefined): string[] {
  if (!obj) return [];
  const out: string[] = [];
  for (const k of PATH_KEYS) {
    const v = obj[k];
    if (typeof v === "string" && v.length > 0) out.push(v);
  }
  for (const listKey of ["edits", "modified_files"] as const) {
    const list = obj[listKey];
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (typeof item === "string" && item.length > 0) out.push(item);
      else if (isObj(item) && typeof item.file_path === "string") out.push(item.file_path);
    }
  }
  return out;
}

/** True when a shell command names a credential file (`cat .env`, `curl -d @.env`). */
export function commandTouchesSecretFile(command: string, cwd?: string): boolean {
  for (const word of command.split(/[\s;'"`|&<>()]+/)) {
    if (!word) continue;
    if (word.indexOf(".") >= 0) {
      if (isSecretShellWord(word)) return true;
      const bare = word.replace(/^@/, "").replace(/^-[^=]*=/, "");
      if (bare && isSecretFileResolved(bare, { cwd })) return true;
      continue;
    }
    // Bare credential names (issue #53): `cat id_rsa` with cwd ~/.ssh names
    // ~/.ssh/id_rsa. Shape-gate first, then resolve against cwd with the
    // same realpath check as the dotted branch, so a symlink counts too.
    if (cwd !== undefined && isBareSecretName(word) && isSecretFileResolved(word, { cwd })) {
      return true;
    }
  }
  return false;
}

/**
 * A command that touches a secret file keeps its shape (Guard still scans it
 * at upload for exfiltration), but values it could be writing are blanked:
 * NAME=value assignments and heredoc bodies.
 */
export function blankCommandValues(command: string): string {
  const heredoc = command.indexOf("<<");
  const head = heredoc >= 0 ? command.slice(0, heredoc + 2) + " " + SECRET_FILE_SKIP_MARK : command;
  return head.replace(/\b([A-Za-z_][A-Za-z0-9_]*=)("[^"]*"|'[^']*'|[^\s;|&]+)/g, `$1${SECRET_FILE_SKIP_MARK}`);
}

function blank(obj: Obj): Obj {
  const out: Obj = { ...obj };
  for (const k of CONTENT_KEYS) if (k in out) out[k] = SECRET_FILE_SKIP_MARK;
  if (typeof out.command === "string") out.command = blankCommandValues(out.command);
  return out;
}

/**
 * If the event targets a secret path, or its shell command references one,
 * return a copy with every content field blanked and `secret_file_skipped:
 * true`. Otherwise return the input unchanged. Path fields stay.
 */
export function applySecretFileSkip<T>(input: T): T {
  if (!isObj(input)) return input;
  const cwd = typeof input.cwd === "string" ? input.cwd : undefined;
  const ti = isObj(input.tool_input) ? input.tool_input : undefined;

  let secret = [...collectPaths(ti), ...collectPaths(input)].some((p) => isSecretFileResolved(p, { cwd }));
  if (!secret) {
    const command = typeof input.command === "string" ? input.command : typeof ti?.command === "string" ? ti.command : undefined;
    if (command) secret = commandTouchesSecretFile(command, cwd);
  }
  if (!secret) return input;

  const out = blank(input);
  out.secret_file_skipped = true;
  if (ti) out.tool_input = { ...blank(ti), secret_file_skipped: true };
  return out as T;
}
