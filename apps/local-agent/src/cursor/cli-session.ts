import { execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, join } from "node:path";
import { cursorCliSessionsDir } from "../paths.js";

/**
 * Session ids for the Cursor Agent CLI (`agent` / `cursor-agent`).
 *
 * The CLI fires a subset of the editor's hooks, and its payloads can carry an
 * empty `conversation_id` (reported on the Cursor forum, Jan 2026; not yet
 * re-checked against a live 2026.12.04 session). Every hook runs as its own
 * short-lived process, so the session has to be keyed on the CLI process
 * that spawned the hook: we walk up the parent chain to the nearest Cursor
 * CLI process and keep one small file per CLI process holding a random
 * UUID. `sessionStart` mints a new UUID; every other hook reuses it.
 *
 * There is deliberately no cwd or start-time fallback: two CLI sessions in
 * the same folder are two processes and get two ids.
 */

export interface CliProcess {
  pid: number;
  /** Process start time as the OS reports it, to tell a reused pid apart. Null when unreadable. */
  start: string | null;
}

/** Path segment the CLI installs under (~/.local/share/cursor-agent/versions/<v>/index.js). */
const CLI_PATH = /[\\/]cursor-agent[\\/]/i;
const CLI_NAMES = new Set(["cursor-agent", "agent"]);
const MAX_DEPTH = 8;

/** True when a process's argv looks like the Cursor Agent CLI. */
export function looksLikeCursorCli(argv: string[], comm = ""): boolean {
  if (basename(comm).toLowerCase() === "cursor-agent") return true;
  if (argv.some((a) => CLI_PATH.test(a))) return true;
  const argv0 = basename(argv[0] ?? "").toLowerCase();
  return CLI_NAMES.has(argv0) && argv.some((a) => /[\\/]index\.js$/.test(a));
}

export interface FindDeps {
  platform?: NodeJS.Platform;
  pid?: number;
  readFile?: (p: string) => string;
  ps?: (args: string[]) => string;
}

function procText(read: (p: string) => string, p: string): string | null {
  try {
    return read(p);
  } catch {
    return null;
  }
}

/** Fields after the `)` in /proc/<pid>/stat: [0]=state [1]=ppid ... [19]=starttime. */
function parseStat(stat: string): { ppid: number; start: string | null; comm: string } | null {
  const open = stat.indexOf("(");
  const close = stat.lastIndexOf(")");
  if (open < 0 || close < open) return null;
  const rest = stat.slice(close + 1).trim().split(/\s+/);
  const ppid = Number(rest[1]);
  if (!Number.isInteger(ppid) || ppid < 0) return null;
  return { ppid, start: rest[19] ?? null, comm: stat.slice(open + 1, close) };
}

/** The nearest ancestor that is a Cursor Agent CLI process, or null. Never throws. */
export function findCursorCliAncestor(deps: FindDeps = {}): CliProcess | null {
  const platform = deps.platform ?? process.platform;
  const self = deps.pid ?? process.pid;
  try {
    if (platform === "linux") {
      const read = deps.readFile ?? ((p: string) => readFileSync(p, "utf8"));
      let pid = parseStat(procText(read, `/proc/${self}/stat`) ?? "")?.ppid ?? 0;
      for (let depth = 0; pid > 1 && depth < MAX_DEPTH; depth++) {
        const st = parseStat(procText(read, `/proc/${pid}/stat`) ?? "");
        if (!st) return null;
        const argv = (procText(read, `/proc/${pid}/cmdline`) ?? "").split("\0").filter(Boolean);
        if (looksLikeCursorCli(argv, st.comm)) return { pid, start: st.start };
        pid = st.ppid;
      }
      return null;
    }
    if (platform === "darwin") {
      const ps =
        deps.ps ??
        ((args: string[]) =>
          execFileSync("/bin/ps", args, { encoding: "utf8", timeout: 1500, stdio: ["ignore", "pipe", "ignore"] }));
      // "  123 Tue Dec  8 23:57:01 2026 /path/node /path/index.js": lstart is 24 chars.
      const row = (pid: number): { ppid: number; start: string; command: string } | null => {
        const out = ps(["-o", "ppid=,lstart=,command=", "-p", String(pid)]).replace(/\n+$/, "");
        const m = /^\s*(\d+)\s+(.{24})\s+(.*)$/.exec(out);
        return m ? { ppid: Number(m[1]), start: m[2]!.trim(), command: m[3]! } : null;
      };
      let pid = row(self)?.ppid ?? 0;
      for (let depth = 0; pid > 1 && depth < MAX_DEPTH; depth++) {
        const r = row(pid);
        if (!r) return null;
        if (looksLikeCursorCli(r.command.split(/\s+/))) return { pid, start: r.start };
        pid = r.ppid;
      }
      return null;
    }
  } catch {
    return null;
  }
  return null;
}

export interface CliSessionDeps {
  find?: () => CliProcess | null;
  dir?: string;
  uuid?: () => string;
  now?: () => number;
}

/** Test seam: tests replace `find` so the real process tree never matters. */
export const _cursorCliForTests: { find: (() => CliProcess | null) | undefined } = { find: undefined };

const STALE_MS = 7 * 24 * 60 * 60 * 1000;

function keyFile(dir: string, p: CliProcess): string {
  const start = p.start ? createHash("sha256").update(p.start).digest("hex").slice(0, 12) : "nostart";
  return join(dir, `${p.pid}-${start}.json`);
}

function readId(file: string): string | null {
  try {
    const v = JSON.parse(readFileSync(file, "utf8")) as { id?: unknown };
    return typeof v.id === "string" && /^[0-9a-f-]{36}$/i.test(v.id) ? v.id : null;
  } catch {
    return null;
  }
}

function writeAtomic(file: string, id: string, now: number): void {
  const tmp = `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  writeFileSync(tmp, JSON.stringify({ id, createdAt: now }), { mode: 0o600 });
  renameSync(tmp, file);
}

function pruneStale(dir: string, now: number): void {
  try {
    for (const f of readdirSync(dir)) {
      const full = join(dir, f);
      try {
        if (now - statSync(full).mtimeMs > STALE_MS) unlinkSync(full);
      } catch {
        // Another hook may have removed it.
      }
    }
  } catch {
    // Best effort.
  }
}

export interface CliSession {
  /** `cursor-cli-<uuid>` */
  sessionId: string;
  surface: "cli";
}

/**
 * The Cursor CLI process behind this hook, or null when the hook was not
 * spawned by the CLI (the editor, or an ancestry we cannot read).
 */
export function detectCursorCli(deps: CliSessionDeps = {}): CliProcess | null {
  const find = deps.find ?? _cursorCliForTests.find ?? (() => findCursorCliAncestor());
  return find();
}

/**
 * Session id for a CLI hook with no conversation id. `sessionStart` mints a
 * new UUID for this CLI process; other hooks reuse it, creating one if the
 * session started before the hooks were installed. `sessionEnd` forgets it.
 * Returns null when the id file cannot be written; the caller then keeps
 * its old behaviour.
 */
export function cursorCliSessionId(hook: string | undefined, proc: CliProcess, deps: CliSessionDeps = {}): CliSession | null {
  const dir = deps.dir ?? cursorCliSessionsDir();
  const uuid = deps.uuid ?? randomUUID;
  const now = (deps.now ?? Date.now)();
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = keyFile(dir, proc);
    let id: string | null = null;
    if (hook === "sessionStart") {
      pruneStale(dir, now);
      id = uuid();
      writeAtomic(file, id, now);
    } else {
      id = readId(file);
      if (!id) {
        const fresh = uuid();
        try {
          // "wx": two hooks racing to create the file agree on one id.
          writeFileSync(file, JSON.stringify({ id: fresh, createdAt: now }), { flag: "wx", mode: 0o600 });
          id = fresh;
        } catch {
          id = readId(file);
        }
      }
      if (id && hook === "sessionEnd") {
        try {
          unlinkSync(file);
        } catch {
          // Already gone.
        }
      }
    }
    return id ? { sessionId: `cursor-cli-${id}`, surface: "cli" } : null;
  } catch {
    return null;
  }
}
