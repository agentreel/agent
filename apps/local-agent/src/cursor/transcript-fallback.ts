import { createHash } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { nanoid } from "nanoid";
import type { AgentEvent } from "@agentreel/shared-types";
import type { AgentConfig } from "../config.js";
import { getDb, getMeta, insertEvent, setMeta } from "../db.js";
import { isSecretFileResolved } from "../guard/secret-paths.js";
import { cursorDir } from "../paths.js";
import { scrubAny } from "../redact/scrubber.js";
import { clip, MAX_FIELD_CHARS } from "./hook-normalize.js";

/**
 * Prompt fallback for the Cursor Agent CLI.
 *
 * The CLI does not fire beforeSubmitPrompt (per Cursor staff, Apr 2026), so a
 * CLI session can arrive with commands and edits but no prompts. When that
 * happens, and only then, this reads the user turns from the session's own
 * transcript under ~/.cursor/projects/<slug>/agent-transcripts/.
 *
 * OFF BY DEFAULT. The transcript format has not been verified against a live
 * CLI session (it needs a signed-in Cursor account). Turn it on with
 * `cursorTranscriptFallback: true` in ~/.agentreel/config.json or
 * AGENTREEL_CURSOR_TRANSCRIPT=1; AGENTREEL_CURSOR_TRANSCRIPT=0 always wins.
 *
 * Guarantees: only the file Cursor names for this session (transcript_path or
 * CURSOR_TRANSCRIPT_PATH), only if it resolves inside this cwd's
 * agent-transcripts folder, never a secret path, at most MAX_READ_BYTES new
 * bytes and MAX_PROMPTS prompts per hook, each clipped, scrubbed before it
 * is written to sessions.db. Never throws.
 */

export const MAX_READ_BYTES = 512 * 1024;
export const MAX_LINE_BYTES = 256 * 1024;
export const MAX_PROMPTS = 50;
const OFFSET_META = "cursor_transcript_offset:";

export function transcriptFallbackEnabled(cfg: Pick<AgentConfig, "cursorTranscriptFallback">, env: NodeJS.ProcessEnv = process.env): boolean {
  const v = env.AGENTREEL_CURSOR_TRANSCRIPT?.trim().toLowerCase();
  if (v === "0" || v === "false" || v === "off" || v === "no") return false;
  if (v === "1" || v === "true" || v === "on" || v === "yes") return true;
  return cfg.cursorTranscriptFallback === true;
}

/** Same slug the CLI uses for ~/.cursor/projects/<slug> (from its bundled workspace-paths.js). */
export function cursorProjectSlug(cwd: string): string {
  return cwd.replace(/[^a-zA-Z0-9]/g, "-").replace(/-+/g, "-").replace(/^-+|-+$/g, "");
}

export function transcriptsDirFor(cwd: string, base = cursorDir()): string {
  return join(base, "projects", cursorProjectSlug(cwd), "agent-transcripts");
}

function inside(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel.length > 0 && !rel.startsWith("..") && !isAbsolute(rel) && !rel.split(sep).includes("..");
}

/** The transcript file for this session, or null when it is not one we may read. */
export function resolveTranscriptFile(candidate: string | null | undefined, cwd: string, base = cursorDir()): string | null {
  if (!candidate || typeof candidate !== "string" || !isAbsolute(candidate)) return null;
  if (isSecretFileResolved(candidate)) return null;
  try {
    const dir = realpathSync(transcriptsDirFor(cwd, base));
    const file = realpathSync(candidate);
    if (!inside(file, dir)) return null;
    if (isSecretFileResolved(file)) return null;
    return file;
  } catch {
    return null;
  }
}

function textOf(content: unknown): string | null {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return null;
  const parts: string[] = [];
  for (const c of content) {
    if (typeof c === "string") parts.push(c);
    else if (c && typeof c === "object") {
      const o = c as Record<string, unknown>;
      // A part tied to a credential file is dropped whole.
      const path = [o.file_path, o.path, o.uri].find((x): x is string => typeof x === "string");
      if (path && isSecretFileResolved(path.replace(/^file:\/\//, ""))) continue;
      if (typeof o.text === "string" && (o.type === undefined || o.type === "text" || o.type === "input_text")) parts.push(o.text);
    }
  }
  return parts.length ? parts.join("\n") : null;
}

/**
 * User prompts in one transcript line. Accepts the JSONL shapes agent
 * transcripts commonly use ({role, content} or {message: {role, content}});
 * anything else is ignored. UNVERIFIED against a live Cursor CLI transcript.
 */
export function userPromptFromLine(line: string): string | null {
  if (!line.trim().startsWith("{")) return null;
  let v: unknown;
  try {
    v = JSON.parse(line);
  } catch {
    return null;
  }
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const msg = (o.message && typeof o.message === "object" ? o.message : o) as Record<string, unknown>;
  const role = msg.role ?? o.role ?? o.type;
  if (role !== "user") return null;
  const text = textOf(msg.content ?? o.content ?? o.text);
  return text && text.trim() ? text : null;
}

/** True when hooks already delivered prompts for this session. */
export function sessionHasHookPrompts(sessionId: string): boolean {
  const row = getDb()
    .prepare(
      `SELECT 1 FROM events WHERE session_id = ? AND type = 'user_prompt_submit'
       AND COALESCE(json_extract(payload, '$.source'), '') <> 'cursor-transcript' LIMIT 1`,
    )
    .get(sessionId);
  return !!row;
}

export interface FallbackInput {
  sessionId: string;
  cwd: string | undefined;
  transcriptPath: string | null | undefined;
  cfg: Pick<AgentConfig, "cursorTranscriptFallback">;
  env?: NodeJS.ProcessEnv;
  now?: number;
  cursorBase?: string;
}

/** Read new user prompts from the session transcript into sessions.db. Returns how many were stored. */
export function ingestCursorTranscriptPrompts(i: FallbackInput): number {
  try {
    const env = i.env ?? process.env;
    if (!transcriptFallbackEnabled(i.cfg, env)) return 0;
    if (!i.cwd) return 0;
    if (sessionHasHookPrompts(i.sessionId)) return 0;
    const file = resolveTranscriptFile(i.transcriptPath ?? env.CURSOR_TRANSCRIPT_PATH, i.cwd, i.cursorBase);
    if (!file) return 0;

    const key = OFFSET_META + createHash("sha256").update(file).digest("hex").slice(0, 32);
    let offset = Number(getMeta(key) ?? "0");
    const fd = openSync(file, "r");
    let chunk: string;
    let size: number;
    try {
      size = fstatSync(fd).size;
      if (!Number.isFinite(offset) || offset < 0 || offset > size) offset = 0; // truncated or rotated
      const len = Math.min(MAX_READ_BYTES, size - offset);
      if (len <= 0) return 0;
      const buf = Buffer.alloc(len);
      readSync(fd, buf, 0, len, offset);
      chunk = buf.toString("utf8");
    } finally {
      closeSync(fd);
    }
    // Only consume complete lines; a partial last line waits for the next hook.
    const lastNl = chunk.lastIndexOf("\n");
    if (lastNl < 0) {
      // One line longer than the read window: skip it rather than buffer it.
      if (chunk.length >= MAX_READ_BYTES) setMeta(key, String(offset + Buffer.byteLength(chunk)));
      return 0;
    }
    const complete = chunk.slice(0, lastNl + 1);
    let stored = 0;
    let consumed = 0;
    const now = i.now ?? Date.now();
    for (const line of complete.split("\n")) {
      const bytes = Buffer.byteLength(line) + 1;
      if (stored >= MAX_PROMPTS) break;
      consumed += bytes;
      if (bytes > MAX_LINE_BYTES) continue;
      const prompt = userPromptFromLine(line);
      if (!prompt) continue;
      const payload = scrubAny(
        clip({ prompt, source: "cursor-transcript", surface: "cli", cursor_hook: "transcript", cwd: i.cwd }, MAX_FIELD_CHARS) as Record<string, unknown>,
      );
      const event: AgentEvent = {
        id: nanoid(),
        sessionId: i.sessionId,
        tool: "cursor",
        type: "user_prompt_submit",
        ts: now + stored,
        cwd: i.cwd,
        payload,
      };
      insertEvent(event);
      stored++;
    }
    setMeta(key, String(offset + Math.min(consumed, Buffer.byteLength(complete))));
    return stored;
  } catch {
    return 0;
  }
}
