import { appendFileSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";

const home = mkdtempSync(join(tmpdir(), "ar-cursor-transcript-"));
process.env.HOME = home;
delete process.env.AGENTREEL_CURSOR_TRANSCRIPT;
delete process.env.CURSOR_TRANSCRIPT_PATH;

const tf = await import("../src/cursor/transcript-fallback.js");
const cli = await import("../src/cursor/cli-session.js");
const runner = await import("../src/cursor/hook-runner.js");
const config = await import("../src/config.js");
const db = await import("../src/db.js");

const cwd = "/work/acme api";
const tdir = join(home, ".cursor", "projects", tf.cursorProjectSlug(cwd), "agent-transcripts");
mkdirSync(tdir, { recursive: true });
const ON = { cursorTranscriptFallback: true };
const FAKE_KEY = "ar_live_" + "FAKEfakeFAKEfake0000000000000000";

const line = (role: string, content: unknown) => JSON.stringify({ role, content }) + "\n";
const prompts = (sid: string): string[] =>
  (db.getDb().prepare(`SELECT payload FROM events WHERE session_id = ? AND type = 'user_prompt_submit' ORDER BY ts`).all(sid) as Array<{ payload: string }>).map(
    (r) => (JSON.parse(r.payload) as { prompt: string }).prompt,
  );
let n = 0;
const fresh = (body: string): { sid: string; file: string } => {
  n++;
  const file = join(tdir, `t${n}.jsonl`);
  writeFileSync(file, body);
  return { sid: `cursor-cli-test-${n}`, file };
};

afterEach(() => {
  cli._cursorCliForTests.find = undefined;
  delete process.env.AGENTREEL_CURSOR_TRANSCRIPT;
});
afterAll(() => db.closeDb());

describe("switches", () => {
  it("is off by default, on with config or env=1, and env=0 always wins", () => {
    expect(tf.transcriptFallbackEnabled({}, {})).toBe(false);
    expect(tf.transcriptFallbackEnabled(ON, {})).toBe(true);
    expect(tf.transcriptFallbackEnabled({}, { AGENTREEL_CURSOR_TRANSCRIPT: "1" })).toBe(true);
    expect(tf.transcriptFallbackEnabled(ON, { AGENTREEL_CURSOR_TRANSCRIPT: "0" })).toBe(false);
  });
  it("uses the CLI's project slug", () => {
    expect(tf.cursorProjectSlug("/Users/u/thebh")).toBe("Users-u-thebh");
    expect(tf.cursorProjectSlug("/work/acme api/")).toBe("work-acme-api");
  });
});

describe("ingestCursorTranscriptPrompts", () => {
  it("stores user prompts only, scrubbed, once", () => {
    const { sid, file } = fresh(
      line("user", "fix the login bug") +
        line("assistant", "sure") +
        line("user", [{ type: "text", text: `my key is ${FAKE_KEY}` }]) +
        JSON.stringify({ message: { role: "user", content: "third" } }) + "\n",
    );
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: sid, cwd, transcriptPath: file, cfg: ON, env: {} })).toBe(3);
    const got = prompts(sid);
    expect(got[0]).toBe("fix the login bug");
    expect(got[1]).toContain("[REDACTED:agentreel-key]");
    expect(got.join("\n")).not.toContain("FAKEfakeFAKE");
    expect(got).not.toContain("sure");
    // Offsets: a second call reads nothing new, an appended line is read once.
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: sid, cwd, transcriptPath: file, cfg: ON, env: {} })).toBe(0);
    appendFileSync(file, line("user", "fourth"));
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: sid, cwd, transcriptPath: file, cfg: ON, env: {} })).toBe(1);
    expect(prompts(sid)).toHaveLength(4);
  });

  it("does nothing when off, or when hooks already sent prompts", () => {
    const a = fresh(line("user", "x"));
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: a.sid, cwd, transcriptPath: a.file, cfg: {}, env: {} })).toBe(0);
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: a.sid, cwd, transcriptPath: a.file, cfg: ON, env: { AGENTREEL_CURSOR_TRANSCRIPT: "0" } })).toBe(0);
    const b = fresh(line("user", "y"));
    runner.recordCursorHook("beforeSubmitPrompt", { hook_event_name: "beforeSubmitPrompt", conversation_id: b.sid.replace(/^cursor-/, ""), prompt: "from hooks", cwd } as never, Date.now(), { sessionId: b.sid });
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: b.sid, cwd, transcriptPath: b.file, cfg: ON, env: {} })).toBe(0);
  });

  it("refuses files outside this cwd's agent-transcripts, secret paths, and relative paths", () => {
    const outside = join(mkdtempSync(join(tmpdir(), "ar-out-")), "t.jsonl");
    writeFileSync(outside, line("user", "nope"));
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: "s-out", cwd, transcriptPath: outside, cfg: ON, env: {} })).toBe(0);
    // A link inside the folder pointing outside is resolved and refused.
    const link = join(tdir, "escape.jsonl");
    symlinkSync(outside, link);
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: "s-link", cwd, transcriptPath: link, cfg: ON, env: {} })).toBe(0);
    // Another project's transcripts are not this session's.
    const other = join(home, ".cursor", "projects", "other", "agent-transcripts");
    mkdirSync(other, { recursive: true });
    writeFileSync(join(other, "t.jsonl"), line("user", "other project"));
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: "s-other", cwd, transcriptPath: join(other, "t.jsonl"), cfg: ON, env: {} })).toBe(0);
    const env = join(tdir, ".env");
    writeFileSync(env, line("user", "ADMIN_PASS=fake"));
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: "s-env", cwd, transcriptPath: env, cfg: ON, env: {} })).toBe(0);
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: "s-rel", cwd, transcriptPath: "t1.jsonl", cfg: ON, env: {} })).toBe(0);
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: "s-none", cwd, transcriptPath: null, cfg: ON, env: {} })).toBe(0);
  });

  it("drops content parts tied to a secret file", () => {
    const { sid, file } = fresh(line("user", [{ type: "text", text: "see attached" }, { type: "text", file_path: "/r/.env", text: "ADMIN_PASS=fake-0000" }]));
    tf.ingestCursorTranscriptPrompts({ sessionId: sid, cwd, transcriptPath: file, cfg: ON, env: {} });
    expect(prompts(sid)).toEqual(["see attached"]);
  });

  it("caps prompts per call, clips long prompts and skips oversized lines", () => {
    let body = "";
    for (let i = 0; i < tf.MAX_PROMPTS + 5; i++) body += line("user", `p${i}`);
    const many = fresh(body);
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: many.sid, cwd, transcriptPath: many.file, cfg: ON, env: {} })).toBe(tf.MAX_PROMPTS);
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: many.sid, cwd, transcriptPath: many.file, cfg: ON, env: {} })).toBe(5);

    const big = fresh(line("user", "z".repeat(tf.MAX_LINE_BYTES + 10)) + line("user", "y".repeat(40_000)) + line("user", "after"));
    expect(tf.ingestCursorTranscriptPrompts({ sessionId: big.sid, cwd, transcriptPath: big.file, cfg: ON, env: {} })).toBe(2);
    const got = prompts(big.sid);
    expect(got[0]!.length).toBeLessThan(17_000);
    expect(got[1]).toBe("after");
  });

  it("runs from a CLI stop hook when enabled and prompts are missing", () => {
    config.writeConfig({ ...config.readConfig(), cursorTranscriptFallback: true });
    cli._cursorCliForTests.find = () => ({ pid: 9100, start: "1" });
    const { file } = fresh(line("user", "from the transcript"));
    const sid = runner.recordCursorHook("sessionStart", { hook_event_name: "sessionStart", conversation_id: "", cwd } as never)!;
    runner.recordCursorHook("stop", { hook_event_name: "stop", conversation_id: "", cwd, transcript_path: file, status: "completed" } as never);
    expect(prompts(sid)).toEqual(["from the transcript"]);
    config.writeConfig({ ...config.readConfig(), cursorTranscriptFallback: false });
  });
});
