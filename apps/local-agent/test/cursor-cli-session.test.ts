import { existsSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";

const home = mkdtempSync(join(tmpdir(), "ar-cursor-cli-"));
process.env.HOME = home;

const cli = await import("../src/cursor/cli-session.js");
const runner = await import("../src/cursor/hook-runner.js");
const db = await import("../src/db.js");

const UUID = /^cursor-cli-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const cwd = mkdtempSync(join(tmpdir(), "ar-cli-repo-"));
// What the CLI sends (forum report): empty ids, model "unknown", date-shaped version.
const cliInput = (hook: string, extra: Record<string, unknown> = {}) => ({
  hook_event_name: hook,
  conversation_id: "",
  generation_id: "",
  model: "unknown",
  cursor_version: "2026.12.04-3564be9",
  workspace_roots: [cwd],
  cwd,
  ...extra,
});

const sessionsFor = (): Array<{ id: string }> =>
  db.getDb().prepare(`SELECT id FROM sessions WHERE tool = 'cursor' AND cwd = ? ORDER BY id`).all(cwd) as Array<{ id: string }>;
const eventsFor = (sid: string): Array<Record<string, unknown>> =>
  (db.getDb().prepare(`SELECT payload FROM events WHERE session_id = ? ORDER BY ts`).all(sid) as Array<{ payload: string }>).map(
    (r) => JSON.parse(r.payload) as Record<string, unknown>,
  );

afterEach(() => {
  cli._cursorCliForTests.find = undefined;
});
afterAll(() => db.closeDb());

describe("looksLikeCursorCli", () => {
  it("matches the installed CLI and not the editor or other tools", () => {
    expect(cli.looksLikeCursorCli(["/home/u/.local/bin/agent", "/home/u/.local/share/cursor-agent/versions/2026.12.04-3564be9/index.js"])).toBe(true);
    expect(cli.looksLikeCursorCli(["agent", "/opt/x/index.js"])).toBe(true);
    expect(cli.looksLikeCursorCli([], "/usr/local/bin/cursor-agent")).toBe(true);
    expect(cli.looksLikeCursorCli(["/Applications/Cursor.app/Contents/MacOS/Cursor"])).toBe(false);
    expect(cli.looksLikeCursorCli(["node", "/srv/agent/server.js"])).toBe(false);
    expect(cli.looksLikeCursorCli(["/usr/bin/bash", "-c", "agentreel cursor-hook stop"])).toBe(false);
  });
});

describe("findCursorCliAncestor", () => {
  it("walks /proc to the nearest CLI process on Linux", () => {
    const files: Record<string, string> = {
      "/proc/300/stat": "300 (node) S 200 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0 0",
      "/proc/200/stat": "200 (sh) S 100 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 888 0 0",
      "/proc/200/cmdline": "/bin/sh\0-c\0agentreel cursor-hook stop\0",
      "/proc/100/stat": "100 (node) S 1 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0",
      "/proc/100/cmdline": "/home/u/.local/bin/agent\0/home/u/.local/share/cursor-agent/versions/v/index.js\0",
    };
    const readFile = (p: string): string => {
      if (!(p in files)) throw new Error("ENOENT");
      return files[p]!;
    };
    expect(cli.findCursorCliAncestor({ platform: "linux", pid: 300, readFile })).toEqual({ pid: 100, start: "777" });
  });

  it("uses ps on macOS and returns null when no ancestor is the CLI", () => {
    const rows: Record<string, string> = {
      "50": "   40 Tue Dec  8 23:57:01 2026 /bin/sh -c agentreel cursor-hook stop\n",
      "40": "    1 Tue Dec  8 23:50:00 2026 /Users/u/.local/bin/agent /Users/u/.local/share/cursor-agent/versions/v/index.js\n",
      "60": "   45 Tue Dec  8 23:57:01 2026 /bin/sh -c x\n",
      "45": "    1 Tue Dec  8 23:50:00 2026 /Applications/Cursor.app/Contents/MacOS/Cursor\n",
    };
    const ps = (args: string[]): string => rows[args[args.length - 1]!] ?? "";
    expect(cli.findCursorCliAncestor({ platform: "darwin", pid: 50, ps })).toEqual({ pid: 40, start: "Tue Dec  8 23:50:00 2026" });
    expect(cli.findCursorCliAncestor({ platform: "darwin", pid: 60, ps })).toBeNull();
    expect(cli.findCursorCliAncestor({ platform: "darwin", pid: 70, ps: () => { throw new Error("no ps"); } })).toBeNull();
  });
});

describe("CLI session ids from hooks", () => {
  it("keeps two concurrent CLI sessions in the same cwd separate", () => {
    const A = { pid: 4001, start: "111" };
    const B = { pid: 4002, start: "222" };
    let current = A;
    cli._cursorCliForTests.find = () => current;
    const fire = (proc: typeof A, hook: string, extra: Record<string, unknown> = {}): string => {
      current = proc;
      return runner.recordCursorHook(hook, cliInput(hook, extra) as never)!;
    };
    const a0 = fire(A, "sessionStart");
    const b0 = fire(B, "sessionStart");
    const a1 = fire(A, "afterShellExecution", { command: "ls", output: "a-out" });
    const b1 = fire(B, "afterShellExecution", { command: "pwd", output: "b-out" });
    const a2 = fire(A, "afterFileEdit", { file_path: join(cwd, "a.txt"), edits: [{ old_string: "", new_string: "A" }] });
    const b2 = fire(B, "stop", { status: "completed", loop_count: 1 });

    expect(a0).toMatch(UUID);
    expect(b0).toMatch(UUID);
    expect(a0).not.toBe(b0);
    expect([a1, a2]).toEqual([a0, a0]);
    expect([b1, b2]).toEqual([b0, b0]);
    expect(sessionsFor().map((s) => s.id).sort()).toEqual([a0, b0].sort());
    expect(eventsFor(a0)).toHaveLength(3);
    expect(eventsFor(b0)).toHaveLength(3);
    expect(JSON.stringify(eventsFor(a0))).not.toContain("b-out");
    for (const e of [...eventsFor(a0), ...eventsFor(b0)]) {
      expect(e.surface).toBe("cli");
      expect(e.model).toBeUndefined();
    }
  });

  it("mints a new id on a second sessionStart in the same process, and forgets it on sessionEnd", () => {
    const P = { pid: 4100, start: "333" };
    cli._cursorCliForTests.find = () => P;
    const first = runner.recordCursorHook("sessionStart", cliInput("sessionStart") as never)!;
    const second = runner.recordCursorHook("sessionStart", cliInput("sessionStart") as never)!;
    expect(second).not.toBe(first);
    expect(runner.recordCursorHook("stop", cliInput("stop") as never)).toBe(second);
    expect(runner.recordCursorHook("sessionEnd", cliInput("sessionEnd") as never)).toBe(second);
    const dir = join(home, ".agentreel", "cursor-cli");
    expect(readdirSync(dir).filter((f) => f.startsWith("4100-"))).toEqual([]);
  });

  it("creates one stable id when the session started before the hooks loaded", () => {
    const P = { pid: 4200, start: "444" };
    cli._cursorCliForTests.find = () => P;
    const x = runner.recordCursorHook("postToolUse", cliInput("postToolUse", { tool_name: "Shell" }) as never)!;
    const y = runner.recordCursorHook("afterShellExecution", cliInput("afterShellExecution") as never)!;
    expect(x).toMatch(UUID);
    expect(y).toBe(x);
  });

  it("gives a reused pid with a different start time a new id", () => {
    cli._cursorCliForTests.find = () => ({ pid: 4300, start: "555" });
    const old = runner.recordCursorHook("stop", cliInput("stop") as never)!;
    cli._cursorCliForTests.find = () => ({ pid: 4300, start: "556" });
    const reused = runner.recordCursorHook("stop", cliInput("stop") as never)!;
    expect(reused).not.toBe(old);
  });

  it("prefers a real conversation id and still tags the CLI surface", () => {
    cli._cursorCliForTests.find = () => ({ pid: 4400, start: "666" });
    const sid = runner.recordCursorHook("stop", cliInput("stop", { conversation_id: "conv-real-1" }) as never)!;
    expect(sid).toBe("cursor-conv-real-1");
    expect(eventsFor(sid)[0]!.surface).toBe("cli");
  });

  it("leaves editor hooks unchanged: no surface, and the old unknown id when ids are empty", () => {
    cli._cursorCliForTests.find = () => null;
    const sid = runner.recordCursorHook("stop", cliInput("stop", { conversation_id: "conv-ide-1", model: "gpt-5" }) as never)!;
    expect(sid).toBe("cursor-conv-ide-1");
    expect(eventsFor(sid)[0]!.surface).toBeUndefined();
    expect(eventsFor(sid)[0]!.model).toBe("gpt-5");
    expect(runner.recordCursorHook("stop", cliInput("stop") as never)).toBe("cursor-unknown");
  });

  it("racing first hooks agree on one id (wx create)", () => {
    const dir = mkdtempSync(join(tmpdir(), "ar-cli-race-"));
    const P = { pid: 4500, start: "777" };
    let n = 0;
    const uuid = () => `00000000-0000-4000-8000-00000000000${n++}`;
    const a = cli.cursorCliSessionId("postToolUse", P, { dir, uuid });
    const b = cli.cursorCliSessionId("afterShellExecution", P, { dir, uuid });
    expect(a?.sessionId).toBe("cursor-cli-00000000-0000-4000-8000-000000000000");
    expect(b?.sessionId).toBe(a?.sessionId);
    expect(existsSync(dir)).toBe(true);
  });

  it("returns null when the id file cannot be written", () => {
    const parent = join(mkdtempSync(join(tmpdir(), "ar-cli-ro-")), "a-file");
    writeFileSync(parent, "not a directory");
    expect(cli.cursorCliSessionId("stop", { pid: 1, start: null }, { dir: join(parent, "sub") })).toBeNull();
  });
});
