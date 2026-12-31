import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it, vi } from "vitest";

// Record every file the watcher reads, so the test can prove a secret
// snapshot is never opened.
const reads: string[] = [];
vi.mock("node:fs/promises", async (orig) => {
  const real = await orig<typeof import("node:fs/promises")>();
  return {
    ...real,
    readFile: (async (p: unknown, ...rest: unknown[]) => {
      reads.push(String(p));
      return (real.readFile as (...a: unknown[]) => Promise<unknown>)(p, ...rest);
    }) as typeof real.readFile,
  };
});

const home = mkdtempSync(join(tmpdir(), "ar-secret-capture-"));
process.env.HOME = home;

const { applySecretFileSkip, blankCommandValues, SECRET_FILE_SKIP_MARK } = await import("../src/capture/secret-skip.js");
const runner = await import("../src/cursor/hook-runner.js");
const claude = await import("../src/hooks/handler.js");
const db = await import("../src/db.js");
const { startCursorWatcher } = await import("../src/cursor/watcher.js");

// Obviously fake value. It must never reach sessions.db.
const VALUE = "fake-admin-pass-0000";
const repo = mkdtempSync(join(tmpdir(), "ar-secret-repo-"));
mkdirSync(join(repo, ".git"));
writeFileSync(join(repo, ".env"), `ADMIN_PASS=${VALUE}\n`);
writeFileSync(join(repo, "app.ts"), "export const x = 1;\n");
symlinkSync(join(repo, ".env"), join(repo, "notes.txt"));

const payloads = (sid: string): string =>
  (db.getDb().prepare(`SELECT payload FROM events WHERE session_id = ?`).all(sid) as Array<{ payload: string }>)
    .map((r) => r.payload)
    .join("\n");

afterAll(() => db.closeDb());

describe("applySecretFileSkip", () => {
  it("blanks contents for a secret path and keeps the path", () => {
    const out = applySecretFileSkip({
      cwd: repo,
      tool_name: "Write",
      tool_input: { file_path: ".env", content: `ADMIN_PASS=${VALUE}` },
      tool_response: { ok: true, content: VALUE },
    }) as Record<string, any>;
    expect(JSON.stringify(out)).not.toContain(VALUE);
    expect(out.secret_file_skipped).toBe(true);
    expect(out.tool_input.file_path).toBe(".env");
    expect(out.tool_input.content).toBe(SECRET_FILE_SKIP_MARK);
    expect(out.tool_response).toBe(SECRET_FILE_SKIP_MARK);
  });

  it("follows a symlink to .env", () => {
    const out = applySecretFileSkip({ cwd: repo, tool_input: { file_path: "notes.txt", content: VALUE } });
    expect(JSON.stringify(out)).not.toContain(VALUE);
  });

  it("blanks output and assignment values for a shell command on a secret file", () => {
    const out = applySecretFileSkip({
      cwd: repo,
      tool_input: { command: `echo ADMIN_PASS=${VALUE} >> .env && cat .env` },
      tool_response: { stdout: `ADMIN_PASS=${VALUE}` },
    }) as Record<string, any>;
    expect(JSON.stringify(out)).not.toContain(VALUE);
    expect(out.tool_input.command).toContain(".env");
    expect(blankCommandValues(`cat <<EOF > .env\nADMIN_PASS=${VALUE}\nEOF`)).not.toContain(VALUE);
  });

  it("leaves non-secret files and .env.example alone", () => {
    const a = { cwd: repo, tool_input: { file_path: "app.ts", content: "x" } };
    expect(applySecretFileSkip(a)).toBe(a);
    const b = { cwd: repo, tool_input: { file_path: ".env.example", content: "ADMIN_PASS=" } };
    expect(applySecretFileSkip(b)).toBe(b);
    const c = { cwd: repo, tool_input: { command: "cat .env.sample" }, tool_response: { stdout: "x" } };
    expect(applySecretFileSkip(c)).toBe(c);
  });

  it("blanks a command with a bare key name inside a credential directory (issue #53)", () => {
    const keyHome = mkdtempSync(join(tmpdir(), "ar-secret-ssh-"));
    const sshDir = join(keyHome, ".ssh");
    mkdirSync(sshDir, { recursive: true });
    writeFileSync(join(sshDir, "id_rsa"), "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    const out = applySecretFileSkip({
      cwd: sshDir,
      tool_input: { command: "cat id_rsa" },
      tool_response: { stdout: "-----BEGIN OPENSSH PRIVATE KEY-----" },
    }) as Record<string, any>;
    expect(JSON.stringify(out)).not.toContain("BEGIN OPENSSH");
    expect(out.secret_file_skipped).toBe(true);
  });

  it("blanks a bare key name only when the cwd is a credential directory (issue #53)", () => {
    // `cat id_rsa` with cwd inside ~/.ssh names the key; the same command
    // in a project directory does not.
    const sshDir = mkdtempSync(join(tmpdir(), "ar-secret-ssh-cwd-"));
    const realSsh = join(sshDir, ".ssh");
    mkdirSync(realSsh, { recursive: true });
    const withCwd = { cwd: realSsh, tool_input: { command: "cat id_rsa" } };
    const out = applySecretFileSkip(withCwd) as Record<string, any>;
    expect(out.secret_file_skipped).toBe(true);
    const withoutCwd = { cwd: repo, tool_input: { command: "cat id_rsa" } };
    expect(applySecretFileSkip(withoutCwd)).toBe(withoutCwd);
  });

  it("follows a symlinked bare key name (issue #53)", () => {
    // The command names `id_rsa`, which is a symlink to a real ~/.ssh key.
    // The capture side resolves through the symlink, like the dotted branch.
    const keyHome = mkdtempSync(join(tmpdir(), "ar-secret-keyhome-"));
    mkdirSync(join(keyHome, ".ssh"), { recursive: true });
    const realKey = join(keyHome, ".ssh", "id_ed25519");
    writeFileSync(realKey, "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    const linkDir = mkdtempSync(join(tmpdir(), "ar-secret-linkdir-"));
    symlinkSync(realKey, join(linkDir, "id_rsa"));
    const out = applySecretFileSkip({
      cwd: linkDir,
      tool_input: { command: "cat id_rsa" },
      tool_response: { stdout: "-----BEGIN OPENSSH PRIVATE KEY-----" },
    }) as Record<string, any>;
    expect(JSON.stringify(out)).not.toContain("BEGIN OPENSSH");
    expect(out.secret_file_skipped).toBe(true);
  });
});

describe("Claude Code hook capture", () => {
  it("stores no .env contents for Write, Edit, Read and Bash", async () => {
    const sid = "claude-secret-1";
    const base = { session_id: sid, cwd: repo };
    const inputs = [
      { ...base, hook_event_name: "PostToolUse", tool_name: "Write", tool_input: { file_path: join(repo, ".env"), content: `ADMIN_PASS=${VALUE}` }, tool_response: { type: "create" } },
      { ...base, hook_event_name: "PostToolUse", tool_name: "Edit", tool_input: { file_path: ".env", old_string: "x", new_string: `ADMIN_PASS=${VALUE}` }, tool_response: {} },
      { ...base, hook_event_name: "PostToolUse", tool_name: "Read", tool_input: { file_path: "notes.txt" }, tool_response: { file: { content: `ADMIN_PASS=${VALUE}` } } },
      { ...base, hook_event_name: "PostToolUse", tool_name: "Bash", tool_input: { command: "cat .env" }, tool_response: { stdout: `ADMIN_PASS=${VALUE}` } },
    ];
    for (const i of inputs) await claude.handleClaudeHookInput(i.hook_event_name, i as never);
    const all = payloads(sid);
    expect(all).not.toContain(VALUE);
    expect(all.match(/secret_file_skipped/g)?.length ?? 0).toBeGreaterThanOrEqual(4);
  });

  it("still records a normal file's content", async () => {
    const sid = "claude-secret-control";
    await claude.handleClaudeHookInput("PostToolUse", {
      session_id: sid,
      cwd: repo,
      hook_event_name: "PostToolUse",
      tool_name: "Write",
      tool_input: { file_path: join(repo, "app.ts"), content: "export const visible = 42;" },
      tool_response: {},
    } as never);
    expect(payloads(sid)).toContain("visible = 42");
  });
});

describe("Cursor hook capture", () => {
  it("stores no .env contents for afterFileEdit, postToolUse and afterShellExecution", () => {
    const common = { conversation_id: "conv-secret-1", cursor_version: "2.1.42", workspace_roots: [repo], cwd: repo };
    runner.recordCursorHook("afterFileEdit", { ...common, hook_event_name: "afterFileEdit", file_path: join(repo, ".env"), edits: [{ old_string: "", new_string: `ADMIN_PASS=${VALUE}` }] });
    runner.recordCursorHook("postToolUse", { ...common, hook_event_name: "postToolUse", tool_name: "Write", tool_input: { file_path: ".env", contents: `ADMIN_PASS=${VALUE}` }, tool_output: "{}" });
    runner.recordCursorHook("postToolUse", { ...common, hook_event_name: "postToolUse", tool_name: "Read", tool_input: { target_file: "notes.txt" }, tool_output: `ADMIN_PASS=${VALUE}` });
    runner.recordCursorHook("afterShellExecution", { ...common, hook_event_name: "afterShellExecution", command: "cat .env", output: `ADMIN_PASS=${VALUE}` });
    const all = payloads("cursor-conv-secret-1");
    expect(all).not.toContain(VALUE);
    expect(all.match(/secret_file_skipped/g)?.length ?? 0).toBeGreaterThanOrEqual(4);
  });
});

describe("Cursor history watcher", () => {
  it("skips a .env edit before reading its snapshots and still emits app.ts", async () => {
    const history = mkdtempSync(join(tmpdir(), "ar-history-"));
    const seen: string[] = [];
    const watcher = startCursorWatcher(history, (e) => {
      seen.push(e.filePath + "\n" + e.patch);
    });
    await new Promise<void>((r) => watcher.on("ready", () => r()));

    const folder = (name: string, file: string, before: string): string => {
      const dir = join(history, name);
      mkdirSync(dir);
      writeFileSync(
        join(dir, "entries.json"),
        JSON.stringify({ version: 1, resource: pathToFileURL(join(repo, file)).href, entries: [{ id: "a.txt", timestamp: 1 }, { id: "b.txt", timestamp: 2 }] }),
      );
      writeFileSync(join(dir, "a.txt"), before);
      return dir;
    };
    const envDir = folder("h-env", ".env", "ADMIN_PASS=old\n");
    const linkDir = folder("h-link", "notes.txt", "x\n");
    const tsDir = folder("h-ts", "app.ts", "export const x = 1;\n");
    await new Promise((r) => setTimeout(r, 400));
    reads.length = 0;
    seen.length = 0;
    writeFileSync(join(envDir, "b.txt"), `ADMIN_PASS=${VALUE}\n`);
    writeFileSync(join(linkDir, "b.txt"), `ADMIN_PASS=${VALUE}\n`);
    writeFileSync(join(tsDir, "b.txt"), "export const x = 2;\n");

    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && !seen.some((s) => s.includes("app.ts"))) await new Promise((r) => setTimeout(r, 50));
    await new Promise((r) => setTimeout(r, 300));
    await watcher.close();

    expect(seen.some((s) => s.includes("app.ts"))).toBe(true);
    expect(seen.join("\n")).not.toContain(VALUE);
    expect(seen.some((s) => s.includes(".env") || s.includes("notes.txt"))).toBe(false);
    const snapshotReads = reads.filter((p) => p.startsWith(envDir) || p.startsWith(linkDir)).filter((p) => !p.endsWith("entries.json"));
    expect(snapshotReads).toEqual([]);
  }, 15_000);
});
