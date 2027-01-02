import { describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { IGNORED_MARK, applyIgnoreRules } from "../src/hooks/ignore-payload.js";
import { isIgnored } from "../src/redact/ignore.js";

const ws = mkdtempSync(join(tmpdir(), "ar-ignore-"));
writeFileSync(join(ws, ".agentreelignore"), "secrets/\n*.pem\n");

// Second workspace: `secrets/` is real and `link` is a symlink into it.
// Content reached through the symlink must still be ignored.
const wsLink = mkdtempSync(join(tmpdir(), "ar-ignore-link-"));
writeFileSync(join(wsLink, ".agentreelignore"), "secrets/\n*.pem\n");
mkdirSync(join(wsLink, "secrets"));
writeFileSync(join(wsLink, "secrets", "prod.yaml"), "a: 1\n");
mkdirSync(join(wsLink, "src"));
writeFileSync(join(wsLink, "src", "app.ts"), "export const x = 1;\n");
symlinkSync(join(wsLink, "secrets"), join(wsLink, "link"));

// Third workspace: the ignore rule names a symlink ITSELF. The lexical
// match must survive even though the resolved target is not ignored.
const wsSelf = mkdtempSync(join(tmpdir(), "ar-ignore-selflink-"));
writeFileSync(join(wsSelf, ".agentreelignore"), "private/\n");
mkdirSync(join(wsSelf, "real"));
writeFileSync(join(wsSelf, "real", "file.txt"), "x\n");
symlinkSync(join(wsSelf, "real"), join(wsSelf, "private"));

describe("applyIgnoreRules (Claude Code)", () => {
  it("drops contents of edits to ignored files but keeps the event", () => {
    const out = applyIgnoreRules({
      cwd: ws,
      tool_name: "Edit",
      tool_input: { file_path: join(ws, "secrets/prod.yaml"), old_string: "a: 1", new_string: "a: 2" },
      tool_response: { ok: true },
    });
    expect(out.tool_input).toMatchObject({ file_path: join(ws, "secrets/prod.yaml"), old_string: IGNORED_MARK, new_string: IGNORED_MARK, ignored: true });
    expect(out.tool_response).toEqual({ ignored: true });
  });

  it("drops Read output and Write content, including relative paths", () => {
    const read = applyIgnoreRules({ cwd: ws, tool_input: { file_path: "server.pem" }, tool_response: { file: "-----BEGIN" } });
    expect(read.tool_response).toEqual({ ignored: true });
    const write = applyIgnoreRules({ cwd: ws, tool_input: { file_path: "secrets/x.env", content: "K=V" } });
    expect(write.tool_input?.content).toBe(IGNORED_MARK);
  });

  it("leaves other files alone", () => {
    const input = { cwd: ws, tool_input: { file_path: join(ws, "src/app.ts"), new_string: "x" } };
    expect(applyIgnoreRules(input)).toBe(input);
  });
});

describe("applyIgnoreRules through a symlinked directory", () => {
  it("drops contents of edits to a file reached through a symlink into an ignored dir", () => {
    const out = applyIgnoreRules({
      cwd: wsLink,
      tool_name: "Edit",
      tool_input: { file_path: join(wsLink, "link", "prod.yaml"), old_string: "a: 1", new_string: "a: 2" },
      tool_response: { ok: true },
    });
    expect(out.tool_input).toMatchObject({
      file_path: join(wsLink, "link", "prod.yaml"),
      old_string: IGNORED_MARK,
      new_string: IGNORED_MARK,
      ignored: true,
    });
    expect(out.tool_response).toEqual({ ignored: true });
  });

  it("drops Read output for a path under the symlink", () => {
    const out = applyIgnoreRules({
      cwd: wsLink,
      tool_name: "Read",
      tool_input: { file_path: join(wsLink, "link", "prod.yaml") },
      tool_response: { file: "db_password: leaked" },
    });
    expect(out.tool_response).toEqual({ ignored: true });
  });
});

describe("isIgnored symlink handling", () => {
  it("matches a path that resolves through a symlink into an ignored dir", () => {
    expect(isIgnored(wsLink, join(wsLink, "link", "prod.yaml"))).toBe(true);
  });

  it("leaves a normal non-ignored path alone", () => {
    expect(isIgnored(wsLink, join(wsLink, "src", "app.ts"))).toBe(false);
  });

  it("does not ignore a path that escapes the workspace", () => {
    expect(isIgnored(wsLink, join(wsLink, "..", "outside.txt"))).toBe(false);
  });

  it("still matches a rule that names a symlink itself (lexical union)", () => {
    // `private/` is a symlink to `real/`, which the rule does not name.
    // The lexical candidate must still match so the rule is not lost.
    expect(isIgnored(wsSelf, join(wsSelf, "private", "file.txt"))).toBe(true);
  });
});
