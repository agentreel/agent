import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

// End-to-end proof through the REAL hook -> scrub -> sessions.db pipeline
// (same harness as secret-file-capture.test.ts): a UserPromptSubmit payload
// carrying the reporter's five assignment forms must reach the database with
// every secret value gone — lowercase, stringified-JSON, export and
// password forms included, not just the uppercase dotenv line.
const home = mkdtempSync(join(tmpdir(), "ar-hook-prompt-scrub-"));
process.env.HOME = home;
process.env.USERPROFILE = home;

const claude = await import("../src/hooks/handler.js");
const db = await import("../src/db.js");

const repo = mkdtempSync(join(tmpdir(), "ar-hook-prompt-repo-"));
mkdirSync(join(repo, ".git"));

const payloads = (sid: string): string =>
  (db.getDb().prepare(`SELECT payload FROM events WHERE session_id = ?`).all(sid) as Array<{ payload: string }>)
    .map((r) => r.payload)
    .join("\n");

afterAll(() => {
  db.closeDb();
  rmSync(home, { recursive: true, force: true });
  rmSync(repo, { recursive: true, force: true });
});

// Obviously fake values, built at runtime so this file never contains a
// string that looks like a real credential to secret scanners.
const fake = (tag: string) => `DUMMY${tag}123456`;
const SECRETS = {
  baseline: fake("BASELINE"),
  lowercase: fake("LOWERCASE"),
  jsonKey: fake("JSONKEY"),
  jsonToken: fake("JSONTOKEN"),
  export: fake("EXPORTLINE"),
  password: fake("PWLINE"),
};

describe("UserPromptSubmit payload scrubbing (end to end)", () => {
  it("stores the prompt with every lowercase, JSON, export and password secret value gone", async () => {
    const prompt = [
      `API_KEY=${SECRETS.baseline}`,
      `api_key=${SECRETS.lowercase}`,
      `{"api_key": "${SECRETS.jsonKey}", "access_token": "${SECRETS.jsonToken}"}`,
      `export api_key=${SECRETS.export}`,
      `password=${SECRETS.password}`,
    ].join("\n");
    const sid = "claude-prompt-scrub-1";
    await claude.handleClaudeHookInput("UserPromptSubmit", {
      session_id: sid,
      cwd: repo,
      hook_event_name: "UserPromptSubmit",
      prompt,
    } as never);

    const all = payloads(sid);
    // The event was stored (timeline keeps the event; only the values drop).
    expect(all.length).toBeGreaterThan(0);
    // No form of the secret survives in the stored payload.
    for (const value of Object.values(SECRETS)) {
      expect(all).not.toContain(value);
    }
    // The redaction markers prove the scrubber ran on what was stored.
    expect(all).toContain("[REDACTED:dotenv-secret]");
    expect(all).toContain("[REDACTED:by-key-name]");
    expect(all).toContain("[REDACTED:password]");
  });
});