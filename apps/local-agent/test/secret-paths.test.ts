import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { isSecretFilePath, isSecretFileResolved } from "../src/guard/secret-paths.js";
import { isSecretPath } from "../src/guard/shell-normalize.js";
import { RULES } from "../src/guard/rules.js";

const SECRET = [
  ".env", ".env.local", ".env.production", ".env.", "app/.env", "/repo/.env.staging",
  "C:\\repo\\.env", ".ENV", "App/.Env.Local",
  "~/.aws/credentials", "/home/u/.aws/config", "~/.ssh/id_ed25519", "~/.ssh/id_rsa.pub",
  "~/.ssh/identity", "~/.ssh/config", "~/.ssh/authorized_keys",
  "~/.gnupg/pubring.kbx", ".npmrc", "/home/u/.netrc", ".pypirc",
  "~/.kube/config", "~/.docker/config.json",
  "server.pem", "tls.key", "id.ppk", "cert.p12", "cert.PFX",
  "credentials.json", "gcp/service-account-prod.json", "service-account.json",
];
const NOT_SECRET = [
  ".env.example", ".env.sample", ".env.template", ".env.dist", "app/.ENV.Example",
  "src/env.ts", "environment.md", "keys.ts", "config.ts", "README.md", ".envrc",
  "dotenv/index.js", "~/.ssh/known_hosts", "~/.aws/cli/cache.txt", "credentials.ts",
  "", "   ",
];
// The name heuristic only applies to known file paths, never shell words.
const FILE_ONLY = ["prod-db-secret.json", "secrets/prod_token", "prod.credentials.yaml"];

describe("isSecretFilePath", () => {
  it.each(SECRET)("denies %s", (p) => {
    expect(isSecretFilePath(p)).toBe(true);
    expect(isSecretPath(p)).toBe(true);
  });
  it.each(NOT_SECRET)("allows %j", (p) => {
    expect(isSecretFilePath(p)).toBe(false);
    expect(isSecretPath(p)).toBe(false);
  });
  it.each(FILE_ONLY)("treats %s as secret for files but not as a shell word", (p) => {
    expect(isSecretFilePath(p, "file")).toBe(true);
    expect(isSecretFilePath(p, "word")).toBe(false);
  });
  it("keeps source files with prod in the name", () => {
    expect(isSecretFilePath("src/prod-token-refresh.ts")).toBe(false);
  });
});

describe("isSecretFileResolved", () => {
  const dir = mkdtempSync(join(tmpdir(), "ar-secret-paths-"));
  mkdirSync(join(dir, "repo"));
  writeFileSync(join(dir, "repo", ".env"), "ADMIN_PASS=fake\n");
  writeFileSync(join(dir, "repo", "notes.txt"), "hello\n");
  symlinkSync(join(dir, "repo", ".env"), join(dir, "repo", "innocent.txt"));
  symlinkSync(join(dir, "repo", "notes.txt"), join(dir, "repo", ".env.local"));

  it("follows a symlink to .env", () => {
    expect(isSecretFilePath(join(dir, "repo", "innocent.txt"))).toBe(false);
    expect(isSecretFileResolved(join(dir, "repo", "innocent.txt"))).toBe(true);
    expect(isSecretFileResolved("innocent.txt", { cwd: join(dir, "repo") })).toBe(true);
  });
  it("judges a link named .env by its name", () => {
    expect(isSecretFileResolved(join(dir, "repo", ".env.local"))).toBe(true);
  });
  it("allows a plain file and a missing path by text", () => {
    expect(isSecretFileResolved(join(dir, "repo", "notes.txt"))).toBe(false);
    expect(isSecretFileResolved(join(dir, "repo", "missing.txt"))).toBe(false);
    expect(isSecretFileResolved(join(dir, "repo", "missing", ".env"))).toBe(true);
  });
  it("expands ~ and survives a realpath that throws", () => {
    expect(isSecretFileResolved("~/x/.npmrc", { home: dir })).toBe(true);
    const boom = (): string => {
      throw new Error("EACCES");
    };
    expect(isSecretFileResolved("plain.txt", { cwd: dir, realpath: boom })).toBe(false);
  });
});

describe("SECRET004 uses the shared list", () => {
  const rule = RULES.find((r) => r.id === "SECRET004")!;
  const hit = (file_path: string, cwd?: string): boolean =>
    rule.matcher.customMatcher!({ cwd, payload: { tool_name: "Read", tool_input: { file_path } } });
  it("matches every shared secret path and none of the allowed ones", () => {
    for (const p of [...SECRET, ...FILE_ONLY]) expect(hit(p), p).toBe(true);
    for (const p of NOT_SECRET.filter((x) => x.trim())) expect(hit(p), p).toBe(false);
  });
  it("blocks a read through a symlink to .env", () => {
    const dir = mkdtempSync(join(tmpdir(), "ar-secret004-"));
    writeFileSync(join(dir, ".env"), "ADMIN_PASS=fake\n");
    symlinkSync(join(dir, ".env"), join(dir, "readme-link"));
    expect(hit("readme-link", dir)).toBe(true);
  });
});
