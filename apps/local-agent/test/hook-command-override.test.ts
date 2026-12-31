import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { buildHookCommand } from "../src/hooks/hook-command.js";
import { hookCommandBinaryPath } from "../src/managed/hook-path.js";
import { quotePath } from "../src/hooks/install.js";
import {
  HookCommandOverrideError,
  normalizeHookCommandOverride,
} from "../src/hooks/normalize-hook-command.js";
import { inspectDoctorState, formatDoctorReport } from "../src/commands/doctor.js";
import { managedInstallCommand } from "../src/commands/managed.js";
import { initCommand } from "../src/commands/init.js";
import { closeDb } from "../src/db.js";

const home = tmpdir();

describe("normalizeHookCommandOverride", () => {
  it("always single-quotes a path, including one with no spaces or metacharacters", () => {
    expect(normalizeHookCommandOverride("/usr/local/bin/agentreel")).toBe(quotePath("/usr/local/bin/agentreel"));
    expect(hookCommandBinaryPath(normalizeHookCommandOverride("/usr/local/bin/agentreel"))).toBe(
      "/usr/local/bin/agentreel",
    );
  });

  it("is idempotent when the value is already quotePath output", () => {
    const once = normalizeHookCommandOverride("/usr/local/bin/agentreel");
    expect(normalizeHookCommandOverride(once)).toBe(once);
  });

  it("quotes an existing file whose name contains ; or spaces as a single path", () => {
    const root = mkdtempSync(join(home, "hook-override-path-"));
    try {
      const semi = join(root, "agentreel;true");
      const spaced = join(root, "with space;x");
      writeFileSync(semi, "");
      writeFileSync(spaced, "");
      expect(normalizeHookCommandOverride(semi)).toBe(quotePath(semi));
      expect(hookCommandBinaryPath(normalizeHookCommandOverride(semi))).toBe(semi);
      expect(normalizeHookCommandOverride(spaced)).toBe(quotePath(spaced));
      expect(hookCommandBinaryPath(normalizeHookCommandOverride(spaced))).toBe(spaced);
      // Already-quoted existing path
      expect(normalizeHookCommandOverride(quotePath(semi))).toBe(quotePath(semi));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("quotes a single token path that does not exist yet, including ; and &", () => {
    expect(normalizeHookCommandOverride("/tmp/agentreel;true")).toBe(quotePath("/tmp/agentreel;true"));
    expect(normalizeHookCommandOverride("/tmp/a&b")).toBe(quotePath("/tmp/a&b"));
    expect(hookCommandBinaryPath(normalizeHookCommandOverride("/tmp/agentreel;true"))).toBe("/tmp/agentreel;true");
  });

  it("quotes every token of a legitimate multi-token prefix", () => {
    const out = normalizeHookCommandOverride("npx -y @agentreel/agent");
    expect(out).toBe(`${quotePath("npx")} ${quotePath("-y")} ${quotePath("@agentreel/agent")}`);
    expect(hookCommandBinaryPath(out)).toBe("npx");
    expect(normalizeHookCommandOverride("npx -y @agentreel/agent")).toBe(out);
    // Idempotent on the quoted prefix
    expect(normalizeHookCommandOverride(out)).toBe(out);
  });

  it("quotes path tokens in a node-plus-script prefix", () => {
    const node = process.execPath;
    const script = "/usr/local/lib/agentreel/cli.js";
    const out = normalizeHookCommandOverride(`${node} ${script}`);
    expect(out).toBe(`${quotePath(node)} ${quotePath(script)}`);
    expect(hookCommandBinaryPath(out)).toBe(node);
  });

  it("treats an existing file after the first token as one path, even with spaces or ;", () => {
    const root = mkdtempSync(join(home, "hook-override-rest-"));
    try {
      const semi = join(root, "agentreel;true");
      const spaced = join(root, "with space;x");
      writeFileSync(semi, "");
      writeFileSync(spaced, "");
      const node = process.execPath;
      expect(normalizeHookCommandOverride(`${node} ${semi}`)).toBe(`${quotePath(node)} ${quotePath(semi)}`);
      expect(hookCommandBinaryPath(normalizeHookCommandOverride(`${node} ${semi}`))).toBe(node);
      expect(normalizeHookCommandOverride(`${node} ${spaced}`)).toBe(`${quotePath(node)} ${quotePath(spaced)}`);
      expect(hookCommandBinaryPath(normalizeHookCommandOverride(`${node} ${spaced}`))).toBe(node);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects a multi-token prefix with unquoted metacharacters", () => {
    const bad = [
      "npx -y @agentreel/agent; id",
      "npx -y @agentreel/agent;true",
      "npx -y @agentreel/agent & id",
      "npx -y @agentreel/agent | id",
      "npx -y @agentreel/agent `id`",
      "npx -y @agentreel/agent $(id)",
      "npx -y @agentreel/agent\nid",
    ];
    for (const value of bad) {
      expect(() => normalizeHookCommandOverride(value, "AGENTREEL_HOOK_COMMAND")).toThrow(
        HookCommandOverrideError,
      );
      expect(() => normalizeHookCommandOverride(value, "AGENTREEL_HOOK_COMMAND")).toThrow(
        /unquoted shell metacharacters/,
      );
    }
  });

  it("rejects an empty value", () => {
    expect(() => normalizeHookCommandOverride("  ", "--hook-command")).toThrow(/empty/);
  });

  it("names the source in the error", () => {
    try {
      normalizeHookCommandOverride("npx -y pkg; id", "--hook-command");
      throw new Error("expected throw");
    } catch (err) {
      expect(err).toBeInstanceOf(HookCommandOverrideError);
      expect((err as HookCommandOverrideError).source).toBe("--hook-command");
      expect((err as HookCommandOverrideError).message).toMatch(/--hook-command/);
    }
  });
});

function restoreEnv(key: string, prev: string | undefined): void {
  if (prev === undefined) delete process.env[key];
  else process.env[key] = prev;
}

function isolateHome(dir: string): void {
  // paths.ts uses os.homedir(), which follows HOME on POSIX and
  // USERPROFILE on Windows. setup-home.ts sets both; tests that move
  // home must too, or init would write under the suite home on Windows.
  process.env.HOME = dir;
  process.env.USERPROFILE = dir;
}

describe("init and managed install apply the override", () => {
  const work = mkdtempSync(join(home, "hook-override-cli-"));
  const prevHook = process.env.AGENTREEL_HOOK_COMMAND;
  const prevHome = process.env.HOME;
  const prevProfile = process.env.USERPROFILE;

  afterEach(() => {
    restoreEnv("AGENTREEL_HOOK_COMMAND", prevHook);
    restoreEnv("HOME", prevHome);
    restoreEnv("USERPROFILE", prevProfile);
    vi.restoreAllMocks();
    try {
      closeDb();
    } catch {
      // already closed
    }
  });

  it("agentreel init quotes AGENTREEL_HOOK_COMMAND when it is a path with ;", async () => {
    const dir = mkdtempSync(join(work, "init-"));
    isolateHome(dir);
    const intended = join(dir, "agentreel;true");
    writeFileSync(intended, "#!/bin/sh\nexit 0\n");
    chmodSync(intended, 0o755);
    process.env.AGENTREEL_HOOK_COMMAND = intended;
    const claudeSettingsPath = join(dir, "claude-settings.json");
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await initCommand({
        claudeSettingsPath,
        cursor: false,
        cachePath: join(dir, "policy.json"),
        guardConfigPath: join(dir, "guard-config.json"),
      });
    } finally {
      log.mockRestore();
    }
    const hooks = JSON.parse(readFileSync(claudeSettingsPath, "utf8")).hooks;
    const command = hooks.PreToolUse[0].hooks[0].command as string;
    expect(command).toContain(quotePath(intended));
    expect(hookCommandBinaryPath(command)).toBe(intended);
    // The raw path must appear only inside the single quotes quotePath added.
    expect(command).toContain(`env -u NODE_OPTIONS -u npm_config_node_options -u NPM_CONFIG_NODE_OPTIONS -u LD_PRELOAD -u DYLD_INSERT_LIBRARIES -u BASH_ENV ${quotePath(intended)} hook PreToolUse`);
    const doctor = inspectDoctorState({
      cachePath: join(dir, "policy.json"),
      guardConfigPath: join(dir, "guard-config.json"),
      claudeSettingsPath,
      cursorHooksPath: join(dir, "no-cursor.json"),
      systemCursorHooksPath: join(dir, "no-system.json"),
      config: { apiBaseUrl: "http://127.0.0.1:1", schemaVersion: 1 } as never,
    });
    expect(doctor.hookScrub.needsMigration).toBe(false);
    expect(doctor.hookScrub.claude.unscrubbed).toBe(0);
    expect(formatDoctorReport(doctor)).not.toContain("NODE_OPTIONS");
  });

  it("agentreel init refuses AGENTREEL_HOOK_COMMAND with unquoted metacharacters", async () => {
    const dir = mkdtempSync(join(work, "init-bad-"));
    isolateHome(dir);
    process.env.AGENTREEL_HOOK_COMMAND = "npx -y @agentreel/agent; true";
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await expect(
        initCommand({
          claude: false,
          cursor: false,
          cachePath: join(dir, "policy.json"),
          guardConfigPath: join(dir, "guard-config.json"),
        }),
      ).rejects.toThrow(/unquoted shell metacharacters/);
    } finally {
      log.mockRestore();
    }
  });

  it("managed install quotes --hook-command when the path contains ;", () => {
    const root = mkdtempSync(join(work, "managed-"));
    const intended = join(root, "usr", "local", "bin", "agentreel;true");
    mkdirSync(dirname(intended), { recursive: true });
    writeFileSync(intended, "#!/bin/sh\nexit 0\n");
    chmodSync(intended, 0o755);
    const lines: string[] = [];
    const code = managedInstallCommand(
      { root, hookCommand: intended, platform: "linux", dryRun: true },
      {
        log: (l) => lines.push(l),
        error: (l) => lines.push(l),
        isTTY: true,
        uid: 0,
        env: {},
        ancestry: () => [],
      },
    );
    expect(code).toBe(0);
    const out = lines.join("\n");
    expect(out).toContain(quotePath(intended));
    expect(hookCommandBinaryPath(quotePath(intended))).toBe(intended);
  });

  it("managed install refuses --hook-command with unquoted metacharacters", () => {
    const root = mkdtempSync(join(work, "managed-bad-"));
    const lines: string[] = [];
    const code = managedInstallCommand(
      { root, hookCommand: "npx -y @agentreel/agent; true", platform: "linux", dryRun: true },
      {
        log: (l) => lines.push(l),
        error: (l) => lines.push(l),
        isTTY: true,
        uid: 0,
        env: {},
        ancestry: () => [],
      },
    );
    expect(code).toBe(1);
    expect(lines.join("\n")).toMatch(/unquoted shell metacharacters/);
  });
});

function posixBash(): string {
  if (process.platform !== "win32") return "/bin/bash";
  const candidates = [
    join(process.env.ProgramFiles || "C:\\Program Files", "Git", "bin", "bash.exe"),
    join(process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)", "Git", "bin", "bash.exe"),
    join(process.env.LOCALAPPDATA || "", "Programs", "Git", "bin", "bash.exe"),
  ];
  const found = candidates.find((p) => p && existsSync(p));
  if (!found) throw new Error("Git Bash bash.exe not found; required to prove override quoting on Windows");
  return found;
}

function findPwsh(): string {
  if (process.platform === "win32") {
    const installed = join(process.env.ProgramFiles || "C:\\Program Files", "PowerShell", "7", "pwsh.exe");
    if (existsSync(installed)) return installed;
  }
  const exe = process.platform === "win32" ? "pwsh.exe" : "pwsh";
  const known = ["/tmp/bin/pwsh", "/tmp/pwsh7/pwsh", "/usr/bin/pwsh", "/usr/local/bin/pwsh"];
  for (const p of known) {
    if (existsSync(p)) return p;
  }
  for (const dir of (process.env.PATH ?? "").split(process.platform === "win32" ? ";" : ":")) {
    const p = join(dir, exe);
    if (dir && existsSync(p)) return p;
  }
  throw new Error("PowerShell 7 (pwsh) not found; required to prove override quoting");
}

function windowsCommandLineArg(s: string): string {
  const escaped = s.replace(/(\\*)"/g, "$1$1\\\"").replace(/(\\+)$/, "$1$1");
  return `"${escaped}"`;
}

function runBash(command: string, env: NodeJS.ProcessEnv) {
  const bash = posixBash();
  const next = { ...env };
  if (process.platform === "win32") {
    const gitRoot = dirname(dirname(bash));
    next.PATH = [join(gitRoot, "usr", "bin"), join(gitRoot, "bin"), next.PATH ?? ""].join(";");
    // Same Windows Git Bash argv harness as hook-command-scrub.test.ts:
    // libuv only double-quotes spawn arguments that contain a space, tab
    // or ", so a no-space -c string would reach Git Bash with its POSIX
    // single quotes stripped. Official Claude Code hooks go through
    // bash -c <command> and always include spaces (env -u ... hook Event),
    // so force that double-quoted Windows argv here too.
    return spawnSync(bash, ["-c", windowsCommandLineArg(command)], {
      env: next,
      encoding: "utf8",
      timeout: 15_000,
      windowsVerbatimArguments: true,
      argv0: windowsCommandLineArg(bash),
    });
  }
  return spawnSync(bash, ["-c", command], { env: next, encoding: "utf8", timeout: 15_000 });
}

function runPwsh(command: string, env: NodeJS.ProcessEnv, workDir: string) {
  const ps1 = join(workDir, "run-quoted.ps1");
  writeFileSync(ps1, `\uFEFF${command}\n`, "utf8");
  return spawnSync(
    findPwsh(),
    ["-NoProfile", "-NonInteractive", "-NoLogo", "-ExecutionPolicy", "Bypass", "-File", ps1],
    { env, encoding: "utf8", timeout: 15_000 },
  );
}

function writeTaggedJs(path: string, tag: "INTENDED" | "DECOY"): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(
    path,
    `const fs = require("node:fs");\nfs.appendFileSync(process.env.AGENTREEL_QUOTE_LOG, "${tag}\\n");\n`,
  );
}

function canCreateFileName(name: string): boolean {
  if (process.platform !== "win32") return true;
  return !/[<>:"/\\|?*]/.test(name);
}

const OVERRIDE_CASES: Array<{ label: string; file: string; decoys: string[] }> = [
  { label: "agentreel;true", file: "agentreel;true", decoys: ["agentreel", "true"] },
  { label: "a&b", file: "a&b", decoys: ["a", "b"] },
  { label: "with space;x", file: "with space;x", decoys: ["with", "with space", "x"] },
];

describe("AGENTREEL_HOOK_COMMAND real-shell: decoy must not run, intended file must", () => {
  beforeAll(() => {
    spawnSync(
      findPwsh(),
      ["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", "exit 0"],
      { encoding: "utf8", timeout: 30_000 },
    );
  });

  for (const c of OVERRIDE_CASES) {
    const skip = !canCreateFileName(c.file);
    const suffix = skip ? " (skipped on Windows: the OS rejects this file name)" : "";

    it(`bash override: ${c.label}${suffix}`, { timeout: 30_000 }, (ctx) => {
      if (skip) {
        ctx.skip();
        return;
      }
      const root = mkdtempSync(join(home, "override-bash-"));
      const installDir = join(root, "install");
      const decoyDir = join(root, "decoys");
      mkdirSync(installDir, { recursive: true });
      mkdirSync(decoyDir, { recursive: true });
      const intendedJs = join(installDir, c.file);
      const log = join(root, "log.txt");
      writeTaggedJs(intendedJs, "INTENDED");
      for (const name of c.decoys) {
        if (!canCreateFileName(name)) continue;
        writeTaggedJs(join(installDir, name), "DECOY");
        writeTaggedJs(join(decoyDir, name), "DECOY");
      }
      const pathSep = process.platform === "win32" ? ";" : ":";
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        AGENTREEL_QUOTE_LOG: log,
        PATH: `${decoyDir}${pathSep}${process.env.PATH ?? ""}`,
      };
      // Product path: the override is a raw path (as a user would set it),
      // then it is normalized and spliced into the hook command.
      const prefix = normalizeHookCommandOverride(`${process.execPath} ${intendedJs}`, "AGENTREEL_HOOK_COMMAND");
      const hookCmd = buildHookCommand(prefix, "hook", "Stop", "linux");
      const r = runBash(hookCmd, env);
      const body = existsSync(log) ? readFileSync(log, "utf8") : "";
      expect(r.status, `status=${r.status} stderr=${r.stderr} stdout=${r.stdout} log=${body}`).toBe(0);
      expect(body).toContain("INTENDED");
      expect(body).not.toContain("DECOY");
    });

    it(`pwsh override: ${c.label}${suffix}`, { timeout: 30_000 }, (ctx) => {
      if (skip) {
        ctx.skip();
        return;
      }
      const root = mkdtempSync(join(home, "override-pwsh-"));
      const installDir = join(root, "install");
      const decoyDir = join(root, "decoys");
      mkdirSync(installDir, { recursive: true });
      mkdirSync(decoyDir, { recursive: true });
      const intendedJs = join(installDir, c.file);
      const log = join(root, "log.txt");
      writeTaggedJs(intendedJs, "INTENDED");
      for (const name of c.decoys) {
        if (!canCreateFileName(name)) continue;
        writeTaggedJs(join(installDir, name), "DECOY");
        writeTaggedJs(join(decoyDir, name), "DECOY");
      }
      const pathSep = process.platform === "win32" ? ";" : ":";
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        AGENTREEL_QUOTE_LOG: log,
        PATH: `${decoyDir}${pathSep}${process.env.PATH ?? ""}`,
      };
      const prefix = normalizeHookCommandOverride(`${process.execPath} ${intendedJs}`, "AGENTREEL_HOOK_COMMAND");
      const hookCmd = buildHookCommand(prefix, "cursor-hook", "beforeShellExecution", "win32");
      const r = runPwsh(hookCmd, env, root);
      const body = existsSync(log) ? readFileSync(log, "utf8") : "";
      expect(r.status, `status=${r.status} stderr=${r.stderr} stdout=${r.stdout} log=${body}`).toBe(0);
      expect(body).toContain("INTENDED");
      expect(body).not.toContain("DECOY");
    });
  }
});
