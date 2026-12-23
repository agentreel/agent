import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildHookCommand } from "../src/hooks/hook-command.js";
import {
  CLAUDE_HOOK_MARKER,
  listClaudeHookCommands,
  pinNodePrefix,
  quotePath,
} from "../src/hooks/install.js";
import { listCursorHookCommands } from "../src/cursor/hooks-install.js";
import { inspectHookNodePinning } from "../src/managed/hook-path.js";
import { formatDoctorReport, inspectDoctorState } from "../src/commands/doctor.js";
import { defaultHookCommand } from "../src/commands/managed.js";
import { postIngest } from "../src/upload/client.js";
import { _setHookConfigPathsForTests, isProtectedPath } from "../src/policy/self-protect.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  _setHookConfigPathsForTests(null);
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
  vi.unstubAllGlobals();
});

describe("pinNodePrefix", () => {
  it("pins node and script with safe quoting including spaces and quotes", () => {
    const node = "/Users/O'Brien/.nvm/my node/bin/node";
    const cli = "/Users/O'Brien/my app/dist/cli.js";
    expect(pinNodePrefix(cli, node)).toBe(`${quotePath(node)} ${quotePath(cli)}`);
  });

  it("defaultHookCommand pins process.execPath", () => {
    expect(defaultHookCommand()).toContain(quotePath(process.execPath));
  });
});

describe("inspectHookNodePinning", () => {
  it("flags unpinned js entrypoints, missing pinned node, and ABI mismatches", () => {
    const unpinnedCmd = buildHookCommand("'/opt/agent/dist/cli.js'", "cursor-hook", "beforeShellExecution", "linux");
    const missingNodeCmd = buildHookCommand("'/opt/missing/node' '/opt/agent/dist/cli.js'", "hook", "PreToolUse", "linux");
    const mismatchCmd = buildHookCommand("'/opt/node26/bin/node' '/opt/agent/dist/cli.js'", "hook", "PreToolUse", "linux");
    const okCmd = buildHookCommand("'/opt/node20/bin/node' '/opt/agent/dist/cli.js'", "hook", "PreToolUse", "linux");
    const bareBinaryCmd = buildHookCommand("'/usr/local/bin/agentreel'", "hook", "PreToolUse", "linux");

    const check = inspectHookNodePinning([unpinnedCmd, missingNodeCmd, mismatchCmd, okCmd, bareBinaryCmd], {
      currentAbi: "115",
      pathExists: (p) => p !== "/opt/missing/node",
      probeNodeAbi: (p) => (p === "/opt/node26/bin/node" ? "147" : "115"),
    });

    expect(check.entries).toBe(5);
    expect(check.unpinned).toBe(1);
    expect(check.missingNode).toBe(1);
    expect(check.missingNodePaths).toEqual(["/opt/missing/node"]);
    expect(check.abiMismatch).toBe(1);
    expect(check.mismatchedNodes).toEqual([{ path: "/opt/node26/bin/node", abi: "147" }]);
  });

  it("does not warn for bare non-JS binaries", () => {
    const check = inspectHookNodePinning([buildHookCommand("'/usr/local/bin/agentreel'", "hook", "PreToolUse", "linux")]);
    expect(check.unpinned).toBe(0);
    expect(check.missingNode).toBe(0);
    expect(check.abiMismatch).toBe(0);
  });
});

describe("doctor hookNodePinning warnings", () => {
  it("reports unpinned hooks and ABI mismatch in inspectDoctor and formatDoctorReport", () => {
    const dir = makeTempDir("agentreel-doctor-pin-");
    const claudePath = join(dir, "claude-settings.json");
    const cursorPath = join(dir, "cursor-hooks.json");

    writeFileSync(
      claudePath,
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              __agentreel: CLAUDE_HOOK_MARKER,
              hooks: [
                {
                  type: "command",
                  command: buildHookCommand("'/opt/agentreel/dist/cli.js'", "hook", "PreToolUse", "linux"),
                },
              ],
            },
          ],
        },
      }),
    );
    writeFileSync(
      cursorPath,
      JSON.stringify({
        version: 1,
        hooks: {
          beforeShellExecution: [
            {
              command: buildHookCommand("'/opt/node26/bin/node' '/opt/agentreel/dist/cli.js'", "cursor-hook", "beforeShellExecution", "linux"),
            },
          ],
        },
      }),
    );

    expect(listClaudeHookCommands(claudePath)).toHaveLength(1);
    expect(listCursorHookCommands(cursorPath)).toHaveLength(1);

    const report = inspectDoctorState({
      claudeSettingsPath: claudePath,
      cursorHooksPath: cursorPath,
      managedPaths: { linux: join(dir, "missing-managed-hooks.json") },
      config: { apiBaseUrl: "https://agentreel.dev" },
      nodePinningOpts: {
        currentAbi: "115",
        pathExists: () => true,
        probeNodeAbi: (p) => (p === "/opt/node26/bin/node" ? "147" : "115"),
      },
    });

    expect(report.hookNodePinning.needsMigration).toBe(true);
    expect(report.hookNodePinning.claude.unpinned).toBe(1);
    expect(report.hookNodePinning.cursor.abiMismatch).toBe(1);

    const text = formatDoctorReport(report);
    expect(text).toContain("do not pin a Node binary");
    expect(text).toContain("ABI mismatch");
    expect(text).toContain("npx @agentreel/agent init");
  });
});

describe("self-protect pinned hook paths", () => {
  it("protects both the pinned node binary and the cli.js script path", () => {
    const dir = makeTempDir("agentreel-protect-pin-");
    const claudePath = join(dir, "settings.json");
    const node = join(dir, "node");
    const cli = join(dir, "dist", "cli.js");

    writeFileSync(
      claudePath,
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              __agentreel: CLAUDE_HOOK_MARKER,
              hooks: [
                {
                  type: "command",
                  command: buildHookCommand(pinNodePrefix(cli, node), "hook", "PreToolUse", "linux"),
                },
              ],
            },
          ],
        },
      }),
    );

    _setHookConfigPathsForTests([claudePath]);
    expect(isProtectedPath(node)).toBe(true);
    expect(isProtectedPath(cli)).toBe(true);
  });
});

describe("postIngest error diagnostics", () => {
  it("includes reason and field in IngestError message for 400 invalid-payload", async () => {
    const fetchImpl = vi.fn(async () =>
      new Response(
        JSON.stringify({
          ok: false,
          error: "invalid-payload",
          reason: "invalid-session-field",
          field: "ended_at",
        }),
        { status: 400, headers: { "content-type": "application/json" } },
      ),
    );

    await expect(
      postIngest(
        { apiBaseUrl: "https://agentreel.dev", apiKey: "ar_live_test" },
        { sessions: [], events: [] },
        { fetchImpl },
      ),
    ).rejects.toThrow("invalid-payload (invalid-session-field: ended_at)");
  });
});
