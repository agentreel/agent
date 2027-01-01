import { describe, expect, it } from "vitest";
import { chooseHookPrefix, npxHookPrefix } from "../src/commands/hook-prefix.js";
import { quotePath } from "../src/hooks/install.js";
import { HookCommandOverrideError } from "../src/hooks/normalize-hook-command.js";

const base = { isEphemeral: true, absolutePath: "/usr/lib/agentreel/dist/cli.js" };

describe("npxHookPrefix", () => {
  it("pins a stable version exactly", () => {
    expect(npxHookPrefix("0.3.0")).toBe("npx -y @agentreel/agent@0.3.0");
  });

  it("pins an alpha prerelease exactly, so hooks never drift to latest", () => {
    expect(npxHookPrefix("0.3.0-alpha.1")).toBe("npx -y @agentreel/agent@0.3.0-alpha.1");
  });

  it("pins a beta prerelease exactly, not the moving @beta dist-tag", () => {
    const prefix = npxHookPrefix("0.3.0-beta.12");
    expect(prefix).toBe("npx -y @agentreel/agent@0.3.0-beta.12");
    expect(prefix).not.toMatch(/@beta$/);
    expect(prefix).not.toMatch(/@latest$/);
  });

  it("pins a double-digit prerelease number exactly", () => {
    expect(npxHookPrefix("0.3.0-alpha.10")).toBe("npx -y @agentreel/agent@0.3.0-alpha.10");
  });

  it("leaves unreleased build placeholders unpinned", () => {
    for (const v of ["dev", "test", "", "0.3", "v0.3.0", "0.3.0 && rm -rf ~", "0.3.0-beta.1;id"]) {
      expect(npxHookPrefix(v)).toBe("npx -y @agentreel/agent");
    }
  });

  it("leaves versions the publish guard would not accept unpinned", () => {
    // The strict grammar (shared with scripts/release-channel.mjs) is what
    // decides "published"; anything else must not be pinned into a hook.
    for (const v of [
      "01.2.3",
      "1.2.3-rc.1",
      "1.2.3-next.1",
      "1.2.3-beta.0",
      "1.2.3-beta.01",
      "1.2.3-beta.1234567890",
      "1.2.3+build.1",
      "1.2.3-BETA.1",
      "0.3.0‐beta.1",
      "0.3.0-bеta.1",
    ]) {
      expect(npxHookPrefix(v)).toBe("npx -y @agentreel/agent");
    }
  });
});

describe("chooseHookPrefix", () => {
  it("uses the pinned npx prefix for an npx install", () => {
    expect(chooseHookPrefix({ ...base, version: "0.3.0-beta.1" })).toEqual({
      prefix: "npx -y @agentreel/agent@0.3.0-beta.1",
      mode: "npx",
    });
  });

  it("falls back to the unpinned npx prefix for an unreleased version", () => {
    expect(chooseHookPrefix({ ...base, version: "dev" })).toEqual({
      prefix: "npx -y @agentreel/agent",
      mode: "npx",
    });
  });

  it("pins the Node runtime ahead of the CLI path for a global or in-tree install", () => {
    expect(
      chooseHookPrefix({ ...base, isEphemeral: false, version: "0.3.0-beta.1", nodePath: "/usr/bin/node" }),
    ).toEqual({
      prefix: `${quotePath("/usr/bin/node")} ${quotePath("/usr/lib/agentreel/dist/cli.js")}`,
      mode: "absolute",
    });
  });

  it("pins process.execPath by default in absolute mode", () => {
    const { prefix, mode } = chooseHookPrefix({ ...base, isEphemeral: false, version: "0.2.9" });
    expect(prefix).toBe(`${quotePath(process.execPath)} ${quotePath("/usr/lib/agentreel/dist/cli.js")}`);
    expect(mode).toBe("absolute");
  });

  it("lets AGENTREEL_HOOK_COMMAND override everything, quoted as a path", () => {
    expect(
      chooseHookPrefix({ ...base, hookCommandOverride: "/opt/agentreel", version: "0.3.0-alpha.2" }),
    ).toEqual({ prefix: quotePath("/opt/agentreel"), mode: "absolute" });
  });

  it("quotes every token of a multi-token override and detects the npx mode", () => {
    expect(
      chooseHookPrefix({ ...base, hookCommandOverride: "npx -y @agentreel/agent", version: "0.3.0" }),
    ).toEqual({
      prefix: `${quotePath("npx")} ${quotePath("-y")} ${quotePath("@agentreel/agent")}`,
      mode: "npx",
    });
  });

  it("ignores an empty AGENTREEL_HOOK_COMMAND", () => {
    expect(chooseHookPrefix({ ...base, hookCommandOverride: "", version: "0.3.0" }).prefix).toBe(
      "npx -y @agentreel/agent@0.3.0",
    );
  });

  it("refuses a whitespace-only AGENTREEL_HOOK_COMMAND", () => {
    expect(() => chooseHookPrefix({ ...base, hookCommandOverride: "   ", version: "0.3.0" })).toThrow(
      HookCommandOverrideError,
    );
  });

  it("refuses unquoted metacharacters in a multi-token AGENTREEL_HOOK_COMMAND", () => {
    expect(() =>
      chooseHookPrefix({ ...base, hookCommandOverride: "npx -y @agentreel/agent; true", version: "0.3.0" }),
    ).toThrow(HookCommandOverrideError);
    expect(() =>
      chooseHookPrefix({ ...base, hookCommandOverride: "npx -y @agentreel/agent\nid", version: "0.3.0" }),
    ).toThrow(HookCommandOverrideError);
  });
});
