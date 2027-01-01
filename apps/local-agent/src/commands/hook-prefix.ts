// Choice of the command prefix written into Claude Code and Cursor hooks by
// `agentreel init`. Kept free of git/npm I/O so it is unit tested directly.
//
// The override branch reuses the hardened normalizer from
// hooks/normalize-hook-command.ts (quote or refuse unquoted shell
// metacharacters); the absolute branch reuses pinNodePrefix from
// hooks/install.ts (pin the Node runtime ahead of the CLI path). The npx
// branch pins the exact running version when — and only when — the version
// matches the strict release grammar the publish guard enforces, so hooks
// never pin a version that could not have been published.

import { pinNodePrefix } from "../hooks/install.js";
import { normalizeHookCommandOverride } from "../hooks/normalize-hook-command.js";
import { tokenize } from "../hooks/hook-command.js";
import { PACKAGE_NAME } from "../version.js";

// The strict release grammar, identical to RELEASE_VERSION_RE in
// scripts/release-channel.mjs (the canonical source): X.Y.Z, X.Y.Z-alpha.N
// or X.Y.Z-beta.N, no leading zeros, N is 1-999999999, no other prerelease
// ids and no build metadata. A sync test in test/release-channel.test.ts
// asserts the two regex sources stay byte-identical, so this file cannot
// drift back to a looser grammar than the publish guard accepts.
export const RELEASE_VERSION_RE =
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(alpha|beta)\.([1-9][0-9]{0,8}))?$/;

const NPX_BIN_RE = /^(npx|bunx)(\.cmd|\.exe)?$/i;

export type HookPrefixMode = "absolute" | "npx";

export interface HookPrefixInput {
  /** AGENTREEL_HOOK_COMMAND, when set (raw, as the user typed it). */
  hookCommandOverride?: string;
  /** True when the running CLI lives in an npx temp dir. */
  isEphemeral: boolean;
  /** Absolute path to the running CLI (unquoted). */
  absolutePath: string;
  /** Node runtime to pin ahead of the CLI path; defaults to process.execPath. */
  nodePath?: string;
  /** Version baked into the running CLI. */
  version: string;
}

/**
 * The npx hook prefix, pinned to the exact running version so a user who ran
 * `npx @agentreel/agent@beta init` keeps running that beta from their hooks
 * instead of drifting to whatever `latest` is later. Unpinned for anything
 * the publish guard would not accept as a release version — build
 * placeholders like "dev" or "test", malformed versions, or prerelease ids
 * outside alpha/beta — because `npx @agentreel/agent@<that>` would not
 * resolve to a published package.
 */
export function npxHookPrefix(version: string): string {
  return RELEASE_VERSION_RE.test(version)
    ? `npx -y ${PACKAGE_NAME}@${version}`
    : `npx -y ${PACKAGE_NAME}`;
}

export function chooseHookPrefix(input: HookPrefixInput): { prefix: string; mode: HookPrefixMode } {
  if (input.hookCommandOverride) {
    // Same slot as the default binary path, or as the ephemeral
    // `npx -y @agentreel/agent` prefix. quotePath the value when it is a
    // path; refuse unquoted metacharacters in a multi-token prefix.
    const prefix = normalizeHookCommandOverride(input.hookCommandOverride, "AGENTREEL_HOOK_COMMAND");
    const first = tokenize(prefix)[0] ?? "";
    const base = first.replace(/\\/g, "/").split("/").pop() ?? "";
    const mode = NPX_BIN_RE.test(base) ? "npx" : "absolute";
    return { prefix, mode };
  }
  if (input.isEphemeral) {
    return { prefix: npxHookPrefix(input.version), mode: "npx" };
  }
  return {
    prefix: pinNodePrefix(input.absolutePath, input.nodePath ?? process.execPath),
    mode: "absolute",
  };
}
