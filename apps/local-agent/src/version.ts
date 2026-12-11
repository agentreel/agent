// Replaced at build time by tsup's `define` (and by vitest's). The fallback
// covers running the sources directly, where the literal isn't substituted.
declare const __AGENTREEL_VERSION__: string;

export const PACKAGE_NAME = "@agentreel/agent";

export const VERSION: string =
  typeof __AGENTREEL_VERSION__ === "string" ? __AGENTREEL_VERSION__ : "dev";
