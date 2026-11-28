/**
 * Quote or reject user-supplied hook prefixes (AGENTREEL_HOOK_COMMAND and
 * --hook-command) so they are not concatenated into hook commands unquoted.
 *
 * Docs treat --hook-command as an absolute path to the binary. The env var
 * occupies the same slot as that path or as the ephemeral `npx -y
 * @agentreel/agent` prefix.
 *
 * A value that points at an existing file, or that is a single token (no
 * unquoted whitespace), is always passed through quotePath, including when
 * it contains no spaces. A multi-token prefix is parsed as a command plus
 * arguments: if the remainder after the first token is an existing file, it
 * is treated as one path (so a name with spaces or `;` is not split). Each
 * token is then single-quoted. A token that contains shell metacharacters
 * (; & | ` $ or a newline) and is not an existing file is refused, rather
 * than written into a command that would split or expand.
 */
import { existsSync } from "node:fs";
import { quotePath } from "./install.js";
import { firstTokenEnd, tokenize } from "./hook-command.js";

export class HookCommandOverrideError extends Error {
  readonly source: string;

  constructor(source: string, message: string) {
    super(message);
    this.name = "HookCommandOverrideError";
    this.source = source;
  }
}

const TOKEN_META = /[;&|`$\n\r]/;

function unquoteIfWhollyQuoted(input: string): string | null {
  const t = input.trim();
  if (t.length < 2) return null;
  if (!(t.startsWith("'") || t.startsWith('"'))) return null;
  if (!(t.endsWith("'") || t.endsWith('"'))) return null;
  const tokens = tokenize(t);
  if (tokens.length !== 1) return null;
  return tokens[0]!;
}

function asPath(raw: string): string {
  return unquoteIfWhollyQuoted(raw) ?? raw;
}

/** True when `token` (already unquoted) would split or expand if left bare. */
function tokenHasShellMetacharacters(token: string): boolean {
  return TOKEN_META.test(token);
}

/**
 * Turn a user-supplied hook prefix into a value that is safe to splice into
 * the installed hook command. `source` is the flag or env var name used in
 * error messages.
 */
export function normalizeHookCommandOverride(raw: string, source = "hook command"): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new HookCommandOverrideError(source, `${source} is empty`);
  }

  const unquotedWhole = asPath(trimmed);
  if (existsSync(unquotedWhole) || !/\s/.test(unquotedWhole)) {
    return quotePath(unquotedWhole);
  }

  const end = firstTokenEnd(trimmed);
  const first = asPath(trimmed.slice(0, end).trim());
  const restRaw = trimmed.slice(end).trim();
  if (restRaw && existsSync(asPath(restRaw))) {
    return `${quotePath(first)} ${quotePath(asPath(restRaw))}`;
  }

  // A newline is whitespace to tokenize, so `npx -y pkg\nid` would
  // become four quoted arguments and would not run `id`. Still refuse
  // a raw newline in a multi-token prefix: hook commands should not
  // contain one, and a buried command is too easy to miss.
  if (/[\n\r]/.test(trimmed)) {
    throw new HookCommandOverrideError(
      source,
      `${source} contains unquoted shell metacharacters (; & | \` $ or a newline) that would split or expand the hook command. Pass a single path to the binary, or a command prefix without those characters.`,
    );
  }

  const tokens = tokenize(trimmed);
  for (const token of tokens) {
    if (tokenHasShellMetacharacters(token) && !existsSync(token)) {
      throw new HookCommandOverrideError(
        source,
        `${source} contains unquoted shell metacharacters (; & | \` $ or a newline) that would split or expand the hook command. Pass a single path to the binary, or a command prefix without those characters.`,
      );
    }
  }
  return tokens.map((token) => quotePath(token)).join(" ");
}
