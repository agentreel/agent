/**
 * Org policy command allowlist matching (policy.allow.commands).
 *
 * A command is exempt from every policy rule only when EVERY segment of it is
 * allowed by some entry. Anything this parser cannot model safely is not
 * exempt (fail closed), so the normal rules still run.
 *
 * Tokenization (a deliberately small subset of POSIX shell):
 * - Words split on unquoted spaces and tabs.
 * - Segments split on unquoted `;`, `&`, `&&`, `|`, `||`, `|&` and newlines.
 *   An `&` right after `>` or `<`, or right before `>`, is part of a
 *   redirection (`2>&1`, `&>file`), not a separator.
 * - Single quotes are literal. Double quotes are literal except that `\`
 *   escapes `"`, `\`, `$`, backtick and newline. Outside quotes `\` makes the
 *   next character literal and `\` + newline is a line continuation. Quotes
 *   join with adjacent text: `'git' status` and `g"i"t status` are the words
 *   git, status. Quoted separators are data: `echo "git; rm"` is one segment
 *   with the words echo, `git; rm`.
 * - A word that contains an unquoted or double-quoted `$` expansion
 *   (`$VAR`, `${VAR}`) has an unknown value and never equals an entry word.
 *   It may still appear after the matched prefix.
 *
 * Fail closed (the whole command is not exempt):
 * - command substitution `$(...)`, `$((...))` and backticks, even quoted;
 * - unquoted `(` or `)`: subshells, process substitution `<(...)`, `>(...)`;
 * - heredocs and herestrings (`<<`, `<<<`);
 * - an unquoted `#` that starts a word (a comment);
 * - unbalanced quotes or a trailing backslash;
 * - a `|`, `||`, `&&` or `|&` with an empty side.
 *
 * Plain entries are tokenized the same way and must be a single segment with
 * no expansions; otherwise they never match. An entry matches a segment when
 * the entry's words are a prefix of the segment's words: `git status` matches
 * `git status -s`, and `git` matches `git push` but never `gitx`, `agit`,
 * `/usr/bin/git` or `cat .gitconfig`. Leading `VAR=value` assignments are not
 * skipped, so `FOO=1 git push` does not match `git` (fail closed).
 *
 * Glob entries (containing `*` or `?`) keep the existing matchGlob semantics
 * but are applied to each segment's trimmed source text, not the whole
 * command.
 */

export type CommandMatchGlob = (text: string, pattern: string) => boolean;

export interface ParsedSegment {
  /** The segment's source text, trimmed of surrounding whitespace. */
  raw: string;
  /** Words after quote removal. null marks a word with a `$` expansion. */
  words: Array<string | null>;
}

const OPERAND_REQUIRED = new Set(["|", "||", "&&", "|&"]);

/**
 * Splits a command into segments of words. Returns null when the command uses
 * anything this parser does not model (see the module comment).
 */
export function parseCommandSegments(command: string): ParsedSegment[] | null {
  const segments: ParsedSegment[] = [];
  let words: Array<string | null> = [];
  let word = "";
  let inWord = false;
  let dynamic = false;
  let segStart = 0;
  let prevOp: string | null = null;
  const n = command.length;

  const endWord = (): void => {
    if (inWord) words.push(dynamic ? null : word);
    word = "";
    inWord = false;
    dynamic = false;
  };

  // Returns false when an operator that needs operands has an empty side.
  const endSegment = (end: number, op: string | null): boolean => {
    endWord();
    if (words.length === 0) {
      if (op !== null && OPERAND_REQUIRED.has(op)) return false;
      if (prevOp !== null && OPERAND_REQUIRED.has(prevOp)) return false;
    } else {
      segments.push({ raw: command.slice(segStart, end).trim(), words });
    }
    words = [];
    prevOp = op;
    return true;
  };

  // Handles `$` at index i (unquoted or inside double quotes).
  // Returns -1 to fail closed, otherwise the number of characters consumed.
  const dollar = (i: number): number => {
    const next = command[i + 1];
    if (next === "(") return -1;
    if (next === "{" || (next !== undefined && /[A-Za-z0-9_@*#?$!-]/.test(next))) {
      dynamic = true;
      inWord = true;
      word += "$";
      return 1;
    }
    // A lone `$` is literal.
    word += "$";
    inWord = true;
    return 1;
  };

  // True when the previous character was an unquoted, unescaped `>` or `<`.
  let redirPending = false;
  let i = 0;
  while (i < n) {
    const ch = command[i]!;
    const afterRedir = redirPending;
    redirPending = false;

    if (ch === " " || ch === "\t") {
      endWord();
      i++;
      continue;
    }

    if (ch === "\n") {
      if (!endSegment(i, "\n")) return null;
      i++;
      segStart = i;
      continue;
    }

    if (ch === ";") {
      if (!endSegment(i, ";")) return null;
      i++;
      segStart = i;
      continue;
    }

    if (ch === "|") {
      let op = "|";
      if (command[i + 1] === "|") op = "||";
      else if (command[i + 1] === "&") op = "|&";
      if (!endSegment(i, op)) return null;
      i += op.length;
      segStart = i;
      continue;
    }

    if (ch === "&") {
      const redirect = afterRedir || command[i + 1] === ">";
      if (redirect) {
        word += ch;
        inWord = true;
        i++;
        continue;
      }
      const op = command[i + 1] === "&" ? "&&" : "&";
      if (!endSegment(i, op)) return null;
      i += op.length;
      segStart = i;
      continue;
    }

    if (ch === "(" || ch === ")" || ch === "`") return null;

    if (ch === "<" && command[i + 1] === "<") return null;

    if (ch === "#" && !inWord) return null;

    if (ch === "\\") {
      if (i + 1 >= n) return null;
      if (command[i + 1] === "\n") {
        i += 2;
        continue;
      }
      word += command[i + 1]!;
      inWord = true;
      i += 2;
      continue;
    }

    if (ch === "'") {
      const close = command.indexOf("'", i + 1);
      if (close < 0) return null;
      word += command.slice(i + 1, close);
      inWord = true;
      i = close + 1;
      continue;
    }

    if (ch === '"') {
      inWord = true;
      i++;
      let closed = false;
      while (i < n) {
        const c = command[i]!;
        if (c === '"') {
          closed = true;
          i++;
          break;
        }
        if (c === "`") return null;
        if (c === "\\") {
          const e = command[i + 1];
          if (e === undefined) return null;
          if (e === "\n") {
            i += 2;
            continue;
          }
          if (e === '"' || e === "\\" || e === "$" || e === "`") {
            word += e;
            i += 2;
            continue;
          }
          word += c;
          i++;
          continue;
        }
        if (c === "$") {
          const used = dollar(i);
          if (used < 0) return null;
          i += used;
          continue;
        }
        word += c;
        i++;
      }
      if (!closed) return null;
      continue;
    }

    if (ch === "$") {
      const used = dollar(i);
      if (used < 0) return null;
      i += used;
      continue;
    }

    word += ch;
    inWord = true;
    redirPending = ch === ">" || ch === "<";
    i++;
  }

  if (!endSegment(n, null)) return null;
  return segments;
}

function hasGlobChars(s: string): boolean {
  return s.includes("*") || s.includes("?");
}

/** Words of a plain entry, or null when the entry can never match. */
function entryWords(entry: string): string[] | null {
  const parsed = parseCommandSegments(entry);
  if (!parsed || parsed.length !== 1) return null;
  const words = parsed[0]!.words;
  if (words.length === 0 || words.some((w) => w === null)) return null;
  return words as string[];
}

function wordsArePrefix(prefix: string[], words: Array<string | null>): boolean {
  if (prefix.length > words.length) return false;
  for (let k = 0; k < prefix.length; k++) {
    if (words[k] !== prefix[k]) return false;
  }
  return true;
}

/**
 * True when every segment of the command is allowed by at least one entry.
 * Anything that fails to parse is not allowed.
 */
export function isCommandAllowedByList(
  command: string | undefined,
  allowedCommands: string[],
  matchGlob: CommandMatchGlob,
): boolean {
  if (!command || allowedCommands.length === 0) return false;
  const plain: string[][] = [];
  const globs: string[] = [];
  for (const entry of allowedCommands) {
    if (!entry) continue;
    if (hasGlobChars(entry)) {
      globs.push(entry);
    } else {
      const w = entryWords(entry);
      if (w) plain.push(w);
    }
  }
  if (plain.length === 0 && globs.length === 0) return false;

  const segments = parseCommandSegments(command);
  if (!segments || segments.length === 0) return false;

  for (const seg of segments) {
    const allowed =
      plain.some((w) => wordsArePrefix(w, seg.words)) ||
      globs.some((g) => matchGlob(seg.raw, g));
    if (!allowed) return false;
  }
  return true;
}

/**
 * Entries that would have exempted the command under the previous rule
 * (substring match for plain entries, whole-command glob) but do not exempt
 * it now. legacyGlobs=false models the old local Guard rule, which had no
 * globs and matched every entry as a substring. Empty when the command is exempt under the current rule.
 *
 * TODO(#61): remove after one release, together with the warning in
 * enforce.ts, once admins have had a release to fix their entries.
 */
export function legacyOnlyCommandAllowEntries(
  command: string | undefined,
  allowedCommands: string[],
  matchGlob: CommandMatchGlob,
  legacyGlobs: boolean = true,
): string[] {
  if (!command || allowedCommands.length === 0) return [];
  const legacy: string[] = [];
  for (const entry of allowedCommands) {
    if (!entry) continue;
    const old =
      legacyGlobs && hasGlobChars(entry) ? matchGlob(command, entry) : command.includes(entry);
    if (old) legacy.push(entry);
  }
  if (legacy.length === 0) return [];
  if (isCommandAllowedByList(command, allowedCommands, matchGlob)) return [];
  return legacy;
}

// TODO(#61): remove after one release, with legacyOnlyCommandAllowEntries.
const warnedLegacyEntries = new Set<string>();

/**
 * Returns the entries not yet warned about for this source in this process
 * and marks them warned, so each legacy entry is logged once per process
 * rather than on every evaluation. source keeps the org policy and the local
 * Guard config apart when both contain the same entry.
 */
export function takeUnwarnedLegacyEntries(
  source: "policy" | "guard",
  entries: string[],
): string[] {
  const fresh: string[] = [];
  for (const entry of entries) {
    const key = `${source}\u0000${entry}`;
    if (warnedLegacyEntries.has(key)) continue;
    warnedLegacyEntries.add(key);
    fresh.push(entry);
  }
  return fresh;
}

/** Test hook: forget which legacy entries were already warned about. */
export function resetLegacyAllowWarnings(): void {
  warnedLegacyEntries.clear();
}
