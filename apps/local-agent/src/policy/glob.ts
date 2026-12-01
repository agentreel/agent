/**
 * Glob and path allowlist matching shared by the policy evaluator and the
 * local Guard matcher. Kept free of other imports so src/guard/matcher.ts can
 * use it without a cycle through eval.ts.
 */

interface GlobToken {
  kind: "char" | "any_char" | "star" | "globstar" | "globstar_slash";
  char?: string;
}

function tokenizeGlob(pattern: string, pathAware: boolean): GlobToken[] {
  const tokens: GlobToken[] = [];
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "*") {
      let stars = 0;
      while (i < pattern.length && pattern[i] === "*") {
        stars++;
        i++;
      }
      if (pathAware && stars >= 2) {
        if (pattern[i] === "/") {
          tokens.push({ kind: "globstar_slash" });
          i++;
        } else {
          tokens.push({ kind: "globstar" });
        }
      } else if (pathAware) {
        tokens.push({ kind: "star" });
      } else {
        tokens.push({ kind: "globstar" });
      }
    } else if (ch === "?") {
      tokens.push({ kind: "any_char" });
      i++;
    } else {
      tokens.push({ kind: "char", char: ch });
      i++;
    }
  }
  return tokens;
}

/**
 * Linear-time glob matcher (no regex backtracking).
 * When pathAware is true: "*" matches non-"/" chars, "**" matches any chars,
 * "**\/" matches zero or more path segments, and "?" matches one non-"/" char.
 * When pathAware is false: "*" and "**" match any chars and "?" matches one char.
 */
export function matchGlob(
  text: string,
  pattern: string,
  caseSensitive: boolean = true,
  pathAware: boolean = true,
): boolean {
  const s = caseSensitive ? text : text.toLowerCase();
  const p = caseSensitive ? pattern : pattern.toLowerCase();
  const tokens = tokenizeGlob(p, pathAware);

  const m = tokens.length;
  const n = s.length;

  let prev = new Uint8Array(n + 1);
  prev[0] = 1;

  for (let ti = 0; ti < m; ti++) {
    const tok = tokens[ti]!;
    const curr = new Uint8Array(n + 1);

    if (tok.kind === "globstar") {
      let matched = false;
      for (let j = 0; j <= n; j++) {
        if (prev[j]) matched = true;
        if (matched) curr[j] = 1;
      }
    } else if (tok.kind === "globstar_slash") {
      let seenPrefix = false;
      for (let j = 0; j <= n; j++) {
        if (prev[j]) {
          curr[j] = 1;
          seenPrefix = true;
        }
        if (seenPrefix && j > 0 && s[j - 1] === "/") {
          curr[j] = 1;
        }
      }
    } else if (tok.kind === "star") {
      let matched = false;
      for (let j = 0; j <= n; j++) {
        if (j > 0 && s[j - 1] === "/") {
          matched = false;
        }
        if (prev[j]) matched = true;
        if (matched) curr[j] = 1;
      }
    } else if (tok.kind === "any_char") {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && (!pathAware || s[j - 1] !== "/")) {
          curr[j] = 1;
        }
      }
    } else {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && s[j - 1] === tok.char) {
          curr[j] = 1;
        }
      }
    }

    prev = curr;
  }

  return prev[n] === 1;
}

export function hasGlobChars(s: string): boolean {
  return s.includes("*") || s.includes("?");
}

/** matchGlob for command allowlist entries: not path-aware, case-sensitive. */
export function matchCommandGlob(text: string, pattern: string): boolean {
  return matchGlob(text, pattern, true, false);
}

/**
 * Path allowlist semantics shared by policy.allow.paths and the local Guard
 * allowlists.paths: a glob entry (`*` or `?`) uses path-aware matchGlob; an
 * entry ending in a separator is a prefix; any other entry matches the path
 * itself or anything under it at a separator boundary (`/repo` matches
 * `/repo` and `/repo/src`, never `/repo2`). separators defaults to `/`; the
 * Guard cwd check also passes `\` on Windows.
 */
export function isPathAllowedByList(
  filePath: string | undefined,
  allowedPaths: string[] | undefined,
  separators: readonly string[] = ["/"],
): boolean {
  if (!filePath || !allowedPaths || allowedPaths.length === 0) return false;
  for (const allowed of allowedPaths) {
    if (!allowed) continue;
    if (hasGlobChars(allowed)) {
      if (matchGlob(filePath, allowed, true, true)) return true;
    } else if (separators.some((sep) => allowed.endsWith(sep))) {
      if (filePath.startsWith(allowed)) return true;
    } else if (
      filePath === allowed ||
      separators.some((sep) => filePath.startsWith(`${allowed}${sep}`))
    ) {
      return true;
    }
  }
  return false;
}

