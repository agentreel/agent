import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, resolve } from "node:path";

/**
 * The one list of credential file paths. Guard (SECRET004 file reads,
 * shell exfiltration classifiers) and capture (Cursor watcher, Claude and
 * Cursor hooks) all ask this module, so a path that Guard calls a secret
 * is never captured with its contents.
 *
 * This is the union of the two lists that used to live in guard/rules.ts
 * (SECRET004) and guard/shell-normalize.ts (isSecretPath), so every path
 * either of them matched still matches.
 *
 * Matching is case-insensitive (macOS and Windows file systems usually
 * are) and runs on forward-slash paths.
 */

/** Template files that never hold real values. */
const ENV_TEMPLATE = /(^|\/)\.env\.(example|sample|template|dist)$/i;

/** Rules that only match a path with a literal "." in it (see the shell fast path). */
const DOTTED_RULES: readonly RegExp[] = [
  /(^|\/)\.env(\.[^/]*)?$/i,
  /(^|\/)\.ssh\/(id_[^/]+|identity|config|authorized_keys)$/i,
  /(^|\/)\.aws\/(credentials|config)$/i,
  /(^|\/)\.gnupg\//i,
  /\.(pem|ppk|key|p12|pfx)$/i,
  /(^|\/)\.(netrc|npmrc|pypirc)$/i,
  /(^|\/)\.(kube\/config|docker\/config\.json)$/i,
  /(^|\/)(credentials\.json|service-account[^/]*\.json)$/i,
];

/**
 * Bare credential file names (issue #53): names with no dot and no
 * directory that only become secret paths when resolved against a cwd
 * inside a credential directory (`cat id_rsa` with cwd ~/.ssh,
 * `cat credentials` with cwd ~/.aws). Shape gate only: the call site
 * resolves the name against its cwd and re-checks the resolved text with
 * isSecretFilePath. Deliberately narrow, because it runs on every dotless
 * shell word: a word like `notes` or `backup` must not pay a resolve.
 * The names mirror the ones DOTTED_RULES lists under .ssh/ and .aws/.
 */
const BARE_SECRET_NAME = /^(id_[^/\\]+|identity|config|authorized_keys|credentials)$/i;

/** True when `raw` is a bare credential file name (shape only, no cwd). */
export function isBareSecretName(raw: string): boolean {
  if (typeof raw !== "string") return false;
  return BARE_SECRET_NAME.test(raw);
}

/**
 * Production credential files by name (prod-db-secret.json, prod_token).
 * Only applied to known file paths: as a shell word it would match
 * branch names and variable names.
 */
const PROD_CREDENTIAL_NAME =
  /(^|\/)[^/]*prod[^/]*(credential|secret|token|key)[^/]*(\.(json|ya?ml|toml|ini|conf|env|txt|key))?$/i;
const SOURCE_FILE = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|md)$/i;

export type SecretPathKind = "file" | "word";

/** Longest path we bother matching. Longer input is not a real path. */
const MAX_PATH = 4096;

/**
 * True when `raw` names a credential file, by its text alone.
 * `kind: "file"` (default) is for a value known to be a file path;
 * `kind: "word"` is for a shell word and skips the name heuristic.
 */
export function isSecretFilePath(raw: string, kind: SecretPathKind = "file"): boolean {
  if (typeof raw !== "string") return false;
  const p = raw.trim().replace(/\\/g, "/");
  if (p.length === 0 || p.length > MAX_PATH) return false;
  if (ENV_TEMPLATE.test(p)) return false;
  for (const re of DOTTED_RULES) if (re.test(p)) return true;
  if (kind === "file" && PROD_CREDENTIAL_NAME.test(p) && !SOURCE_FILE.test(p)) return true;
  return false;
}

export interface ResolveOptions {
  /** Base for a relative path. Default: process.cwd(). */
  cwd?: string;
  /** Injectable for tests. Default: fs.realpathSync. */
  realpath?: (p: string) => string;
  home?: string;
}

function expandHome(p: string, home: string): string {
  if (p === "~") return home;
  if (p.startsWith("~/") || p.startsWith("~\\")) return home + p.slice(1);
  return p;
}

/**
 * True when `path`, its absolute form, or the file it resolves to through
 * symlinks is a credential file. A symlink named notes.txt that points at
 * .env is a secret; so is a link named .env that points anywhere. A path
 * that does not exist (or cannot be resolved) is judged by its text.
 */
export function isSecretFileResolved(path: string, opts: ResolveOptions = {}): boolean {
  if (typeof path !== "string" || path.length === 0 || path.length > MAX_PATH) return false;
  if (isSecretFilePath(path)) return true;
  const home = opts.home ?? homedir();
  const expanded = expandHome(path.trim(), home);
  const abs = isAbsolute(expanded) ? expanded : resolve(opts.cwd ?? process.cwd(), expanded);
  if (isSecretFilePath(abs)) return true;
  const real = opts.realpath ?? realpathSync;
  try {
    const target = real(abs);
    if (target !== abs && isSecretFilePath(target)) return true;
  } catch {
    // Missing or unreadable: the text checks above are all we have.
  }
  return false;
}
