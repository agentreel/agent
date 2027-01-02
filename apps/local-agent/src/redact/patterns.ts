// Order matters. Multiline / specific patterns first, generic last.

export interface RedactionRule {
  name: string;
  re: RegExp;
  replacement: string | ((match: string) => string);
}

export const PATTERNS: RedactionRule[] = [
  // PEM-encoded private keys (multiline, must run early)
  {
    name: "pem-private-key",
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g,
    replacement: "[REDACTED:private-key]",
  },

  // Secret file paths in commands (SSH keys, AWS credentials, .env files)
  {
    name: "secret-file-path",
    re: /[~\/][^\s]*\.(ssh\/(?:id_[a-z]+|identity|config|known_hosts)|aws\/credentials|env|gnupg\/[^\s]*|pem|ppk|key)\b/gi,
    replacement: "[REDACTED:secret-file]",
  },

  // Credentials inside URLs: postgres://user:pass@host, mongodb+srv://...,
  // redis://:pass@host, amqp://, https://user:token@github.com/... Keeps
  // the scheme, user and host so the replay still says where it connected.
  {
    name: "url-credentials",
    re: /\b([a-z][a-z0-9+.\-]{1,30}:\/\/)([^\s:@\/"'`]*):([^\s@\/"'`]+)@/gi,
    replacement: (m: string) => {
      const inner = /^([a-z][a-z0-9+.\-]{1,30}:\/\/)([^\s:@\/"'`]*):([^\s@\/"'`]+)@$/i.exec(m);
      if (!inner) return "[REDACTED:url-credentials]@";
      const [, scheme, user, pass] = inner;
      if (pass === "[REDACTED:password]") return m;
      return `${scheme}${user}:[REDACTED:password]@`;
    },
  },

  // Authorization: Bearer <token> / Basic <base64> (headers, curl -H, code)
  {
    name: "auth-scheme",
    re: /\b(Bearer|Basic|Token|Bot)(\s+)(?!\[REDACTED)[A-Za-z0-9._~+\/=\-]{8,}/g,
    replacement: (m: string) => {
      const inner = /^(\w+)(\s+)/.exec(m);
      return `${inner?.[1] ?? "Bearer"}${inner?.[2] ?? " "}[REDACTED:auth-token]`;
    },
  },
  // Other auth headers with a bare value: "X-Api-Key: abc", "Authorization: abc"
  {
    name: "auth-header",
    re: /\b((?:Proxy-)?Authorization|X-Api-Key|Api-Key|X-Auth-Token|X-Access-Token|Private-Token|X-Goog-Api-Key)(["']?\s*[:=]\s*["']?)(?!\[REDACTED|Bearer\b|Basic\b|Token\b|Bot\b)([^\s"',;]{8,})/gi,
    replacement: (m: string) => {
      const inner = /^([A-Za-z-]+)(["']?\s*[:=]\s*["']?)/.exec(m);
      return `${inner?.[1] ?? ""}${inner?.[2] ?? ": "}[REDACTED:auth-header]`;
    },
  },

  // AWS secret access key next to its name (env, ~/.aws/credentials, JSON, YAML)
  {
    name: "aws-secret-access-key",
    re: /\b(aws_secret_access_key|AWS_SECRET_ACCESS_KEY|SecretAccessKey|secretAccessKey|aws_secret_key)(["']?\s*[:=]\s*["']?)([A-Za-z0-9\/+=]{40})\b/g,
    replacement: (m: string) => {
      const inner = /^(\w+)(["']?\s*[:=]\s*["']?)/.exec(m);
      return `${inner?.[1] ?? ""}${inner?.[2] ?? "="}[REDACTED:aws-secret]`;
    },
  },

  // password="...", "password": "..." (quoted values, including JSON)
  {
    name: "password-quoted",
    re: /(["']?)(password|passwd|pwd|secret|client_secret)\1(\s*[:=]\s*)(["'])(?!\[REDACTED)([^"']{3,}?)\4/gi,
    replacement: (m: string) => {
      const inner = /(["']?)(password|passwd|pwd|secret|client_secret)\1(\s*[:=]\s*)(["'])/i.exec(m);
      if (!inner) return "[REDACTED:password]";
      return `${inner[1]}${inner[2]}${inner[1]}${inner[3]}${inner[4]}[REDACTED:password]${inner[4]}`;
    },
  },
  // password=..., password: ... (unquoted values, excludes TypeScript type annotations)
  {
    name: "password-unquoted",
    re: /\b(password|passwd|pwd|secret|client_secret)(\s*[:=]\s*)(?!\[REDACTED|string\b|number\b|boolean\b|any\b|unknown\b|null\b)([^\s"'&;,\n]{3,})/gi,
    replacement: (m: string) => {
      const inner = /^(\w+)(\s*[:=]\s*)/i.exec(m);
      return `${inner?.[1] ?? ""}${inner?.[2] ?? ""}[REDACTED:password]`;
    },
  },
  {
    name: "password-flag",
    re: /(--password|--passwd|--token|--api-key|--secret)(=|\s+)(?!\[REDACTED)([^\s"']{3,})/gi,
    replacement: (m: string) => {
      const inner = /^(--[\w-]+)(=|\s+)/.exec(m);
      return `${inner?.[1] ?? ""}${inner?.[2] ?? "="}[REDACTED:password]`;
    },
  },

  // JWT (header.payload.signature) — eyJ-prefixed base64url segments
  {
    name: "jwt",
    re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: "[REDACTED:jwt]",
  },

  // GitHub fine-grained PATs (84 chars after prefix is the official format)
  {
    name: "github-fine-grained-pat",
    re: /\bgithub_pat_[A-Za-z0-9_]{82,}\b/g,
    replacement: "[REDACTED:gh-fine-pat]",
  },
  // GitHub OAuth, PAT, app, server, refresh tokens
  {
    name: "github-token",
    re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g,
    replacement: "[REDACTED:gh-token]",
  },

  // Anthropic
  {
    name: "anthropic-key",
    re: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{40,}\b/g,
    replacement: "[REDACTED:anthropic-key]",
  },

  // OpenAI (sk-proj-..., sk-svcacct-..., legacy sk-...)
  {
    name: "openai-key",
    re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{8,}\b/g,
    replacement: "[REDACTED:openai-key]",
  },

  // Stripe
  {
    name: "stripe-secret",
    re: /\bsk_(?:test|live)_[A-Za-z0-9]{16,}\b/g,
    replacement: "[REDACTED:stripe-secret]",
  },
  {
    name: "stripe-restricted",
    re: /\brk_(?:test|live)_[A-Za-z0-9]{16,}\b/g,
    replacement: "[REDACTED:stripe-restricted]",
  },
  {
    name: "stripe-publishable",
    re: /\bpk_(?:test|live)_[A-Za-z0-9]{16,}\b/g,
    replacement: "[REDACTED:stripe-publishable]",
  },
  {
    name: "stripe-webhook",
    re: /\bwhsec_[A-Za-z0-9]{32,}\b/g,
    replacement: "[REDACTED:stripe-webhook]",
  },

  // AWS access key IDs (and STS / temporary forms)
  {
    name: "aws-access-key-id",
    re: /\b(?:AKIA|ASIA|AGPA|AROA|AIDA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/g,
    replacement: "[REDACTED:aws-key-id]",
  },

  // Slack tokens (bot, user, app-level, config) and incoming webhooks
  {
    name: "slack-token",
    re: /\bxox[baprse]-[A-Za-z0-9-]{10,}\b/g,
    replacement: "[REDACTED:slack-token]",
  },
  {
    name: "slack-app-token",
    re: /\bxapp-\d-[A-Za-z0-9-]{10,}\b/g,
    replacement: "[REDACTED:slack-token]",
  },
  {
    name: "slack-webhook",
    re: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_\/-]{20,}/g,
    replacement: "https://hooks.slack.com/[REDACTED:slack-webhook]",
  },

  // Google API keys
  {
    name: "google-api-key",
    re: /\bAIza[A-Za-z0-9_-]{35}\b/g,
    replacement: "[REDACTED:google-api-key]",
  },

  // AgentReel keys: personal API keys (ar_live_, base64url body) and org
  // ingest tokens (ar_org_, base62). ar_test_ is not issued today; it is
  // matched too so a future test-mode key is never uploaded in the clear.
  {
    name: "agentreel-key",
    re: /\bar_(?:live|test|org)_[A-Za-z0-9_-]{16,}/g,
    replacement: "[REDACTED:agentreel-key]",
  },

  // npm tokens
  {
    name: "npm-token",
    re: /\bnpm_[A-Za-z0-9]{36}\b/g,
    replacement: "[REDACTED:npm-token]",
  },

  // dotenv-style KEY=VALUE on its own line, where the KEY name looks sensitive.
  // This is a fallback for arbitrary secrets that don't match a specific
  // provider pattern. Captures the key, replaces the value.
  {
    name: "dotenv-secret",
    re: /^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*?(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|API|AUTH|CREDENTIAL|PRIVATE|SESSION|COOKIE|BEARER|DSN)[A-Z0-9_]*\s*=\s*)(['"]?)([^\n'"]{4,})\2/gm,
    replacement: (m: string) => {
      // m is the full match; we keep the "KEY=" and quote, replace the value.
      // Re-run a small regex against m to preserve the prefix.
      const inner =
        /^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=\s*)(['"]?)([^\n'"]{4,})\2/.exec(m);
      if (!inner) return "[REDACTED:dotenv-secret]";
      const [, prefix, quote] = inner;
      return `${prefix ?? ""}${quote ?? ""}[REDACTED:dotenv-secret]${quote ?? ""}`;
    },
  },

  // Assignments whose KEY NAME is sensitive, in any case: `api_key=VALUE`,
  // `export api_key=VALUE`, inline and query-string forms. dotenv-secret
  // above only matches UPPERCASE keys, so lowercase `api_key=...` used to
  // slip through. The key name is tested against SENSITIVE_KEY_RE and the
  // match is returned unchanged for non-sensitive keys, so ordinary
  // `monkey=value123` assignments survive. The TS-type lookahead keeps
  // `api_key: string;` declarations intact; the value charset stops at &, ;,
  // comma, quote or whitespace so `login?api_key=abc&x=1` redacts only the
  // secret. The (?!\[REDACTED ...) guard keeps values earlier patterns
  // already redacted stable (idempotency); Bearer/Basic/Token/Bot mirror
  // auth-header's guard set so the "Authorization: Bearer [REDACTED:...]"
  // output of auth-scheme is not rewritten into a by-key-name marker.
  // The key-length cap (1 + {0,63}) is insurance here: the leading \b already
  // confines this pattern's backtracking to word boundaries.
  {
    name: "sensitive-name-assignment",
    re: /\b([A-Za-z][A-Za-z0-9_.\-]{0,63})(\s*[=:]\s*)(?!\[REDACTED|Bearer\b|Basic\b|Token\b|Bot\b|string\b|number\b|boolean\b|any\b|unknown\b|null\b|undefined\b)([^\s"'&;,\n]{4,})/g,
    replacement: (m: string) => {
      const inner = /^([A-Za-z][A-Za-z0-9_.\-]{0,63})(\s*[=:]\s*)/.exec(m);
      if (!inner) return m;
      const [, key, sep] = inner;
      if (key && SENSITIVE_KEY_RE.test(key)) return `${key}${sep ?? ""}[REDACTED:by-key-name]`;
      return m;
    },
  },

  // Quoted pairs with quoted values: `"api_key": "VALUE"`, JSON, YAML and
  // shell `api_key="my secret"` style (the key's quotes, when present, are
  // tied by a backreference). Stringified JSON inside plain strings never
  // reaches the parsed-object walker in scrubAny, so this catches it here.
  // Non-sensitive keys like `"note": "hello world"` are returned unchanged,
  // and URLs such as https://example.com:8080/path never match because no
  // quote follows the colon. The (?!\[REDACTED) guard keeps values already
  // redacted by password-quoted, auth-header, agentreel-key etc. stable.
  // ReDoS guards (security audit): the key charset is capped at 64 chars AND
  // the match may not sit inside a word/dot/dash run (negative lookbehind).
  // Without them the greedy key charset backtracks quadratically on long
  // word-character runs — a 100 KB alnum blob took ~9 s uncapped and still
  // multiple seconds with the cap alone — blocking the synchronous hook path.
  // The lookbehind leaves one start position per run, so scrubbing is linear.
  // Real key names never approach 64 chars and always follow {, comma,
  // whitespace, = or a quote, so both guards cost nothing for the forms this
  // pattern exists to catch.
  {
    name: "sensitive-json-pair",
    re: /(?<![A-Za-z0-9_.\-])(\s*["']?)([A-Za-z][A-Za-z0-9_.\-]{0,63})\1(\s*[=:]\s*)(["'])(?!\[REDACTED)([^"'\n]{4,})\4/g,
    replacement: (m: string) => {
      const inner = /^(\s*["']?)([A-Za-z][A-Za-z0-9_.\-]{0,63})\1(\s*[=:]\s*)(["'])/.exec(m);
      if (!inner) return m;
      const [, q1, key, sep, q2] = inner;
      if (key && SENSITIVE_KEY_RE.test(key)) {
        return `${q1 ?? ""}${key}${q1 ?? ""}${sep ?? ""}${q2 ?? ""}[REDACTED:by-key-name]${q2 ?? ""}`;
      }
      return m;
    },
  },

  // Email addresses
  {
    name: "email",
    re: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED:email]",
  },

  // IPv4 — validates each octet is 0-255 to cut version-string false positives.
  // Skips three benign forms below in the post-filter.
  {
    name: "ipv4",
    re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b/g,
    replacement: (m: string) => {
      if (m === "0.0.0.0" || m === "127.0.0.1" || m === "255.255.255.255") return m;
      return "[REDACTED:ip]";
    },
  },
];

// Sensitive key-name shapes used by the recursive object walker. If an
// object's key name matches AND the value is a non-trivial string, we redact
// the whole value regardless of provider-pattern match.
// Names that almost-always carry a secret value. Avoid generic words like
// `session` (matches `session_id`) or bare `token` (matches `csrf_token`
// inputs that are themselves not sensitive in our context).
export const SENSITIVE_KEY_RE =
  /(?:^|[_\-.])(?:api[_-]?key|access[_-]?token|secret|password|passwd|pwd|authorization|bearer|credential|private[_-]?key|client[_-]?secret|webhook[_-]?secret|service[_-]?account|refresh[_-]?token)(?:$|[_\-.])/i;
