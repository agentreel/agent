import { describe, expect, it } from "vitest";
import { PATTERNS } from "../src/redact/patterns.js";
import { scrubAny, scrubString } from "../src/redact/scrubber.js";

// Build fake secrets at runtime so this file never contains a string that
// looks like a real credential to secret scanners.
const rep = (c: string, n: number) => c.repeat(n);

describe("connection strings", () => {
  const cases: Array<[string, string]> = [
    ["postgres://m:Sup3r@db.internal:5432/app", "postgres://m:[REDACTED:password]@db.internal:5432/app"],
    ["postgresql://admin:p%40ss@10.0.0.5/db", "postgresql://admin:[REDACTED:password]@[REDACTED:ip]/db"],
    ["mysql://root:hunter2@localhost:3306/shop", "mysql://root:[REDACTED:password]@localhost:3306/shop"],
    [
      "mongodb+srv://svc:Zx9qL2@cluster0.ab1cd.mongodb.net/prod?retryWrites=true",
      "mongodb+srv://svc:[REDACTED:password]@cluster0.ab1cd.mongodb.net/prod?retryWrites=true",
    ],
    ["redis://:s3cretpw@cache:6379/0", "redis://:[REDACTED:password]@cache:6379/0"],
    ["amqp://guest:guestpw@rabbit:5672/", "amqp://guest:[REDACTED:password]@rabbit:5672/"],
    ["https://bot:tok123456@github.com/org/repo.git", "https://bot:[REDACTED:password]@github.com/org/repo.git"],
  ];
  for (const [input, expected] of cases) {
    it(input.split(":")[0]!, () => expect(scrubString(input)).toBe(expected));
  }

  it("catches the db_url case from the field test", () => {
    const out = scrubString("db_url=postgres://m:Sup3r@prod-db:5432/core");
    expect(out).not.toContain("Sup3r");
    expect(out).toContain("prod-db");
  });

  it("leaves URLs without credentials alone", () => {
    expect(scrubString("see https://example.com:8080/path")).toBe("see https://example.com:8080/path");
  });
});

describe("authorization", () => {
  it("redacts Bearer tokens in headers and curl", () => {
    const tok = "abc." + rep("x", 30);
    const out = scrubString(`curl -H "Authorization: Bearer ${tok}" https://api.example.com`);
    expect(out).toBe('curl -H "Authorization: Bearer [REDACTED:auth-token]" https://api.example.com');
  });
  it("redacts Basic auth", () => {
    expect(scrubString("Authorization: Basic dXNlcjpwYXNzd29yZA==")).toBe(
      "Authorization: Basic [REDACTED:auth-token]",
    );
  });
  it("redacts bare API key headers", () => {
    expect(scrubString("X-Api-Key: " + rep("k", 24))).toBe("X-Api-Key: [REDACTED:auth-header]");
  });
  it("redacts the Authorization value in JSON", () => {
    const out = scrubString(JSON.stringify({ headers: { Authorization: "Bearer " + rep("z", 20) } }));
    expect(out).not.toContain(rep("z", 20));
  });
  it("does not eat normal prose", () => {
    expect(scrubString("The Bearer of bad news")).toBe("The Bearer of bad news");
  });
});

describe("provider tokens", () => {
  it("AWS access key id and secret", () => {
    const id = "AKIA" + rep("A", 16);
    const secret = rep("a", 20) + rep("B", 16) + "/+=0";
    const out = scrubString(`aws_access_key_id = ${id}\naws_secret_access_key = ${secret}`);
    expect(out).toBe("aws_access_key_id = [REDACTED:aws-key-id]\naws_secret_access_key = [REDACTED:aws-secret]");
  });
  it("GitHub classic and fine-grained tokens", () => {
    expect(scrubString("ghp_" + rep("a", 36))).toBe("[REDACTED:gh-token]");
    expect(scrubString("github_pat_" + rep("A", 82))).toBe("[REDACTED:gh-fine-pat]");
  });
  it("Slack tokens and webhooks", () => {
    expect(scrubString("xoxb-" + rep("1", 12) + "-" + rep("a", 24))).toBe("[REDACTED:slack-token]");
    expect(scrubString("xapp-1-" + rep("A", 30))).toBe("[REDACTED:slack-token]");
    expect(scrubString("https://hooks.slack.com/services/T000/B000/" + rep("x", 24))).toBe(
      "https://hooks.slack.com/[REDACTED:slack-webhook]",
    );
  });
  it("OpenAI and Anthropic keys", () => {
    expect(scrubString("sk-proj-" + rep("a", 40))).toBe("[REDACTED:openai-key]");
    expect(scrubString("sk-ant-api03-" + rep("b", 90))).toBe("[REDACTED:anthropic-key]");
  });
  it("JWTs", () => {
    const jwt = "eyJ" + rep("a", 20) + ".eyJ" + rep("b", 20) + "." + rep("c", 20);
    expect(scrubString(`token=${jwt}`)).not.toContain(rep("b", 20));
  });
  it("private key blocks, including PGP", () => {
    const pem = `-----BEGIN RSA PRIVATE KEY-----\n${rep("M", 64)}\n-----END RSA PRIVATE KEY-----`;
    expect(scrubString(pem)).toBe("[REDACTED:private-key]");
    const pgp = `-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n${rep("Q", 64)}\n-----END PGP PRIVATE KEY BLOCK-----`;
    expect(scrubString(pgp)).toBe("[REDACTED:private-key]");
  });
});

describe("password assignments", () => {
  it("query strings and config", () => {
    expect(scrubString("login?user=a&password=hunter22&x=1")).toBe("login?user=a&password=[REDACTED:password]&x=1");
    expect(scrubString('{"password": "hunter22"}')).toBe('{"password": "[REDACTED:password]"}');
    expect(scrubString("mysql -u root --password=hunter22")).toBe("mysql -u root --password=[REDACTED:password]");
  });
  it("leaves type annotations alone", () => {
    expect(scrubString("  password: string;")).toBe("  password: string;");
  });
  it("uppercase dotenv lines", () => {
    expect(scrubString("DB_PASSWORD=hunter22")).toBe("DB_PASSWORD=[REDACTED:dotenv-secret]");
  });
});

describe("sensitive key-name scrubbing (any case, stringified JSON)", () => {
  // Fake secret values are built at runtime so this file never contains a
  // string that looks like a real credential to secret scanners.
  const fake = (tag: string) => `DUMMY${tag}123456`;

  it("redacts lowercase and export dotenv-style assignments", () => {
    expect(scrubString(`api_key=${fake("ATTACK")}`)).toBe("api_key=[REDACTED:by-key-name]");
    expect(scrubString(`export api_key=${fake("EXPORT")}`)).toBe("export api_key=[REDACTED:by-key-name]");
    expect(scrubString(`access_token=${fake("AT")}`)).toBe("access_token=[REDACTED:by-key-name]");
  });

  it("redacts stringified JSON pairs with quoted values", () => {
    expect(scrubString(`{"api_key": "${fake("JSON")}"}`)).toBe(`{"api_key": "[REDACTED:by-key-name]"}`);
    expect(scrubString(`'access_token': '${fake("JSONTOK")}'`)).toBe(`'access_token': '[REDACTED:by-key-name]'`);
    // Compact JSON.stringify form and the shell `key="quoted value"` style
    // (spaces inside the quoted value are part of the secret).
    expect(scrubString(`{"api_key":"${fake("COMPACT")}"}`)).toBe(`{"api_key":"[REDACTED:by-key-name]"}`);
    expect(scrubString(`api_key="${fake("SHELL")}"`)).toBe(`api_key="[REDACTED:by-key-name]"`);
    expect(scrubString(`api_key="${fake("SHELLSP")} trailing words"`)).toBe(`api_key="[REDACTED:by-key-name]"`);
  });

  it("redacts a mid-line query-string value but keeps the rest", () => {
    expect(scrubString("login?api_key=abc12345&x=1")).toBe("login?api_key=[REDACTED:by-key-name]&x=1");
  });

  it("leaves non-sensitive keys, type annotations and URLs alone", () => {
    expect(scrubString("monkey=value123")).toBe("monkey=value123");
    expect(scrubString("key=abc")).toBe("key=abc");
    expect(scrubString("note=hello")).toBe("note=hello");
    expect(scrubString(`{"note": "hello world"}`)).toBe(`{"note": "hello world"}`);
    expect(scrubString("  api_key: string;")).toBe("  api_key: string;");
    expect(scrubString("see https://example.com:8080/path")).toBe("see https://example.com:8080/path");
  });

  it("keeps the dotenv-secret marker for uppercase keys and is idempotent", () => {
    const upper = scrubString("API_KEY=hunter22value");
    expect(upper).toBe("API_KEY=[REDACTED:dotenv-secret]");
    expect(scrubString(upper)).toBe(upper);

    const lower = scrubString(`api_key=${fake("IDEM")}`);
    expect(lower).toBe("api_key=[REDACTED:by-key-name]");
    expect(scrubString(lower)).toBe(lower);

    const json = scrubString(`{"api_key": "${fake("IDEMJSON")}", "access_token": "${fake("IDEMTOK")}"}`);
    expect(json).toBe(`{"api_key": "[REDACTED:by-key-name]", "access_token": "[REDACTED:by-key-name]"}`);
    expect(scrubString(json)).toBe(json);
  });

  it("stays linear on pathological long inputs (no quadratic backtracking)", () => {
    // Security-audit follow-up (P2-1): the uncapped key charsets of the two
    // sensitive-key patterns backtracked quadratically on long word-character
    // runs (a 100 KB alnum blob took ~9 s) and would block the synchronous
    // hook path. The 64-char key cap plus the lookbehind boundary on
    // sensitive-json-pair keep scrubbing linear. The two patterns are
    // isolated here so a future slow pattern elsewhere in the list cannot
    // mask (or fail) this regression gate; the pre-existing email pattern is
    // tracked separately and is quadratic on dotted/dashed runs.
    const sensitiveKeyPatterns = PATTERNS.filter(
      (p) =>
        p.name === "sensitive-name-assignment" || p.name === "sensitive-json-pair",
    );
    expect(sensitiveKeyPatterns).toHaveLength(2);
    const runs = [
      "a".repeat(200_000),
      "a.b.".repeat(50_000),
      "a-b-".repeat(20_000),
      `api_key="${"b".repeat(200_000)}`,
      `"api_key": "${"c".repeat(200_000)}`,
    ];
    for (const input of runs) {
      for (const rule of sensitiveKeyPatterns) {
        const out = input.replace(rule.re, rule.replacement);
        expect(typeof out).toBe("string");
      }
    }
    // End-to-end guard on shapes that stay fast across the whole pattern
    // list (the full list includes the pre-existing quadratic email pattern
    // on dotted runs, so those shapes are covered by the isolated runs above).
    expect(scrubString("a".repeat(200_000))).toBe("a".repeat(200_000));
    const realistic =
      "lorem ipsum dolor sit amet api_key=abc123456789012345 ".repeat(20_000);
    expect(scrubString(realistic)).toContain("[REDACTED:by-key-name]");
  }, 30_000);
});

describe("scrubAny", () => {
  it("redacts by key name and walks nested values", () => {
    const out = scrubAny({
      tool_input: { command: "psql postgres://u:pw1234@h/db", apiKey: "plainvalue" },
      list: ["Bearer " + rep("t", 20)],
    });
    expect(out.tool_input.command).toBe("psql postgres://u:[REDACTED:password]@h/db");
    expect(out.tool_input.apiKey).toBe("[REDACTED:by-key-name]");
    expect(out.list[0]).toBe("Bearer [REDACTED:auth-token]");
  });
});

describe("idempotency", () => {
  it("running twice gives the same output", () => {
    const input = [
      "postgres://m:Sup3r@db/app",
      "Authorization: Bearer " + rep("q", 30),
      "password=hunter22",
      "X-Api-Key: " + rep("k", 24),
      "AKIA" + rep("Z", 16),
    ].join("\n");
    const once = scrubString(input);
    expect(scrubString(once)).toBe(once);
  });
});

describe("agentreel keys", () => {
  // Obviously fake values: the body spells FAKE and repeats, nothing real.
  const LIVE = "ar_live_" + "FAKEfakeFAKEfake0000000000000000-_FAKEfake";
  const ORG = "ar_org_" + "FAKE0000FAKE0000FAKE0000FAKE";
  const TEST = "ar_test_" + "FAKEfakeFAKEfake1111";

  it("redacts a pasted ar_live_ key in link output and env lines", () => {
    for (const s of [`agentreel link ${LIVE}`, `{"apiKey":"${LIVE}"}`, `ok ${LIVE} done`]) {
      const out = scrubString(s);
      expect(out).not.toContain("FAKEfakeFAKE");
      expect(out).toContain("[REDACTED:agentreel-key]");
    }
    // A KEY= line is caught by dotenv-secret first; the value is still gone.
    expect(scrubString(`AGENTREEL_KEY=${LIVE}`)).not.toContain("FAKEfakeFAKE");
  });

  it("redacts ar_org_ ingest tokens and ar_test_ keys", () => {
    expect(scrubString(`Bearer-less ${ORG}`)).toContain("[REDACTED:agentreel-key]");
    expect(scrubString(TEST)).toBe("[REDACTED:agentreel-key]");
  });

  it("leaves short prefixes and prose alone", () => {
    expect(scrubString("keys start with ar_live_")).toBe("keys start with ar_live_");
    expect(scrubString("ar_live_abc")).toBe("ar_live_abc");
    expect(scrubString("radar_live_feed_v2")).toBe("radar_live_feed_v2");
  });

  it("is idempotent", () => {
    const once = scrubString(`k=${LIVE}`);
    expect(scrubString(once)).toBe(once);
  });
});
