<!-- PNGs rasterized from the SVGs with resvg at 2x and 3x (160px and 240px). -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/agentreel-logo-dark.png">
  <img src=".github/assets/agentreel-logo-light.png" alt="AgentReel" width="80" height="80">
</picture>

# AgentReel Local Agent

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![npm version](https://img.shields.io/npm/v/@agentreel/agent)](https://www.npmjs.com/package/@agentreel/agent)

Open-source [agent session replay](https://agentreel.dev) for your machine. This repo is the local CLI that captures coding-agent sessions, buffers them in SQLite on disk, and uploads scrubbed events to [AgentReel](https://agentreel.dev) when you link an account. The cloud dashboard, sharing, and export pipeline live in the separate [agentreel/web](https://github.com/agentreel/web) repo.

## Quickstart

```bash
npx @agentreel/agent init
npx @agentreel/agent link [api-key]
npx @agentreel/agent daemon
```

Get an API key at [agentreel.dev/dashboard/settings](https://agentreel.dev/dashboard/settings).

`init` installs hooks in `~/.claude/settings.json` and `~/.cursor/hooks.json`, and creates `~/.agentreel/sessions.db`. Use `agentreel init --no-claude` or `--no-cursor` if you only need one client. `init` prints its version and warns when a newer release is on npm (one anonymous GET to registry.npmjs.org at most once a day from `init` and `status`, fails open; `AGENTREEL_NO_UPDATE_CHECK=1` turns it off). Once a key is linked, `init` starts the background uploader if it isn't running (`--no-daemon` skips that). Hooks fire from both the Cursor IDE and the Cursor Agent CLI (`agent`).

## What it does

- **Capture**: Lifecycle hooks record tool use, shell output, prompts, and session boundaries into `~/.agentreel/sessions.db`. Optional `agentreel watch` adds manual edits from local history.
- **Redaction**: Sensitive patterns (tokens, keys, emails, and similar) are scrubbed when events are written to SQLite, before any upload.
- **Secret files**: Edits and reads of credential files (`.env*` except `.env.example`/`.sample`/`.template`, SSH and cloud credentials, private keys, `.npmrc`, and similar, matched case-insensitively and through symlinks) are recorded as a path-only stub. Their contents never reach `sessions.db`.
- **Attribution**: Sessions can record OS user, hostname (plain, salted hash, or omitted via `agentreel config hostname`), git user, repo remote with credentials stripped, and branch/commit at start and end (`agentreel config attribution off` disables this).
- **Upload**: `agentreel daemon` or `agentreel push` sends batches over HTTPS (30 s or 1 MB thresholds, exponential backoff, persistent queue). Unknown optional session fields are omitted rather than sent as `null`. If the server rejects a batch as an invalid payload, the uploader bisects it, uploads the accepted subsets, and parks the rejected or unisolated event or events locally so later events can still reach the server. The SQLite file itself is not uploaded.
- **Heartbeat and hook gaps**: while the daemon runs it can send a small heartbeat, counts and gaps only (capture state, hooks installed, watcher counters, queue depth, and per gap the tool name, tool_use id and session id; never command text, paths, prompts or hostnames). It is **on by default only when the device is linked to an org workspace**; personal or unlinked installs are off until you run `agentreel heartbeat on`. `AGENTREEL_HEARTBEAT=0` always turns it off. Hook-gap detection watches Claude Code transcripts for tool calls the hooks never saw (Claude Code only). `agentreel doctor` shows the state and why. Turn the watcher off with `AGENTREEL_TRANSCRIPT_WATCH=0`. Details: [docs/heartbeat.md](docs/heartbeat.md).
- **AgentReel Guard**: Local pattern detection for risky agent behavior. Default `policyMode` is **warn** (findings are recorded; hooks do not block). Set `policyMode` to `"block"` in `~/.agentreel/guard-config.json` to block all 31 built-in rules locally when no org policy is cached. Scans run on upload and via `agentreel scan`. See [docs/threat-research.md](docs/threat-research.md) and [docs/detections.md](docs/detections.md). The NODE_OPTIONS command-text check is a best-effort guard; the runtime self-check on `process.env.NODE_OPTIONS` is the backstop (see [docs/threat-model.md](docs/threat-model.md)).
- **Custom policy regex subset**: Custom policy `regex` conditions must stay within a linear-time RE2-safe subset (max 300 characters, no lookarounds or backreferences, no `\p{...}`, `\P{...}`, `\cX`, octal escapes like `\012` / `\00`, or malformed hex/Unicode escapes, no nested quantifiers, no quantified alternations, and no consecutive unbounded quantifiers whose character sets can overlap). Plain `\0` (not followed by a digit) remains a NUL literal, and `\xHH`, `\uHHHH`, and `\u{H...}` escapes are decoded to the single character they represent (both outside and inside `[...]`). You can use multiple unbounded quantifiers (`*`, `+`, `{n,}`) when the pattern begins (after an optional `^`) with at least one mandatory literal or literal-only bounded token before the first unbounded quantifier (a literal-only alternation group such as `(DROP|TRUNCATE)` counts as a leading literal), the last character of that leading literal run (or every possible last character of a leading literal-only group) is disjoint under ASCII case folding from the first unbounded quantifier's character set, and every consecutive pair of unbounded quantifiers is separated by a mandatory literal or character class that cannot match either neighbor (for example `rm\s+-rf\s+/`, `aws\s+s3\s+rb`, `^git\s+push\s+--force`, `(DROP|TRUNCATE)\s+TABLE\s+\w+`, `curl\s+\|\s*sh`, or `curl\s+\S+\s+\|\s*(ba)?sh`). Single-unbounded patterns (such as `curl[^|]*\|`) are unaffected by the leading-literal rule. Tip: avoid `.*` before a literal (for example, prefer `curl\s+\S+\s+\|\s*(ba)?sh` or a single-unbounded `curl[^|]*\|` over `curl.*\|\s*(ba)?sh`, because `.` overlaps `|`, and note that unanchored `curl[^|]*\|\s*(ba)?sh` is also rejected because `l` overlaps `[^|]`). Policies with unsupported regexes are rejected at validation while keeping any last-known cached policy (or leaving org enforcement off when no cache exists) and surfacing a warning in `agentreel doctor`.
- **Regex input cap**: custom `regex` conditions only see the first 3072 characters (UTF-16 code units, never splitting a surrogate pair) of a field. When the value is longer and the prefix does not match, enforcing regex rules fail closed: a `block` rule blocks, otherwise a `require_approval` rule asks, and `flag` rules are skipped, with reason `input_too_long` on the policy decision. Literal, glob, and built-in rules still check the full input, and built-in rules are preempted at the 50ms evaluation deadline like custom regexes.
- **Govern API v1 (C1) policy sync & scoping**: `GET /api/v1/policy` uses Bearer auth and `If-None-Match` against the single global policy cache (per-repo `?repo=` policy fetching is a follow-up until the cache is per-repo). A `304 Not Modified` keeps the cached policy, bumps `fetched_at`, and clears a payload-rejection sidecar (`invalid_policy` or `unsupported_regex`), but keeps `org_mismatch_ignored` and `no_org_ignored` until explicit `auth` or `logout`. A `200` with `org_id: null`, `mode: "observe"`, and empty `builtin`/`custom`/`allow` is cached as "no org" (no enforcement; `agentreel doctor` reports `no org policy`) when no org policy is cached, while `404` remains tolerated. Once an org policy is cached, normal refreshes ignore both no-org responses (`no-org response ignored; keeping cached org policy <org_id>`) and responses for a different non-null org (`policy for org <B> ignored; keeping cached org <A>`) and surface them in `agentreel doctor` (with the hint to run `npx @agentreel/agent auth` to switch orgs). Explicit `agentreel auth` / `agentreel link` fetches a fresh policy (no ETag) and atomically replaces the cached policy, ETag, and sidecar only once it validates, so a failed auth or policy fetch keeps the previous cache in force; `agentreel logout` clears them. Policies may include `org_id` (must match `workspace_id` when both are present), `fetched_at`, `approval_defaults` (`{ expires_s, offline_fallback }` merged under per-rule `approval` and over built-in defaults `120` / `"deny"` for both builtin and custom `require_approval` rules; `expires_s` must be an integer in `10..3600`), and `scope.teams`. Team filtering happens on the server (the ETag varies per caller), so `scope.teams` is display-only in the CLI: rules with `scope.teams` are always applied (subject to the other scope fields) and unknown top-level fields (such as `current_user_teams`) are ignored. Remote approvals treat `POST /api/v1/approvals` `201` (created) and `200` (same-payload replay) identically, log `409` (reused `decision_id` with different payload) as a client bug and apply effective `offline_fallback` (default `"deny"`, still bounded by the deadline guard), and tighten effective expiry to `min(local expiry, server expires_at)` whenever `expires_at` is echoed on `POST` or `GET`. Every hook invocation mints a unique `decision_id` (a per-invocation nonce in the hash), so a repeat invocation of the same command in one session never replays an earlier approval or denial; the id stays stable only across `POST` retries of the same invocation, which is the only reason the server dedupes on `(requested_by, decision_id)` (#70).
- **Ignore lists**: Per-project `.agentreelignore` (gitignore syntax) can drop file contents from payloads.

## Commands

| Command | Description |
| --- | --- |
| `agentreel init` | Install hooks and create the local SQLite buffer (`--no-claude`, `--no-cursor`, `--no-daemon`) |
| `agentreel link\|auth [api-key]` | Authenticate with agentreel.dev (`--api <url>`) |
| `agentreel daemon` | Run the background uploader (`--detach` to fork; logs to `~/.agentreel/daemon.log`) |
| `agentreel stop` | Stop the running background uploader |
| `agentreel push` | Upload pending events once (`--retry-held` for held sessions and events) |
| `agentreel status` | Show local capture status, recent sessions, and queue depth |
| `agentreel scan [session-id]` | Scan a session for risky agent behavior patterns (local, no network) |
| `agentreel watch` | Watch local history and capture edits as events |
| `agentreel config [key] [value]` | Show or change settings: `hostname <plain\|hash\|omit>`, `attribution <on\|off>`, `cursor-transcript <on\|off>` (off by default: read Cursor CLI prompts from its transcript when the CLI sends no prompt hook) |
| `agentreel pause` / `agentreel resume` | Pause or resume local recording (org policy is still enforced). `AGENTREEL_DISABLE=1` skips one session |
| `agentreel forget [session-ids...]` | Delete captured sessions from the local SQLite buffer (`--all`, `--force`) |
| `agentreel policy` | Show cached policy source, etag, age, mode, offline setting, and rule counts |
| `agentreel doctor` | Check policy enforcement state, etag age, and pre-exec hook timeouts |
| `agentreel logout` | Clear local credentials |
| `agentreel uninstall` | Remove installed hooks from `~/.claude/settings.json` and `~/.cursor/hooks.json` |
| `sudo agentreel managed install` | Write `/etc/claude-code/managed-settings.json` and `/etc/cursor/hooks.json` (needs sudo; no network calls). Flags: `--dry-run`, `--root <dir>`, `--hook-command <path>`, `--platform <name>`, `--user-home <dir>`, `--no-claude`, `--no-cursor`, `--yes`, `--allow-user-writable-hook`. See [docs/managed-settings.md](docs/managed-settings.md) |

`agentreel hook` and `agentreel cursor-hook` are internal hook handlers (they read JSON from stdin) and are not for interactive use.

## Enterprise provisioning (MDM)

`scripts/provision.sh` is an idempotent, MDM-pasteable provisioning script (Phase 0 of the enterprise distribution plan). Point a Jamf / Kandji / Intune / Fleet "run script" policy at it (or run it from a terminal) and it, as root:

1. verifies Node ≥ 20 (checking `/usr/local/bin` and `/opt/homebrew/bin` too, because MDM shells have a minimal `PATH`);
2. installs `@agentreel/agent` globally (`npm install -g @agentreel/agent@<version>`);
3. installs a self-contained, root-owned copy of the bundle under `/usr/local/lib/agentreel` (Linux) or `/Library/Application Support/AgentReel` (macOS);
4. runs `agentreel managed install --yes --hook-command "<node> <root-owned bundle>"` so Claude Code and Cursor hooks execute from the root-owned binary (see [docs/managed-settings.md](docs/managed-settings.md));
5. optionally seeds an org key (`AGENTREEL_API_KEY` — handed to the CLI over stdin, never in argv, never echoed; all output is masked), runs `agentreel doctor`, and prints a summary with the next step.

```bash
# Fetch the script for review. No release tag ships it yet, so this points at
# the main branch; production MDM policies must instead fetch from an immutable
# release tag (the first such tag is upcoming) and verify its checksum, per the
# script header.
curl -fsSL https://raw.githubusercontent.com/agentreel/agent/main/scripts/provision.sh -o provision.sh
bash provision.sh --dry-run

# real run (as root, e.g. from MDM): pin the exact npm version — a real run
# refuses `latest` (exit 2). Keep the fetched release tag and --version identical.
bash provision.sh --version 0.2.10
```

Flags: `--dry-run`, `--version <v>` (overrides env `AGENTREEL_VERSION`; defaults to `latest`, but a real run must pin an exact `x.y.z` — `latest` exits 2 so MDM never installs an unpinned build), `--root <dir>` (stage the root-owned bundle and the managed-policy writes under a directory — image builds and tests; the step-1 global npm install is NOT staged, it uses npm's own prefix; passes `--root` to `managed install`), `--allow-writable-hook` (install without root from a user-writable binary — not recommended), `--help`. Environment: `AGENTREEL_VERSION`, `AGENTREEL_API_KEY` (an empty value is treated as unset — no link attempt), `AGENTREEL_NODE_FALLBACK_DIRS`.

Notes:

- **Org linking is per-user.** `AGENTREEL_API_KEY` links the account the script runs as (root under MDM) and validates the key; each employee still runs `agentreel link` in their own session for attribution until zero-touch enrollment (Phase 2) ships. The script unsets `AGENTREEL_API_KEY` from its environment right at startup (child processes never inherit it) and hands the key to `agentreel link` over **stdin** — never in argv, never visible in `ps` — and masks it in all output. Phase 2 replaces it with single-use enrollment tokens.
- **Trust anchor.** The script checks every directory in the `node`/`npm`/`sudo` chain up to `/` and refuses a group/world-writable step (someone with write access could swap the binary) unless `--allow-writable-hook` is passed explicitly; trusted system paths win regardless of `PATH` order. If Node lives in a user-writable tree (e.g. Homebrew on Apple Silicon), install it system-wide instead.
- **npm lifecycle scripts run as root.** Both `npm install` runs execute the package's lifecycle scripts from the registry tarball as root; `--ignore-scripts` is deliberately not used (`better-sqlite3` needs its native binding). Package integrity therefore rests on the exact version pin + TLS only — tarball SHA-256 verification is deferred to release tooling (release tags will publish this script's own `sha256sum`).
- **sudo.** Running as non-root, the script probes `sudo -n true` once. If sudo would prompt for a password, every privileged step is cleanly SKIPPED — never a hang, never a bare `sudo` — and the summary says to re-run as root.
- Run the script as a file (the `bash` shebang is honored); don't pipe it into `sh -c`. It needs bash ≥ 3.2 and never requires a TTY.
- Sandbox tests (stubs only — no real installs, no real sudo): `bash scripts/provision.test.sh` or `pnpm test:provision`.

### Security notes

Residual exposures disclosed rather than fixed in Phase 0:

- **No concurrency lock** — two simultaneous MDM pushes race on the bundle install/chown; your MDM must serialize provisioning runs.
- **The sudo-pipe stdin fallback is stub-tested only** — the key-on-stdin path through a real passwordless sudo is untested end-to-end; the direct-root MDM path is unaffected.
- **De-enrolment is partial** — `agentreel uninstall` removes only the user-level hooks in `~/.claude` / `~/.cursor`; the managed `/etc` / `/Library` policy files and the root-owned bundle remain until removed by hand.
- **A re-push that omits or fails the org key leaves the previously stored key and cached policy in place** — rotation is not automatic; Phase 2 single-use enrollment tokens replace the shared key.

## Secret scanning (gitleaks)

Pull request CI runs typecheck, tests, build, and the provision-script sandbox tests. Gitleaks also runs on publish. Still run gitleaks locally before you push. The repo config is `.gitleaks.toml`: the default rules, plus allowlists for the fake secrets in `apps/local-agent/test/*.test.ts` and the deliberately fake org key in `scripts/provision.test.sh`, limited to the rules that hit them.

```bash
# full history, all branches
gitleaks git --log-opts=--all --redact .

# working tree, including untracked files
gitleaks dir --redact .

# only the commits you are about to push
gitleaks git --log-opts="origin/main..HEAD" --redact .
```

Each command should end with "no leaks found". If one finds a real secret, rotate it first, then remove it. Never widen the allowlist to hide a real secret.

## Telemetry

The agentreel CLI sends anonymous usage data so we know how many people use it: one event the first time it runs, then at most one heartbeat a day. Each event carries the CLI version, OS type, and the number of sessions recorded. It never includes session content, prompts, code, file paths, or your IP address. It's identified only by a random ID stored in ~/.agentreel. To turn it off, set AGENTREEL_TELEMETRY=0 (or false, off, no) or DO_NOT_TRACK=1. Telemetry is always off in CI.

## Release channels

`@agentreel/agent` publishes to three npm dist-tags:

| Channel | Install | Versions | Who it is for |
| --- | --- | --- | --- |
| `latest` | `npx @agentreel/agent init` | `X.Y.Z` | Everyone. This is the default and what agentreel.dev documents. |
| `beta` | `npx @agentreel/agent@beta init` | `X.Y.Z-beta.N` | Testers who want the next release early. |
| `alpha` | `npx @agentreel/agent@alpha init` | `X.Y.Z-alpha.N` | Early testers. Expect rough edges. |

You can also pin one version, for example `npx @agentreel/agent@0.3.0-beta.1 init`. A prerelease never moves `latest`.

When `init` runs through npx, the hooks it writes pin the exact version that ran (`npx -y @agentreel/agent@<version>`), so hooks keep using the release you chose until you run `init` again. A global install (`npm i -g @agentreel/agent@beta`, then `agentreel init`) pins the absolute path instead. To switch channel or roll back, re-run `init` from the channel you want:

```bash
npx @agentreel/agent@latest init   # back to stable
npx @agentreel/agent@beta init     # back to beta
```

Channels start on the 0.3.0 line. Releases are cut from git tags on `main`; see [docs/releasing.md](docs/releasing.md). Alpha and beta releases can also be cut in one run: dispatch the `publish` workflow (Actions → publish → **Run workflow**) with a `channel` (`beta`, `alpha` or `latest`) and a `bump` level (`patch`, `minor` or `major`) — CI bumps the version, moves the CHANGELOG `Unreleased` items into the new version, writes the release notes, tags `main` and publishes, and the actual `npm publish` still waits for approval on the protected `npm-publish` environment. The first beta on the 0.3.0 line: channel `beta`, bump `minor` → `0.3.0-beta.1`.

## Roadmap

`/govern` and `/defend` are coming soon on [agentreel.dev](https://agentreel.dev).

## Development

pnpm workspace, Node 20+.

```bash
pnpm install
pnpm -r build
pnpm --filter @agentreel/agent typecheck
pnpm --filter @agentreel/agent test
```

## License

Apache License 2.0, Copyright 2026 Navjot Singh. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).

Apache License 2.0 applies from **v0.2.1** onward. Versions **0.2.0 and earlier** were released under the [MIT License](https://opensource.org/licenses/MIT).