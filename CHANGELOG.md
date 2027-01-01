# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0-beta.1] - 2027-01-01

### Added

- Server-recorded org release support, agent half (#73): `agentreel logout --release-statement <file>` and `agentreel managed install --release-statement <file>` accept a signed "org release" statement — the org's Ed25519 proof (same pinned policy keys, domain-separated context `agentreel-org-release-v1`) that it released this machine or key. A verified statement clears the marker copy the command owns: `logout` clears the user-writable copy (and warns if the root-owned copy still records enforcement), `managed install` removes the root-owned copy and skips re-staging it that run. An unverified statement refuses the whole command and changes nothing; a statement naming another org is refused. This is the safe escape hatch the #72 lockdown needs: without a server-recorded release, a user who genuinely leaves an enforcing org keeps the lockdown until a verified observe/personal policy is fetched. The web producer (endpoint, audit entry, statement signing) is a follow-up issue on agentreel/web; the exact statement shape and signing contract are pinned by `src/policy/release-statement.ts` and its tests.
- npm release channels: `alpha`, `beta` and `latest` dist-tags, cut from git tags `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N` and `vX.Y.Z` on `main`. A tag push publishes: the tag must point at the checked-out commit, which must be an ancestor of `origin/main`. The publish workflow's build job derives the dist-tag from the tag and refuses any mismatch between the tag, `apps/local-agent/package.json` version and channel, a version already on npm, or an npm registry answer that is not a 404; the publish job rechecks the channel against the packed tarball, runs in the protected `npm-publish` environment, and a follow-up job creates the GitHub release (prerelease for alpha and beta). Channels start on the 0.3.0 line.
- One-run channel cuts: `workflow_dispatch` on `publish.yml` (inputs `channel: beta|alpha|latest` and `bump: patch|minor|major`) plans the next version with `scripts/release-plan.mjs`, applies it with `scripts/release-prepare.mjs` (the version bump, the CHANGELOG `Unreleased` move and compare links, and a generated `.github/release-notes/v<version>.md`, all checked by `pnpm release:check`), commits it to `main`, pushes the annotated `v<version>` tag, and runs the unchanged tag-push guard/build/publish pipeline against that tag in the same run. Only a dispatch from `main` can cut, every guard still re-verifies tag, version, channel, main and npm before anything publishes, and nothing publishes without the protected `npm-publish` approval.
- `pnpm release:check` (`scripts/release-check.mjs`) validates the version, CHANGELOG section and link, and `.github/release-notes/v<version>.md` locally, and with `--tag` the same tag/version/channel rules as the publish workflow. It never tags or publishes.
- `agentreel init` run through npx now pins hooks to the exact running version (`npx -y @agentreel/agent@<version>`), so prerelease users keep running the prerelease they installed instead of drifting to `latest`. Re-run `init` to move hooks to a new version.
- `agentreel managed install`: writes an enterprise managed policy to `/etc/claude-code/managed-settings.json` and `/etc/cursor/hooks.json` (macOS: `/Library/Application Support/ClaudeCode/managed-settings.json` and `/Library/Application Support/Cursor/hooks.json`). The Claude Code file sets `allowManagedHooksOnly`, disables bypass-permissions mode, forces the sandbox on (`failIfUnavailable: true`, `allowUnsandboxedCommands: false`), and carries all 9 AgentReel hooks with `onFailure: "block"` on `PreToolUse`. The Cursor file carries all 14 AgentReel hooks with `failClosed: true` on the 4 pre-exec hooks. It also removes only AgentReel-owned entries (the same ones `agentreel uninstall` removes) from the invoking user's `~/.cursor/hooks.json`, resolved from `SUDO_USER` under sudo or set with `--user-home`, after a backup and keeping other tools' hooks, unknown keys, owner and mode, so Cursor does not capture events twice. Needs root for the system paths, merges into existing files, backs up anything it changes, is a no-op when files already match. The default hook binary (this process) is refused on a real run when it is not root-owned, is group- or world-writable, or a parent directory is writable by a non-root user; `--dry-run` warns and continues, `--allow-user-writable-hook` accepts the risk with a warning, and an explicit `--hook-command` gets the same check as a warning only (on macOS, root or the admin group is accepted when the mode is not group-writable; with `--root` the check uses the target path). Supports `--dry-run` (prints a diff, including the user-file removal), `--root`, `--user-home`, `--hook-command`, `--allow-user-writable-hook`, `--platform`, `--no-claude` and `--no-cursor`, refuses to write from inside an agent session, and makes no network calls (CLI telemetry skips `managed`). Docs in `docs/managed-settings.md`, templates in `docs/managed/`.
- Pull request CI (`.github/workflows/ci.yml`): every pull request and every push to `main` runs `pnpm install --frozen-lockfile`, `pnpm typecheck`, `pnpm test` and `pnpm build` on Node 20 and 22, with a read-only token, no secrets, pinned actions, a 15 minute timeout and per-ref cancel-in-progress. `publish.yml` is unchanged.
- Organization policy cache and local evaluator (`src/policy/*`): fetches `GET /api/v1/policy` with Bearer auth and `If-None-Match`, validates the policy schema, writes `~/.agentreel/policy.json` atomically with mode `0600`, refreshes every 5 minutes in the daemon and once on `agentreel link` and linked `agentreel init`, and falls back offline to the last-known cache or local `guard-config.json` in observe mode.
- Synchronous, network-free policy evaluator supporting built-in Guard rule overrides, scoped custom rules (`contains`, `starts_with`, `equals`, `glob`, and RE2-safe capped `regex`), allow-list exemptions, strictest-wins precedence, and observe-mode downgrading.
- `agentreel policy` CLI command showing policy source, ETag, cache age (clock-skew safe), mode, offline setting, and rule/allow counts.
- Pre-execution policy enforcement in Claude Code (`PreToolUse`) and Cursor (`beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `preToolUse`) hooks: blocks matching rules under `enforce` mode with clear org policy messages, prints nothing on `allow`/`flag` in Claude Code, answers through `cursorHookResponse` with `permission`, `user_message`, and `agent_message` in Cursor, and fails open with a local log line on any error.
- Built-in `SECRET004` rule for direct reads of `.env` and credential files, plus `FS001` matching `rm -rf ~` without a trailing slash.
- Remote approval workflow (`src/policy/approval.ts`) reachable only through the `require_approval` path: posts idempotent approval requests (`POST /api/v1/approvals` with scrubbed summary and stable `decision_id`), long-polls `GET /api/v1/approvals/:id?wait=25s`, honors per-rule `approval.expires_s` (default 120s) and `approval.offline_fallback` (default `"deny"`), and writes waiting status to stderr.
- Distinct offline policy modes: `last_known` enforces cached policies indefinitely; `fail_open` evaluates and records decisions while downgrading `block` and `require_approval` to `flag` with reason `"policy stale, fail_open"` when the cached policy exceeds 24 hours (`POLICY_STALE_MS`) or no server policy exists.
- Local `policy_decision` audit events uploaded in ingest batches as `policy_decisions` (v2) next to the unchanged `guard_findings` (v1) payload.
- Performance and regex safety hardening: bounded 256-entry regex compile cache, deterministic evaluation ordering (built-in rules and cheap matchers before regex rules; enforcing regex rules before flag regex rules), 50ms total local evaluation deadline that preserves collected matches and fails closed with reason `eval_timeout` when any `block` or `require_approval` rule is unevaluated or timed out (or emits a recorded `eval_timeout` flag when only `flag` rules remain, with `observe` and stale `fail_open` modifiers still applying and thrown hook crashes still failing open), and static RE2-safe regex validation that rejects nested quantifiers, quantified alternations, and overlapping unbounded quantifiers (`(a|aa)+$`, `(a|a?)+`, `(x|xy)*`, `a.*a.*b`, `.*x.*y`, `curl.*\|\s*(ba)?sh`, `\w+\s*\w+`) while allowing multiple unbounded quantifiers separated by a mandatory disjoint literal or character class (`rm\s+-rf\s+/`, `curl\s+\|\s*sh`, `curl\s+\S+\s+\|\s*(ba)?sh`, `(DROP|TRUNCATE)\s+TABLE\s+\w+`, `aws\s+s3\s+rb`).
- Policy validation and defense-in-depth for unsupported regexes: `validatePolicy` rejects policies containing custom rules that fail `isRe2SafePattern` (naming the rule ID and condition index), keeps the last-known cached policy intact, logs the rejection, and surfaces `policy rejected by agent: rule <id> has an unsupported regex; last known policy still in use` in `agentreel doctor`; if an uncompilable regex ever exists in the cache at evaluation time, enforcing rules fail closed with reason `invalid_rule` and `flag` rules record an `invalid_rule` flag instead of being silently skipped.
- `agentreel pause` and `AGENTREEL_DISABLE=1` stop session recording and capture while keeping organization policy enforcement active on Claude Code and Cursor hooks; updated CLI help text, `agentreel status`, `agentreel doctor`, and README.
- Pre-execution hook timeout installation in `agentreel init` (130s default, or max rule expiry plus 10s, applied idempotently only to Claude `PreToolUse` and Cursor `preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`; other hooks remain at 5s), recorded per host in `~/.agentreel/config.json`, enforced via a process-start hook deadline (installed timeout minus 5s margin) and pre-request `expires_s` check so hooks never time out into an unapproved allow.
- `agentreel doctor` CLI command reporting enforcement state, policy load status, mode, cache ETag age, recorded per-host pre-exec hook timeouts, re-init warnings when policy max `expires_s` exceeds installed timeouts, and pre-exec hook installation and timeout checks.
- Govern API v1 (C1) additive policy and approval fields: `GET /api/v1/policy` uses Bearer auth and `If-None-Match` against the single global cache without sending `?repo=` (per-repo policy caching and `?repo=` fetching is a follow-up). On `304`, keeps cache, updates `fetched_at`, clears a payload-rejection sidecar (`invalid_policy`, `unsupported_regex`) while keeping `org_mismatch_ignored` and `no_org_ignored` until explicit `auth` or `logout`, and logs nothing alarming; accepts `200` no-org payloads (`org_id: null`, `mode: "observe"`, empty `builtin`/`custom`/`allow`, cached with no enforcement and `agentreel doctor` reporting `no org policy`) when no org policy is cached; pins a cached org policy during normal refreshes so neither a no-org 200 nor a different non-null `org_id` 200 can replace it (logging and surfacing warnings in `agentreel doctor`, with `run \`npx @agentreel/agent auth\` to switch orgs` on org mismatch), while explicit `agentreel auth`/`link` fetches a fresh policy (no ETag) and atomically replaces the policy cache, ETag, and sidecar only once it validates (a failed auth or policy fetch keeps the previous cache in force), and `agentreel logout` clears them; validates `org_id` equal to `workspace_id` when both are present (rejecting mismatches with a clear doctor warning), accepts `fetched_at` and `approval_defaults` (merged under per-rule `approval` and over built-in defaults `120` / `"deny"` for builtin and custom `require_approval` entries), accepts `scope.teams` as display-only metadata (team filtering happens on the server and the ETag varies per caller, so the CLI always applies delivered rules subject to other scope fields and ignores unknown top-level fields such as `current_user_teams`); enforces integer `expires_s` bounds `10..3600` in `validatePolicy` naming the rule; keeps `severity` (`info|warn|high|critical`) required on custom rules and optional on builtin overrides; treats `POST /api/v1/approvals` `201` and `200` (same-payload replay) identically, logs `409` conflicts as a client bug and applies effective `offline_fallback` (default `"deny"`, still bounded by the deadline guard), and reads `expires_at` on `GET /api/v1/approvals/:id` using `min(local expiry, server expires_at)` as the effective expiry.
- ESLint flat config (`eslint.config.mjs`, `@eslint/js` and `typescript-eslint` recommended rules, Node globals) with a root `pnpm lint` script and a `lint` workflow (`.github/workflows/lint.yml`) on pull requests and pushes to `main`. `no-useless-escape` and `no-unused-vars` start as warnings (32 existing hits, mostly regex literals in `src/guard/rules.ts` and `src/redact/patterns.ts`), and the stray `eslint-disable` comment in the Cursor watcher is removed.
- CI packs `@agentreel/agent` after the build and runs `npm audit --omit=dev --audit-level=high` against that published production tree, so a high or critical advisory in what `npm i @agentreel/agent` installs fails the job.

### Changed

- Changed: now rejected (regex patterns accepted in 0.2.x that are now rejected by the linear-time RE2-safe subset, with verified replacements):
  - `curl[^|]*\|\s*(ba)?sh`: use `curl\s+\S+\s+\|\s*(ba)?sh`, or the single-unbounded `curl[^|]*\|`.
  - `(curl|wget)[^|]*\|\s*(ba|z)?sh`: use `(curl|wget)\s+\S+\s+\|\s*(ba|z)?sh`.
  - `\w+\s+\w+`: add a leading literal whose last char is disjoint from `\w`, e.g. `git\s+\w+\s+--force`.
  - `\S+\s+\S+`: add a leading literal disjoint from `\S`, e.g. `rm\s+\S+\s+/`.
  - `\u{1F600}\s+\w+` (non-ASCII literals are now treated as overlapping every character): use `\u{1F600}\s+\w`, which matches the same commands because rules match anywhere in the input.

### Fixed

- Approval decisions get a unique `decision_id` per approval request, not per session + command + tool-use-id (#70): the id is now a SHA-256 that also mixes in a per-invocation random nonce, so a client that reuses or omits its per-call id (Cursor's `tool_use_id ?? generation_id` fallback repeats once per agent turn; other clients omit both) can no longer make the server's `(requested_by, decision_id)` dedupe replay an earlier decision. A repeated invocation of an approved command asks for a fresh approval and is denied on its own merits instead of silently re-allowed; a denied one no longer sticks; local `events` and server `policy_rule_hits` keep one row per decision. POST retries within one invocation still share a single id (the server's retry idempotency is preserved). The id format is unchanged (`dec_` + 24 hex), so older servers are unaffected.

- Root-owned second copy of the enforcing-org marker (#72): `agentreel managed install` now stages a copy of the invoking user's sticky enforcing-org state (`~/.local/state/agentreel/enforcing-org.json`) into a root-owned system path (Linux `/etc/agentreel/enforcing-org.json`, macOS `/Library/Application Support/agentreel/enforcing-org.json`, mode 0644 in a 0755 root-owned directory). The runtime trusts the user-writable copy when it exists and falls back to the root-owned copy otherwise, so deleting the user-writable copy (the deliberate local tampering behind #67) no longer by itself reopens the fail-open state: lockdown stays in force and pre-exec keeps denying. The user-writable copy remains the fallback and the fresher one whenever present; the root-owned copy is a snapshot staged by an installer run and is only refreshed or removed by a privileged re-run, never by the user's agent. A legitimate server-side release (a newer verified observe/personal policy) still clears the user-writable copy and lifts enforcement locally, but the root-owned snapshot remains until a privileged re-run — if the policy cache is deleted afterwards the machine re-locks (fail closed) until it fetches again. `agentreel doctor` names the authoritative copy and flags the user-deleted case. Residual risk: while no root-owned copy is staged (no managed install run yet, or an unresolved invoking-user home), deleting the user-writable copy still reopens allow; and a stale root-owned snapshot survives a legitimate org release until a privileged re-run.

- Enforced-org marker: a missing, unreadable, invalid or edited `policy.json` no longer means allow once an org has enforced. Whenever the agent caches an org policy in `enforce` mode it writes `policy.json.enforced.json` (mode 0600) with the org and a SHA-256 of the policy. While that marker exists, a missing, unreadable or invalid cache, or one whose policy no longer matches the hash (for example edited to `mode:"observe"` or with a block rule removed), loads a lockdown policy: every built-in Guard rule enabled with action `block`, in enforce mode, under the org's name. `agentreel doctor` and `agentreel policy` show the lockdown and its reason. Fetching a non-enforcing policy, or an explicit `agentreel auth` or `logout`, removes the marker. An enforcing cache written by an older agent gets its marker on first load. This is a tamper alarm for honest mistakes and simple edits. The signed policy verifier (Ed25519 over the `GET /api/v1/policy` payload) is the real fix and lands separately once the web contract is published.

- Guard shell evasions: the built-in rules matched only the literal command text, so the 19 evasions in the re-audit (section 3.2) ran unblocked under an enforcing policy. In the pre-exec policy check each command rule now also runs on a normalized form of the command (NFKC, quotes and backslashes dropped, `$(echo X)` and backticks inlined, simple `VAR=value` expanded, `--recursive`/`--force` shortened, SQL `/**/` comments removed) and on synthetic equivalents: `find ~ -delete` and `python -c`/`node -e` home deletes read as `rm -rf ~`, a `base64 -d | sh` payload is decoded and checked, `bash <(curl ...)` and `sh -c "$(curl ...)"` read as `curl | sh`, `git push origin +main` reads as a force push, and a secret file or secret variable sent with `wget --post-file`, `nc`, a pipe, or in a URL or `-d` value reads as secret exfiltration. SQL files run with `psql -f`, `--file=` or `mysql <` are read (regular files, 256 KiB cap) and checked for `DROP TABLE` and friends. All passes are linear time; `matchRule` and `src/guard/linear-match.ts` are unchanged, findings still show the original command, and localhost targets and auth headers are not treated as exfiltration.


- Local `policyMode: "block"` now blocks: `guard-config.json` with `policyMode: "block"` was silently treated as observe. With no org policy cached, it now loads as an enforcing policy with every one of the 31 built-in rules at `block` (rules listed with `enabled: false` stay off, severity overrides and allowlists still apply). `"warn"` (the default) and `"off"` are unchanged, and a server org policy always takes precedence. Docs and the precision-test notes now say 31 built-in rules, not 30.



- Fail closed on malformed hook input and unknown policy values when an org enforces its policy. Malformed, empty or non-object JSON on a Claude Code `PreToolUse` hook or a Cursor pre-exec hook (`preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`) now denies with a clear org message instead of allowing, and so does an internal error in the hook or in `enforcePreExec` (reason `internal_error`). With no org policy, or an `observe` policy, these paths still fail open as before. `tool_input` sent as a JSON string is parsed, and a `command` sent as an argv array is joined, instead of skipping the rules. A Cursor payload (`cursor_version`) on the Claude hook path is now enforced when the native Cursor hooks are not installed, instead of returning before the policy check. Unknown enum strings in a policy (`mode`, `offline`, rule `action`, `severity`, `approval.offline_fallback`) now read as the strictest known value (`enforce`, `last_known`, `block`, `critical`, `deny`) instead of rejecting the whole policy, which used to leave no policy and allow everything. Non-string values are still rejected.








- Policy check before any DB write: the Claude Code `PreToolUse` and Cursor pre-exec hooks now run `enforcePreExec` first and record the session and event afterwards, inside a try. A corrupt `sessions.db`, a DB path that can't be opened (a directory, disk full, a better-sqlite3 ABI mismatch, a lock) used to throw from `upsertSession`/`insertEvent`/`recordCursorHook` before the policy check, which was caught and turned into an allow. Such a DB error is now logged to `~/.agentreel/agent.log` and the decision stands. Repo and branch scoped rules still apply on a session's first event: when no stored attribution exists, git info is collected in memory without writing.
- `agentreel managed install` could be run by an agent through `sudo`: the agent-session check read only `CLAUDECODE`, `CLAUDE_CODE_CHILD_SESSION` and `CURSOR_AGENT`, and default `sudo` clears them, so `sudo agentreel managed install --hook-command /tmp/evil` from inside an agent was not refused. A real run now also refuses when an ancestor process is a Claude Code or Cursor agent (Linux: `/proc/<pid>/stat`, `cmdline` and `environ`, which includes the `sudo` process and its parent, whose environment `sudo` does not clear; macOS: `ps -o ppid=,comm=`), and refuses when stdin is not a terminal unless `--yes` is passed. `--yes` never overrides the environment or ancestry checks. If the parent chain cannot be read the ancestry check passes and the terminal check decides. `--dry-run` is always allowed. Only agent marker variables are read from a parent's environment, and their values are never printed. Detection is injectable (`ancestry` and `isTTY` deps) and lives in `src/managed/agent-guard.ts`. Docs in `docs/managed-settings.md`.
- Telemetry CLI integration test no longer flakes on `first_run_sent` ([#43](https://github.com/agentreel/agent/issues/43)). `test/fixtures/telemetry-cli-integration.mjs` used to import the built CLI in-process and read `~/.agentreel/telemetry.json` as soon as the local HTTP stub received `cli_first_run`, which is before the post-2xx marker write, so Node 20 CI run [46094196036](https://github.com/agentreel/agent/actions/runs/46094196036) failed at `test/telemetry.test.ts:498` with `expected false to be true`. The fixture now listens on port 0, runs the built CLI as a child (fetch redirected to the stub by `test/fixtures/telemetry-cli-redirect.mjs`), and reads the marker after that process exits. `flushCliTelemetry` also clears its cap timer so a finished flush does not leave an 800ms handle that delays exit. Reproduced at 1/50 sequential and 10/100 under CPU stress on Node 20 before the fix, and 0/50 plus 0/100 after. A second integration test, `built CLI unknown command flushes telemetry before process.exit`, runs an unknown command so `main()` takes the nonzero `process.exit` path after `await flushCliTelemetry()`, and asserts that the stub received `cli_first_run` and `first_run_sent` landed. The `--version` path does not call `process.exit`, so it cannot catch a missing flush await. Test fixture, that extra test, and a small `src/telemetry.ts` timer cleanup only.

- Test suite: the wall-clock checks in `test/policy-eval.test.ts` (adversarial 32KB regex inputs under 5ms, and p95 policy evaluation under 50ms) and in `test/guard-scanner-deadline.test.ts` (the 120ms bound on a blast-radius timeout, plus the other 120ms "deadline fires promptly" checks in that file) no longer flake on busy machines ([#26](https://github.com/agentreel/agent/issues/26)). The base bounds are unchanged and are now scaled by a runner-speed factor measured on the same runner against a fixed baseline workload (`test/perf-calibration.ts`), clamped to 1x to 4x. `AGENTREEL_PERF_MULTIPLIER` overrides it (a positive number, clamped to 1 to 10; invalid values fail the run). Adversarial inputs and the blast-radius scan take the best of 3 attempts, a p95 sample that hits the evaluation deadline is retried up to twice, and a failure prints the measured time, the effective bound and the factor. Clamp tests in `test/perf-calibration.test.ts` pin the limits to the literals 4, 1 and 10 (a 100x-slow baseline is exactly 4, a fast baseline is exactly 1, `AGENTREEL_PERF_MULTIPLIER=1000` is exactly 10 and `0.5` is exactly 1), so loosening `MAX_FACTOR`, `MIN_FACTOR` or `MAX_ENV_MULTIPLIER` fails the suite. Test files only; no `src/` changes.


- Guard scanner hard regex deadline, failing closed: the session scanner (`src/guard/scanner.ts`, used by `agentreel scan` and by the upload batch that builds `guard_findings` in `agentreel push` and the daemon) now runs each event's built-in rule pass and blast-radius stats in one call under the same hard VM watchdog as the policy evaluator (`runWithTimeout`), which preempts a running native regex. The per-event budget is 50ms plus 0.5ms per KB of command and payload, capped at 1000ms, so linear work on large legitimate payloads stays inside it. On timeout the rule that was running and every enabled rule after it are reported as findings at their effective severity with `reason: "scan_timeout"` and `scan_timeout:` evidence (no command text), disabled rules and allowlists still apply, rules that finished keep their real results, the summary sets `timedOut` and `timedOutRuleIds`, `agentreel scan` prints the timed-out rules, and one `scan_timeout` line per session goes to `~/.agentreel/agent.log`. A blast-radius timeout keeps partial stats and is logged without failing closed. `git push` plus 32KB of spaces took 3.3s and now stops at about 83ms; `curl` plus spaces (cubic in `INSTALL001`, 16s at 4KB) stops at the deadline. A timeout is never reported as clean.

- Guard scanner follow-ups: `INSTALL001` (cubic on `curl` plus spaces), `GIT001`, `GIT003` and `SAFETY002` (quadratic on spaces) are now linear-time per-segment matchers (`src/guard/linear-match.ts`) that match exactly what the old regexes matched (checked against the old patterns on a corpus and 200k random commands), so padded commands no longer hit `scan_timeout` or `eval_timeout`. One batch's guard scan now shares a 1500ms total budget (`ScanBudget`, `takePendingBatch`): events left unscanned fail closed as one `scan_budget_exceeded` finding per enabled rule per session, with one log line per batch. A rule-pass timeout no longer counts as a blast-radius timeout in the `scan_timeout` log line, and the scanner budget comment now says 82.5ms for a 32KB command.
- Path constants in `src/paths.ts` are functions (`agentreelDir()`, `logPath()`, `policyPath()`, and so on) that read `HOME` on each call instead of at import, so tests and probes that set `HOME` later no longer touch the real `~/.agentreel`. The test suite now runs every file with its own temporary `HOME`.
- Event payload strings are truncated before upload, with a marker `\n[agentreel: truncated, original length N chars]`, so one oversized string no longer gets a whole session rejected by the cloud ingest route. Caps sit below the server limits and include the marker: 64,000 UTF-16 code units for `prompt`, `output`, `patch`, `stdout`, `stderr` and `contents` (server 100,000), 9,500 for `title`, `label`, `rule_name`, `summary`, `detail`, `description`, `rationale`, `message` and any other string key or array element (server 10,000), and 950 for `reason` (server 1,000). Ids, tool and model names, versions, shas, branches, repos, cwd and file paths are never truncated. Surrogate pairs are never split. The guard scan still runs on the full text first. Limits live in one exported map, `INGEST_FIELD_LIMITS` (`src/upload/payload-caps.ts`).

- Regex input cap and hard built-in preemption: custom `regex` conditions are tested against at most the first 3072 UTF-16 code units of a field (`REGEX_INPUT_CAP`), cut so a surrogate pair is never split. If the value is longer and the capped prefix does not match, an enforcing regex rule fails closed: any such `block` rule makes the result `block`, otherwise any such `require_approval` rule makes it `require_approval`, and `flag` rules are skipped. Observe mode downgrades as usual. The policy decision records reason `input_too_long` and the agent log names the rule IDs. A rule whose non-regex condition is definitely false does not fail closed. Literal, glob, and built-in rules still see the full input. Built-in Guard rules, which use native regexes outside the safe subset, now run under the same VM watchdog as custom regexes, so the 50ms evaluation deadline preempts them mid-match (previously a 32KB `git push` plus spaces command held the hook for about 1.7s).

- A later `304` or same-org `200` on a normal policy refresh no longer clears an `org_mismatch_ignored` or `no_org_ignored` sidecar, so `agentreel doctor` keeps the org-mismatch warning (`run \`npx @agentreel/agent auth\` to switch orgs`) and the no-org ignore notice until explicit `auth` or `logout`. `fetched_at` is still updated on `304`. Other rejection reasons (`invalid_policy`, `unsupported_regex`) are still cleared by a successful `304` or same-org `200`.

- Non-ASCII literals (decoded `\x` / `\u` / `\u{...}` escapes, including inside `[...]`) are modelled as the universal set for disjointness, so a leading Kelvin (`\u212A`) or long s (`\u017F`) cannot bypass the last-char rule under `/iu` (or `/i`). This rejects `\u212A\w+\s+\w+\u{1F600}?`, `\u017F\w+\s+\w+\u{1F600}?`, `\u212A\w+\s+\w+`, `x\u212A[a-z]+\s+\w+`, `\w+\u212A\w+`, and the previously accepted `\u{1F600}\s+\w+`. Single-unbounded patterns and all existing ASCII accepts are unchanged.

- Regex escape decoding, octal rejection, case-folded leading-literal disjointness, and `agentreel doctor` no-cache rejection wording: `isRe2SafePattern` now decodes `\xHH`, `\uHHHH`, and `\u{H...}` as single characters (both outside and inside `[...]`) while rejecting `\p{...}`, `\P{...}`, `\cX`, octal escapes (`\0` followed by any digit, outside and inside `[...]`, while keeping plain `\0` as a NUL literal), and malformed hex/Unicode escapes (`> 0x10FFFF` or bad hex); patterns with 2+ unbounded quantifiers now require a mandatory leading literal (or literal-only bounded token, including a literal-only alternation group like `(DROP|TRUNCATE)`) after an optional `^` before the first unbounded quantifier whose last character set is disjoint under ASCII case folding from the first unbounded atom (rejecting `\w+\s+\w+`, `\S+\s+\S+`, `[a-z]+@[a-z]+`, `a+\s+b+`, `A\w+\s+\w+`, `\x41\w+\s+\w+`, `a[a-z]+\s+\w+`, `(DROP|TRUNCATE)\w+\s+\w+`, `foo[\x41-\x5A]+@[\x41-\x5A]+`, and `curl[^|]*\|\s*(ba)?sh`, while leaving single-unbounded patterns unaffected); and `agentreel doctor` / `fetchPolicy` now report `the rejected policy was not installed and org enforcement is off until a valid policy is cached` instead of `last known policy still in use` when a first fetch is rejected with no cached server policy.

- Production dependency `diff` bumped from `^7.0.0` to `^8.0.4` to pick up the GHSA-73rr-hh4g-fpgx patch (denial of service in `parsePatch` and `applyPatch` on versions `>=6.0.0 <8.0.3`). The CLI only uses `diffLines` and `structuredPatch`, which were not in the advisory, but the old range still failed `npm audit`. The redundant `@types/diff` devDependency is removed; jsdiff 8 ships its own types.

- `better-sqlite3` stays on `^12.11.1`. That is what pulls in the deprecated `prebuild-install@7.1.3` install helper. `better-sqlite3@13` and `node:sqlite` both require Node 22+, and this package still supports Node 20 (engines and CI). The deprecation is not a vulnerability. A Node 22+ migration can drop the native addon later.

## [0.2.10] - 2026-12-30

### Added

- Cursor Agent CLI session capture: when the Cursor CLI (`agent`) fires hooks without a conversation id, the hook runner attributes the session to the CLI ancestor process (up to 8 levels, macOS `ps` / Linux `/proc`), mints a UUID at `sessionStart` and stores it per CLI process (`~/.agentreel/cursor-cli/<pid>-<sha12(start time)>.json`). Every event gets session id `cursor-cli-<uuid>` and `payload.surface: "cli"`, so two CLI sessions in the same folder stay separate. `sessionEnd` removes the file and stale files are pruned after 7 days. A real conversation id still wins, and `model: "unknown"` is dropped instead of stored.
- Opt-in transcript fallback for CLI sessions that fire no prompt hook: on `stop` or `sessionEnd`, user prompts are read from the session transcript (`transcript_path` / `CURSOR_TRANSCRIPT_PATH`) only when no hook prompts were captured. The file must resolve (realpath) inside `~/.cursor/projects/<slug of the session cwd>/agent-transcripts` and must not be a secret path. Reads are capped (512 KB per pass, 256 KB per line, 50 prompts per pass, 16k chars per prompt) with a kept byte offset so lines are not re-read, and everything passes through `scrubAny` before insert. Enable with `agentreel config cursor-transcript on` or `AGENTREEL_CURSOR_TRANSCRIPT=1`; `AGENTREEL_CURSOR_TRANSCRIPT=0` always wins.
- Secret files are never recorded: the IDE history watcher checks the path before reading any snapshot, and the Claude Code and Cursor hook paths (`applySecretFileSkip`, before `scrubAny`) replace file contents, edit strings and tool output with `[SKIPPED:secret-file]`, keeping a path-only stub so the timeline and upload-time Guard still see that the file was touched. For shell commands that touch a secret file, `NAME=value` values and heredoc bodies are blanked. One secret-path list (`src/guard/secret-paths.ts`) unifies Guard SECRET004 and the shell classifier's `isSecretPath`: case-insensitive, matched against the absolute path and the realpath (a symlink to `.env` counts), `.env.example`/`.sample`/`.template`/`.dist` allowed, and the list only grows (enforced by a test).
- AgentReel API keys are redacted: `ar_live_`, `ar_org_` and defensively `ar_test_` become `[REDACTED:agentreel-key]`.
- `agentreel init` and `agentreel status` print the running version and check for updates at most once a day against `https://registry.npmjs.org/@agentreel%2Fagent/latest` (one Accept header, no key, path or identifiers, 1.5 s timeout, no redirects, cached in `~/.agentreel/update-check.json`). Any failure is ignored apart from a one-line note; `AGENTREEL_NO_UPDATE_CHECK=1` disables the check and dev builds skip it.
- `agentreel init` starts the background uploader: when a key is linked and no uploader is running, init starts `agentreel daemon` detached and prints the pid (stop it with `agentreel stop`); when one is already running it says so and does nothing. `--no-daemon` opts out. Init also warns loudly (red, with a fix line) whenever Cursor hooks are not installed: `--no-cursor`, an unsafe `hooks.json`, or an error.

### Changed

- Release pipeline: npm publishes run in the protected `npm-publish` environment behind a fail-closed tag guard (the tag must point at a commit that is an ancestor of `origin/main`, and tag/version/channel agreement is rechecked against the packed tarball), artifacts are checksum-verified, actions/npm/gitleaks are pinned, and `workflow_dispatch` is removed.

### Action required

- Re-run `agentreel init` after upgrading so Cursor and Claude Code hooks pick up the new capture, secret-skip and init behavior. Managed installs: re-run `sudo agentreel managed install`. `agentreel doctor` reports hook state.

## 0.2.9 - 2026-12-23

### Action required
After you upgrade, re-run `agentreel init`. If you use a managed install, run `sudo agentreel managed install` again. That rewrites Claude Code and Cursor hook commands so they pin the Node binary used at install time. Existing hooks keep invoking `dist/cli.js` through `#!/usr/bin/env node` until you re-run those commands, and can crash `better-sqlite3` when Cursor or Claude starts them under a different Node ABI. `agentreel doctor` warns if hooks still need updating.

### Fixed
- Hook commands written by `agentreel init` and `agentreel managed install` now pin `process.execPath` ahead of `dist/cli.js`, so Cursor Agent CLI or Worker bundled Node cannot load a `better-sqlite3` native addon built for a different ABI ([#81](https://github.com/agentreel/agent/pull/81)). Custom `AGENTREEL_HOOK_COMMAND` / `--hook-command` values and `npx -y` prefixes are unchanged.
- `agentreel doctor` warns when installed hooks are unpinned, point at a missing Node binary, or pin a Node whose ABI does not match the current runtime.
- Self-protect and managed hook-path checks cover both the pinned Node binary and the `cli.js` script.
- Ingest `400` responses now include the server `reason` and `field` in the error message when present.

## 0.2.8 - 2026-12-09

### Fixed

- Upload queue poisoning: unknown optional session fields (`ended_at`, `cwd`, `total_cost_cents`, `total_tokens`) and event `cwd` are omitted instead of sent as explicit `null`, which the ingest schema rejects. If a batch is still rejected as an invalid payload, the uploader bisects it with a bounded request budget, uploads accepted subsets, and parks the rejected or unisolated event or events locally for later retry. Auth, plan-limit and transient failures are not isolated this way. `agentreel push --retry-held` and `agentreel status` now cover held events as well as held sessions.

## 0.2.7 - 2026-12-04

### Changed
- Govern now fails safe when an enforcing organization's policy is missing on a machine, for example after signing out. Previously, actions could be allowed in that case. The machine now stays locked down until a newer signed policy arrives. When a locked-down machine checks for a fresh policy, the check adds at most 2 seconds to that action. Everyday actions are not delayed.
- Machines linked to an organization that have not received a policy yet now block only high-risk actions until the first policy arrives. Machines that are not linked to an organization work exactly as before.
- Guard findings now have stable IDs and timestamps and are counted per session. Each session keeps up to 200 findings. Findings are never sent to a remote server over an unencrypted connection.

### Fixed
- Approvals now show who made the decision, by name or email, instead of a broken label.

### Correction
- The 0.2.6 notes said organization policies run in observe mode only. That is no longer the case: an org admin can turn on Enforce (beta) on any plan to block risky actions before they run. What blocks depends on your plan; see Rules and policy.

## 0.2.6

### Action required
After you upgrade, re-run `agentreel init`. If you use a managed install, run `agentreel managed install` again or redeploy the managed templates. That updates the hook commands AgentReel installs for Claude Code and Cursor, and the security fixes in this release only take effect after it. `agentreel doctor` warns you if your hooks still need updating.

If you set a custom hook command with `AGENTREEL_HOOK_COMMAND` or `--hook-command`, check the notes under "Custom hook commands" below.

### Signed organization policies
- The agent now checks a cryptographic signature on every organization policy it receives from AgentReel before using it, and checks the saved copy again each time it loads. The AgentReel signing key is built into the agent.
- A policy with a missing or invalid signature is rejected, and the agent keeps the last policy it verified.
- A policy that would turn on blocking is only accepted once its signature checks out. A bad or missing signature never turns blocking on.
- An older signed policy can't replace a newer one.
- `agentreel auth`, `agentreel doctor`, `agentreel status` and `agentreel policy` now show whether your policy is verified, and show any policy that was rejected.

### Stronger hook protection
- The hooks AgentReel installs for Claude Code and Cursor now start in a clean environment, so other software can't interfere with them. This covers macOS, Linux and Windows.
- When AgentReel blocks an action, Claude Code and Cursor now get a clear "denied" result and show the reason.
- Hooks fail closed. If a check can't run, the action is blocked instead of allowed.
- AgentReel protects its own setup. Attempts to edit its hook or policy files, uninstall or pause it, sign it out, turn hooks off, or change protected settings are caught, and are blocked when an organization policy is set to enforce.

### Custom hook commands
- Custom hook commands set with `AGENTREEL_HOOK_COMMAND` (for `agentreel init`) or `--hook-command` (for `agentreel managed install`) are now quoted safely when they're written into your hooks.
- A path is always treated as a single path, even if it contains characters like `;` or spaces. Prefixes like `npx -y @agentreel/agent` still work.
- A value with shell characters such as `;`, `&`, `|`, `$` or a backtick that isn't a real file is refused instead of being written into a hook.
- `$HOME` and `~` in a custom hook command are no longer expanded. Use an absolute path instead.
- This only affects new installs and re-runs. Hooks you already installed keep working.

### Allowlist matching
- Allowed commands in organization policies now match whole words from the start of a command, not any text inside it. For example, an entry of `git` allows `git push` but no longer allows `cat .gitconfig`.
- A chained command (joined with `;`, `&&`, `||`, `|`, `&` or a new line) is only allowed when every part of it is allowed.
- Commands that use `$()`, backticks, subshells or heredocs are never exempted by the allowlist, so the normal checks always run on them.
- The same rules now apply to the local Guard allowlists. Guard folder entries now match that folder and anything inside it, rather than any path that starts with the same text.
- If one of your entries relied on the old matching, the agent log shows one warning for that entry, so you can update it.

### Policy enforcement
- Organization policies are fetched and checked on your machine before an action runs. Remote approvals are supported.
- A blocked action is no longer recorded as if it had run.
- If an enforcing organization's saved policy is missing, damaged or edited, AgentReel locks down until a valid policy is back.
- Local `policyMode: block` now blocks as expected.
- Scanning has firmer time and size limits, so very large or unusual commands can't slow it down or get past it.
- Better detection of disguised shell commands.
- Long piped commands are checked faster.
- If your device is signed in to a different organization, the warning stays until you sign in again or log out.

Blocking for organization policies (enforce mode) is not yet turned on for AgentReel organizations. Until it is, organization policies run in observe mode.

### Monitoring
- The AgentReel background service now watches agent sessions and alerts you if hooks seem to have stopped running.
- A regular heartbeat reports hook health. You can also check it with `agentreel heartbeat`.

### Reliability
- Uploads retry on their own when the network drops.

### Managed installs for teams
- New `agentreel managed install` command, an enterprise policy pack and ready-made templates in the docs. It runs on macOS, Linux and WSL.
- Installs that an agent launches with elevated permissions are refused.

### Housekeeping
- Updated dependencies and refreshed the README.

### Known limits
- On Windows, Cursor hooks need PowerShell 7 (`pwsh`). With Windows PowerShell 5.1, a hook waits until it times out and then blocks the action. Cursor on Windows has not yet been tested end to end with a real Cursor install.
- If you launch the agent with `npm exec`, `pnpm dlx` or `yarn dlx`, set `AGENTREEL_HOOK_COMMAND` to get the same clean start.
- Settings that your shell startup files or your operating system's launch settings add back in are outside what the hook command controls.

## [0.2.4] - 2026-11-21

### Fixed

- CLI telemetry now saves `anon_id` and `notice_shown` to `~/.agentreel/telemetry.json` as soon as they are created or printed, even when the POST fails or the process exits quickly (for example `--version`). `first_run_sent` and `last_heartbeat_at` are still written only after a successful 2xx response.

## [0.2.3] - 2026-11-21

### Fixed

- First-run CLI telemetry is no longer lost on short-lived commands such as `--version`, `--help`, or fast error exits. Delivery markers (`first_run_sent`, `last_heartbeat_at`) are written only after a successful POST, and in-flight telemetry is flushed with an at-most 800ms wait before process exit.

## [0.2.2] - 2026-11-21

### Added

- Anonymous CLI telemetry: one event on first run, then at most one daily heartbeat, carrying CLI version, OS type, and recorded session count. Opt out with `AGENTREEL_TELEMETRY=0`, `false`, `off`, or `no`, or `DO_NOT_TRACK=1`. Telemetry is always off in CI.

### Changed

- README: refreshed brand logo and layout.

### Fixed

- Telemetry `session_count` no longer stalls when `sessions.db` is locked: the database is opened read-only with a zero busy timeout so the CLI keeps moving.

## [0.2.1] - 2026-11-19

### Changed

- License changed to Apache License 2.0 from this release onward; versions 0.2.0 and earlier remain under the MIT License.
- README: documented Guard default-on behavior and upload-time scanning (not during hook recording), Cursor install notes, and corrected GitHub footer link.
- CONTRIBUTING: Developer Certificate of Origin (DCO) sign-off required (`git commit -s`).

## [0.2.0] - 2026-11-17

### Added

- AgentReel Guard: local pattern detection for risky agent behavior, with scan command and upload-time findings.
- GitHub Actions OIDC workflow to publish `@agentreel/agent` to npm.

### Changed

- Guard rule rationales neutralized with sourced threat research references and gitleaks config updates.

## [0.1.7] - 2026-11-16

### Added

- Cursor agent hooks capture and session attribution (who/where for Cursor sessions).

### Fixed

- Honor `.agentreelignore` for Claude Code tool call payloads.
- Node 24 install compatibility, wider secret scrubbing, per-session plan limits, and Cursor line hunk handling.

## [0.1.5] - 2026-05-10

### Added

- User-consent controls: `pause`, `resume`, and `forget`, plus `AGENTREEL_DISABLE` to stop capture.

## [0.1.4] - 2026-05-10

### Added

- Daemon detach and stop commands, init onboarding polish, and smoke test coverage.

## [0.1.3] - 2026-05-10

### Added

- Real cost and token totals derived from transcript JSONL.

## [0.1.2] - 2026-05-10

### Changed

- CLI version is baked into the bundle via tsup `define` so `--version` matches the published package.

## [0.1.1] - 2026-05-10

### Added

- `agentreel daemon` background uploader for queued replays.

## [0.1.0] - 2026-05-10

### Added

- Initial `@agentreel/agent` release: local SQLite buffer, Claude Code hooks, Cursor history watcher, secret scrubbing, push and status commands, and MIT-licensed npm package.

[Unreleased]: https://github.com/agentreel/agent/compare/v0.3.0-beta.1...HEAD
[0.3.0-beta.1]: https://github.com/agentreel/agent/compare/v0.2.10...v0.3.0-beta.1
[0.2.10]: https://github.com/agentreel/agent/compare/v0.2.9...v0.2.10
[0.2.9]: https://github.com/agentreel/agent/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/agentreel/agent/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/agentreel/agent/compare/v0.2.6...v0.2.7
[0.2.6]: https://github.com/agentreel/agent/compare/v0.2.4...v0.2.6
[0.2.4]: https://github.com/agentreel/agent/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/agentreel/agent/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/agentreel/agent/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/agentreel/agent/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/agentreel/agent/compare/v0.1.7...v0.2.0
[0.1.7]: https://github.com/agentreel/agent/compare/v0.1.5...v0.1.7
[0.1.5]: https://github.com/agentreel/agent/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/agentreel/agent/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/agentreel/agent/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/agentreel/agent/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/agentreel/agent/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/agentreel/agent/releases/tag/v0.1.0
