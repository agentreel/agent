#!/usr/bin/env bash
# =============================================================================
# Sandbox tests for scripts/provision.sh — no real installs, no real sudo,
# no writes outside a per-test temp dir.
#
# Strategy: PATH is replaced by a stub dir containing
#   - fake `node`   (answers --version; dispatches */cli.js to fake-agentreel)
#   - fake `npm`    (logs every call; `root -g` -> $STUB_NPM_ROOT;
#                    `install -g [--prefix DIR] SPEC` materializes a fake
#                    package tree under the stub root / DIR)
#   - `fake-agentreel` (simulates the CLI: --version, managed install (writes
#                    fake policy files under the staging root ONLY, sandbox-
#                    guarded), doctor, link (echoes a truncated key like the
#                    real CLI does, so masking can be asserted))
#   - fake `sudo`   (execs its arguments; fakes chown; handles `-n true`)
#   - symlinks to the real uname/id/sed/cat so the script's basic utilities
#     work with a stub-only PATH (real sudo/node/npm stay invisible).
#
# Run: bash scripts/provision.test.sh   (or: pnpm test:provision)
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROVISION="$REPO_ROOT/scripts/provision.sh"
# Absolute bash path: run_provision swaps PATH to the stub dir, so `env`
# could not resolve a bare `bash` command otherwise.
REAL_BASH="$(command -v bash)"

PASS=0
FAIL=0
TMPROOT="$(mktemp -d "${TMPDIR:-/tmp}/agentreel-provision-test.XXXXXX")"
# Keep the temp dirs when something failed so out.txt can be inspected;
# the path is printed at the end.
# shellcheck disable=SC2329
cleanup() {
  if [[ "$FAIL" -gt 0 ]]; then
    printf '\n(debug: failed-run dirs kept in %s)\n' "$TMPROOT"
  else
    rm -rf "$TMPROOT"
  fi
}
trap cleanup EXIT

ok() { printf '  \xe2\x9c\x93 %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '  \xe2\x9c\x97 %s\n' "$*"; FAIL=$((FAIL + 1)); }

# --- stub factory ------------------------------------------------------------
# make_stubs <testdir> <with_sudo:0|1>
make_stubs() {
  local T="$1" with_sudo="$2"
  mkdir -p "$T/stubs" "$T/home" "$T/stage" "$T/npm-root" "$T/empty-dirs"

  ln -s "$(command -v uname)" "$T/stubs/uname"
  ln -s "$(command -v id)" "$T/stubs/id"
  ln -s "$(command -v sed)" "$T/stubs/sed"
  ln -s "$(command -v cat)" "$T/stubs/cat"
  # Utilities the stubs themselves invoke (PATH is stub-only in tests).
  ln -s "$(command -v mkdir)" "$T/stubs/mkdir"
  ln -s "$(command -v chmod)" "$T/stubs/chmod"
  ln -s /bin/true "$T/stubs/true"

  cat > "$T/stubs/node" <<'STUB'
#!/bin/bash
# fake node: version probe + dispatch cli.js invocations to fake-agentreel
if [[ "${1:-}" == "--version" ]]; then
  echo "${FAKE_NODE_VERSION:-v20.18.0}"
  exit 0
fi
script="${1:-}"
shift || true
case "$script" in
  */cli.js) exec "$STUB_BIN/fake-agentreel" "$@" ;;
  *) echo "fake-node: unsupported invocation: $script" >&2; exit 1 ;;
esac
STUB

  cat > "$T/stubs/npm" <<'STUB'
#!/bin/bash
set -e
# fake npm: log calls, answer `root -g`, materialize fake installs
{ printf 'npm %s\n' "$*"; } >> "${STUB_LOG:-/dev/null}"
prefix=""
args=("$@")
i=0
while [[ $i -lt ${#args[@]} ]]; do
  if [[ "${args[$i]}" == "--prefix" ]]; then
    i=$((i + 1))
    prefix="${args[$i]:-}"
  fi
  i=$((i + 1))
done
cmd="${args[0]:-}"
case "$cmd" in
  root)
    echo "${STUB_NPM_ROOT:-/stub/npm-root}"
    ;;
  install)
    spec="${args[${#args[@]}-1]:-}"
    name="${spec%@*}"
    if [[ -n "$prefix" ]]; then
      base="$prefix/lib/node_modules"
    else
      base="${STUB_NPM_ROOT:-/stub/npm-root}"
    fi
    pkgdir="$base/$name"
    mkdir -p "$pkgdir/dist"
    printf '#!/usr/bin/env node\n// fake agentreel bundle (%s)\n' "$spec" > "$pkgdir/dist/cli.js"
    chmod 0755 "$pkgdir/dist/cli.js"
    echo "added 1 package (fake)"
    ;;
  *)
    echo "fake-npm: unsupported command: $cmd" >&2
    exit 1
    ;;
esac
STUB

  cat > "$T/stubs/fake-agentreel" <<'STUB'
#!/bin/bash
set -e
# fake agentreel CLI. Sandbox guard: policy files are only ever written
# under $STUB_SANDBOX (via --root or $FAKE_STAGE_ROOT).
log_call() { printf '%s\n' "$*" >> "${STUB_LOG:-/dev/null}"; }
cmd="${1:-}"
case "$cmd" in
  --version)
    echo "${FAKE_CLI_VERSION:-0.2.10}"
    exit 0
    ;;
  managed)
    sub="${2:-}"
    shift 2 || true
    log_call "managed $sub $*"
    echo "agentreel managed install (fake)"
    echo "  Hook command: $*"
    if [[ "${FAKE_MANAGED_FAIL:-0}" == "1" ]]; then
      echo "agentreel managed install: refusing to write managed policy from inside an agent session (fake)." >&2
      exit 1
    fi
    root=""
    args=("$@")
    i=0
    while [[ $i -lt ${#args[@]} ]]; do
      if [[ "${args[$i]}" == "--root" ]]; then
        i=$((i + 1))
        root="${args[$i]:-}"
      fi
      i=$((i + 1))
    done
    if [[ -z "$root" ]]; then root="${FAKE_STAGE_ROOT:-}"; fi
    case "$root" in
      "$STUB_SANDBOX"|"$STUB_SANDBOX"/*) ;;
      *) echo "fake-agentreel: refusing to write policy outside sandbox (root=$root)" >&2; exit 1 ;;
    esac
    plat="${FAKE_PLATFORM:-darwin}"
    if [[ "$plat" == "darwin" ]]; then
      mkdir -p "$root/Library/Application Support/ClaudeCode" "$root/Library/Application Support/Cursor"
      echo '{}' > "$root/Library/Application Support/ClaudeCode/managed-settings.json"
      echo '{}' > "$root/Library/Application Support/Cursor/hooks.json"
    else
      mkdir -p "$root/etc/claude-code" "$root/etc/cursor"
      echo '{}' > "$root/etc/claude-code/managed-settings.json"
      echo '{}' > "$root/etc/cursor/hooks.json"
    fi
    exit 0
    ;;
  doctor)
    log_call "doctor $*"
    echo "doctor (fake): hooks ok, policy cache ok"
    exit 0
    ;;
  link)
    key="${2:-}"
    log_call "link called"
    if [[ "${FAKE_LINK_FAIL:-0}" == "1" ]]; then
      echo "Validation failed: key $key was rejected (fake)." >&2
      exit 1
    fi
    echo "Linked. (fake)"
    echo "  key: ${key:0:12}…"
    exit 0
    ;;
  *)
    echo "(fake-agentreel) $*"
    exit 0
    ;;
esac
STUB

  if [[ "$with_sudo" == "1" ]]; then
    cat > "$T/stubs/sudo" <<'STUB'
#!/bin/bash
# fake sudo: chown is faked (tests run unprivileged), `-n true` succeeds,
# everything else execs as the current user.
case "${1:-}" in
  chown) exit 0 ;;
  -n) shift; exec "$@" ;;
  *) exec "$@" ;;
esac
STUB
  fi

  chmod +x "$T/stubs/node" "$T/stubs/npm" "$T/stubs/fake-agentreel"
  if [[ "$with_sudo" == "1" ]]; then chmod +x "$T/stubs/sudo"; fi
}

# fake_uname <testdir> — replace the uname symlink with a controllable fake
fake_uname() {
  local T="$1"
  rm -f "$T/stubs/uname"
  cat > "$T/stubs/uname" <<'STUB'
#!/bin/bash
case "${1:-}" in
  -s) echo "${FAKE_UNAME_S:-Darwin}" ;;
  -m) echo "${FAKE_UNAME_M:-arm64}" ;;
  *) exec /usr/bin/uname "$@" ;;
esac
STUB
  chmod +x "$T/stubs/uname"
}

# --- runner ------------------------------------------------------------------
EXTRA_ENV=()
run_provision() {
  # run_provision <testdir> <script-args...>  — sets LAST_RC / LAST_OUT / LAST_LOG
  local T="$1"; shift
  LAST_RC=0
  LAST_OUT="$T/out.txt"
  LAST_LOG="$T/calls.log"
  : > "$LAST_LOG"
  local base_env=(
    "PATH=$T/stubs"
    "HOME=$T/home"
    "STUB_BIN=$T/stubs"
    "STUB_LOG=$T/calls.log"
    "STUB_NPM_ROOT=$T/npm-root"
    "STUB_SANDBOX=$T"
    "FAKE_STAGE_ROOT=$T/stage"
  )
  env -u CLAUDECODE -u CLAUDE_CODE_CHILD_SESSION -u CURSOR_AGENT \
    "${base_env[@]}" ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} \
    "$REAL_BASH" "$PROVISION" "$@" > "$LAST_OUT" 2>&1 || LAST_RC=$?
}

expect_exit() { # expect_exit <testdir> <expected-rc>
  if [[ "$LAST_RC" == "$2" ]]; then ok "exit code $2"; else bad "expected exit $2, got $LAST_RC (see $1/out.txt)"; fi
}
expect_contains() { # expect_contains <file> <fixed-string>
  if grep -qF -- "$2" "$1"; then ok "output contains: $2"; else bad "output missing: $2"; fi
}
expect_not_contains() {
  if grep -qF -- "$2" "$1"; then bad "output must NOT contain: $2"; else ok "output hides: $2"; fi
}
expect_log_has() {
  if [[ -f "$2" ]] && grep -qF -- "$3" "$2"; then ok "call log contains: $3"; else bad "call log missing: $3"; fi
}
expect_log_lacks() {
  if [[ -f "$2" ]] && grep -qF -- "$3" "$2"; then bad "call log must NOT contain: $3"; else ok "call log lacks: $3"; fi
}
expect_file() {
  if [[ -f "$2" ]]; then ok "file exists: ${2#"$TMPROOT"/}"; else bad "file missing: $2"; fi
}
expect_no_file() {
  if [[ -e "$2" ]]; then bad "file must not exist: $2"; else ok "nothing written: ${2#"$TMPROOT"/}"; fi
}

# =============================================================================
printf '── usage ──\n'
T="$TMPROOT/help"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --help
expect_exit "$T" 0
expect_contains "$LAST_OUT" "--dry-run"
expect_contains "$LAST_OUT" "--version"
expect_contains "$LAST_OUT" "--root"
expect_contains "$LAST_OUT" "AGENTREEL_API_KEY"

T="$TMPROOT/unknown-flag"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --bogus
expect_exit "$T" 2
expect_contains "$LAST_OUT" "unknown argument"

T="$TMPROOT/bad-version"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version "not a version!"
expect_exit "$T" 2
expect_contains "$LAST_OUT" "invalid"

T="$TMPROOT/relative-root"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --root relative/dir
expect_exit "$T" 2
expect_contains "$LAST_OUT" "absolute path"

# =============================================================================
printf '── platform detection ──\n'
T="$TMPROOT/unsupported-os"; make_stubs "$T" 1; fake_uname "$T"; EXTRA_ENV=("FAKE_UNAME_S=FreeBSD")
run_provision "$T" --dry-run
expect_exit "$T" 1
expect_contains "$LAST_OUT" "unsupported operating system"

T="$TMPROOT/unsupported-arch"; make_stubs "$T" 1; fake_uname "$T"; EXTRA_ENV=("FAKE_UNAME_S=Linux" "FAKE_UNAME_M=mips64")
run_provision "$T" --dry-run
expect_exit "$T" 1
expect_contains "$LAST_OUT" "unsupported architecture"

# =============================================================================
printf '── node detection ──\n'
T="$TMPROOT/missing-node"; make_stubs "$T" 1; rm -f "$T/stubs/node"; EXTRA_ENV=("AGENTREEL_NODE_FALLBACK_DIRS=$T/empty-dirs")
run_provision "$T" --dry-run
expect_exit "$T" 1
expect_contains "$LAST_OUT" "Node.js >= 20 not found"
expect_contains "$LAST_OUT" "nodejs.org"

T="$TMPROOT/old-node"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_NODE_VERSION=v18.20.4" "AGENTREEL_NODE_FALLBACK_DIRS=$T/empty-dirs")
run_provision "$T" --dry-run
expect_exit "$T" 1
expect_contains "$LAST_OUT" "Node.js >= 20 not found"
expect_contains "$LAST_OUT" "v18.20.4"

# =============================================================================
printf '── dry run ──\n'
T="$TMPROOT/dry-run"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --dry-run --version=0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "DRY RUN"
expect_contains "$LAST_OUT" "[dry-run] would run"
expect_log_lacks "$T" "$LAST_LOG" "npm install"
expect_no_file "$T" "$T/stage/Library/Application Support/AgentReel/lib/node_modules/@agentreel/agent/dist/cli.js"
expect_no_file "$T" "$T/stage/Library/Application Support/ClaudeCode/managed-settings.json"

# =============================================================================
printf '── happy path (staged, sudo stub) ──\n'
T="$TMPROOT/happy"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_log_has "$T" "$LAST_LOG" "npm install -g @agentreel/agent@0.2.10"
expect_log_has "$T" "$LAST_LOG" "npm install -g --prefix $T/stage/Library/Application Support/AgentReel @agentreel/agent@0.2.10"
expect_file "$T" "$T/stage/Library/Application Support/AgentReel/lib/node_modules/@agentreel/agent/dist/cli.js"
expect_log_has "$T" "$LAST_LOG" "managed install --yes --hook-command"
expect_log_has "$T" "$LAST_LOG" "--root $T/stage"
expect_log_has "$T" "$LAST_LOG" "doctor"
expect_file "$T" "$T/stage/Library/Application Support/ClaudeCode/managed-settings.json"
expect_file "$T" "$T/stage/Library/Application Support/Cursor/hooks.json"
expect_contains "$LAST_OUT" "bundle verified"
expect_contains "$LAST_OUT" "version:         0.2.10"
expect_contains "$LAST_OUT" "hook command:"
expect_contains "$LAST_OUT" "(present)"
expect_contains "$LAST_OUT" "Machine provisioned"

# =============================================================================
printf '── idempotent re-run (pinned version) ──\n'
T="$TMPROOT/rerun"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "already installed — skipping npm install"
expect_log_lacks "$T" "$LAST_LOG" "npm install"
expect_log_has "$T" "$LAST_LOG" "managed install --yes"

# =============================================================================
printf '── org key masking ──\n'
T="$TMPROOT/org-mask"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=ar_live_SECRETTEST9999xyz")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
expect_contains "$LAST_OUT" "[redacted]"
expect_log_has "$T" "$LAST_LOG" "link called"
expect_contains "$LAST_OUT" "linked for"

T="$TMPROOT/bad-key"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=ar_test_notakey")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "does not look like an AgentReel key"
expect_not_contains "$LAST_OUT" "ar_test_notakey"

T="$TMPROOT/link-fail"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=ar_live_SECRETTEST9999xyz" "FAKE_LINK_FAIL=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
expect_contains "$LAST_OUT" "link FAILED"
expect_contains "$LAST_OUT" "provisioning summary"

# =============================================================================
printf '── no root, no sudo ──\n'
T="$TMPROOT/no-sudo"; make_stubs "$T" 0; EXTRA_ENV=()
run_provision "$T" --version 0.2.10
expect_exit "$T" 0
expect_contains "$LAST_OUT" "sudo is unavailable"
expect_contains "$LAST_OUT" "SKIPPED"
expect_log_lacks "$T" "$LAST_LOG" "managed install"
expect_contains "$LAST_OUT" "NOT INSTALLED"
expect_contains "$LAST_OUT" "Re-run as root"

T="$TMPROOT/no-sudo-writable"; make_stubs "$T" 0; EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --allow-writable-hook
expect_exit "$T" 0
expect_log_has "$T" "$LAST_LOG" "managed install --yes --allow-user-writable-hook"
expect_contains "$LAST_OUT" "NOT RECOMMENDED"
expect_contains "$LAST_OUT" "allow-user-writable-hook"

# =============================================================================
printf '── agent-session marker warning ──\n'
T="$TMPROOT/agent-marker"; make_stubs "$T" 1
EXTRA_ENV=("CLAUDECODE=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "agent-session marker CLAUDECODE"

# =============================================================================
printf '── managed install failure is surfaced ──\n'
T="$TMPROOT/managed-fail"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_MANAGED_FAIL=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "managed install failed"
expect_contains "$LAST_OUT" "INSTALL FAILED"
expect_contains "$LAST_OUT" "provisioning summary"

# =============================================================================
printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]] || exit 1
exit 0