#!/usr/bin/env bash
# =============================================================================
# Sandbox tests for scripts/provision.sh — no real installs, no real sudo,
# no writes outside a per-test temp dir.
#
# Strategy: PATH is replaced by a stub dir containing
#   - fake `node`   (answers --version; dispatches */cli.js to fake-agentreel;
#                    marks bundle-vs-global CLI via CLI_KIND so a test can make
#                    the bundle report a different version than the global CLI)
#   - fake `npm`    (logs every call; `root -g` -> $STUB_NPM_ROOT;
#                    `install -g [--prefix DIR] SPEC` materializes a fake
#                    package tree under the stub root / DIR; FAKE_BUNDLE_FAIL
#                    simulates a bundle-install failure; FAKE_NPM_EXTRA_MODE
#                    drops an extra file with the given mode into the --prefix
#                    tree, simulating a write that lands during install (S3a))
#   - `fake-agentreel` (simulates the CLI: --version, managed install (writes
#                    fake policy files under the staging root ONLY, sandbox-
#                    guarded), doctor (FAKE_DOCTOR_FAIL), link — reads the key
#                    from STDIN when given no positional arg, like the real
#                    CLI's hidden-prompt fallback, and records WHICH path the
#                    key arrived on so tests can assert it never used argv)
#   - fake `sudo`   (logs every argv so tests can assert `-n` is always used
#                    and the org key never appears; fakes chown; `-n true`
#                    succeeds unless FAKE_SUDO_PROBE_FAIL=1 simulates a
#                    password requirement; everything else execs as current user)
#   - symlinks to the real uname/id/sed/cat/stat/find/dirname/readlink/mkdir/
#     chmod so the script's utilities work with a stub-only PATH (real
#     sudo/node/npm stay invisible).
#
# Security assertions (from the Phase 0 security review):
#   - the org key NEVER appears in any stub's argv log (P0-2)
#   - no stub ever inherits AGENTREEL_API_KEY in its environment (P0-2)
#   - `bash -x` and the ERR trap cannot leak the key (P0-2)
#   - a group/world-writable node/npm chain is refused unless
#     --allow-writable-hook (P1-1); sudo without a working `-n` probe is never
#     trusted and priv() always uses `sudo -n` (P1-8)
#   - symlink hardening (P1-A): a symlinked bundle prefix is refused before
#     any write; a symlinked node/npm/sudo is trusted only when BOTH the
#     link's and the resolved target's chains are safe and the owner is root
#     or the invoking user
#   - bundle trees are mode-checked; a tampered/drifted bundle is reinstalled
#     or refused (P1-2)
#   - sandbox-audit edge cases: an untrusted sudo chain is warned about and
#     never invoked — even with --allow-writable-hook (S5d); a group-writable
#     file created DURING bundle install is refused loudly with remediation
#     (S3a/D2); a fresh non-root install reports the installed version in its
#     summary, never "unknown" (S11b)
#   - dry-run makes exactly one npm call (`root -g`) and never links (P2-1)
#   - SCRIPT_VERSION stays aligned with apps/local-agent/package.json
#
# Run: bash scripts/provision.test.sh   (or: pnpm test:provision)
# =============================================================================
set -euo pipefail
# The suite's stubs assume an UNPRIVILEGED host (like CI runners and normal
# dev machines): as root the script under test takes its root branch (no sudo
# probe, priv() runs commands directly) and the no-sudo assertions cannot hold.
if [[ "$(id -u)" -eq 0 ]]; then
  echo "provision.test.sh: refusing to run as root — the suite requires an" >&2
  echo "unprivileged host (its stubbed sudo/chown paths assume non-root, like CI)." >&2
  exit 1
fi
# Deterministic stub/install file modes regardless of the caller's umask
# (the trust-anchor checks read modes off the real filesystem).
umask 022

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROVISION="$REPO_ROOT/scripts/provision.sh"
# Absolute bash path: run_provision swaps PATH to the stub dir, so `env`
# could not resolve a bare `bash` command otherwise.
REAL_BASH="$(command -v bash)"
# The fake org key used across the security tests (allowlisted in .gitleaks.toml
# for the generic-api-key rule — it is a fake, and its absence is asserted).
FAKE_KEY="ar_live_SECRETTEST9999xyz"

# Platform-specific layout, mirroring scripts/provision.sh: macOS keeps the
# bundle under "Library/Application Support/AgentReel" and the managed-policy
# files under "Library/Application Support/{ClaudeCode,Cursor}"; Linux uses
# "usr/local/lib/agentreel" and "etc/{claude-code,cursor}". The suite runs on
# both (local macOS, CI ubuntu) and must assert the host's real layout.
HOST_OS="$(uname -s)"
if [[ "$HOST_OS" == "Darwin" ]]; then
  FAKE_PLATFORM_VAL="darwin"
  BUNDLE_REL="Library/Application Support/AgentReel"
  CLAUDE_POLICY_REL="Library/Application Support/ClaudeCode/managed-settings.json"
  CURSOR_POLICY_REL="Library/Application Support/Cursor/hooks.json"
else
  FAKE_PLATFORM_VAL="linux"
  BUNDLE_REL="usr/local/lib/agentreel"
  CLAUDE_POLICY_REL="etc/claude-code/managed-settings.json"
  CURSOR_POLICY_REL="etc/cursor/hooks.json"
fi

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
  # Utilities the script's trust-anchor / mode checks invoke (PATH is
  # stub-only in tests).
  ln -s "$(command -v stat)" "$T/stubs/stat"
  ln -s "$(command -v find)" "$T/stubs/find"
  ln -s "$(command -v dirname)" "$T/stubs/dirname"
  ln -s "$(command -v readlink)" "$T/stubs/readlink"
  # Utilities the stubs themselves invoke (PATH is stub-only in tests).
  # NOTE: no `true` symlink — `true` is a bash builtin, so `command -v true`
  # yields the name, not a path. The fake sudo handles `-n true` explicitly.
  ln -s "$(command -v mkdir)" "$T/stubs/mkdir"
  ln -s "$(command -v chmod)" "$T/stubs/chmod"

  cat > "$T/stubs/node" <<'STUB'
#!/bin/bash
# fake node: version probe + dispatch cli.js invocations to fake-agentreel.
# Logs every argv (so tests can assert the org key never appears there) and
# records an env-leak marker if AGENTREEL_API_KEY was inherited.
if [[ -n "${AGENTREEL_API_KEY:-}" ]]; then
  printf 'env-leak: node inherited AGENTREEL_API_KEY\n' >> "${STUB_LOG:-/dev/null}"
fi
printf 'node %s\n' "$*" >> "${STUB_LOG:-/dev/null}"
if [[ "${1:-}" == "--version" ]]; then
  echo "${FAKE_NODE_VERSION:-v20.18.0}"
  exit 0
fi
script="${1:-}"
shift || true
# A cli.js under the staged bundle prefix is the "bundle" copy; any other
# cli.js is the npm-global copy. Tests use CLI_KIND to answer --version
# differently per copy (e.g. simulate a drifted bundle version).
kind="global"
if [[ -n "${STUB_BUNDLE_PREFIX:-}" && "$script" == "$STUB_BUNDLE_PREFIX"/* ]]; then
  kind="bundle"
fi
case "$script" in
  */cli.js) CLI_KIND="$kind" exec "$STUB_BIN/fake-agentreel" "$@" ;;
  *) echo "fake-node: unsupported invocation: $script" >&2; exit 1 ;;
esac
STUB

  cat > "$T/stubs/npm" <<'STUB'
#!/bin/bash
set -e
# fake npm: log calls, answer `root -g`, materialize fake installs
if [[ -n "${AGENTREEL_API_KEY:-}" ]]; then
  printf 'env-leak: npm inherited AGENTREEL_API_KEY\n' >> "${STUB_LOG:-/dev/null}"
fi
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
    if [[ -n "$prefix" && "${FAKE_BUNDLE_FAIL:-0}" == "1" ]]; then
      echo "fake-npm: simulated bundle install failure" >&2
      exit 1
    fi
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
    # S3a knob: FAKE_NPM_EXTRA_MODE drops an extra file with the given mode
    # into the --prefix install tree, simulating something writing into the
    # bundle prefix during install (the chown -R 0:0 that follows fixes
    # ownership, NOT modes — the post-chown scan must catch it).
    if [[ -n "$prefix" && -n "${FAKE_NPM_EXTRA_MODE:-}" ]]; then
      echo "tampered" > "$pkgdir/dist/evil.js"
      chmod "$FAKE_NPM_EXTRA_MODE" "$pkgdir/dist/evil.js"
    fi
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
if [[ -n "${AGENTREEL_API_KEY:-}" ]]; then
  printf 'env-leak: fake-agentreel inherited AGENTREEL_API_KEY\n' >> "${STUB_LOG:-/dev/null}"
fi
log_call() { printf '%s\n' "$*" >> "${STUB_LOG:-/dev/null}"; }
cmd="${1:-}"
case "$cmd" in
  --version)
    if [[ "${CLI_KIND:-}" == "bundle" && -n "${FAKE_BUNDLE_VERSION:-}" ]]; then
      echo "$FAKE_BUNDLE_VERSION"
    else
      echo "${FAKE_CLI_VERSION:-0.2.10}"
    fi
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
    if [[ "${FAKE_DOCTOR_FAIL:-0}" == "1" ]]; then
      echo "doctor (fake): something looks off (simulated)" >&2
      exit 1
    fi
    echo "doctor (fake): hooks ok, policy cache ok"
    exit 0
    ;;
  link)
    # The real CLI takes the key as an optional positional arg and otherwise
    # falls back to a hidden stdin prompt (promptHidden) that tolerates
    # non-TTY input. provision.sh uses the STDIN path so the long-lived org
    # key never appears in argv (ps//proc). Record which path was used —
    # never log the value.
    key=""
    key_src="argv"
    if [[ $# -ge 2 && -n "${2:-}" ]]; then
      key="$2"
    else
      key_src="stdin"
      key="$(cat || true)"
    fi
    log_call "link ($key_src)"
    if [[ -z "$key" ]]; then
      echo "agentreel link: no key provided (fake)." >&2
      exit 1
    fi
    if [[ "${FAKE_LINK_FAIL:-0}" == "1" ]]; then
      echo "Validation failed: key $key was rejected (fake)." >&2
      exit 1
    fi
    echo "Linked. (fake)"
    echo "  key: ${key:0:12}…"
    exit 0
    ;;
  *)
    log_call "agentreel $*"
    echo "(fake-agentreel) $*"
    exit 0
    ;;
esac
STUB

  if [[ "$with_sudo" == "1" ]]; then
    cat > "$T/stubs/sudo" <<'STUB'
#!/bin/bash
# fake sudo: logs every argv (tests assert `-n` is always used — priv() must
# never block on a password prompt — and that the org key never appears),
# fakes chown (tests run unprivileged), handles the `-n true` passwordless
# probe (FAKE_SUDO_PROBE_FAIL=1 simulates a sudo that needs a password),
# everything else execs as the current user.
printf 'sudo %s\n' "$*" >> "${STUB_LOG:-/dev/null}"
if [[ -n "${AGENTREEL_API_KEY:-}" ]]; then
  printf 'env-leak: sudo inherited AGENTREEL_API_KEY\n' >> "${STUB_LOG:-/dev/null}"
fi
case "${1:-}" in
  -n)
    # The passwordless probe: succeed, or simulate a sudo that needs a
    # password. Handled explicitly — no `exec true` (there is no stub `true`;
    # `true` is a bash builtin, so it cannot be symlinked into the stub dir).
    if [[ "${2:-}" == "true" ]]; then
      if [[ "${FAKE_SUDO_PROBE_FAIL:-0}" == "1" ]]; then
        exit 1
      fi
      exit 0
    fi
    if [[ "${2:-}" == "chown" ]]; then
      exit 0
    fi
    shift
    exec "$@"
    ;;
  *)
    exec "$@"
    ;;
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
EXTRA_BASH_FLAGS=()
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
    "FAKE_PLATFORM=$FAKE_PLATFORM_VAL"
    "STUB_BUNDLE_PREFIX=$T/stage/$BUNDLE_REL"
  )
  env -u CLAUDECODE -u CLAUDE_CODE_CHILD_SESSION -u CURSOR_AGENT \
    "${base_env[@]}" ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} \
    "$REAL_BASH" ${EXTRA_BASH_FLAGS[@]+"${EXTRA_BASH_FLAGS[@]}"} "$PROVISION" "$@" > "$LAST_OUT" 2>&1 || LAST_RC=$?
}

expect_exit() { # expect_exit <testdir> <expected-rc>
  if [[ "$LAST_RC" == "$2" ]]; then ok "exit code $2"; else bad "expected exit $2, got $LAST_RC (see $1/out.txt)"; fi
}
expect_nonzero_exit() {
  if [[ "$LAST_RC" != 0 ]]; then ok "exit non-zero"; else bad "expected non-zero exit, got 0 (see $1/out.txt)"; fi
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
expect_sudo_all_n() { # P1-8: every sudo invocation must use -n (never blocks on a prompt)
  local sudo_lines bare
  sudo_lines="$(grep '^sudo ' "$2" 2>/dev/null || true)"
  if [[ -z "$sudo_lines" ]]; then
    bad "no sudo calls in the log — the -n assertion would be vacuous"
    return
  fi
  bare="$(printf '%s\n' "$sudo_lines" | grep -v -- '-n' || true)"
  if [[ -n "$bare" ]]; then
    bad "sudo was invoked without -n (could block on a password prompt): $bare"
  else
    ok "every sudo call used -n (never blocks on a prompt)"
  fi
}
expect_bundle_modes_clean() { # P1-2: no group/world-writable file under the bundle prefix
  local prefix="$1" found
  if [[ ! -d "$prefix" ]]; then
    bad "bundle prefix missing, cannot mode-check: $prefix"
    return
  fi
  found="$(find "$prefix" \( -perm -002 -o -perm -020 \) -print 2>/dev/null || true)"
  if [[ -z "$found" ]]; then
    ok "bundle tree has no group/world-writable files"
  else
    bad "bundle tree has group/world-writable files: $found"
  fi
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
# Pin a version so argument validation reaches the --root check (a real run
# with no version is rejected earlier by the pinning guard).
run_provision "$T" --version 0.2.10 --root relative/dir
expect_exit "$T" 2
expect_contains "$LAST_OUT" "absolute path"

# =============================================================================
printf '── version pinning (P1-4) ──\n'
T="$TMPROOT/unpinned-real-run"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --root "$T/stage"
expect_exit "$T" 2
expect_contains "$LAST_OUT" "must pin an exact version"

T="$TMPROOT/latest-real-run"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version latest --root "$T/stage"
expect_exit "$T" 2
expect_contains "$LAST_OUT" "must pin an exact version"

T="$TMPROOT/dry-run-latest"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --dry-run --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "version: latest"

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
# Install guidance is platform-specific in provision.sh.
if [[ "$HOST_OS" == "Darwin" ]]; then
  expect_contains "$LAST_OUT" "nodejs.org"
else
  expect_contains "$LAST_OUT" "NodeSource"
fi

T="$TMPROOT/old-node"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_NODE_VERSION=v18.20.4" "AGENTREEL_NODE_FALLBACK_DIRS=$T/empty-dirs")
run_provision "$T" --dry-run
expect_exit "$T" 1
expect_contains "$LAST_OUT" "Node.js >= 20 not found"
expect_contains "$LAST_OUT" "v18.20.4"

# =============================================================================
printf '── trust anchor (P1-1) ──\n'
# A node/npm/sudo chain through a group/world-writable dir must be refused...
T="$TMPROOT/writable-node-chain"; make_stubs "$T" 1
chmod 0777 "$T/stubs"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "group/world-writable"
expect_contains "$LAST_OUT" "--allow-writable-hook"
# ...unless --allow-writable-hook is passed explicitly (then it proceeds,
# loudly warned, and managed install uses the user-writable hook path).
T="$TMPROOT/writable-chain-accepted"; make_stubs "$T" 1
chmod 0777 "$T/stubs"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage" --allow-writable-hook
expect_exit "$T" 0
expect_contains "$LAST_OUT" "accepting node from an untrusted location"
expect_log_has "$T" "$LAST_LOG" "managed install --yes --allow-user-writable-hook"

# S5d: the same writable-chain refusal covers the SUDO leg — an untrusted sudo
# is warned about and NEVER invoked (not even the `sudo -n true` probe), and
# --allow-writable-hook does not make an untrusted sudo trusted: the run
# proceeds through the user-writable-hook path, still without sudo.
T="$TMPROOT/writable-sudo-chain"; make_stubs "$T" 1
chmod 0777 "$T/stubs"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "not trusting it"
expect_contains "$LAST_OUT" "group/world-writable"
expect_log_lacks "$T" "$LAST_LOG" "sudo "
T="$TMPROOT/writable-sudo-chain-accepted"; make_stubs "$T" 1
chmod 0777 "$T/stubs"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage" --allow-writable-hook
expect_exit "$T" 0
expect_contains "$LAST_OUT" "not trusting it"
expect_log_has "$T" "$LAST_LOG" "managed install --yes --allow-user-writable-hook"
expect_log_lacks "$T" "$LAST_LOG" "sudo "

# =============================================================================
printf '── symlink hardening (P1-A) ──\n'
# (a) A symlinked bundle prefix is refused before anything is written: npm
# --prefix and chown -R follow symlinks into whatever tree the link points at
# (a tree a local user may control), and the mode scan would not descend it.
# Fires in --dry-run too, so the refusal is visible before a real run.
T="$TMPROOT/symlinked-prefix"; make_stubs "$T" 1
mkdir -p "$T/stage/$(dirname "$BUNDLE_REL")" "$T/evil-target"
ln -s "$T/evil-target" "$T/stage/$BUNDLE_REL"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "SYMLINK"
expect_log_lacks "$T" "$LAST_LOG" "chown"
expect_log_lacks "$T" "$LAST_LOG" "npm install -g --prefix"
expect_no_file "$T" "$T/evil-target/lib/node_modules"
T="$TMPROOT/symlinked-prefix-dry"; make_stubs "$T" 1
mkdir -p "$T/stage/$(dirname "$BUNDLE_REL")" "$T/evil-target"
ln -s "$T/evil-target" "$T/stage/$BUNDLE_REL"
EXTRA_ENV=()
run_provision "$T" --dry-run --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "SYMLINK"
expect_log_lacks "$T" "$LAST_LOG" "npm install"

# (b) A node symlink whose resolved target lives in a group/world-writable dir
# is untrusted: BOTH the link's own chain and the target's chain must be safe
# (a writable link dir lets the link itself be swapped).
T="$TMPROOT/symlinked-node"; make_stubs "$T" 1
mkdir -p "$T/evilbin"
cp "$T/stubs/node" "$T/evilbin/node"
chmod 0777 "$T/evilbin"
rm -f "$T/stubs/node"
ln -s "$T/evilbin/node" "$T/stubs/node"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "group/world-writable"
expect_contains "$LAST_OUT" "symlink target"
# ...and with --allow-writable-hook it is accepted, with the reason printed.
T="$TMPROOT/symlinked-node-accepted"; make_stubs "$T" 1
mkdir -p "$T/evilbin"
cp "$T/stubs/node" "$T/evilbin/node"
chmod 0777 "$T/evilbin"
rm -f "$T/stubs/node"
ln -s "$T/evilbin/node" "$T/stubs/node"
EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage" --allow-writable-hook
expect_exit "$T" 0
expect_contains "$LAST_OUT" "accepting node from an untrusted location"

# =============================================================================
printf '── fallback-dirs-only node/npm ──\n'
# node/npm missing from PATH, present only via AGENTREEL_NODE_FALLBACK_DIRS.
T="$TMPROOT/fallback-only"; make_stubs "$T" 1
mkdir -p "$T/fallback-bin"
cp "$T/stubs/node" "$T/stubs/npm" "$T/fallback-bin/"
rm -f "$T/stubs/node" "$T/stubs/npm"
EXTRA_ENV=("AGENTREEL_NODE_FALLBACK_DIRS=$T/fallback-bin")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "node: $T/fallback-bin/node"
expect_contains "$LAST_OUT" "npm: $T/fallback-bin/npm"

# =============================================================================
printf '── dry run ──\n'
T="$TMPROOT/dry-run"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --dry-run --version=0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "DRY RUN"
expect_contains "$LAST_OUT" "[dry-run] would run"
expect_log_lacks "$T" "$LAST_LOG" "npm install"
# P2-1: the ONLY npm call under --dry-run is the read-only `root -g` probe.
npm_calls="$(grep -c '^npm ' "$LAST_LOG" 2>/dev/null || true)"
if [[ "$npm_calls" == "1" ]] && grep -q '^npm root -g$' "$LAST_LOG"; then
  ok "only npm call under --dry-run is 'npm root -g'"
else
  bad "dry-run made npm calls beyond 'root -g' (count=$npm_calls, see $LAST_LOG)"
fi
expect_no_file "$T" "$T/stage/$BUNDLE_REL/lib/node_modules/@agentreel/agent/dist/cli.js"
expect_no_file "$T" "$T/stage/$CLAUDE_POLICY_REL"

# =============================================================================
printf '── dry run with org key (P0-2) ──\n'
T="$TMPROOT/dry-run-with-key"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=$FAKE_KEY")
run_provision "$T" --dry-run --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_log_lacks "$T" "$LAST_LOG" "link"
expect_not_contains "$LAST_OUT" "$FAKE_KEY"
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
expect_contains "$LAST_OUT" "would run: agentreel link"
expect_log_lacks "$T" "$LAST_LOG" "env-leak"

# =============================================================================
printf '── happy path (staged, sudo stub) ──\n'
T="$TMPROOT/happy"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_log_has "$T" "$LAST_LOG" "npm install -g @agentreel/agent@0.2.10"
expect_log_has "$T" "$LAST_LOG" "npm install -g --prefix $T/stage/$BUNDLE_REL @agentreel/agent@0.2.10"
expect_file "$T" "$T/stage/$BUNDLE_REL/lib/node_modules/@agentreel/agent/dist/cli.js"
expect_log_has "$T" "$LAST_LOG" "managed install --yes --hook-command"
expect_log_has "$T" "$LAST_LOG" "--root $T/stage"
expect_log_has "$T" "$LAST_LOG" "doctor"
expect_file "$T" "$T/stage/$CLAUDE_POLICY_REL"
expect_file "$T" "$T/stage/$CURSOR_POLICY_REL"
expect_contains "$LAST_OUT" "bundle verified"
expect_contains "$LAST_OUT" "version:         0.2.10"
expect_contains "$LAST_OUT" "hook command:"
expect_contains "$LAST_OUT" "(present)"
expect_contains "$LAST_OUT" "Machine provisioned"
# P1-2: chown was issued for the whole prefix, and the materialized tree is
# mode-checkable and clean (no group/world-writable files).
expect_log_has "$T" "$LAST_LOG" "chown -R 0:0 $T/stage/$BUNDLE_REL"
expect_bundle_modes_clean "$T/stage/$BUNDLE_REL"
expect_sudo_all_n "$T" "$LAST_LOG"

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
printf '── bundle re-verification (P1-2) ──\n'
# A bundle whose --version no longer matches the pin must be reinstalled,
# never blindly trusted on a bare existence check.
T="$TMPROOT/rerun-version-drift"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
EXTRA_ENV=("FAKE_BUNDLE_VERSION=0.2.9")
run_provision "$T" --version 0.2.10 --root "$T/stage"
EXTRA_ENV=()
expect_exit "$T" 0
expect_contains "$LAST_OUT" "failed verification"
expect_log_has "$T" "$LAST_LOG" "npm install -g --prefix"
# A group/world-writable file left inside the bundle tree must trigger a
# reinstall AND a loud refusal when it survives (npm never removes extra files).
T="$TMPROOT/rerun-tampered-modes"; make_stubs "$T" 1; EXTRA_ENV=()
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
evil="$T/stage/$BUNDLE_REL/lib/node_modules/@agentreel/agent/dist/evil.js"
mkdir -p "$(dirname "$evil")"
echo "tampered" > "$evil"
chmod 0666 "$evil"
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "group/world-writable"
expect_log_has "$T" "$LAST_LOG" "npm install -g --prefix"
expect_log_has "$T" "$LAST_LOG" "chown -R 0:0"

# S3a: a group-writable file created DURING install (fake npm drops evil.js
# with FAKE_NPM_EXTRA_MODE before the chown -R 0:0, which fixes ownership but
# not modes) must trip the post-chown scan on the FRESH-install path — loud
# refusal naming the file, exit 1, plus the D2 remediation hint (re-running
# alone will not fix it).
T="$TMPROOT/fresh-tampered-modes"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_NPM_EXTRA_MODE=0664")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "Refusing: group/world-writable file(s)"
expect_contains "$LAST_OUT" "evil.js"
expect_contains "$LAST_OUT" "rm -rf"

# =============================================================================
printf '── org key masking (P0-2) ──\n'
T="$TMPROOT/org-mask"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=$FAKE_KEY")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
expect_contains "$LAST_OUT" "[redacted]"
# The key arrived on STDIN (the CLI's hidden-prompt fallback), never argv:
# no stub log line may contain the key, and no stub may inherit it in env.
expect_log_has "$T" "$LAST_LOG" "link (stdin)"
expect_log_lacks "$T" "$LAST_LOG" "$FAKE_KEY"
expect_log_lacks "$T" "$LAST_LOG" "env-leak"
expect_contains "$LAST_OUT" "linked for"

T="$TMPROOT/bad-key"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=ar_test_notakey")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "does not look like an AgentReel key"
expect_not_contains "$LAST_OUT" "ar_test_notakey"

T="$TMPROOT/link-fail"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=$FAKE_KEY" "FAKE_LINK_FAIL=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
expect_contains "$LAST_OUT" "link FAILED"
expect_contains "$LAST_OUT" "provisioning summary"
expect_log_has "$T" "$LAST_LOG" "link (stdin)"
expect_log_lacks "$T" "$LAST_LOG" "$FAKE_KEY"

# =============================================================================
printf '── enforcing marker re-seed after link (#72) ──\n'
# The org seed's link step caches the org policy, which records the sticky
# enforcing-org state when the org enforces. The script must then re-run the
# managed install that already succeeded, so its root-owned second copy gets
# staged from that state (deleting the user-writable copy then does not
# reopen the fail-open state).
T="$TMPROOT/marker-reseed"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=$FAKE_KEY")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "Re-running managed install to stage the root-owned enforcing marker"
managed_calls="$(grep -c '^managed install --yes --hook-command' "$LAST_LOG" 2>/dev/null || true)"
if [[ "$managed_calls" == "2" ]]; then
  ok "managed install ran twice (initial install + marker re-seed after link)"
else
  bad "expected managed install to run twice, got $managed_calls (see $LAST_LOG)"
fi
expect_log_lacks "$T" "$LAST_LOG" "$FAKE_KEY"

# =============================================================================
printf '── xtrace cannot leak the key (P0-2) ──\n'
# Even under `bash -x`, the key must never reach output: xtrace is disabled
# before the key is read, and the run must still succeed.
T="$TMPROOT/xtrace-no-leak"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_API_KEY=$FAKE_KEY")
EXTRA_BASH_FLAGS=("-x")
run_provision "$T" --version 0.2.10 --root "$T/stage"
EXTRA_BASH_FLAGS=()
expect_exit "$T" 0
expect_not_contains "$LAST_OUT" "$FAKE_KEY"
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
if grep -q '^+ ' "$LAST_OUT"; then
  ok "bash -x tracing was active (and still leaked nothing)"
else
  bad "xtrace was not active — the leak test would be vacuous"
fi

# =============================================================================
printf '── ERR trap cannot leak the key (P0-2) ──\n'
# A failing `sed` makes the first emit() (npm install output) fail with the
# key set in the environment. The ERR trap must print only the line number —
# never BASH_COMMAND, which could carry expanded secrets.
T="$TMPROOT/err-trap-no-leak"; make_stubs "$T" 1
rm -f "$T/stubs/sed"
printf '#!/bin/bash\nexit 1\n' > "$T/stubs/sed"
chmod +x "$T/stubs/sed"
EXTRA_ENV=("AGENTREEL_API_KEY=$FAKE_KEY")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_nonzero_exit "$T"
expect_contains "$LAST_OUT" "aborted unexpectedly (line"
expect_not_contains "$LAST_OUT" "$FAKE_KEY"
expect_not_contains "$LAST_OUT" "SECRETTEST9999"
expect_log_has "$T" "$LAST_LOG" "npm install"
expect_log_lacks "$T" "$LAST_LOG" "env-leak"

# =============================================================================
printf '── doctor failure is non-fatal ──\n'
T="$TMPROOT/doctor-fail"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_DOCTOR_FAIL=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "non-fatal"
expect_contains "$LAST_OUT" "ran with exit 1"

# =============================================================================
printf '── bundle install failure ──\n'
T="$TMPROOT/bundle-fail"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_BUNDLE_FAIL=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 1
expect_contains "$LAST_OUT" "Bundle install into"

# =============================================================================
printf '── sudo needs a password (P1-8) ──\n'
# `sudo -n true` fails: ELEVATED must stay 0, privileged steps skip cleanly
# (no hang, no bare sudo), and the run still exits 0 with an honest summary.
T="$TMPROOT/sudo-needs-password"; make_stubs "$T" 1
EXTRA_ENV=("FAKE_SUDO_PROBE_FAIL=1")
run_provision "$T" --version 0.2.10 --root "$T/stage"
expect_exit "$T" 0
expect_contains "$LAST_OUT" "requires a password"
expect_contains "$LAST_OUT" "SKIPPED"
expect_log_lacks "$T" "$LAST_LOG" "managed install"
expect_sudo_all_n "$T" "$LAST_LOG"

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
printf '── fresh non-root install summary version (S11b) ──\n'
# A fresh non-root install has no pre-existing CLI and no root-owned bundle:
# the summary must re-read the version from the CLI actually installed (the
# npm global CLI), not the pre-install snapshot — "version: unknown" after a
# successful install would break the summary's honesty contract.
T="$TMPROOT/nonroot-fresh-version"; make_stubs "$T" 0; EXTRA_ENV=()
run_provision "$T" --version 0.2.10
expect_exit "$T" 0
expect_contains "$LAST_OUT" "version:         0.2.10"
expect_not_contains "$LAST_OUT" "version:         unknown"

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
printf '── AGENTREEL_VERSION env var ──\n'
T="$TMPROOT/version-env"; make_stubs "$T" 1
EXTRA_ENV=("AGENTREEL_VERSION=0.2.10")
run_provision "$T" --root "$T/stage"
expect_exit "$T" 0
expect_log_has "$T" "$LAST_LOG" "npm install -g @agentreel/agent@0.2.10"
expect_contains "$LAST_OUT" "version:         0.2.10"

# =============================================================================
printf '── script version consistency (release drift guard) ──\n'
# SCRIPT_VERSION in provision.sh must track apps/local-agent/package.json so
# release-time drift fails CI (the script ships with each release tag).
SCRIPT_V="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$PROVISION" | head -1)"
PKG_V="$(grep -m1 '"version"' "$REPO_ROOT/apps/local-agent/package.json" | sed -n 's/.*"version":[[:space:]]*"\([^"]*\)".*/\1/p')"
if [[ -n "$SCRIPT_V" && "$SCRIPT_V" == "$PKG_V" ]]; then
  ok "SCRIPT_VERSION ($SCRIPT_V) matches apps/local-agent/package.json"
else
  bad "SCRIPT_VERSION drift: script=$SCRIPT_V package=$PKG_V (bump both at release time)"
fi

# =============================================================================
printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]] || exit 1
exit 0
