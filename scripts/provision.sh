#!/usr/bin/env bash
# =============================================================================
# AgentReel enterprise provisioning script (Phase 0 of the enterprise
# distribution plan). Pastes straight into an MDM "run script" policy
# (Jamf / Kandji / Intune shell / Fleet script) or runs from a terminal.
# Installs the AgentReel CLI, puts a root-owned copy of the bundle where
# hooks execute from, and configures the system-wide Claude Code and Cursor
# policy so employee machines need zero user commands.
#
# USAGE
#   ./provision.sh [--dry-run] [--version <v>] [--root <dir>]
#                  [--allow-writable-hook] [--help]
#
#   --dry-run              Print every action; change nothing. No mutating
#                          npm calls, no writes, no network, no policy files.
#                          Read-only probes (uname, node --version,
#                          `npm root -g`, `sudo -n true`, stat/find trust
#                          checks) still run.
#   --version <v>          Exact version to install (e.g. 0.2.10; env
#                          AGENTREEL_VERSION). A real run REQUIRES an exact
#                          pin — `latest`/dist-tags are allowed only with
#                          --dry-run (npm resolves them at install time, and
#                          this script runs as root). Also --version=<v>.
#   --root <dir>           Stage the root-owned bundle and the managed-policy
#                          writes under <dir> instead of /: the bundle lands
#                          under <dir> and `managed install` gets the CLI's own
#                          --root staging flag (writes <dir>/etc/... instead of
#                          /etc/...). NOT staged: the step-1 global npm install
#                          — it uses npm's own global prefix, so even a --root
#                          image build writes the CLI into the real npm prefix.
#                          For image builds and sandbox tests. Absolute path.
#   --allow-writable-hook  Accept a hook binary in a user-writable location:
#                          (a) when root/sudo is NOT available, still run
#                          `managed install` against the user-writable npm
#                          global binary (--allow-user-writable-hook), and
#                          (b) skip the node/npm/sudo trust-anchor check that
#                          otherwise refuses a group/world-writable binary
#                          chain. NOT RECOMMENDED: any local user can replace
#                          the hook binary. Only honored when explicitly
#                          passed.
#   --help, -h             Show usage.
#
# ENVIRONMENT
#   AGENTREEL_VERSION            Exact version for real runs (required);
#                                `latest`/dist-tags only with --dry-run. The
#                                --version flag overrides this variable.
#   AGENTREEL_API_KEY            Optional org link key (starts with ar_live_).
#                                An empty value is treated as unset (no link
#                                attempt). Captured into a shell-local variable and
#                                UNSET from the environment immediately, so
#                                npm/node children never inherit it. It is
#                                NEVER passed as a command argument (argv is
#                                world-readable via ps//proc) — it travels on
#                                stdin to the CLI's non-interactive
#                                `agentreel link` hidden-prompt path, which
#                                tolerates non-TTY input. The value is NEVER
#                                echoed: output of every wrapped CLI and npm
#                                command passes through a masking filter that
#                                redacts the key and any `ar_live_...` token
#                                before it reaches stdout / MDM logs. xtrace
#                                is force-disabled below (before the key is
#                                read), so even `bash -x` cannot trace it.
#                                Phase 2 replaces the shared key with
#                                single-use enrollment tokens.
#   AGENTREEL_NODE_FALLBACK_DIRS Colon-separated dirs searched for node/npm
#                                when they are not on PATH (MDM shells have a
#                                minimal PATH). Default:
#                                /usr/local/bin:/opt/homebrew/bin.
#
# WHAT IT DOES (every step is idempotent; re-running is safe)
#   1. Detect OS (Linux/macOS) and arch (arm64/x64); fail early on anything
#      else. Windows has no managed-install path — deploy the templates in
#      docs/managed-settings.md manually.
#   2. Find Node >= 20 (PATH first, then the fallback dirs) and npm; fail
#      with install guidance if missing. Then verify the trust anchor: each
#      binary (node, npm, sudo) must live in a directory chain free of
#      group- or world-writable steps up to / (sticky /tmp-style dirs are
#      exempt — they cannot have existing entries replaced by other users);
#      a symlinked binary must resolve (portable readlink walk — no realpath
#      needed) to a target whose own chain is equally safe, and the binary
#      must be owned by root or the invoking user (a foreign uid is refused;
#      an undetectable uid is not). A writable or foreign-owned binary would
#      let another local user swap what the hooks execute from, so the script
#      REFUSES unless --allow-writable-hook is passed explicitly — and that
#      flag never rescues an untrusted sudo. The root-owned bundle prefix is
#      likewise refused when it is itself a SYMLINK (npm --prefix / chown -R
#      would follow it into a tree a local user may control). Prefer a
#      system-wide Node (official macOS pkg, distro package) over a
#      Homebrew/nvm chain.
#   3. `npm install -g @agentreel/agent@<version>` (through sudo -n when not
#      root) so the `agentreel` command is on PATH; its output is masked.
#      Skipped when the pinned version already matches AND the existing
#      bundle passes verification (version + modes + ownership).
#   4. When root or passwordless sudo is available: install a second,
#      SELF-CONTAINED copy of the package under a root-owned prefix —
#      /usr/local/lib/agentreel (Linux) or /Library/Application Support/
#      AgentReel (macOS) — via `npm install -g --prefix <dir>`, then
#      `chown -R 0:0` under `umask 022` and FAIL LOUDLY if anything under the
#      prefix is still group/world-writable. The prefix copy is what hooks
#      execute from: npm resolves the bundle's one external dependency
#      (better-sqlite3 and its tree) into <prefix>/lib/node_modules, so the
#      copy runs standalone. The bundle keeps its `#!/usr/bin/env node`
#      shebang and stays executable.
#   5. Run `agentreel managed install --yes --hook-command "<node> <bundle>"`
#      so Claude Code (/etc/claude-code/managed-settings.json or
#      /Library/Application Support/ClaudeCode/managed-settings.json) and
#      Cursor (/etc/cursor/hooks.json or
#      /Library/Application Support/Cursor/hooks.json) run hooks from the
#      root-owned binary with an absolute node path (works even when the
#      editor's hook environment has a minimal PATH). --yes covers the MDM
#      non-TTY case. The CLI's agent-session guard (it refuses to run inside
#      a Claude Code / Cursor session) still applies by design; MDM and
#      launchd runs are not agent sessions, so they pass. The CLI's own
#      tamper check still inspects the hook-command chain at install time —
#      step 2's up-front check is the first line of defense and refuses a
#      group/world-writable chain before anything is installed.
#   6. If AGENTREEL_API_KEY is set: validate the ar_live_ prefix, run
#      `agentreel link` with the key on STDIN (never argv) and masked output,
#      report success/failure. Linking is PER-USER (~/.agentreel/config.json
#      of the account running this script): under MDM that is root, which
#      validates the key but does not seed employee accounts — each user
#      still links in their own session (or waits for Phase 2 zero-touch
#      enrollment). Without a key, the script says so and moves on.
#   7. Run `agentreel doctor` (read-only, best effort) and print a summary
#      block: version, hook command, managed-policy file state, org state,
#      next step.
#
# EXIT CODES
#   0  Everything the script could do, it did. Check the summary for skipped
#      steps (e.g. managed install skipped without root — the summary says
#      what is missing and how to fix it).
#   1  Hard failure: unsupported platform/arch, missing/too-old/untrusted
#      Node or npm, npm install failed, managed install ran and failed, or
#      org link failed.
#   2  Bad usage (unknown flag, bad --version/--root value, or an unpinned
#      version on a real run).
#
# NOTES
#   - Requires bash (shebang). Paste it as a script file so the shebang is
#     honored; do not pipe it into `sh -c`. Written for bash 3.2+ (the macOS
#     /bin/bash default), no bash-4-only features.
#   - stdin never needs to be a TTY: `managed install` always gets --yes and
#     the org key travels on a pipe. This is the MDM case.
#   - Do not run this inside a Claude Code or Cursor session and expect
#     `managed install` to succeed — the CLI refuses by design (agent-session
#     guard: CLAUDECODE / CLAUDE_CODE_CHILD_SESSION / CURSOR_AGENT markers
#     and process ancestry). Run it from MDM, launchd, or a plain terminal.
#   - Release integrity: SCRIPT_VERSION below tracks the CLI release version
#     (apps/local-agent/package.json — the provision test suite fails on
#     drift). Each release tag must publish `sha256sum scripts/provision.sh`
#     in its release notes; admins fetch the script from the immutable tag,
#     verify that checksum, and paste the verified copy into MDM.
#   - npm lifecycle scripts: both npm install runs execute the package's
#     lifecycle scripts as root from the registry tarball; --ignore-scripts
#     is deliberately NOT used (better-sqlite3 needs its native binding).
#     Package integrity therefore rests on the exact version pin + TLS only —
#     tarball SHA-256 verification is deferred to release tooling (release
#     tags publish this script's own sha256sum, per the bullet above).
# =============================================================================
# -E (errtrace) so the ERR trap below also fires for failures inside functions
# and pipelines (emit/mask_secrets); without it `set -e` would exit silently
# from a nested function and never print the abort message.
set -Eeuo pipefail
# Secret hygiene: a caller's xtrace would print AGENTREEL_API_KEY expansions.
# Disabled BEFORE the key is read below, so even `bash -x` cannot trace it.
set +o xtrace 2>/dev/null || true
# Bundle/mode hardening: never let the caller's umask produce group/world-
# writable files in the root-owned bundle tree (post-chown scan enforces it).
umask 022

PACKAGE="@agentreel/agent"
# Tracks the CLI release version (apps/local-agent/package.json); the
# provision test suite asserts they stay equal so release-time drift fails CI.
SCRIPT_VERSION="0.3.0-beta.1"

# --- defaults (env overridable) ----------------------------------------------
AGENTREEL_VERSION="${AGENTREEL_VERSION:-latest}"
# Secret hygiene: capture the org key into a shell-local and drop the variable
# from the environment before anything else runs, so npm/node/sudo children
# never inherit it. mask_secrets() and the link step read API_KEY; the key
# reaches `agentreel link` on stdin only — never in argv (ps//proc).
API_KEY="${AGENTREEL_API_KEY:-}"
unset AGENTREEL_API_KEY
NODE_FALLBACK_DIRS="${AGENTREEL_NODE_FALLBACK_DIRS:-/usr/local/bin:/opt/homebrew/bin}"

DRY_RUN=0
ROOT=""
ALLOW_WRITABLE_HOOK=0

# --- output helpers -----------------------------------------------------------
info() { printf '%s\n' "$*"; }
dim() { printf '  %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
err() { printf 'error: %s\n' "$*" >&2; }

# Only the line number: BASH_COMMAND can carry expanded arguments (the API
# key travels through here), so it must never reach stderr / MDM logs.
trap 'err "provisioning aborted unexpectedly (line $LINENO)"' ERR

usage() {
  printf 'AgentReel provisioning script v%s\n\n' "$SCRIPT_VERSION"
  cat <<'EOF'
Usage: provision.sh [options]

Options:
  --dry-run               Print every action; change nothing.
  --version <v>           Exact version to install (e.g. 0.2.10). A real run
                          requires an exact pin; `latest`/dist-tags are
                          allowed only with --dry-run. Overrides env
                          AGENTREEL_VERSION.
  --root <dir>            Stage the root-owned bundle and the managed-policy
                          writes under <dir> (absolute path); the step-1 global
                          npm install still uses npm's own prefix. For image
                          builds and tests. Passes --root to `agentreel
                          managed install`.
  --allow-writable-hook   Accept a user-writable hook binary: install without
                          root from the user-writable npm binary anyway AND
                          skip the node/npm/sudo trust-anchor check.
                          NOT RECOMMENDED.
  --help, -h              Show this help.

Environment:
  AGENTREEL_VERSION       Exact version for real runs (required); `latest`
                          only with --dry-run. The --version flag overrides
                          this variable.
  AGENTREEL_API_KEY       Org link key (ar_live_...). An empty value is
                          treated as unset (no link attempt). Never echoed
                          and never in argv — passed to `agentreel link` on
                          stdin and unset from the environment immediately.
                          Links the account running the script (root under
                          MDM).
  AGENTREEL_NODE_FALLBACK_DIRS
                          Dirs searched for node/npm when not on PATH
                          (default: /usr/local/bin:/opt/homebrew/bin).

Exit: 0 = done (check summary for skipped steps), 1 = failure, 2 = bad usage.
EOF
}

# --- argument parsing ---------------------------------------------------------
VERSION_RE='^[A-Za-z0-9][A-Za-z0-9._+~-]*$'
# An exact version pin: x.y.z with optional prerelease/build metadata.
# Dist-tags (latest, beta, next...) do NOT match — they are resolved by the
# registry at install time, too much trust for a root-run installer.
PIN_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?(\+[A-Za-z0-9.-]+)?$'

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --version)
      shift
      if [[ $# -eq 0 ]]; then err "--version needs a value"; exit 2; fi
      AGENTREEL_VERSION="$1"
      ;;
    --version=*) AGENTREEL_VERSION="${1#--version=}" ;;
    --root)
      shift
      if [[ $# -eq 0 ]]; then err "--root needs a directory"; exit 2; fi
      ROOT="$1"
      ;;
    --root=*) ROOT="${1#--root=}" ;;
    --allow-writable-hook) ALLOW_WRITABLE_HOOK=1 ;;
    --help|-h) usage; exit 0 ;;
    *) err "unknown argument: $1 (try --help)"; exit 2 ;;
  esac
  shift
done

if ! [[ "$AGENTREEL_VERSION" =~ $VERSION_RE ]]; then
  err "invalid --version / AGENTREEL_VERSION value: expected a version or dist-tag like 0.2.10, latest, or 0.3.0-beta.1"
  exit 2
fi
if [[ "$DRY_RUN" == 0 ]] && ! [[ "$AGENTREEL_VERSION" =~ $PIN_RE ]]; then
  err "--version / AGENTREEL_VERSION must pin an exact version for a real run (e.g. 0.2.10), got: $AGENTREEL_VERSION"
  err "'latest' and dist-tags are resolved by npm at install time, and this script runs as root. Use --dry-run to preview, or pass --version <exact-version>."
  exit 2
fi
if [[ -n "$ROOT" ]]; then
  if [[ "$ROOT" != /* ]]; then err "--root must be an absolute path, got: $ROOT"; exit 2; fi
  while [[ "$ROOT" == */ && "$ROOT" != "/" ]]; do ROOT="${ROOT%/}"; done
fi

# --- secret masking -----------------------------------------------------------
# Replace any occurrence of the API key (including the truncated form the CLI
# prints) and any ar_live_... token with [redacted]. The key charset is
# validated to [A-Za-z0-9_-] above, so it is glob- and regex-safe here.
# Reads the shell-local API_KEY — AGENTREEL_API_KEY was unset at startup so
# no child process can inherit it.
mask_secrets() {
  local out key
  out="$(cat)"
  key="${API_KEY:-}"
  if [[ -n "$key" ]]; then
    out="${out//$key/[redacted]}"
    out="${out//${key:0:12}…/[redacted]}"
    out="${out//${key:0:12}/[redacted]}"
  fi
  printf '%s\n' "$out" | sed -E 's/ar_live_[A-Za-z0-9_-]+/[redacted]/g'
}

# emit <text> through the mask filter, skipping empty output
emit() {
  if [[ -n "$1" ]]; then
    printf '%s\n' "$1" | mask_secrets
  fi
}

# --- platform detection -------------------------------------------------------
OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Darwin) PLATFORM="darwin" ;;
  Linux) PLATFORM="linux" ;;
  *)
    err "unsupported operating system: $OS (AgentReel managed policy supports Linux and macOS only)"
    err "On other platforms, deploy the templates from docs/managed-settings.md with your MDM."
    exit 1
    ;;
esac
case "$ARCH" in
  arm64|aarch64) ARCH64="arm64" ;;
  x86_64|x64) ARCH64="x64" ;;
  *)
    err "unsupported architecture: $ARCH (expected arm64/aarch64 or x86_64/x64)"
    exit 1
    ;;
esac

if [[ "$PLATFORM" == "darwin" ]]; then
  BUNDLE_REL="Library/Application Support/AgentReel"
  CLAUDE_POLICY_REL="Library/Application Support/ClaudeCode/managed-settings.json"
  CURSOR_POLICY_REL="Library/Application Support/Cursor/hooks.json"
else
  BUNDLE_REL="usr/local/lib/agentreel"
  CLAUDE_POLICY_REL="etc/claude-code/managed-settings.json"
  CURSOR_POLICY_REL="etc/cursor/hooks.json"
fi
if [[ -n "$ROOT" ]]; then
  BUNDLE_PREFIX="$ROOT/$BUNDLE_REL"
  CLAUDE_POLICY="$ROOT/$CLAUDE_POLICY_REL"
  CURSOR_POLICY="$ROOT/$CURSOR_POLICY_REL"
else
  BUNDLE_PREFIX="/$BUNDLE_REL"
  CLAUDE_POLICY="/$CLAUDE_POLICY_REL"
  CURSOR_POLICY="/$CURSOR_POLICY_REL"
fi

info "AgentReel provisioning"
if [[ "$DRY_RUN" == 1 ]]; then
  dim "platform: $PLATFORM/$ARCH64 · version: $AGENTREEL_VERSION · DRY RUN (nothing is written)"
else
  dim "platform: $PLATFORM/$ARCH64 · version: $AGENTREEL_VERSION"
fi
if [[ -n "$ROOT" ]]; then dim "staging root: $ROOT"; fi

# --- agent-session marker warning (informational) -----------------------------
# The CLI itself refuses `managed install` when these markers are set, or when
# an ancestor process looks like Claude Code / Cursor. MDM and launchd runs
# have neither, so this is only a heads-up for interactive misuse.
for marker in CLAUDECODE CLAUDE_CODE_CHILD_SESSION CURSOR_AGENT; do
  if [[ -n "${!marker:-}" ]]; then
    warn "agent-session marker $marker is set in this shell."
    warn "\`agentreel managed install\` refuses to run inside a Claude Code / Cursor session by design."
    warn "Run provisioning from MDM, launchd, or a plain terminal instead."
  fi
done

# --- trust anchor: directory-chain writability ---------------------------------
# Hooks execute `<node> <bundle>`; if any directory from a binary (node, npm,
# sudo) up to / is group- or world-writable, any local user in that group (or
# anyone, for world-writable) can swap the binary and hijack every future hook
# run — the bundle's chown is then moot. Sticky directories (the 1xxx mode
# digit, e.g. /tmp at 1777) are exempt: POSIX sticky semantics prevent
# non-owners from replacing or deleting existing entries, so they cannot be
# used to swap a binary. Matches the CLI's isGroupOrWorldWritable() semantics
# (apps/local-agent/src/managed/hook-path.ts), portable across GNU/BSD stat.
dir_mode_octal() {
  # Prints e.g. "755" / "1777"; empty + non-zero exit when undeterminable.
  local m=""
  m="$(stat -c %a "$1" 2>/dev/null || true)"
  if [[ -z "$m" ]]; then m="$(stat -f %Lp "$1" 2>/dev/null || true)"; fi
  [[ -n "$m" ]] || return 1
  printf '%s\n' "$m"
}

# dir_chain_writable <dir>: exit 0 = UNSAFE (a group/world-writable, non-sticky
# dir exists in the chain from <dir> up to /), 1 = safe, 2 = cannot verify
# (stat failed — treated as unsafe by the caller).
dir_chain_writable() {
  local d="$1" m v
  while [[ -n "$d" && "$d" != "/" ]]; do
    m="$(dir_mode_octal "$d")" || return 2
    v=$((8#$m))
    # 18 = 0o022 (group-write + world-write); 512 = 0o1000 (sticky bit).
    if (( (v & 18) != 0 )) && (( (v & 512) == 0 )); then
      return 0
    fi
    d="$(dirname "$d")"
  done
  return 1
}

# file_uid <path>: print the numeric uid of <path> (GNU/BSD stat); empty when
# undeterminable (stat failed) — callers must NOT treat empty as "not root".
file_uid() {
  local u=""
  u="$(stat -c %u "$1" 2>/dev/null || true)"
  if [[ -z "$u" ]]; then u="$(stat -f %u "$1" 2>/dev/null || true)"; fi
  printf '%s\n' "$u"
}

# resolve_path <path>: print the symlink-free final path. Portable symlink
# resolution WITHOUT realpath / `readlink -f` (absent on macOS/BSD): walk the
# chain with `readlink`, joining relative targets with the link's own dir;
# give up after 40 hops (a symlink loop). Exit 1 on failure (nothing printed).
resolve_path() {
  local p="$1" target dir hops=0
  while [[ -L "$p" ]]; do
    hops=$((hops + 1))
    (( hops <= 40 )) || return 1
    target="$(readlink "$p")" || return 1
    if [[ "$target" == /* ]]; then
      p="$target"
    else
      p="$(dirname "$p")/$target"
    fi
  done
  printf '%s\n' "$p"
}

# trust_check <bin>: exit 0 = trusted, 1 = untrusted; sets the global
# TRUST_REASON (a short noun phrase) when untrusted. A binary is trusted only
# when ALL of:
#   (a) its own directory chain up to / is writable-safe (rc 1; unsafe OR
#       unverifiable = untrusted);
#   (b) it is not an unresolvable symlink (resolve_path failure);
#   (c) when it IS a symlink, the resolved target's own chain is equally safe
#       (both chains count: a writable link dir lets the link be swapped);
#   (d) it is owned by root or the invoking user (root-or-self keeps the
#       unprivileged stub suite green and enforces root ownership on real
#       root/MDM runs; a foreign uid is refused; an undetectable uid is not).
TRUST_REASON=""
trust_check() {
  local bin="$1" resolved uid cur drc
  TRUST_REASON=""
  drc=0
  dir_chain_writable "$(dirname "$bin")" || drc=$?
  if [[ "$drc" != 1 ]]; then
    TRUST_REASON="lives in a group/world-writable directory chain"
    return 1
  fi
  resolved="$(resolve_path "$bin" || true)"
  if [[ -z "$resolved" ]]; then
    TRUST_REASON="is a symlink the script could not resolve"
    return 1
  fi
  if [[ "$resolved" != "$bin" ]]; then
    drc=0
    dir_chain_writable "$(dirname "$resolved")" || drc=$?
    if [[ "$drc" != 1 ]]; then
      TRUST_REASON="symlink target ($resolved) lives in a group/world-writable directory chain"
      return 1
    fi
  fi
  uid="$(file_uid "$resolved")"
  cur="$(id -u 2>/dev/null || true)"
  if [[ -n "$uid" && -n "$cur" && "$uid" != 0 && "$uid" != "$cur" ]]; then
    TRUST_REASON="is owned by another user (uid $uid), not root or the invoking user"
    return 1
  fi
  return 0
}

# --- privilege handling --------------------------------------------------------
# ELEVATED is set only after a SUCCESSFUL `sudo -n true` probe (never from
# sudo's mere presence), and priv() always uses `sudo -n` so a step can never
# block on a password prompt in an MDM/launchd run. sudo itself is not trusted
# from a bare `command -v`: it must pass the same trust_check (directory
# chain, symlink resolution, ownership) as node/npm — and --allow-writable-hook
# never makes an untrusted sudo trusted.
SUDO_BIN=""
ELEVATED=0
if [[ "$(id -u)" -eq 0 ]]; then
  ELEVATED=1
elif command -v sudo >/dev/null 2>&1; then
  sudo_path="$(command -v sudo)"
  if ! trust_check "$sudo_path"; then
    warn "sudo ($sudo_path) is not trusted — $TRUST_REASON; not trusting it."
    warn "A local user could replace sudo and intercept privileged steps. Treat sudo as unavailable."
  elif sudo -n true 2>/dev/null; then
    SUDO_BIN="sudo"
    ELEVATED=1
  else
    warn "sudo is present but requires a password (the \`sudo -n true\` probe failed)."
    warn "Non-interactive privileged steps will be SKIPPED; run this script as root (the MDM case) if it must provision."
  fi
fi
priv() {
  if [[ -n "$SUDO_BIN" ]]; then "$SUDO_BIN" -n "$@"; else "$@"; fi
}

# --- Node >= 20 detection ------------------------------------------------------
NODE_BIN=""
NODE_UNTRUSTED=""
NODE_UNTRUST_REASON=""
find_and_check_node() {
  local candidates dir c v major
  local trusted="" untrusted=""
  local dir_array=()
  candidates="$(command -v node 2>/dev/null || true)"
  IFS=':' read -r -a dir_array <<< "$NODE_FALLBACK_DIRS"
  for dir in "${dir_array[@]}"; do
    if [[ -n "$dir" && -x "$dir/node" ]]; then
      candidates="$candidates
$dir/node"
    fi
  done
  while IFS= read -r c; do
    if [[ -n "$c" ]]; then
      v="$("$c" --version 2>/dev/null || true)"
      major="${v#v}"
      major="${major%%.*}"
      if [[ "$major" =~ ^[0-9]+$ ]] && [[ "$major" -ge 20 ]]; then
        # Trust anchor: a version-20+ node outside a trusted location (writable
        # chain, unsafe symlink target, or foreign owner) is only usable when
        # --allow-writable-hook was passed explicitly.
        # Trusted candidates win regardless of discovery order, so system dirs
        # (/usr/local/bin, /usr/bin, distro paths) are preferred over a
        # user-writable Homebrew/nvm entry earlier on PATH.
        # (trust_check: exit 0 = trusted, 1 = untrusted; TRUST_REASON set.)
        if trust_check "$c"; then
          if [[ -z "$trusted" ]]; then trusted="$c"; fi
        elif [[ -z "$untrusted" ]]; then
          untrusted="$c"
          NODE_UNTRUST_REASON="$TRUST_REASON"
        fi
        continue
      fi
      NODE_ERR_CANDIDATE="$c reports ${v:-<no version>}"
    fi
  done <<< "$candidates"
  if [[ -n "$trusted" ]]; then
    NODE_BIN="$trusted"
    return 0
  fi
  if [[ -n "$untrusted" ]]; then
    if [[ "$ALLOW_WRITABLE_HOOK" == 1 ]]; then
      NODE_BIN="$untrusted"
      warn "--allow-writable-hook was passed: accepting node from an untrusted location:"
      warn "  $untrusted"
      warn "Reason: $NODE_UNTRUST_REASON"
      return 0
    fi
    NODE_UNTRUSTED="$untrusted"
    return 1
  fi
  return 1
}
NODE_ERR_CANDIDATE=""
if ! find_and_check_node; then
  if [[ -n "$NODE_UNTRUSTED" ]]; then
    err "Node.js >= 20 was found only in an untrusted location — $NODE_UNTRUST_REASON:"
    err "  $NODE_UNTRUSTED"
    err "Any local user in that group (or anyone, for world-writable) could replace it,"
    err "and hooks execute from it — the root-owned bundle copy would not protect the chain."
    err "Install a system-wide Node 20+ (official macOS pkg, distro package) so the chain is root-owned,"
    err "or pass --allow-writable-hook to accept the risk explicitly."
  else
    err "Node.js >= 20 not found on PATH or in the fallback dirs ($NODE_FALLBACK_DIRS)."
    if [[ -n "$NODE_ERR_CANDIDATE" ]]; then err "Nearest candidate: $NODE_ERR_CANDIDATE"; fi
    err "Install a system-wide Node 20+ first, then re-run:"
    if [[ "$PLATFORM" == "darwin" ]]; then
      err "  - macOS: the official Node.js pkg (https://nodejs.org — installs to /usr/local/bin, root-owned),"
      err "    or Homebrew: brew install node@20 (ensure /opt/homebrew/bin is in the MDM PATH)."
    else
      err "  - Debian/Ubuntu: NodeSource repo or your distro's nodejs >= 20 package"
      err "  - RHEL/Fedora: dnf install nodejs (>= 20)"
      err "  nvm/per-user installs do not work for MDM (root runs the script)."
    fi
  fi
  exit 1
fi
dim "node: $NODE_BIN ($("$NODE_BIN" --version))"

# --- npm detection -------------------------------------------------------------
# Same trust-anchor treatment as node: trusted candidates win; an untrusted-only
# chain is refused unless --allow-writable-hook was passed.
NPM_BIN=""
NPM_UNTRUSTED=""
NPM_UNTRUST_REASON=""
npm_candidates="$(command -v npm 2>/dev/null || true)"
npm_dirs=()
IFS=':' read -r -a npm_dirs <<< "$NODE_FALLBACK_DIRS"
for dir in "${npm_dirs[@]}"; do
  if [[ -n "$dir" && -x "$dir/npm" ]]; then
    npm_candidates="$npm_candidates
$dir/npm"
  fi
done
npm_trusted=""
while IFS= read -r c; do
  if [[ -n "$c" ]]; then
    # (trust_check: exit 0 = trusted, 1 = untrusted; TRUST_REASON set.)
    if trust_check "$c"; then
      if [[ -z "$npm_trusted" ]]; then npm_trusted="$c"; fi
    elif [[ -z "$NPM_UNTRUSTED" ]]; then
      NPM_UNTRUSTED="$c"
      NPM_UNTRUST_REASON="$TRUST_REASON"
    fi
  fi
done <<< "$npm_candidates"
if [[ -n "$npm_trusted" ]]; then
  NPM_BIN="$npm_trusted"
elif [[ -n "$NPM_UNTRUSTED" && "$ALLOW_WRITABLE_HOOK" == 1 ]]; then
  NPM_BIN="$NPM_UNTRUSTED"
  warn "--allow-writable-hook was passed: accepting npm from an untrusted location:"
  warn "  $NPM_UNTRUSTED"
  warn "Reason: $NPM_UNTRUST_REASON"
else
  if [[ -n "$NPM_UNTRUSTED" ]]; then
    err "npm was found only in an untrusted location — $NPM_UNTRUST_REASON:"
    err "  $NPM_UNTRUSTED"
    err "npm runs install steps as root here; a swapped npm would run attacker code as root."
    err "Install a system-wide Node/npm (it ships with Node) so the chain is root-owned,"
    err "or pass --allow-writable-hook to accept the risk explicitly."
  else
    err "npm not found on PATH or in the fallback dirs. npm ships with Node.js —"
    err "reinstall Node 20+ system-wide (it includes npm) and re-run."
  fi
  exit 1
fi
dim "npm: $NPM_BIN"

# --- resolve install paths -----------------------------------------------------
NPM_CLI=""
BUNDLE_CLI="$BUNDLE_PREFIX/lib/node_modules/$PACKAGE/dist/cli.js"

resolve_npm_paths() {
  local global_dir
  global_dir="$(priv "$NPM_BIN" root -g 2>/dev/null || true)"
  if [[ -n "$global_dir" ]]; then
    NPM_CLI="$global_dir/$PACKAGE/dist/cli.js"
  fi
}
resolve_npm_paths

# pick_cli: prefer the root-owned bundle; fall back to the npm global CLI
# (the npm path is correct even before install exists, e.g. in dry-runs).
pick_cli() {
  if [[ -f "$BUNDLE_CLI" ]]; then printf '%s\n' "$BUNDLE_CLI"; else printf '%s\n' "$NPM_CLI"; fi
}

# --- bundle verification (P1-2) ------------------------------------------------
# An existing bundle is only trusted when its --version matches the pin, nothing
# under the prefix is group/world-writable, and (outside --root staging, which
# is caller-owned by design for image builds/tests) it is root-owned. The fresh-
# install path enforces ownership via `chown -R 0:0` + a post-chown mode scan;
# the skip path re-verifies so a tampered, writable, version-drifted, or
# partially-deleted bundle is never accepted.
bundle_bad_modes() {
  # Prints every group/world-writable entry under the bundle prefix (empty =
  # clean). Portable across GNU/BSD find (-perm -MODE = all bits set).
  find "$BUNDLE_PREFIX" \( -perm -002 -o -perm -020 \) -print 2>/dev/null || true
}

bundle_owner_ok() {
  [[ "$(file_uid "$BUNDLE_PREFIX")" == "0" && "$(file_uid "$BUNDLE_CLI")" == "0" ]]
}

bundle_ok() {
  local bv
  [[ -f "$BUNDLE_CLI" ]] || return 1
  bv="$("$NODE_BIN" "$BUNDLE_CLI" --version 2>/dev/null || true)"
  [[ "$bv" == "$AGENTREEL_VERSION" ]] || return 1
  [[ -z "$(bundle_bad_modes)" ]] || return 1
  if [[ -z "$ROOT" ]]; then
    bundle_owner_ok || return 1
  fi
  return 0
}

INSTALLED_VER=""
if [[ -n "$NPM_CLI" && -f "$NPM_CLI" ]]; then
  INSTALLED_VER="$("$NODE_BIN" "$NPM_CLI" --version 2>/dev/null || true)"
fi

SKIP_NPM=0
if [[ "$AGENTREEL_VERSION" != "latest" && -n "$INSTALLED_VER" && "$INSTALLED_VER" == "$AGENTREEL_VERSION" && -f "$BUNDLE_CLI" ]]; then
  if bundle_ok; then
    SKIP_NPM=1
  else
    info "→ Existing bundle under $BUNDLE_PREFIX failed verification (version/mode/ownership) — reinstalling."
  fi
fi
PKG_SPEC="$PACKAGE@$AGENTREEL_VERSION"

# --- step 1: npm global install (agentreel on PATH) ---------------------------
# Output is captured and passed through emit()/mask_secrets like every other
# wrapped command, so the masking invariant covers npm too.
if [[ "$SKIP_NPM" == 1 ]]; then
  info "✓ $PACKAGE $INSTALLED_VER already installed — skipping npm install (pinned version matches)."
else
  info "→ Installing $PKG_SPEC (npm global)…"
  if [[ "$DRY_RUN" == 1 ]]; then
    info "[dry-run] would run: ${SUDO_BIN:+$SUDO_BIN -n }npm install -g $PKG_SPEC"
  else
    NPM_RC=0
    NPM_OUT="$(priv "$NPM_BIN" install -g "$PKG_SPEC" 2>&1)" || NPM_RC=$?
    emit "$NPM_OUT"
    if [[ "$NPM_RC" != 0 ]]; then
      err "npm install -g $PKG_SPEC failed."
      if [[ "$ELEVATED" == 0 ]]; then
        err "Not running as root and no sudo: your npm prefix may not be writable."
        err "Re-run as root, or point npm at a writable prefix, then re-run."
      fi
      exit 1
    fi
    resolve_npm_paths
  fi
fi

# --- step 2: root-owned self-contained bundle + managed install ---------------
MANAGED_STATE="skipped"
MANAGED_FAILED=0
# The managed-install command that succeeded, kept so the org-seed step can
# re-run it after `link` to stage the root-owned enforcing marker (#72).
MARKER_RESEED_CMD=()
HOOK_COMMAND=""
if [[ "$ELEVATED" == 1 ]]; then
  # Symlinked-prefix guard — before ANY write (--dry-run included): npm
  # --prefix and chown -R FOLLOW symlinks, so a $BUNDLE_PREFIX that is a
  # symlink would install the root-owned bundle into whatever tree the link
  # points at — a tree a local user may control — and the post-chown mode
  # scan would not even descend it. Refuse and change nothing.
  if [[ -L "$BUNDLE_PREFIX" ]]; then
    err "Refusing: the bundle prefix $BUNDLE_PREFIX is a SYMLINK."
    err "npm install --prefix and chown -R would follow it into whatever tree it points at,"
    err "including a tree a local user may control — the root-owned bundle must not land there."
    err "Remove the symlink (rm '$BUNDLE_PREFIX'), then re-run."
    exit 1
  fi
  if [[ "$SKIP_NPM" == 1 ]]; then
    info "✓ Root-owned bundle already present under $BUNDLE_PREFIX — skipping bundle install."
  else
    info "→ Installing root-owned bundle under $BUNDLE_PREFIX (self-contained npm prefix)…"
    if [[ "$DRY_RUN" == 1 ]]; then
      info "[dry-run] would run: ${SUDO_BIN:+$SUDO_BIN -n }npm install -g --prefix $BUNDLE_PREFIX $PKG_SPEC"
      info "[dry-run] would run: ${SUDO_BIN:+$SUDO_BIN -n }chown -R 0:0 $BUNDLE_PREFIX"
    else
      BUNDLE_NPM_RC=0
      BUNDLE_NPM_OUT="$(priv "$NPM_BIN" install -g --prefix "$BUNDLE_PREFIX" "$PKG_SPEC" 2>&1)" || BUNDLE_NPM_RC=$?
      emit "$BUNDLE_NPM_OUT"
      if [[ "$BUNDLE_NPM_RC" != 0 ]]; then
        err "Bundle install into $BUNDLE_PREFIX failed."
        exit 1
      fi
      # Ensure the whole tree is root-owned (npm installs as the invoking
      # uid; a sudo-from-user context can otherwise leave odd group ownership).
      priv chown -R 0:0 "$BUNDLE_PREFIX"
      if [[ ! -f "$BUNDLE_CLI" ]]; then
        err "Bundle not found after install: $BUNDLE_CLI"
        exit 1
      fi
      # Fail loudly if anything under the root-owned prefix is still
      # group/world-writable (umask 022 + chown -R 0:0 should make this
      # impossible; a finding means something else wrote into the tree).
      BUNDLE_BAD="$(bundle_bad_modes)"
      if [[ -n "$BUNDLE_BAD" ]]; then
        err "Refusing: group/world-writable file(s) under the root-owned bundle prefix $BUNDLE_PREFIX:"
        while IFS= read -r bad_line; do
          [[ -n "$bad_line" ]] && err "  $bad_line"
        done <<< "$BUNDLE_BAD"
        err "The bundle hooks execute from must not be writable by other users."
        err "Re-running alone will not fix this (npm never removes files it did not install): remove the offending file(s) above, or the whole prefix (e.g. \`sudo rm -rf $BUNDLE_PREFIX\`), then re-run."
        exit 1
      fi
    fi
  fi
  HOOK_COMMAND="$NODE_BIN $BUNDLE_CLI"
  if [[ "$DRY_RUN" == 1 ]]; then
    dim "[dry-run] hook command would be: $HOOK_COMMAND"
  else
    BUNDLE_VER="$("$NODE_BIN" "$BUNDLE_CLI" --version 2>/dev/null || true)"
    dim "bundle verified: $BUNDLE_CLI ($BUNDLE_VER)"
    dim "bundle modes: clean (no group/world-writable files under the prefix)"
  fi

  info "→ Configuring system policy (agentreel managed install)…"
  MANAGED_CMD=("$NODE_BIN" "$BUNDLE_CLI" managed install --yes --hook-command "$HOOK_COMMAND")
  if [[ -n "$ROOT" ]]; then MANAGED_CMD+=(--root "$ROOT"); fi
  if [[ "$DRY_RUN" == 1 ]]; then
    info "[dry-run] would run: ${MANAGED_CMD[*]}"
    MANAGED_STATE="dry-run"
  else
    MANAGED_RC=0
    MANAGED_OUT="$(priv "${MANAGED_CMD[@]}" 2>&1)" || MANAGED_RC=$?
    emit "$MANAGED_OUT"
    if [[ "$MANAGED_RC" == 0 ]]; then
      MANAGED_STATE="installed"
      MARKER_RESEED_CMD=("${MANAGED_CMD[@]}")
    else
      MANAGED_STATE="failed"
      MANAGED_FAILED=1
      err "managed install failed (exit $MANAGED_RC) — the output above is the CLI's own diagnosis."
      err "Common causes: the agent-session guard refusing an interactive agent shell"
      err "(run from MDM or a plain terminal), or a sudo password prompt."
    fi
  fi
else
  warn "Not running as root, and sudo is unavailable or requires a password — cannot create a root-owned hook binary."
  warn "System policy (managed install) was SKIPPED; the machine is not enterprise-enforced."
  if [[ "$ALLOW_WRITABLE_HOOK" == 1 ]]; then
    warn "--allow-writable-hook was passed explicitly: managed hooks will run from the"
    warn "user-writable npm global binary. Any local user can replace it. NOT RECOMMENDED."
    ALLOW_CMD=("$NODE_BIN" "$(pick_cli)" managed install --yes --allow-user-writable-hook)
    if [[ -n "$ROOT" ]]; then ALLOW_CMD+=(--root "$ROOT"); fi
    if [[ "$DRY_RUN" == 1 ]]; then
      info "[dry-run] would run: ${ALLOW_CMD[*]}"
      MANAGED_STATE="dry-run"
    else
      ALLOW_RC=0
      ALLOW_OUT="$(priv "${ALLOW_CMD[@]}" 2>&1)" || ALLOW_RC=$?
      emit "$ALLOW_OUT"
      if [[ "$ALLOW_RC" == 0 ]]; then
        MANAGED_STATE="installed (user-writable hook — see warning)"
        MARKER_RESEED_CMD=("${ALLOW_CMD[@]}")
      else
        MANAGED_STATE="failed"
        MANAGED_FAILED=1
      fi
    fi
  else
    info "To finish enterprise provisioning, re-run this script as root or with sudo."
    info "Alternatively, deploy the policy templates from docs/managed-settings.md by hand."
    info "Passing --allow-writable-hook would install user-writable hooks (not recommended)."
  fi
fi

# --- step 3: org seed (optional, per-user) ------------------------------------
ORG_STATE="not linked"
ORG_FAILED=0
ORG_NEXT="Org linking is per-user: each employee runs \`agentreel link\` (hidden prompt) or \`agentreel link <org key>\` in their own terminal; \`agentreel init\` covers personal use."
if [[ -n "$API_KEY" ]]; then
  if ! [[ "$API_KEY" =~ ^ar_live_[A-Za-z0-9_-]+$ ]]; then
    err "AGENTREEL_API_KEY is set but does not look like an AgentReel key."
    err "Keys start with \`ar_live_\` followed by letters, digits, _ or -. Value was not echoed."
    exit 1
  fi
  if [[ "$DRY_RUN" == 1 ]]; then
    info "[dry-run] would run: agentreel link  (key supplied on stdin — value masked, never in argv)"
    ORG_STATE="dry-run (key present, not linked)"
  else
    LINK_CLI="$(pick_cli)"
    info "→ Linking org key for the account running this script (per-user config)…"
    LINK_RC=0
    # The key travels on stdin (the CLI's hidden-prompt path, which tolerates
    # non-TTY input) — never in argv, where ps//proc would expose this
    # long-lived fleet-shared key to every local user. Under sudo the pipe
    # feeds sudo's stdin, which -n passes through to the child.
    LINK_OUT="$(printf '%s\n' "$API_KEY" | priv "$NODE_BIN" "$LINK_CLI" link 2>&1)" || LINK_RC=$?
    emit "$LINK_OUT"
    if [[ "$LINK_RC" == 0 ]]; then
      ORG_STATE="linked for $(id -un 2>/dev/null || echo "uid $(id -u)") (key validated)"
      ORG_NEXT="Each employee still runs \`agentreel link\` once in their own session for per-user attribution (or use Phase 2 zero-touch enrollment when it ships)."
      # link cached the org policy, which records the account's sticky
      # enforcing-org state when the org enforces (#72). Re-run the managed
      # install that succeeded above so its root-owned second copy gets
      # staged from that state. Idempotent: the managed files already match,
      # so only the marker sync writes; a missing state stages nothing.
      if [[ ${#MARKER_RESEED_CMD[@]} -gt 0 ]]; then
        info "→ Re-running managed install to stage the root-owned enforcing marker…"
        RESEED_RC=0
        RESEED_OUT="$(priv "${MARKER_RESEED_CMD[@]}" 2>&1)" || RESEED_RC=$?
        emit "$RESEED_OUT"
        if [[ "$RESEED_RC" != 0 ]]; then
          warn "re-running managed install for the enforcing marker failed (exit $RESEED_RC); the user-writable copy still works."
        fi
      fi
    else
      ORG_STATE="link FAILED (exit $LINK_RC) — key not stored"
      ORG_FAILED=1
      warn "Org link failed. Check the key (and network reachability) and re-run — this script is idempotent."
    fi
  fi
else
  info "→ No AGENTREEL_API_KEY set — skipping org seed."
fi

# --- step 4: doctor (read-only, best effort) ----------------------------------
DOCTOR_STATE="not run"
if [[ "$DRY_RUN" == 0 ]]; then
  DOCTOR_CLI="$(pick_cli)"
  if [[ -n "$DOCTOR_CLI" && -f "$DOCTOR_CLI" ]]; then
    info "→ Running agentreel doctor…"
    DOCTOR_RC=0
    DOCTOR_OUT="$(priv "$NODE_BIN" "$DOCTOR_CLI" doctor 2>&1)" || DOCTOR_RC=$?
    emit "$DOCTOR_OUT"
    if [[ "$DOCTOR_RC" != 0 ]]; then
      warn "doctor exited $DOCTOR_RC (non-fatal)."
      DOCTOR_STATE="ran with exit $DOCTOR_RC"
    else
      DOCTOR_STATE="clean"
    fi
  fi
fi

# --- summary -------------------------------------------------------------------
info ""
info "── AgentReel provisioning summary ─────────────────────────────"
# S11b: report the version of the CLI actually in use — re-read at the end,
# not the pre-install snapshot. INSTALLED_VER was captured before any install
# (and the skip-path message above correctly uses it), so a fresh non-root
# install (no bundle; the npm global CLI is what got installed) would
# otherwise print "version: unknown" after a successful run.
SEL_CLI="$(pick_cli)"
FINAL_VER="${INSTALLED_VER:-}"
if [[ "$DRY_RUN" == 0 && -n "$SEL_CLI" && -f "$SEL_CLI" ]]; then
  SEL_VER="$("$NODE_BIN" "$SEL_CLI" --version 2>/dev/null || true)"
  if [[ -n "$SEL_VER" ]]; then FINAL_VER="$SEL_VER"; fi
fi
if [[ -z "$FINAL_VER" ]]; then FINAL_VER="unknown"; fi
dim "version:         $FINAL_VER (spec: $PKG_SPEC)"
if [[ -n "$HOOK_COMMAND" ]]; then
  dim "hook command:    $HOOK_COMMAND"
fi
if [[ "$MANAGED_STATE" == installed* ]]; then
  claude_state="(MISSING?)"; cursor_state="(MISSING?)"
  if [[ -f "$CLAUDE_POLICY" ]]; then claude_state="(present)"; fi
  if [[ -f "$CURSOR_POLICY" ]]; then cursor_state="(present)"; fi
  dim "managed policy:  Claude Code: $CLAUDE_POLICY $claude_state"
  dim "                 Cursor:      $CURSOR_POLICY $cursor_state"
  if [[ "$MANAGED_STATE" != "installed" ]]; then dim "note:            $MANAGED_STATE"; fi
elif [[ "$MANAGED_STATE" == "dry-run" ]]; then
  dim "managed policy:  would write $CLAUDE_POLICY and $CURSOR_POLICY (dry-run)"
elif [[ "$MANAGED_STATE" == "failed" ]]; then
  dim "managed policy:  INSTALL FAILED — see error above"
else
  dim "managed policy:  NOT INSTALLED ($MANAGED_STATE)"
fi
dim "org state:       $ORG_STATE"
dim "doctor:          $DOCTOR_STATE"
info "── next step ──────────────────────────────────────────────────"
if [[ "$DRY_RUN" == 1 ]]; then
  info "  This was a dry run — nothing was installed. Re-run without --dry-run as root"
  info "  (or with sudo) to provision this machine."
elif [[ "$MANAGED_STATE" == installed* ]]; then
  info "  Machine provisioned: Claude Code and Cursor hooks are system-wide."
  info "  $ORG_NEXT"
elif [[ "$MANAGED_FAILED" == 1 ]]; then
  info "  Fix the error above and re-run — this script is safe to re-run."
else
  info "  Re-run as root (or with sudo) to install system-wide hooks. Until then"
  info "  the machine is not enforced by enterprise policy."
fi
info ""

# --- final exit code ------------------------------------------------------------
if [[ "$MANAGED_FAILED" == 1 || "$ORG_FAILED" == 1 ]]; then
  exit 1
fi
exit 0
