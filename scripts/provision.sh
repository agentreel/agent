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
#                          `npm root -g`, `sudo -n true`) still run.
#   --version <v>          Version or dist-tag to install (default: env
#                          AGENTREEL_VERSION, else "latest"). Also --version=<v>.
#   --root <dir>           Stage every system write under <dir> instead of /:
#                          the root-owned bundle lands under <dir> and
#                          `managed install` gets the CLI's own --root staging
#                          flag (writes <dir>/etc/... instead of /etc/...).
#                          For image builds and sandbox tests. Absolute path.
#   --allow-writable-hook  When root/sudo is NOT available, still run
#                          `managed install` against the user-writable npm
#                          global binary (--allow-user-writable-hook). NOT
#                          RECOMMENDED: any local user can replace the hook
#                          binary. Only honored when explicitly passed.
#   --help, -h             Show usage.
#
# ENVIRONMENT
#   AGENTREEL_VERSION            Version/dist-tag to install (default latest).
#   AGENTREEL_API_KEY            Optional org link key (starts with ar_live_).
#                                Mapped to the CLI's non-interactive
#                                `agentreel link <key>` path. The value is
#                                NEVER echoed: output of the link step (and of
#                                every wrapped CLI command) passes through a
#                                masking filter that redacts the key and any
#                                `ar_live_...` token before it reaches stdout /
#                                MDM logs. NOTE: the key travels as a command
#                                argument, so it is briefly visible in the
#                                local process list (`ps`) while `link` runs;
#                                Phase 2 of the distribution plan replaces this
#                                with single-use enrollment tokens. xtrace is
#                                force-disabled below — never run this script
#                                with `bash -x` while the key is set.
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
#      with install guidance if missing.
#   3. `npm install -g @agentreel/agent@<version>` (through sudo when not
#      root) so the `agentreel` command is on PATH. Skipped when the version
#      is pinned and the installed version already matches.
#   4. When root or sudo is available: install a second, SELF-CONTAINED copy
#      of the package under a root-owned prefix — /usr/local/lib/agentreel
#      (Linux) or /Library/Application Support/AgentReel (macOS) — via
#      `npm install -g --prefix <dir>`. The prefix copy is what hooks execute
#      from: npm resolves the bundle's one external dependency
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
#      launchd runs are not agent sessions, so they pass. The tamper check
#      inspects every hook-command token and its parent directories: if Node
#      itself lives in a user-writable tree (e.g. Homebrew on Apple Silicon)
#      you get a WARNING but the install proceeds, because --hook-command was
#      explicit. Install Node system-wide (official macOS pkg, distro package)
#      for a fully root-owned chain.
#   6. If AGENTREEL_API_KEY is set: validate the ar_live_ prefix, run
#      `agentreel link <key>` with masked output, report success/failure.
#      Linking is PER-USER (~/.agentreel/config.json of the account running
#      this script): under MDM that is root, which validates the key but does
#      not seed employee accounts — each user still links in their own
#      session (or waits for Phase 2 zero-touch enrollment). Without a key,
#      the script says so and moves on.
#   7. Run `agentreel doctor` (read-only, best effort) and print a summary
#      block: version, hook command, managed-policy file state, org state,
#      next step.
#
# EXIT CODES
#   0  Everything the script could do, it did. Check the summary for skipped
#      steps (e.g. managed install skipped without root — the summary says
#      what is missing and how to fix it).
#   1  Hard failure: unsupported platform/arch, missing or too-old Node, npm
#      install failed, managed install ran and failed, or org link failed.
#   2  Bad usage (unknown flag, bad --version/--root value).
#
# NOTES
#   - Requires bash (shebang). Paste it as a script file so the shebang is
#     honored; do not pipe it into `sh -c`. Written for bash 3.2+ (the macOS
#     /bin/bash default), no bash-4-only features.
#   - stdin never needs to be a TTY: `managed install` always gets --yes.
#     This is the MDM case.
#   - Do not run this inside a Claude Code or Cursor session and expect
#     `managed install` to succeed — the CLI refuses by design (agent-session
#     guard: CLAUDECODE / CLAUDE_CODE_CHILD_SESSION / CURSOR_AGENT markers
#     and process ancestry). Run it from MDM, launchd, or a plain terminal.
# =============================================================================
set -euo pipefail
# Secret hygiene: a caller's xtrace would print AGENTREEL_API_KEY expansions.
set +o xtrace 2>/dev/null || true

PACKAGE="@agentreel/agent"
SCRIPT_VERSION="0.1.0" # provision script version (not the CLI version)

# --- defaults (env overridable) ----------------------------------------------
AGENTREEL_VERSION="${AGENTREEL_VERSION:-latest}"
AGENTREEL_API_KEY="${AGENTREEL_API_KEY:-}"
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
# key travels as one), so it must never reach stderr / MDM logs.
trap 'err "provisioning aborted unexpectedly (line $LINENO)"' ERR

usage() {
  printf 'AgentReel provisioning script v%s\n\n' "$SCRIPT_VERSION"
  cat <<'EOF'
Usage: provision.sh [options]

Options:
  --dry-run               Print every action; change nothing.
  --version <v>           Version/dist-tag to install (env AGENTREEL_VERSION,
                          default: latest).
  --root <dir>            Stage system writes under <dir> (absolute path);
                          for image builds and tests. Passes --root to
                          `agentreel managed install`.
  --allow-writable-hook   Without root/sudo, install managed hooks from the
                          user-writable npm binary anyway (NOT RECOMMENDED).
  --help, -h              Show this help.

Environment:
  AGENTREEL_VERSION       Version/dist-tag (default: latest).
  AGENTREEL_API_KEY       Org link key (ar_live_...). Never echoed; all
                          output is masked. Links the account running the
                          script (root under MDM).
  AGENTREEL_NODE_FALLBACK_DIRS
                          Dirs searched for node/npm when not on PATH
                          (default: /usr/local/bin:/opt/homebrew/bin).

Exit: 0 = done (check summary for skipped steps), 1 = failure, 2 = bad usage.
EOF
}

# --- argument parsing ---------------------------------------------------------
VERSION_RE='^[A-Za-z0-9][A-Za-z0-9._+~-]*$'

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
if [[ -n "$ROOT" ]]; then
  if [[ "$ROOT" != /* ]]; then err "--root must be an absolute path, got: $ROOT"; exit 2; fi
  while [[ "$ROOT" == */ && "$ROOT" != "/" ]]; do ROOT="${ROOT%/}"; done
fi

# --- secret masking -----------------------------------------------------------
# Replace any occurrence of the API key (including the truncated form the CLI
# prints) and any ar_live_... token with [redacted]. The key charset is
# validated to [A-Za-z0-9_-] below, so it is glob- and regex-safe here.
mask_secrets() {
  local out key
  out="$(cat)"
  key="${AGENTREEL_API_KEY:-}"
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

# --- privilege handling --------------------------------------------------------
SUDO_BIN=""
ELEVATED=0
if [[ "$(id -u)" -eq 0 ]]; then
  ELEVATED=1
elif command -v sudo >/dev/null 2>&1; then
  SUDO_BIN="sudo"
  ELEVATED=1
  if [[ ! -t 0 ]] && ! sudo -n true 2>/dev/null; then
    warn "sudo is available but needs a password and stdin is not a terminal."
    warn "Privileged steps may fail; run this script as root (the MDM case) if that happens."
  fi
fi
priv() {
  if [[ -n "$SUDO_BIN" ]]; then "$SUDO_BIN" "$@"; else "$@"; fi
}

# --- Node >= 20 detection ------------------------------------------------------
NODE_BIN=""
find_and_check_node() {
  local candidates dir c v major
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
        NODE_BIN="$c"
        return 0
      fi
      NODE_ERR_CANDIDATE="$c reports ${v:-<no version>}"
    fi
  done <<< "$candidates"
  return 1
}
NODE_ERR_CANDIDATE=""
if ! find_and_check_node; then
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
  exit 1
fi
dim "node: $NODE_BIN ($("$NODE_BIN" --version))"

# --- npm detection -------------------------------------------------------------
NPM_BIN=""
if command -v npm >/dev/null 2>&1; then
  NPM_BIN="$(command -v npm)"
else
  npm_dirs=()
  IFS=':' read -r -a npm_dirs <<< "$NODE_FALLBACK_DIRS"
  for dir in "${npm_dirs[@]}"; do
    if [[ -n "$dir" && -x "$dir/npm" ]]; then NPM_BIN="$dir/npm"; break; fi
  done
fi
if [[ -z "$NPM_BIN" ]]; then
  err "npm not found on PATH or in the fallback dirs. npm ships with Node.js —"
  err "reinstall Node 20+ system-wide (it includes npm) and re-run."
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

INSTALLED_VER=""
if [[ -n "$NPM_CLI" && -f "$NPM_CLI" ]]; then
  INSTALLED_VER="$("$NODE_BIN" "$NPM_CLI" --version 2>/dev/null || true)"
fi

SKIP_NPM=0
if [[ "$AGENTREEL_VERSION" != "latest" && -n "$INSTALLED_VER" && "$INSTALLED_VER" == "$AGENTREEL_VERSION" && -f "$BUNDLE_CLI" ]]; then
  SKIP_NPM=1
fi
PKG_SPEC="$PACKAGE@$AGENTREEL_VERSION"

# --- step 1: npm global install (agentreel on PATH) ---------------------------
if [[ "$SKIP_NPM" == 1 ]]; then
  info "✓ $PACKAGE $INSTALLED_VER already installed — skipping npm install (pinned version matches)."
else
  info "→ Installing $PKG_SPEC (npm global)…"
  if [[ "$DRY_RUN" == 1 ]]; then
    info "[dry-run] would run: ${SUDO_BIN:+$SUDO_BIN }npm install -g $PKG_SPEC"
  else
    if ! priv "$NPM_BIN" install -g "$PKG_SPEC"; then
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
HOOK_COMMAND=""
if [[ "$ELEVATED" == 1 ]]; then
  if [[ "$SKIP_NPM" == 1 ]]; then
    info "✓ Root-owned bundle already present under $BUNDLE_PREFIX — skipping bundle install."
  else
    info "→ Installing root-owned bundle under $BUNDLE_PREFIX (self-contained npm prefix)…"
    if [[ "$DRY_RUN" == 1 ]]; then
      info "[dry-run] would run: ${SUDO_BIN:+$SUDO_BIN }npm install -g --prefix $BUNDLE_PREFIX $PKG_SPEC"
      info "[dry-run] would run: ${SUDO_BIN:+$SUDO_BIN }chown -R 0:0 $BUNDLE_PREFIX"
    else
      if ! priv "$NPM_BIN" install -g --prefix "$BUNDLE_PREFIX" "$PKG_SPEC"; then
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
    fi
  fi
  HOOK_COMMAND="$NODE_BIN $BUNDLE_CLI"
  if [[ "$DRY_RUN" == 1 ]]; then
    dim "[dry-run] hook command would be: $HOOK_COMMAND"
  else
    BUNDLE_VER="$("$NODE_BIN" "$BUNDLE_CLI" --version 2>/dev/null || true)"
    dim "bundle verified: $BUNDLE_CLI ($BUNDLE_VER)"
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
    else
      MANAGED_STATE="failed"
      MANAGED_FAILED=1
      err "managed install failed (exit $MANAGED_RC) — the output above is the CLI's own diagnosis."
      err "Common causes: the agent-session guard refusing an interactive agent shell"
      err "(run from MDM or a plain terminal), or a sudo password prompt."
    fi
  fi
else
  warn "Not running as root and sudo is unavailable — cannot create a root-owned hook binary."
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
if [[ -n "$AGENTREEL_API_KEY" ]]; then
  if ! [[ "$AGENTREEL_API_KEY" =~ ^ar_live_[A-Za-z0-9_-]+$ ]]; then
    err "AGENTREEL_API_KEY is set but does not look like an AgentReel key."
    err "Keys start with \`ar_live_\` followed by letters, digits, _ or -. Value was not echoed."
    exit 1
  fi
  if [[ "$DRY_RUN" == 1 ]]; then
    info "[dry-run] would run: agentreel link <AGENTREEL_API_KEY set, value masked>"
    ORG_STATE="dry-run (key present, not linked)"
  else
    LINK_CLI="$(pick_cli)"
    info "→ Linking org key for the account running this script (per-user config)…"
    LINK_RC=0
    LINK_OUT="$(priv "$NODE_BIN" "$LINK_CLI" link "$AGENTREEL_API_KEY" 2>&1)" || LINK_RC=$?
    emit "$LINK_OUT"
    if [[ "$LINK_RC" == 0 ]]; then
      ORG_STATE="linked for $(id -un 2>/dev/null || echo "uid $(id -u)") (key validated)"
      ORG_NEXT="Each employee still runs \`agentreel link\` once in their own session for per-user attribution (or use Phase 2 zero-touch enrollment when it ships)."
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
FINAL_VER="${INSTALLED_VER:-}"
FINAL_CLI="$BUNDLE_CLI"
if [[ "$DRY_RUN" == 0 && -f "$FINAL_CLI" ]]; then
  FINAL_VER="$("$NODE_BIN" "$FINAL_CLI" --version 2>/dev/null || true)"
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