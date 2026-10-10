#!/usr/bin/env bash
# ============================================================================
# VALKYRIE — Installer for the host-forensics agent (SIFT Workstation)
#
# STATUS: pre-release. The host-forensics agent installed here (MCP server,
# /investigate skill, hooks) receives security and correctness fixes only.
# It is described in docs/host-forensics-agent.md.
#
# What this does:
#   1. Checks prerequisites (Python 3.10+, git, Sleuth Kit, Volatility 3, ...)
#   2. Installs VALKYRIE to $VALKYRIE_INSTALL_DIR (default /opt/valkyrie) as a
#      git clone of the checkout this script runs from (committed files only;
#      nothing untracked such as .venv or cases/ is copied). On a re-run it
#      updates that clone with `git pull --ff-only`. It then creates (or
#      reuses) a Python venv with the MCP SDK.
#   3. Writes PROJECT-scoped Claude Code configuration inside the install dir:
#        .mcp.json                    MCP server registration
#        .claude/settings.local.json  hooks + permission rules
#      Nothing in ~/.claude is modified.
#
# Usage:
#   git clone https://github.com/elchacal801/valkyrie.git && cd valkyrie
#   ./install.sh
#
# If the install directory exists but is not a git clone (for example a plain
# copy), this script leaves it untouched, stops and asks you to move it aside.
# ============================================================================

set -euo pipefail

# >>> installer-functions
# Everything between these markers only defines variables and functions; it
# has no side effects. tests/test_installer.py loads this block and runs the
# functions against scratch directories, so keep it free of top-level actions.

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

info()    { echo -e "${BLUE}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
fail()    { echo -e "${RED}[FAIL]${NC}  $*"; }
header()  { echo -e "\n${BOLD}${CYAN}=== $* ===${NC}\n"; }

check_tool() {
    local name="$1" required="${2:-true}"
    if command -v "$name" &>/dev/null; then
        success "$name found: $(command -v "$name")"
        return 0
    fi
    if [ "$required" = "true" ]; then
        fail "$name NOT FOUND (required)"
        return 1
    fi
    warn "$name not found (optional)"
    return 0
}

# Like check_tool for a tool installed under one of several names:
# check_any_tool LABEL REQUIRED NAME...
check_any_tool() {
    local label="$1" required="$2" name
    shift 2
    for name in "$@"; do
        if command -v "$name" &>/dev/null; then
            success "$label found: $(command -v "$name")"
            return 0
        fi
    done
    if [ "$required" = "true" ]; then
        fail "$label NOT FOUND (required; checked: $*)"
        return 1
    fi
    warn "$label not found (optional; checked: $*)"
    return 0
}

# Paths written into the generated files must need no escaping in JSON, in a
# double-quoted sh word (the hook commands) or in a gitignore-style permission
# rule. So: absolute, no empty/"."/".." components, and only letters, digits,
# space and . _ + @ -  (no quotes, backslashes, $, backticks, globs, parens or
# control characters).
is_safe_path() {
    local re='^(/[A-Za-z0-9._+@ -]+)+$'
    [[ "$1" =~ $re ]] || return 1
    case "$1/" in */./*|*/../*) return 1 ;; esac
    return 0
}

# Prints the install dir without trailing slashes, or explains on stderr why it
# cannot be used and returns 1.
normalize_install_dir() {
    local dir="$1"
    while [ "${dir%/}" != "$dir" ]; do dir="${dir%/}"; done
    if ! is_safe_path "$dir"; then
        fail "VALKYRIE_INSTALL_DIR='$1' cannot be used. It must be an absolute path without '.' or '..'" \
             "components, made only of letters, digits, spaces and . _ + @ -" \
             "(other characters would break the generated JSON, hook commands or permission rules)." >&2
        return 1
    fi
    printf '%s\n' "$dir"
}

is_git_toplevel() {  # true if $1 is the top-level directory of a git work tree
    local top
    top="$(git -C "$1" rev-parse --show-toplevel 2>/dev/null)" || return 1
    [ "$top" = "$(cd "$1" && pwd -P)" ]
}

# Call when is_git_toplevel "$1" failed. If $1 has a .git that git refuses to
# use (typically "dubious ownership": another user owns it, e.g. after an
# earlier `sudo ./install.sh`), shows git's own error, explains, and returns 0.
# Returns 1 otherwise.
explain_unusable_checkout() {
    [ -e "$1/.git" ] || return 1
    if git -C "$1" rev-parse --show-toplevel >/dev/null; then return 1; fi  # else git printed its error
    fail "$1 is a git checkout that git refuses to use as $(id -un) (git's message is above); it was left untouched." \
         "If git reports 'dubious ownership', $1 belongs to $(stat -c %U "$1" 2>/dev/null || echo 'another user'):" \
         "run install.sh as that user, or take ownership first: sudo chown -R $(id -un): $(printf '%q' "$1")"
}

warn_if_uncommitted() {  # $1: the checkout being installed from (only its commits are installed)
    local changes
    if ! changes="$(git -C "$1" status --porcelain --untracked-files=no)"; then
        warn "Could not check $1 for uncommitted changes (git's message is above)."
    elif [ -n "$changes" ]; then
        warn "$1 has uncommitted changes; only committed files are installed."
    fi
}

make_install_dir() {
    [ -d "$INSTALL_DIR" ] || mkdir -p "$INSTALL_DIR" 2>/dev/null || sudo mkdir -p "$INSTALL_DIR" || return 1
    if [ ! -w "$INSTALL_DIR" ]; then
        info "Giving $(id -un) ownership of $INSTALL_DIR (sudo)"
        sudo chown "$(id -u):$(id -g)" "$INSTALL_DIR" || return 1
    fi
}

# Phase 2. Clones SCRIPT_DIR (or GitHub) into INSTALL_DIR, or updates an
# existing clone. Copies committed files only. Returns 1, with git's own error
# visible, when the install cannot be created or updated; never continues with
# a stale tree. (Every step checks its status explicitly because `set -e` does
# not apply inside a function called from a condition.)
install_tree() {
    local from_checkout=false origin
    if [ -f "$SCRIPT_DIR/mcp-server/server.py" ]; then
        if ! is_git_toplevel "$SCRIPT_DIR"; then
            explain_unusable_checkout "$SCRIPT_DIR" && return 1
            fail "$SCRIPT_DIR contains the VALKYRIE sources but is not a git checkout. The installer copies" \
                 "committed files only: clone the repository with git and run install.sh from the clone."
            return 1
        fi
        from_checkout=true
    fi

    if [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
        if ! is_git_toplevel "$INSTALL_DIR"; then
            explain_unusable_checkout "$INSTALL_DIR" && return 1
            fail "$INSTALL_DIR exists but is not a git checkout. It was left untouched. Move it aside and" \
                 "re-run this installer, for example:"
            fail "    sudo mv $(printf '%q' "$INSTALL_DIR") $(printf '%q' "$INSTALL_DIR.old") && ./install.sh"
            fail "then move any case data from $INSTALL_DIR.old/cases/ into $INSTALL_DIR/cases/."
            return 1
        fi
        if [ "$(cd "$INSTALL_DIR" && pwd -P)" = "$SCRIPT_DIR" ]; then
            info "Installing in place: $INSTALL_DIR is the checkout this script runs from, so it is not updated."
            return 0
        fi
        [ "$from_checkout" = true ] && warn_if_uncommitted "$SCRIPT_DIR"
        origin="$(git -C "$INSTALL_DIR" remote get-url origin 2>/dev/null || true)"
        info "Updating the existing checkout $INSTALL_DIR from ${origin:-its upstream}"
        if ! git -C "$INSTALL_DIR" pull --ff-only; then
            # A fresh install's origin is the checkout it was cloned from; if that checkout
            # was later moved or deleted, every update fails until origin is repointed.
            if ! git -C "$INSTALL_DIR" ls-remote origin >/dev/null 2>&1; then
                fail "Could not update $INSTALL_DIR: git cannot reach its origin, ${origin:-(none)} (git's message" \
                     "is above); its files were left as they were."
                if [ "$from_checkout" = true ] && [ "${origin#/}" != "$origin" ] && [ ! -e "$origin" ]; then
                    fail "That checkout no longer exists. To update from this checkout instead, run:"
                    fail "    git -C $(printf '%q' "$INSTALL_DIR") remote set-url origin $(printf '%q' "$SCRIPT_DIR")" \
                         "&& $(printf '%q' "$SCRIPT_DIR/install.sh")"
                else
                    fail "Check the network connection and credentials for that origin, then re-run."
                fi
                return 1
            fi
            fail "Could not update $INSTALL_DIR (git's message is above); its files were left as they were." \
                 "Resolve it (git -C $(printf '%q' "$INSTALL_DIR") status shows local changes) or move the" \
                 "directory aside, then re-run."
            return 1
        fi
        if [ "$from_checkout" = true ] \
           && [ "$(git -C "$INSTALL_DIR" rev-parse HEAD)" != "$(git -C "$SCRIPT_DIR" rev-parse HEAD)" ]; then
            warn "$INSTALL_DIR is at $(git -C "$INSTALL_DIR" rev-parse --short HEAD) (from ${origin:-its upstream})," \
                 "but $SCRIPT_DIR is at $(git -C "$SCRIPT_DIR" rev-parse --short HEAD)." \
                 "To install exactly this checkout, move $INSTALL_DIR aside and re-run."
        fi
        return 0
    fi

    [ "$from_checkout" = true ] && warn_if_uncommitted "$SCRIPT_DIR"
    make_install_dir || { fail "Cannot create $INSTALL_DIR"; return 1; }
    if [ "$from_checkout" = true ]; then
        info "Cloning the local checkout $SCRIPT_DIR → $INSTALL_DIR (committed files only)"
        if ! git clone "$SCRIPT_DIR" "$INSTALL_DIR"; then
            fail "git clone from $SCRIPT_DIR failed (git's message is above). If git reports 'dubious" \
                 "ownership', run install.sh as the user who owns the checkout, not with sudo."
            return 1
        fi
    else
        info "Cloning from GitHub → $INSTALL_DIR"
        git clone https://github.com/elchacal801/valkyrie.git "$INSTALL_DIR" \
            || { fail "git clone from GitHub failed (git's message is above)"; return 1; }
    fi
}

# Reuses VENV_DIR only if this installer created it for this exact path (marker
# file) and its interpreter still runs; otherwise rebuilds it with --clear, so
# a venv copied from elsewhere (whose pip and activate script point at the
# original location) is never reused.
prepare_venv() {
    local marker="$VENV_DIR/.valkyrie-installer-venv"
    if [ -x "$VENV_DIR/bin/python3" ] && [ "$(cat "$marker" 2>/dev/null)" = "$VENV_DIR" ] \
       && "$VENV_DIR/bin/python3" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        info "Reusing the virtual environment this installer created at $VENV_DIR"
        return 0
    fi
    if [ -e "$VENV_DIR" ]; then
        warn "$VENV_DIR was not created here by this installer, or its interpreter no longer runs; recreating it"
    fi
    python3 -m venv --clear "$VENV_DIR" || { fail "python3 -m venv failed for $VENV_DIR"; return 1; }
    printf '%s\n' "$VENV_DIR" > "$marker" || return 1
}

# Always "python3 -m pip": a bin/pip script can carry another venv's shebang.
# Returns 1 if pip fails or the MCP SDK is not importable afterwards.
install_python_deps() {
    if ! "$VENV_DIR/bin/python3" -m pip install --quiet --upgrade pip \
       || ! "$VENV_DIR/bin/python3" -m pip install --quiet -r "$INSTALL_DIR/requirements.txt"; then
        fail "pip could not install the Python dependencies into $VENV_DIR (pip's message is above)."
        return 1
    fi
    if ! "$VENV_DIR/bin/python3" -c 'import mcp'; then
        fail "The MCP SDK is not importable from $VENV_DIR; the MCP server could not start."
        return 1
    fi
}

# Settings would otherwise point Claude Code at a missing script: python3 then
# exits 2, which blocks every Bash/Write/Edit call as a PreToolUse decision.
require_hook_scripts() {
    local hook missing=0
    for hook in pre_tool_use.py post_tool_use.py; do
        if [ ! -f "$INSTALL_DIR/.claude/hooks/$hook" ]; then
            fail "Missing $INSTALL_DIR/.claude/hooks/$hook; the install tree is incomplete or out of date."
            missing=1
        fi
    done
    return "$missing"
}

# Prints, one per line, every spelling of the cases directory that needs an
# evidence deny rule: $1 (/cases), $2 ($INSTALL_DIR/cases) and their resolved
# real locations. Claude Code before v2.1.268 does not apply a deny rule
# written through a symlinked directory to the directory's real location.
case_roots() {
    local -a roots=("$1" "$2")
    local dir real r known
    for dir in "$1" "$2"; do
        if ! real="$(cd "$dir" 2>/dev/null && pwd -P)"; then
            warn "Cannot resolve $dir; no deny rule was written for its real location." >&2
            continue
        fi
        known=false
        for r in "${roots[@]}"; do [ "$r" = "$real" ] && known=true; done
        [ "$known" = true ] && continue
        if is_safe_path "$real"; then
            roots+=("$real")
        else
            warn "No deny rule was written for $real (the real location of $dir): its name has characters" \
                 "that cannot be written safely into a permission rule. Claude Code 2.1.268 and later apply" \
                 "the $dir rule there; older versions do not." >&2
        fi
    done
    printf '%s\n' "${roots[@]}"
}

# Edit deny rules for each cases root ("/" + an absolute path gives the "//"
# anchor): the evidence, and the audit logs that the MCP server and the audit
# hook write. Not all of logs/: the /investigate skill writes
# logs/cost-ledger.jsonl and logs/progress.jsonl itself.
case_deny_rules() {
    local root sub
    for root in "$@"; do
        for sub in 'evidence/**' 'logs/tool-execution.jsonl' 'logs/claude-tool-calls.jsonl' 'logs/raw/**'; do
            printf '      "Edit(/%s/**/%s)",\n' "$root" "$sub"
        done
    done
}

# MCP server registration (Claude Code reads MCP servers from .mcp.json, not
# from settings files). Claude Code starts a stdio server with its own
# environment plus this "env" block (checked with Claude Code 2.1.224 and
# 2.1.289), so every VALKYRIE_* variable exported before launching it, such as
# VALKYRIE_RECMD, VALKYRIE_MFTECMD or VALKYRIE_VOL_TIMEOUT, reaches the server
# without an entry here. An unset VALKYRIE_CASE_DIR or VALKYRIE_EVIDENCE_PATH
# arrives as an empty string: the server starts, and refuses every tool call
# with an error naming the variable. Do not add "${VAR:-}" entries for the
# *_TIMEOUT variables: they would set an empty value when the variable is
# unset, and the tools parse those values with int() at import, so the server
# would not start.
render_mcp_json() {
    cat << MCP_EOF
{
  "mcpServers": {
    "valkyrie": {
      "command": "${VENV_DIR}/bin/python3",
      "args": ["${INSTALL_DIR}/mcp-server/server.py"],
      "env": {
        "VALKYRIE_CASE_DIR": "\${VALKYRIE_CASE_DIR:-}",
        "VALKYRIE_EVIDENCE_PATH": "\${VALKYRIE_EVIDENCE_PATH:-}"
      }
    }
  }
}
MCP_EOF
}

# Arguments: the cases roots (see case_roots).
# Permission rules: Edit(path) rules cover Claude Code's built-in file-editing
# tools and the shell file commands and redirections it recognizes, not MCP
# tools or other programs started from Bash; a leading "//" makes a path
# absolute. Bash deny patterns are convenience only,
# not a security boundary: mount evidence read-only (see SECURITY.md). The allow
# list holds no command that can write a file named in its arguments (sort -o,
# uniq IN OUT, xxd -r IN OUT, file -C): Edit deny rules do not see those writes.
# Hook commands run through `sh -c`, so the script path is double-quoted. The
# audit hook is registered for PostToolUse (calls that succeeded),
# PostToolUseFailure (calls that started and failed, such as a Bash command that
# exited non-zero) and PermissionDenied (auto-mode denials).
render_settings_json() {
    cat << SETTINGS_EOF
{
  "enabledMcpjsonServers": ["valkyrie"],
  "permissions": {
    "additionalDirectories": ["/cases"],
    "allow": [
      "mcp__valkyrie__get_partition_layout",
      "mcp__valkyrie__list_files",
      "mcp__valkyrie__extract_file",
      "mcp__valkyrie__generate_timeline",
      "mcp__valkyrie__extract_mft",
      "mcp__valkyrie__analyze_memory",
      "mcp__valkyrie__dump_process_memory",
      "mcp__valkyrie__get_registry_key",
      "mcp__valkyrie__check_persistence",
      "mcp__valkyrie__scan_yara",
      "mcp__valkyrie__extract_strings",
      "mcp__valkyrie__analyze_cloud_logs",
      "Bash(sha256sum *)",
      "Bash(ls *)",
      "Bash(stat *)",
      "Bash(wc *)",
      "Bash(head *)",
      "Bash(tail *)",
      "Bash(cat *)",
      "Bash(strings *)",
      "Bash(grep *)",
      "Bash(hexdump *)",
      "Bash(jq *)",
      "Bash(cut *)",
      "Bash(mkdir *)"
    ],
    "deny": [
$(case_deny_rules "$@")
      "Edit(//mnt/evidence/**)",
      "Bash(rm *)",
      "Bash(dd *)",
      "Bash(shred *)",
      "Bash(wget *)",
      "Bash(curl *)",
      "Bash(ssh *)",
      "Bash(scp *)",
      "Bash(rsync *)",
      "Bash(nc *)",
      "Bash(ncat *)",
      "Bash(mkfs *)",
      "Bash(fdisk *)",
      "Bash(mount *)",
      "WebFetch",
      "WebSearch"
    ]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {"type": "command", "command": "python3 \"${INSTALL_DIR}/.claude/hooks/pre_tool_use.py\"", "timeout": 10}
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {"type": "command", "command": "python3 \"${INSTALL_DIR}/.claude/hooks/post_tool_use.py\"", "timeout": 10}
        ]
      }
    ],
    "PostToolUseFailure": [
      {
        "hooks": [
          {"type": "command", "command": "python3 \"${INSTALL_DIR}/.claude/hooks/post_tool_use.py\"", "timeout": 10}
        ]
      }
    ],
    "PermissionDenied": [
      {
        "hooks": [
          {"type": "command", "command": "python3 \"${INSTALL_DIR}/.claude/hooks/post_tool_use.py\"", "timeout": 10}
        ]
      }
    ]
  }
}
SETTINGS_EOF
}

require_valid_json() {
    if ! python3 -m json.tool "$1" >/dev/null; then
        fail "$1 is not valid JSON (python3's message is above). This is an installer bug; please report it."
        return 1
    fi
}
# <<< installer-functions

INSTALL_DIR="$(normalize_install_dir "${VALKYRIE_INSTALL_DIR:-/opt/valkyrie}")" || exit 1
VENV_DIR="${INSTALL_DIR}/.venv"

echo -e "\n${CYAN}${BOLD}VALKYRIE — host-forensics agent installer (pre-release)${NC}"
echo -e "${YELLOW}See docs/host-forensics-agent.md for what it installs and its limits.${NC}\n"

# ============================================================================
header "Phase 1: Prerequisite Validation"
# ============================================================================

ERRORS=0

if command -v python3 &>/dev/null && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    success "Python $(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
else
    fail "Python 3.10+ is required"
    ERRORS=$((ERRORS + 1))
fi

if python3 -c 'import venv, ensurepip' &>/dev/null; then
    success "python3 venv/ensurepip available"
else
    fail "python3-venv is missing (on Ubuntu: sudo apt install python3-venv)"
    ERRORS=$((ERRORS + 1))
fi

check_tool "git" "true" || ERRORS=$((ERRORS + 1))

if command -v claude &>/dev/null; then
    success "Claude Code CLI found"
else
    warn "Claude Code CLI not found — install it from https://claude.ai/code before running investigations"
fi

info "Checking forensic tools..."
check_tool "mmls"    "true" || ERRORS=$((ERRORS + 1))
check_tool "fls"     "true" || ERRORS=$((ERRORS + 1))
check_tool "icat"    "true" || ERRORS=$((ERRORS + 1))
check_tool "strings" "true" || ERRORS=$((ERRORS + 1))

# Volatility 3. "vol.py" is not accepted: on FOR508-style VMs it is Volatility 2.
check_any_tool "Volatility 3" "true" vol vol3 volatility3 || ERRORS=$((ERRORS + 1))

# Optional: not all of these ship in stock SIFT (FLOSS does not; the yara CLI
# only arrived in sift-saltstack v2026.08.18-rc4).
check_any_tool "Plaso (needed by generate_timeline)" "false" log2timeline.py log2timeline
check_tool "yara"         "false"
check_tool "floss"        "false"
check_tool "MFTECmd"      "false"
# analyzeMFT 3.x (pip and SIFT) installs "analyzemft"; 2.x installed "analyzeMFT.py".
check_any_tool "analyzeMFT" "false" analyzemft analyzeMFT.py
check_tool "RECmd"        "false"
check_tool "ewfverify"    "false"

if [ "$ERRORS" -gt 0 ]; then
    fail "$ERRORS required prerequisite(s) missing. Install them and re-run this script."
    exit 1
fi
success "All required prerequisites satisfied"

# ============================================================================
header "Phase 2: Install VALKYRIE"
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
install_tree
success "VALKYRIE installed at $INSTALL_DIR ($(git -C "$INSTALL_DIR" rev-parse --short HEAD))"

info "Setting up Python virtual environment at $VENV_DIR..."
prepare_venv
install_python_deps || exit 1
success "Python dependencies installed (MCP SDK + test tools)"

# ============================================================================
header "Phase 3: Project-scoped Claude Code configuration"
# ============================================================================

# The hook scripts are invoked as "python3 <path>", so they need no execute
# bit (a chmod would also show up as a local change that blocks later pulls).
require_hook_scripts

mkdir -p "$INSTALL_DIR/cases"
if [ -L /cases ] && [ ! -e /cases ]; then
    warn "/cases is a dangling symlink (-> $(readlink /cases)); leaving it unchanged. Fix it before using /cases paths."
elif [ ! -e /cases ]; then
    sudo ln -s "$INSTALL_DIR/cases" /cases
    success "Symlinked /cases → $INSTALL_DIR/cases"
else
    info "/cases already exists; leaving it unchanged"
fi

CASE_ROOTS_TEXT="$(case_roots /cases "$INSTALL_DIR/cases")"
mapfile -t CASE_ROOTS <<< "$CASE_ROOTS_TEXT"

render_mcp_json > "$INSTALL_DIR/.mcp.json"
require_valid_json "$INSTALL_DIR/.mcp.json"
success "MCP server registered in $INSTALL_DIR/.mcp.json"

SETTINGS_FILE="$INSTALL_DIR/.claude/settings.local.json"
mkdir -p "$INSTALL_DIR/.claude"
if [ -f "$SETTINGS_FILE" ]; then
    cp "$SETTINGS_FILE" "$SETTINGS_FILE.bak.$(date +%Y%m%d%H%M%S)"
    info "Backed up existing $SETTINGS_FILE"
fi
render_settings_json "${CASE_ROOTS[@]}" > "$SETTINGS_FILE"
require_valid_json "$SETTINGS_FILE"
success "Hooks and permission rules written to $SETTINGS_FILE"
info "Deny rules for case evidence and audit logs cover: ${CASE_ROOTS[*]} (evidence also /mnt/evidence)"

# The /investigate skill is discovered via the committed symlink
# .claude/skills/investigate -> ../../skills/ir-analysis
if [ -e "$INSTALL_DIR/.claude/skills/investigate/SKILL.md" ]; then
    success "/investigate skill discoverable at .claude/skills/investigate"
else
    warn "/investigate skill link missing; recreate with: ln -s ../../skills/ir-analysis $INSTALL_DIR/.claude/skills/investigate"
fi

# ============================================================================
header "Phase 4: Verification"
# ============================================================================

info "Running the test suite..."
if (cd "$INSTALL_DIR" && "$VENV_DIR/bin/python3" -m pytest tests/ -q >/tmp/valkyrie-install-tests.log 2>&1); then
    success "Test suite passed"
else
    warn "Test suite reported failures — see /tmp/valkyrie-install-tests.log"
fi

# ============================================================================
header "Installation Complete"
# ============================================================================

printf -v Q_INSTALL_DIR '%q' "$INSTALL_DIR"
printf -v Q_VENV_PYTHON '%q' "$VENV_DIR/bin/python3"
printf -v Q_SERVER '%q' "$INSTALL_DIR/mcp-server/server.py"

cat << DONE

  Install location: $INSTALL_DIR
  Cases directory:  /cases  (evidence goes in /cases/<CASE-ID>/evidence/)

  Before an investigation:
    1. Mount or copy evidence READ-ONLY, e.g.:
         sudo mount -o ro,loop,noexec /path/image.raw /cases/CASE-001/evidence/mnt
       or make the evidence files read-only and owned by another user.
    2. Export the case paths in the shell you launch Claude Code from:
         export VALKYRIE_CASE_DIR=/cases/CASE-001
         export VALKYRIE_EVIDENCE_PATH=/cases/CASE-001/evidence
       Both must be absolute paths that exist. The MCP server's tools
       refuse to run until both are set. It reads its optional settings
       (VALKYRIE_RECMD, VALKYRIE_MFTECMD and the VALKYRIE_*_TIMEOUT variables)
       from the same environment.
    3. Start Claude Code from the install directory and approve the project
       MCP server when asked:
         cd $Q_INSTALL_DIR && claude
         /investigate --evidence-path /cases/CASE-001/evidence/

  To update later: re-run install.sh. The install directory is a git clone;
  a re-run updates it with "git pull --ff-only" from the checkout (or GitHub
  URL) it was cloned from, so pull that checkout first.

  To use the MCP server from another directory, register it yourself:
    claude mcp add --scope user valkyrie -- $Q_VENV_PYTHON $Q_SERVER

  Documentation and limits: $Q_INSTALL_DIR/docs/host-forensics-agent.md

DONE
