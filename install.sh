#!/usr/bin/env bash
# ============================================================================
# VALKYRIE — Installer for the legacy host-forensics agent (SIFT Workstation)
#
# STATUS: pre-release. VALKYRIE is being re-scoped to cloud & identity-plane
# incident response; the host-forensics agent installed here is legacy and
# receives security fixes only. Read docs/audit/2026-10-project-audit.md first.
#
# What this does:
#   1. Checks prerequisites (Python 3.10+, Sleuth Kit, Volatility 3, ...)
#   2. Installs VALKYRIE to $VALKYRIE_INSTALL_DIR (default /opt/valkyrie) and
#      creates a Python venv with the MCP SDK
#   3. Writes PROJECT-scoped Claude Code configuration inside the install dir:
#        .mcp.json                    MCP server registration
#        .claude/settings.local.json  hooks + permission rules
#      Nothing in ~/.claude is modified.
#
# Usage:
#   git clone https://github.com/elchacal801/valkyrie.git && cd valkyrie
#   ./install.sh
# ============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

INSTALL_DIR="${VALKYRIE_INSTALL_DIR:-/opt/valkyrie}"
VENV_DIR="${INSTALL_DIR}/.venv"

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

echo -e "\n${CYAN}${BOLD}VALKYRIE — legacy host-forensics agent installer (pre-release)${NC}"
echo -e "${YELLOW}See docs/audit/2026-10-project-audit.md for known limitations.${NC}\n"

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
VOL_FOUND=false
for vol_bin in vol vol3 volatility3; do
    if command -v "$vol_bin" &>/dev/null; then
        success "Volatility 3 found: $(command -v "$vol_bin")"
        VOL_FOUND=true
        break
    fi
done
if [ "$VOL_FOUND" = "false" ]; then
    fail "Volatility 3 NOT FOUND (checked: vol, vol3, volatility3)"
    ERRORS=$((ERRORS + 1))
fi

PLASO_FOUND=false
for plaso_bin in log2timeline.py log2timeline; do
    if command -v "$plaso_bin" &>/dev/null; then
        success "Plaso found: $(command -v "$plaso_bin")"
        PLASO_FOUND=true
        break
    fi
done
[ "$PLASO_FOUND" = "false" ] && warn "Plaso (log2timeline) not found — generate_timeline will fail"

# Optional: not all of these ship in stock SIFT (FLOSS does not; the yara CLI
# only arrived in sift-saltstack v2026.08.18-rc4).
check_tool "yara"         "false"
check_tool "floss"        "false"
check_tool "MFTECmd"      "false"
check_tool "analyzeMFT.py" "false"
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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -d "$INSTALL_DIR" ]; then
    info "VALKYRIE directory exists at $INSTALL_DIR"
    if [ -d "$INSTALL_DIR/.git" ]; then
        git -C "$INSTALL_DIR" pull --ff-only 2>/dev/null || warn "git pull failed — using existing files"
    fi
elif [ -f "$SCRIPT_DIR/mcp-server/server.py" ]; then
    info "Installing from local checkout $SCRIPT_DIR → $INSTALL_DIR"
    sudo mkdir -p "$INSTALL_DIR"
    sudo cp -a "$SCRIPT_DIR"/. "$INSTALL_DIR/"
    sudo chown -R "$(id -u):$(id -g)" "$INSTALL_DIR"
else
    info "Cloning from GitHub → $INSTALL_DIR"
    sudo mkdir -p "$(dirname "$INSTALL_DIR")"
    sudo git clone https://github.com/elchacal801/valkyrie.git "$INSTALL_DIR"
    sudo chown -R "$(id -u):$(id -g)" "$INSTALL_DIR"
fi
success "VALKYRIE installed at $INSTALL_DIR"

info "Setting up Python virtual environment at $VENV_DIR..."
python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/pip" install --quiet --upgrade pip
"$VENV_DIR/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"
success "Python dependencies installed (MCP SDK + test tools)"

# ============================================================================
header "Phase 3: Project-scoped Claude Code configuration"
# ============================================================================

mkdir -p "$INSTALL_DIR/.claude"
chmod +x "$INSTALL_DIR/.claude/hooks/"*.py

# MCP server registration (Claude Code reads MCP servers from .mcp.json, not
# from settings files). Case and evidence paths are read from the environment
# Claude Code is launched from.
cat > "$INSTALL_DIR/.mcp.json" << MCP_EOF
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
success "MCP server registered in $INSTALL_DIR/.mcp.json"

SETTINGS_FILE="$INSTALL_DIR/.claude/settings.local.json"
if [ -f "$SETTINGS_FILE" ]; then
    cp "$SETTINGS_FILE" "$SETTINGS_FILE.bak.$(date +%Y%m%d%H%M%S)"
    info "Backed up existing $SETTINGS_FILE"
fi

# Permission rules: Edit(path) rules govern every file-writing tool, and a
# leading "//" makes a path absolute. Bash deny patterns are convenience only,
# not a security boundary: mount evidence read-only (see SECURITY.md).
cat > "$SETTINGS_FILE" << SETTINGS_EOF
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
      "Bash(file *)",
      "Bash(stat *)",
      "Bash(wc *)",
      "Bash(head *)",
      "Bash(tail *)",
      "Bash(cat *)",
      "Bash(strings *)",
      "Bash(grep *)",
      "Bash(xxd *)",
      "Bash(hexdump *)",
      "Bash(jq *)",
      "Bash(sort *)",
      "Bash(uniq *)",
      "Bash(cut *)",
      "Bash(mkdir *)"
    ],
    "deny": [
      "Edit(//cases/**/evidence/**)",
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
          {"type": "command", "command": "python3 ${INSTALL_DIR}/.claude/hooks/pre_tool_use.py", "timeout": 10}
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {"type": "command", "command": "python3 ${INSTALL_DIR}/.claude/hooks/post_tool_use.py", "timeout": 10}
        ]
      }
    ]
  }
}
SETTINGS_EOF
success "Hooks and permission rules written to $SETTINGS_FILE"

# The /investigate skill is discovered via the committed symlink
# .claude/skills/investigate -> ../../skills/ir-analysis
if [ -e "$INSTALL_DIR/.claude/skills/investigate/SKILL.md" ]; then
    success "/investigate skill discoverable at .claude/skills/investigate"
else
    warn "/investigate skill link missing; recreate with: ln -s ../../skills/ir-analysis $INSTALL_DIR/.claude/skills/investigate"
fi

mkdir -p "$INSTALL_DIR/cases"
if [ ! -e /cases ]; then
    sudo ln -s "$INSTALL_DIR/cases" /cases && success "Symlinked /cases → $INSTALL_DIR/cases"
else
    info "/cases already exists; leaving it unchanged"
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
    3. Start Claude Code from the install directory and approve the project
       MCP server when asked:
         cd $INSTALL_DIR && claude
         /investigate --evidence-path /cases/CASE-001/evidence/

  To use the MCP server from another directory, register it yourself:
    claude mcp add --scope user valkyrie -- $VENV_DIR/bin/python3 $INSTALL_DIR/mcp-server/server.py

  Known limitations: docs/audit/2026-10-project-audit.md

DONE
