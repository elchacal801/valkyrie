"""Tests for install.sh.

The installer itself is never run here: it uses sudo and writes to /opt. These
tests load the side-effect-free block of install.sh between the
"# >>> installer-functions" and "# <<< installer-functions" markers into bash and
run those functions (the same code the installer runs) against scratch
directories, then check what they generate.

No captured tool output is used. Expected values come from these sources:
- hooks (code.claude.com/docs/en/hooks): event names PostToolUse /
  PostToolUseFailure / PermissionDenied; an omitted matcher matches every tool;
  a shell-form "command" is run with `sh -c`; exit code 2 from a PreToolUse hook
  blocks the tool call.
- permissions (code.claude.com/docs/en/permissions): Read and Edit rules use
  gitignore pattern syntax; "//path" is an absolute Edit pattern; before v2.1.268
  a deny rule written through a symlinked directory did not apply at the
  directory's real location.
- MCP (code.claude.com/docs/en/mcp): .mcp.json expands ${VAR} and ${VAR:-default}.
  Claude Code also passes its own environment to a stdio server; that was checked
  by running `claude mcp list` (Claude Code 2.1.224 and 2.1.289) against a probe
  server that recorded its environment.
- git: GIT_TEST_ASSUME_DIFFERENT_OWNER=1 makes git's safe.directory check treat a
  repository as owned by another user (the switch git's own test suite uses).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO / "install.sh"
START_MARKER = "# >>> installer-functions\n"
END_MARKER = "# <<< installer-functions\n"

INSTALL_DIRS = [
    "/opt/valkyrie",                         # the default
    "/opt/IR Tools/valkyrie",                # a space
    "/srv/dfir_tools+v2@lab/val-kyrie.d",    # every other allowed character
]

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def function_block() -> str:
    text = INSTALL_SH.read_text()
    start = text.index(START_MARKER)
    end = text.index(END_MARKER)
    assert start < end
    return text[start:end]


def run_bash(script: str, *args: str, env: dict | None = None, cwd: Path | None = None,
             timeout: int = 120) -> subprocess.CompletedProcess:
    """Run `script` after loading the installer's function block; `args` become "$@"."""
    full = "set -euo pipefail\n" + function_block() + "\n" + script
    return subprocess.run(["bash", "-c", full, "bash", *args], capture_output=True, text=True,
                          env=env, cwd=cwd, timeout=timeout)


def render(install_dir: str, case_roots: list[str] | None = None) -> tuple[dict, dict]:
    """Render .mcp.json and settings.local.json for `install_dir`; both must be valid JSON."""
    roots = case_roots if case_roots is not None else ["/cases", f"{install_dir}/cases"]
    env = {**os.environ, "T_INSTALL_DIR": install_dir}
    prelude = 'INSTALL_DIR="$T_INSTALL_DIR"; VENV_DIR="$INSTALL_DIR/.venv"\n'
    mcp = run_bash(prelude + "render_mcp_json", env=env)
    assert mcp.returncode == 0, mcp.stderr
    settings = run_bash(prelude + 'render_settings_json "$@"', *roots, env=env)
    assert settings.returncode == 0, settings.stderr
    return json.loads(mcp.stdout), json.loads(settings.stdout)


def server_tool_names() -> set[str]:
    source = (REPO / "mcp-server" / "server.py").read_text()
    names = set(re.findall(r'^\s+name="([a-z_]+)",\s*$', source, re.MULTILINE))
    assert len(names) >= 12, names  # sanity check on the regex, not a fixed tool count
    return names


# ---------------------------------------------------------------------------
# The script as a whole
# ---------------------------------------------------------------------------

def test_install_sh_parses():
    result = subprocess.run(["bash", "-n", str(INSTALL_SH)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_function_block_has_no_side_effects(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    result = run_bash("", env={**os.environ, "HOME": str(home)}, cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "" and result.stderr == ""
    assert [p.name for p in tmp_path.iterdir()] == ["home"]
    assert list(home.iterdir()) == []


def test_main_script_uses_the_tested_functions():
    """The functions under test must be what the installer actually runs, in this order."""
    text = INSTALL_SH.read_text()
    main = text[text.index(END_MARKER):]
    steps = [
        'INSTALL_DIR="$(normalize_install_dir "${VALKYRIE_INSTALL_DIR:-/opt/valkyrie}")" || exit 1',
        'header "Phase 1',
        "\ninstall_tree\n",
        "\nprepare_venv\n",
        "\ninstall_python_deps || exit 1\n",
        "\nrequire_hook_scripts\n",
        'CASE_ROOTS_TEXT="$(case_roots /cases "$INSTALL_DIR/cases")"',
        'render_mcp_json > "$INSTALL_DIR/.mcp.json"',
        'require_valid_json "$INSTALL_DIR/.mcp.json"',
        'render_settings_json "${CASE_ROOTS[@]}" > "$SETTINGS_FILE"',
        'require_valid_json "$SETTINGS_FILE"',
    ]
    positions = [main.index(step) for step in steps]
    assert positions == sorted(positions)
    # The /cases symlink must exist before its real location is resolved.
    assert main.index('sudo ln -s "$INSTALL_DIR/cases" /cases') < main.index("CASE_ROOTS_TEXT=")


def main_script_line(prefix: str) -> str:
    """The one line of the installer's main part that starts with `prefix`."""
    text = INSTALL_SH.read_text()
    [line] = [line for line in text[text.index(END_MARKER):].splitlines() if line.startswith(prefix)]
    return line


# ---------------------------------------------------------------------------
# Phase 1: tools installed under more than one name
# ---------------------------------------------------------------------------

def path_with_only(tmp_path: Path, *tools: str) -> dict:
    """An environment whose PATH holds bash plus stub executables named `tools`, nothing else."""
    shell, stubs = tmp_path / "shell", tmp_path / "stubs"
    shell.mkdir()
    stubs.mkdir()
    (shell / "bash").symlink_to(shutil.which("bash"))
    for tool in tools:
        (stubs / tool).write_text("#!/bin/sh\n")
        (stubs / tool).chmod(0o755)
    return {"PATH": f"{stubs}{os.pathsep}{shell}"}


@pytest.mark.parametrize("installed", ["analyzemft", "analyzeMFT.py"])
def test_analyzemft_check_accepts_both_names(tmp_path, installed):
    """analyzeMFT 3.x (pip, and SIFT's salt state) installs only `analyzemft`; 2.x installed
    `analyzeMFT.py`. The installer accepts either name."""
    result = run_bash(main_script_line('check_any_tool "analyzeMFT"'), env=path_with_only(tmp_path, installed))
    assert result.returncode == 0, result.stderr
    assert f"analyzeMFT found: {tmp_path / 'stubs' / installed}" in result.stdout


def test_missing_optional_and_required_tools(tmp_path):
    script = "\n".join([
        "ERRORS=0",
        main_script_line('check_any_tool "analyzeMFT"'),
        main_script_line('check_any_tool "Volatility 3"'),
        'echo "ERRORS=$ERRORS"',
    ])
    result = run_bash(script, env=path_with_only(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "analyzeMFT not found (optional; checked: analyzemft analyzeMFT.py)" in result.stdout
    assert "Volatility 3 NOT FOUND (required; checked: vol vol3 volatility3)" in result.stdout
    assert result.stdout.endswith("ERRORS=1\n")


# ---------------------------------------------------------------------------
# Generated .mcp.json
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_mcp_json_registers_the_server(install_dir):
    mcp, settings = render(install_dir)
    server = mcp["mcpServers"]["valkyrie"]
    assert server["command"] == f"{install_dir}/.venv/bin/python3"
    assert server["args"] == [f"{install_dir}/mcp-server/server.py"]
    # ${VAR:-} expands to an empty string when the variable is unset (documented syntax).
    assert server["env"] == {
        "VALKYRIE_CASE_DIR": "${VALKYRIE_CASE_DIR:-}",
        "VALKYRIE_EVIDENCE_PATH": "${VALKYRIE_EVIDENCE_PATH:-}",
    }
    # Settings files cannot declare MCP servers; they only enable the .mcp.json one.
    assert "mcpServers" not in settings
    assert settings["enabledMcpjsonServers"] == ["valkyrie"]


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="the MCP SDK is not installed")
@pytest.mark.parametrize("exported", [False, True], ids=["nothing-exported", "case-exported"])
def test_mcp_env_block_lets_the_server_start_with_nothing_set(tmp_path, exported):
    """With no VALKYRIE_* variable exported, each "${VAR:-}" entry gives the server an empty
    string. The server must start with that, so no entry may name a variable the tools cannot
    take empty (the *_TIMEOUT variables are parsed with int() at import). Those need no entry:
    Claude Code passes its own environment to the server. Started that way, the server says
    that it will refuse every tool call, naming both variables; with both exported, it does not."""
    mcp, _ = render(str(REPO))
    server = mcp["mcpServers"]["valkyrie"]
    base = {k: v for k, v in os.environ.items() if not k.startswith("VALKYRIE_")}
    if exported:
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        base.update(VALKYRIE_CASE_DIR=str(case), VALKYRIE_EVIDENCE_PATH=str(case / "evidence"))
    env = {k: v for k, v in base.items() if not k.startswith("VALKYRIE_")}
    for name, value in server["env"].items():
        m = re.fullmatch(r"\$\{(\w+):-([^}]*)\}", value)
        assert m, value
        env[name] = base.get(m.group(1), m.group(2))
    result = subprocess.run([sys.executable, *server["args"]], stdin=subprocess.DEVNULL, env=env,
                            cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr  # the server exits 0 at the end of its input
    refusal = "Tool calls will be refused: VALKYRIE_CASE_DIR and VALKYRIE_EVIDENCE_PATH are not set"
    assert (refusal in result.stderr) is not exported, result.stderr


# ---------------------------------------------------------------------------
# Generated settings.local.json: hooks
# ---------------------------------------------------------------------------

def handlers(settings: dict, event: str) -> list[tuple[str | None, dict]]:
    return [(group.get("matcher"), handler)
            for group in settings["hooks"][event] for handler in group["hooks"]]


@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_hook_schema(install_dir):
    _, settings = render(install_dir)
    assert set(settings["hooks"]) == {"PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"}
    for event in settings["hooks"]:
        for group in settings["hooks"][event]:
            assert set(group) <= {"matcher", "hooks"}
            for handler in group["hooks"]:
                assert set(handler) == {"type", "command", "timeout"}  # no timeout_seconds/description
                assert handler["type"] == "command"
                assert isinstance(handler["timeout"], int)


@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_pre_hook_guards_file_writing_tools(install_dir):
    _, settings = render(install_dir)
    [(matcher, handler)] = handlers(settings, "PreToolUse")
    assert matcher == "Bash|Write|Edit|MultiEdit|NotebookEdit"
    assert shlex.split(handler["command"]) == ["python3", f"{install_dir}/.claude/hooks/pre_tool_use.py"]


@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
@pytest.mark.parametrize("event", ["PostToolUse", "PostToolUseFailure", "PermissionDenied"])
def test_audit_hook_runs_for_every_tool_outcome(install_dir, event):
    """The audit hook is registered for every outcome: a Bash command that exits non-zero fires
    PostToolUseFailure, not PostToolUse."""
    _, settings = render(install_dir)
    [(matcher, handler)] = handlers(settings, event)
    assert matcher is None  # omitted matcher = every tool
    assert shlex.split(handler["command"]) == ["python3", f"{install_dir}/.claude/hooks/post_tool_use.py"]


def test_hook_scripts_named_in_settings_exist_in_the_repo():
    _, settings = render(str(REPO))
    for event in settings["hooks"]:
        for _, handler in handlers(settings, event):
            script = Path(shlex.split(handler["command"])[1])
            assert script.is_file(), script


def test_hook_commands_run_from_a_path_with_spaces(tmp_path):
    """Claude Code runs a shell-form hook with `sh -c`, so hook paths are quoted: unquoted, a path
    with a space makes python3 exit 2, which blocks every Bash/Write/Edit call."""
    install_dir = tmp_path / "IR Tools" / "valkyrie"
    hooks = install_dir / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    for name in ("pre_tool_use.py", "post_tool_use.py"):
        # Stand-in hook scripts that only record how they were started.
        (hooks / name).write_text("import sys\nprint(sys.argv[0])\n")
    _, settings = render(str(install_dir))
    for event in settings["hooks"]:
        for _, handler in handlers(settings, event):
            result = subprocess.run(["sh", "-c", handler["command"]], input="{}", capture_output=True,
                                    text=True, timeout=30)
            assert result.returncode == 0, (event, result.stderr)
            assert Path(result.stdout.strip()).parent == hooks


# ---------------------------------------------------------------------------
# Generated settings.local.json: permission rules
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_evidence_deny_rules(install_dir):
    _, settings = render(install_dir)
    deny = settings["permissions"]["deny"]
    assert "Edit(//cases/**/evidence/**)" in deny
    assert f"Edit(/{install_dir}/cases/**/evidence/**)" in deny  # e.g. Edit(//opt/valkyrie/cases/...)
    assert "Edit(//mnt/evidence/**)" in deny
    assert settings["permissions"]["additionalDirectories"] == ["/cases"]


def test_default_install_dir_rule_is_absolute():
    _, settings = render("/opt/valkyrie")
    assert "Edit(//opt/valkyrie/cases/**/evidence/**)" in settings["permissions"]["deny"]


def denied(deny: list[str], path: str) -> bool:
    """Whether an absolute Edit(//...) rule matches `path`, with gitignore's "**" semantics
    (enough for the rules the installer writes)."""
    for rule in deny:
        m = re.fullmatch(r"Edit\(/(/.+)\)", rule)
        if m:
            regex = re.escape(m.group(1)).replace(r"/\*\*/", "/(?:.+/)?").replace(r"/\*\*", "/.+")
            if re.fullmatch(regex, path):
                return True
    return False


@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_audit_logs_are_denied_but_not_the_logs_the_skill_writes(install_dir):
    """The MCP server and the audit hook write the audit logs; Claude's file tools must not. The
    /investigate skill writes two other files in logs/ itself, so logs/ as a whole is not denied."""
    _, settings = render(install_dir)
    deny = settings["permissions"]["deny"]
    protocols = REPO / "skills" / "ir-analysis" / "protocols"
    assert "`logs/cost-ledger.jsonl`" in (protocols / "orchestrator.md").read_text()
    assert "logs/progress.jsonl" in (protocols / "persistent-loop.md").read_text()
    for root in ("/cases", f"{install_dir}/cases"):
        case = f"{root}/CASE-001"
        for path in ("evidence/disk.E01", "evidence/mnt/Windows/System32/config/SAM",
                     "logs/tool-execution.jsonl", "logs/claude-tool-calls.jsonl", "logs/raw/EXEC-1-0001.out"):
            assert denied(deny, f"{case}/{path}"), path
        for path in ("logs/cost-ledger.jsonl", "logs/progress.jsonl", "analysis/timeline.csv", "CASE.md"):
            assert not denied(deny, f"{case}/{path}"), path


@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_allow_list_has_no_write_capable_commands(install_dir):
    """`sort -o F`, `uniq IN OUT`, `xxd -r IN OUT` and `file -C` write files named in their
    arguments, which Edit deny rules do not see. None of them may be pre-approved."""
    _, settings = render(install_dir)
    allow = settings["permissions"]["allow"]
    for rule in allow:
        assert not re.match(r"Bash\((sort|uniq|xxd|file|python3?|vol|find|tr|mount)\b", rule), rule
        assert "python3 -c" not in rule
    assert not set(allow) & set(settings["permissions"]["deny"])


@pytest.mark.parametrize("install_dir", INSTALL_DIRS)
def test_every_mcp_tool_is_allowed(install_dir):
    """Every MCP tool the server defines, analyze_cloud_logs included, is in the allow list."""
    _, settings = render(install_dir)
    allowed = {rule for rule in settings["permissions"]["allow"] if rule.startswith("mcp__")}
    assert allowed == {f"mcp__valkyrie__{name}" for name in server_tool_names()}


def test_skill_allows_every_mcp_tool():
    """The /investigate skill's allowed-tools lists every MCP tool the server defines."""
    skill = (REPO / "skills" / "ir-analysis" / "SKILL.md").read_text()
    [line] = [line for line in skill.splitlines() if line.startswith("allowed-tools:")]
    tools = {tool.strip() for tool in line.split(":", 1)[1].split(",")}
    assert {f"mcp__valkyrie__{name}" for name in server_tool_names()} <= tools


# ---------------------------------------------------------------------------
# Cases directory spellings
# ---------------------------------------------------------------------------

def case_roots(cases_link: Path, install_cases: Path) -> subprocess.CompletedProcess:
    return run_bash('case_roots "$1" "$2"', str(cases_link), str(install_cases))


def test_case_roots_add_the_real_locations(tmp_path):
    """/cases -> $INSTALL_DIR/cases, and $INSTALL_DIR itself sits under a symlinked directory.
    Claude Code before 2.1.268 applies a deny rule only to the spelling it was written for."""
    real_install = tmp_path / "data" / "valkyrie"
    (real_install / "cases").mkdir(parents=True)
    (tmp_path / "opt").symlink_to(tmp_path / "data")
    install_cases = tmp_path / "opt" / "valkyrie" / "cases"
    cases_link = tmp_path / "cases"
    cases_link.symlink_to(install_cases)

    result = case_roots(cases_link, install_cases)
    assert result.returncode == 0, result.stderr
    real = str(real_install.resolve() / "cases")
    roots = result.stdout.splitlines()
    assert roots == [str(cases_link), str(install_cases), real]

    _, settings = render(str(tmp_path / "opt" / "valkyrie"), roots)
    deny = settings["permissions"]["deny"]
    for root in roots:
        assert f"Edit(/{root}/**/evidence/**)" in deny
        assert f"Edit(/{root}/**/logs/raw/**)" in deny


def test_case_roots_are_not_duplicated(tmp_path):
    install_cases = tmp_path / "valkyrie" / "cases"
    install_cases.mkdir(parents=True)
    cases_link = tmp_path / "cases"
    cases_link.symlink_to(install_cases)
    result = case_roots(cases_link, install_cases)
    assert result.returncode == 0, result.stderr
    expected = [str(cases_link), str(install_cases)]
    real = os.path.realpath(install_cases)
    if real != str(install_cases):  # tmp_path itself may sit under a symlink
        expected.append(real)
    assert result.stdout.splitlines() == expected


def test_case_roots_warn_about_a_real_location_they_cannot_write(tmp_path):
    odd = tmp_path / "Evidence (2)"
    odd.mkdir()
    cases_link = tmp_path / "cases"
    cases_link.symlink_to(odd)
    install_cases = tmp_path / "valkyrie" / "cases"
    install_cases.mkdir(parents=True)
    result = case_roots(cases_link, install_cases)
    assert result.returncode == 0, result.stderr
    real = os.path.realpath(odd)
    assert real not in result.stdout.splitlines()
    assert "No deny rule was written for" in result.stderr and real in result.stderr


def test_case_roots_warn_about_a_dangling_link(tmp_path):
    cases_link = tmp_path / "cases"
    cases_link.symlink_to(tmp_path / "missing")
    install_cases = tmp_path / "valkyrie" / "cases"
    install_cases.mkdir(parents=True)
    result = case_roots(cases_link, install_cases)
    assert result.returncode == 0, result.stderr
    assert f"Cannot resolve {cases_link}" in result.stderr


# ---------------------------------------------------------------------------
# INSTALL_DIR validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("/opt/valkyrie", "/opt/valkyrie"),
    ("/opt/valkyrie///", "/opt/valkyrie"),
    ("/opt/IR Tools/valkyrie/", "/opt/IR Tools/valkyrie"),
    ("/srv/dfir_tools+v2@lab/val-kyrie.d", "/srv/dfir_tools+v2@lab/val-kyrie.d"),
])
def test_install_dir_accepted(value, expected):
    result = run_bash('normalize_install_dir "$1"', value)
    assert result.returncode == 0, result.stderr
    assert result.stdout == expected + "\n"


@pytest.mark.parametrize("value", [
    "", "/", "opt/valkyrie", "./valkyrie", "~/valkyrie",
    '/opt/val"kyrie',      # breaks the JSON strings
    "/opt/val\\kyrie",     # JSON escape / shell escape
    "/opt/$HOME",          # expanded by sh -c in the hook command, and by .mcp.json
    "/opt/`id`",           # command substitution in the hook command
    "/opt/val*kyrie", "/opt/val?kyrie", "/opt/[val]kyrie",  # glob characters in Edit() patterns
    "/opt/(valkyrie)",     # parentheses of the permission rule
    "/opt/val\nkyrie", "/opt/val\tkyrie",
    "/opt//valkyrie", "/opt/./valkyrie", "/opt/../valkyrie", "/opt/valkyrie/..",
    "/opt/val'kyrie",
])
def test_install_dir_rejected(value):
    result = run_bash('normalize_install_dir "$1"', value)
    assert result.returncode == 1
    assert result.stdout == ""
    assert "cannot be used" in result.stderr


# ---------------------------------------------------------------------------
# Phase 2: install_tree
# ---------------------------------------------------------------------------

def git(*args: str, cwd: Path, env: dict) -> str:
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def sandbox(tmp_path):
    """A scratch source checkout plus an environment in which `sudo` fails loudly."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sudo = bin_dir / "sudo"
    sudo.write_text('#!/bin/sh\necho "stub sudo called: $*" >&2\nexit 97\n')
    sudo.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "HOME": str(home), "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    })

    src = tmp_path / "src"
    (src / "mcp-server").mkdir(parents=True)
    (src / "mcp-server" / "server.py").write_text("# server\n")
    (src / ".claude" / "hooks").mkdir(parents=True)
    for name in ("pre_tool_use.py", "post_tool_use.py"):
        (src / ".claude" / "hooks" / name).write_text("# hook\n")
    (src / ".gitignore").write_text(".venv/\n/cases/\n.pytest_cache/\n")
    git("init", "-q", "-b", "main", cwd=src, env=env)
    git("add", "-A", cwd=src, env=env)
    git("commit", "-q", "-m", "initial", cwd=src, env=env)
    # Untracked state a contributor's checkout typically has (README "Development").
    (src / ".venv" / "bin").mkdir(parents=True)
    (src / ".venv" / "bin" / "pip").write_text(f"#!{src}/.venv/bin/python3\n")
    (src / "cases" / "C1" / "evidence").mkdir(parents=True)
    (src / "cases" / "C1" / "evidence" / "disk.raw").write_text("evidence\n")
    (src / ".pytest_cache").mkdir()
    (src / "notes.txt").write_text("untracked, not ignored\n")

    box = SimpleNamespace(env=env, src=src.resolve(), root=tmp_path, install=tmp_path / "opt" / "valkyrie")

    def install(script_dir: Path | None = None, extra_env: dict | None = None) -> subprocess.CompletedProcess:
        run_env = {**env, **(extra_env or {}),
                   "T_SCRIPT_DIR": str(script_dir or box.src), "T_INSTALL_DIR": str(box.install)}
        return run_bash('SCRIPT_DIR="$T_SCRIPT_DIR"; INSTALL_DIR="$T_INSTALL_DIR"; install_tree', env=run_env)

    box.run = install
    return box


@needs_git
def test_fresh_install_clones_committed_files_only(sandbox):
    result = sandbox.run()
    assert result.returncode == 0, result.stdout + result.stderr
    install = sandbox.install
    assert (install / "mcp-server" / "server.py").is_file()
    assert (install / ".claude" / "hooks" / "pre_tool_use.py").is_file()
    for untracked in (".venv", "cases", ".pytest_cache", "notes.txt"):
        assert not (install / untracked).exists(), untracked
    assert git("rev-parse", "--show-toplevel", cwd=install, env=sandbox.env) == str(install.resolve())
    assert git("remote", "get-url", "origin", cwd=install, env=sandbox.env) == str(sandbox.src)
    assert "stub sudo called" not in result.stderr  # the parent directory was writable


@needs_git
def test_fresh_install_warns_about_uncommitted_changes(sandbox):
    (sandbox.src / "mcp-server" / "server.py").write_text("# uncommitted edit\n")
    result = sandbox.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "uncommitted changes" in result.stdout
    assert (sandbox.install / "mcp-server" / "server.py").read_text() == "# server\n"


@needs_git
def test_rerun_pulls_new_commits_from_the_checkout(sandbox):
    assert sandbox.run().returncode == 0
    (sandbox.src / "NEW.md").write_text("new\n")
    git("add", "NEW.md", cwd=sandbox.src, env=sandbox.env)
    git("commit", "-q", "-m", "new", cwd=sandbox.src, env=sandbox.env)
    result = sandbox.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert (sandbox.install / "NEW.md").read_text() == "new\n"


@needs_git
def test_rerun_over_a_copied_install_stops(sandbox):
    """An install directory that is a plain copy (no .git) is left untouched, and the install stops."""
    old = sandbox.install
    (old / ".claude" / "hooks").mkdir(parents=True)
    (old / ".claude" / "hooks" / "pre-tool-use.sh").write_text("# copied hook\n")
    (old / "cases" / "C1").mkdir(parents=True)
    before = sorted(str(p.relative_to(old)) for p in old.rglob("*"))
    result = sandbox.run()
    assert result.returncode == 1
    assert "is not a git checkout" in result.stdout and "Move it aside" in result.stdout
    assert sorted(str(p.relative_to(old)) for p in old.rglob("*")) == before


@needs_git
def test_rerun_with_a_conflicting_local_change_fails_visibly(sandbox):
    """A local change to a tracked file (here a mode change on a hook) makes `git pull --ff-only`
    refuse. The error must be shown and the install must stop, not continue on stale files."""
    assert sandbox.run().returncode == 0
    hook = ".claude/hooks/pre_tool_use.py"
    (sandbox.install / hook).chmod(0o755)  # local mode change (core.fileMode is true by default)
    (sandbox.src / hook).write_text("# hook v2\n")
    git("commit", "-q", "-am", "hook v2", cwd=sandbox.src, env=sandbox.env)
    result = sandbox.run()
    assert result.returncode == 1
    assert "would be overwritten" in result.stderr  # git's own message is not discarded
    assert "Could not update" in result.stdout
    assert "cannot reach its origin" not in result.stdout
    assert (sandbox.install / hook).read_text() == "# hook\n"


@needs_git
def test_rerun_warns_about_uncommitted_changes(sandbox):
    """Only a fresh install warned; a re-run said nothing and installed the last commit."""
    assert sandbox.run().returncode == 0
    (sandbox.src / "mcp-server" / "server.py").write_text("# uncommitted edit\n")
    result = sandbox.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "uncommitted changes; only committed files are installed" in result.stdout
    assert (sandbox.install / "mcp-server" / "server.py").read_text() == "# server\n"


@needs_git
def test_rerun_after_the_original_checkout_is_gone(sandbox):
    """A fresh install's origin is the checkout it was cloned from. Once that checkout is moved
    or deleted, the error must say how to update from the current checkout, and that must work."""
    assert sandbox.run().returncode == 0
    new = sandbox.root / "new-checkout"
    git("clone", "-q", str(sandbox.src), str(new), cwd=sandbox.root, env=sandbox.env)
    shutil.rmtree(sandbox.src)
    result = sandbox.run(script_dir=new.resolve())
    assert result.returncode == 1
    assert "does not appear to be a git repository" in result.stderr  # git's own message
    assert "cannot reach its origin" in result.stdout
    assert "no longer exists" in result.stdout
    [hint] = re.findall(r"(git -C .* remote set-url origin \S+) && (\S+)\n", result.stdout)
    assert hint[1] == shlex.quote(str(new.resolve() / "install.sh"))  # runnable from any directory
    subprocess.run(["bash", "-c", hint[0]], env=sandbox.env, check=True)

    (new / "NEW.md").write_text("new\n")
    git("add", "NEW.md", cwd=new, env=sandbox.env)
    git("commit", "-q", "-m", "new", cwd=new, env=sandbox.env)
    again = sandbox.run(script_dir=new.resolve())
    assert again.returncode == 0, again.stdout + again.stderr
    assert (sandbox.install / "NEW.md").read_text() == "new\n"


@needs_git
def test_unreachable_url_origin_is_not_called_a_moved_checkout(sandbox):
    """A GitHub-tracking install re-run while offline is not told to repoint its origin at the
    local checkout, as if a checkout had been moved or deleted."""
    assert sandbox.run().returncode == 0
    url = "https://127.0.0.1:9/elchacal801/valkyrie.git"  # nothing listens on port 9: refused at once
    git("remote", "set-url", "origin", url, cwd=sandbox.install, env=sandbox.env)
    no_proxy = {k: "" for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")}
    result = sandbox.run(extra_env={**no_proxy, "GIT_TERMINAL_PROMPT": "0"})
    assert result.returncode == 1
    assert f"cannot reach its origin, {url}" in result.stdout
    assert "network connection and credentials" in result.stdout
    assert "no longer exists" not in result.stdout and "remote set-url" not in result.stdout


@needs_git
def test_empty_git_directory_inside_another_repository_is_not_called_unusable(sandbox):
    """When git can read a repository (here the parent's), an install directory holding an empty
    .git is 'not a git checkout', not one that git 'refuses to use'."""
    (sandbox.install / ".git").mkdir(parents=True)
    git("init", "-q", cwd=sandbox.install.parent, env=sandbox.env)
    result = sandbox.run()
    assert result.returncode == 1
    assert "is not a git checkout" in result.stdout
    assert "git refuses to use" not in result.stdout


@pytest.fixture
def other_owner(sandbox):
    """Extra environment that makes git treat every repository as owned by another user."""
    extra = {"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}
    probe = subprocess.run(["git", "-C", str(sandbox.src), "rev-parse"], env={**sandbox.env, **extra},
                           capture_output=True, text=True, check=False)
    if "dubious ownership" not in probe.stderr:
        pytest.skip("this git does not honour GIT_TEST_ASSUME_DIFFERENT_OWNER")
    return extra


@needs_git
@pytest.mark.parametrize("how", ["chown", "git-test-switch"])
def test_install_owned_by_another_user_is_not_called_a_copy(sandbox, request, how):
    """An install made by `sudo ./install.sh` and re-run without sudo: git refuses the clone
    ("dubious ownership"). It is reported as such, not as a copied install to be moved aside."""
    assert sandbox.run().returncode == 0
    if how == "chown":  # the real case: needs root, and git compares owners with the real uid
        if os.geteuid() != 0:
            pytest.skip("chown to another user needs root")
        sandbox.env.pop("SUDO_UID", None)
        subprocess.run(["chown", "-R", "65534:65534", str(sandbox.install)], check=True)
        script_dir, extra = None, None
    else:  # run outside a checkout, so that only the install dir is refused
        script_dir, extra = sandbox.root / "download", request.getfixturevalue("other_owner")
        script_dir.mkdir()
    before = sorted(str(p.relative_to(sandbox.install)) for p in sandbox.install.rglob("*"))
    result = sandbox.run(script_dir=script_dir, extra_env=extra)
    assert result.returncode == 1
    assert "dubious ownership" in result.stderr  # git's own message is shown
    assert "git refuses to use" in result.stdout and "sudo chown -R" in result.stdout
    assert "is not a git checkout" not in result.stdout
    assert sorted(str(p.relative_to(sandbox.install)) for p in sandbox.install.rglob("*")) == before


@needs_git
def test_source_checkout_owned_by_another_user_is_not_called_a_copy(sandbox, other_owner):
    result = sandbox.run(extra_env=other_owner)
    assert result.returncode == 1
    assert "dubious ownership" in result.stderr
    assert "git refuses to use" in result.stdout and "is not a git checkout" not in result.stdout
    assert not sandbox.install.exists()


@needs_git
def test_rerun_warns_when_the_install_follows_another_checkout(sandbox):
    """The installer says so when the installed commit is not the checkout being run."""
    assert sandbox.run().returncode == 0
    other = sandbox.root / "other"
    git("clone", "-q", str(sandbox.src), str(other), cwd=sandbox.root, env=sandbox.env)
    (other / "LOCAL.md").write_text("local\n")
    git("add", "LOCAL.md", cwd=other, env=sandbox.env)
    git("commit", "-q", "-m", "local", cwd=other, env=sandbox.env)
    result = sandbox.run(script_dir=other.resolve())
    assert result.returncode == 0, result.stdout + result.stderr
    assert "To install exactly this checkout" in result.stdout
    assert not (sandbox.install / "LOCAL.md").exists()


@needs_git
def test_install_into_an_existing_empty_directory(sandbox):
    sandbox.install.mkdir(parents=True)
    result = sandbox.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert (sandbox.install / "mcp-server" / "server.py").is_file()


@needs_git
def test_in_place_install_is_not_pulled(sandbox):
    sandbox.install = sandbox.src
    result = sandbox.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Installing in place" in result.stdout


@needs_git
def test_source_without_git_is_refused(sandbox):
    shutil.rmtree(sandbox.src / ".git")
    result = sandbox.run()
    assert result.returncode == 1
    assert "is not a git checkout" in result.stdout
    assert not sandbox.install.exists()


def test_installer_has_no_unguarded_copy_or_hidden_git_errors():
    text = INSTALL_SH.read_text()
    assert "cp -a" not in text and "cp -r" not in text
    assert "pull --ff-only 2>/dev/null" not in text
    assert not re.search(r"chmod \+x \"\$INSTALL_DIR/\.claude/hooks/\"\*", text)


# ---------------------------------------------------------------------------
# Python environment
# ---------------------------------------------------------------------------

def prepare_venv(venv_dir: Path) -> subprocess.CompletedProcess:
    return run_bash('VENV_DIR="$1"; prepare_venv', str(venv_dir), timeout=300)


def test_copied_venv_is_rebuilt_then_reused(tmp_path):
    """A .venv copied from a checkout keeps that checkout's pip shebang and activate script.
    The installer must rebuild it, then reuse the one it built."""
    checkout_venv = tmp_path / "checkout" / ".venv"
    subprocess.run(["python3", "-m", "venv", "--without-pip", str(checkout_venv)], check=True)
    (checkout_venv / "SENTINEL").write_text("copied from the checkout\n")
    venv = tmp_path / "opt" / "valkyrie" / ".venv"
    venv.parent.mkdir(parents=True)
    subprocess.run(["cp", "-a", str(checkout_venv), str(venv)], check=True)

    result = prepare_venv(venv)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "recreating it" in result.stdout
    assert not (venv / "SENTINEL").exists()
    assert (venv / ".valkyrie-installer-venv").read_text() == f"{venv}\n"
    prefix = subprocess.run([str(venv / "bin" / "python3"), "-c", "import sys; print(sys.prefix)"],
                            capture_output=True, text=True, check=True).stdout.strip()
    assert Path(prefix).resolve() == venv.resolve()
    pip = subprocess.run([str(venv / "bin" / "python3"), "-m", "pip", "--version"],
                         capture_output=True, text=True, check=True).stdout
    assert str(venv) in pip

    (venv / "SENTINEL").write_text("made after the rebuild\n")
    again = prepare_venv(venv)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "Reusing" in again.stdout
    assert (venv / "SENTINEL").exists()


@pytest.mark.parametrize("pip_exit,has_mcp,expected", [
    (0, True, None),
    (0, False, "The MCP SDK is not importable"),
    (1, True, "pip could not install"),
])
def test_python_deps_failure_stops_the_install(tmp_path, pip_exit, has_mcp, expected):
    """A real venv whose `pip` module is a stand-in (no network) that logs its arguments and
    exits with `pip_exit`; `mcp` is importable only if `has_mcp`. The main script runs
    `install_python_deps || exit 1` (test_main_script_uses_the_tested_functions)."""
    venv = tmp_path / "valkyrie" / ".venv"
    subprocess.run(["python3", "-m", "venv", "--without-pip", str(venv)], check=True)
    python = str(venv / "bin" / "python3")
    purelib = Path(subprocess.run([python, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                                  capture_output=True, text=True, check=True).stdout.strip())
    log = tmp_path / "pip.log"
    (purelib / "pip").mkdir()
    (purelib / "pip" / "__init__.py").write_text("")
    (purelib / "pip" / "__main__.py").write_text(
        f"import sys\nwith open({str(log)!r}, 'a') as f:\n    print(*sys.argv[1:], file=f)\nsys.exit({pip_exit})\n")
    if has_mcp:
        (purelib / "mcp").mkdir()
        (purelib / "mcp" / "__init__.py").write_text("")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}

    result = run_bash('VENV_DIR="$1"; INSTALL_DIR="$2"; install_python_deps', str(venv), str(venv.parent),
                      env=env)
    calls = log.read_text().splitlines()
    assert calls[0] == "install --quiet --upgrade pip"
    if expected is None:
        assert result.returncode == 0, result.stdout + result.stderr
    else:
        assert result.returncode == 1
        assert expected in result.stdout
    assert calls[1:] == ([f"install --quiet -r {venv.parent}/requirements.txt"] if pip_exit == 0 else [])
    if not has_mcp:
        assert "No module named 'mcp'" in result.stderr  # Python's own error is shown


def test_pip_always_targets_the_install_venv():
    text = INSTALL_SH.read_text()
    assert '"$VENV_DIR/bin/pip"' not in text
    assert '"$VENV_DIR/bin/python3" -m pip install --quiet -r "$INSTALL_DIR/requirements.txt"' in text
    requirements = (REPO / "requirements.txt").read_text()
    assert re.search(r"^mcp\b", requirements, re.MULTILINE)
    assert re.search(r"^pytest\b", requirements, re.MULTILINE)  # CLAUDE.md's test command needs it


# ---------------------------------------------------------------------------
# Phase 3 guards, user configuration and skill discovery
# ---------------------------------------------------------------------------

def test_missing_hook_scripts_stop_the_install(tmp_path):
    result = run_bash('INSTALL_DIR="$1"; require_hook_scripts', str(tmp_path))
    assert result.returncode == 1
    assert "pre_tool_use.py" in result.stdout and "post_tool_use.py" in result.stdout
    hooks = tmp_path / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    for name in ("pre_tool_use.py", "post_tool_use.py"):
        (hooks / name).write_text("")
    assert run_bash('INSTALL_DIR="$1"; require_hook_scripts', str(tmp_path)).returncode == 0


def test_installer_never_touches_user_claude_config():
    """The installer never writes to ~/.claude (for example ~/.claude/settings.local.json)."""
    code = [line for line in INSTALL_SH.read_text().splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in code if re.search(r"(~|\$HOME|\$\{HOME\})/\.claude", line)]


def test_investigate_skill_is_discoverable():
    """The skill is reachable at .claude/skills/<name>/SKILL.md."""
    link = REPO / ".claude" / "skills" / "investigate"
    assert link.is_symlink()
    assert os.readlink(link) == "../../skills/ir-analysis"
    skill = (link / "SKILL.md").read_text()
    assert re.search(r"^name: investigate$", skill, re.MULTILINE)
