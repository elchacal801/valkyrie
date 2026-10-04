"""
Tests for .claude/hooks/pre_tool_use.py (evidence write guard, defense in depth).

The real boundaries are read-only mounts, permission deny rules and the Bash
sandbox, so these tests pin down both what the hook must catch and what it must
leave alone: false positives on read-only forensic commands make the agent unusable.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HOOKS = Path(__file__).parent.parent / ".claude" / "hooks"
PRE = HOOKS / "pre_tool_use.py"


def _clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VALKYRIE_")}
    env.update(extra or {})
    return env


def _pre(tool_name, tool_input, cwd="/cases/C1", env=None):
    payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input, "cwd": cwd})
    proc = subprocess.run([sys.executable, str(PRE)], input=payload, capture_output=True,
                          text=True, timeout=30, env=_clean_env(env))
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return "no-opinion"
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    return out["permissionDecision"]


def _bash(command, **kw):
    return _pre("Bash", {"command": command}, **kw)


class TestPreToolUseFileTools:

    @pytest.mark.parametrize("tool,key", [("Write", "file_path"), ("Edit", "file_path"),
                                          ("MultiEdit", "file_path"), ("NotebookEdit", "notebook_path")])
    def test_file_tools_into_evidence_denied(self, tool, key):
        assert _pre(tool, {key: "/cases/C1/evidence/disk.E01"}) == "deny"

    def test_relative_path_resolved_against_cwd(self):
        assert _pre("Edit", {"file_path": "evidence/notes.txt"}, cwd="/cases/C1") == "deny"

    def test_write_to_analysis_has_no_opinion(self):
        assert _pre("Write", {"file_path": "/cases/C1/analysis/report.md"}) == "no-opinion"

    def test_never_answers_allow(self):
        for tool, inp in [("Read", {"file_path": "/cases/C1/evidence/disk.E01"}),
                          ("Bash", {"command": "ls /cases/C1/evidence"})]:
            assert _pre(tool, inp) != "allow"

    def test_env_evidence_root(self):
        env = {"VALKYRIE_EVIDENCE_PATH": "/data/case9"}
        assert _pre("Write", {"file_path": "/data/case9/x"}, env=env) == "deny"
        assert _bash("rm /data/case9/img.E01", env=env) == "deny"


class TestPreToolUseBashDenied:

    @pytest.mark.parametrize("command", [
        "cat foo > /cases/C1/evidence/out.bin",
        "echo hi>/cases/C1/evidence/out.bin",
        "cd /cases/C1/evidence && rm -f disk.E01",
        "truncate -s 0 /cases/C1/evidence/disk.E01",
        "sed -i s/a/b/ /cases/C1/evidence/log.txt",
        "cp /tmp/x /cases/C1/evidence/x",
        "dd if=/dev/zero of=/cases/C1/evidence/disk.raw",
        "find /cases/C1/evidence -name '*.evtx' -delete",
        "sudo mount -o remount,rw /cases/C1/evidence",
        "mv /cases/C1/evidence/disk.E01 /tmp/",
        "touch /cases/C1/evidence/marker",
    ])
    def test_denied(self, command):
        assert _bash(command) == "deny"


class TestPreToolUseBashAsk:

    @pytest.mark.parametrize("command", [
        "python3 -c \"import os; os.remove('/cases/C1/evidence/disk.E01')\"",
        "echo 'unbalanced /cases/C1/evidence",
        "find /cases/C1/evidence -type f -exec md5sum {} +",
        "cd /cases/C1/evidence && tar xf bundle.tar",
    ])
    def test_ask(self, command):
        assert _bash(command) == "ask"


class TestPreToolUseBashReadOnlyNotBlocked:

    @pytest.mark.parametrize("command", [
        "vol -f /cases/C1/evidence/mem.raw windows.pslist 2>/dev/null",
        'grep -- "->" /cases/C1/evidence/notes.txt',
        "strings /cases/C1/evidence/mem.raw 2>/dev/null | grep -i powershell > /cases/C1/analysis/ps.txt",
        "tee /cases/C1/analysis/out.txt < /cases/C1/evidence/log.txt",
        "cp /cases/C1/evidence/SYSTEM /cases/C1/analysis/",
        "dd if=/cases/C1/evidence/disk.raw of=/cases/C1/analysis/mbr bs=512 count=1",
        "sha256sum /cases/C1/evidence/disk.E01",
        "find /cases/C1/evidence -name '*.evtx'",
        "cd /cases/C1/evidence && rm -f /tmp/x",
        "rm -rf /tmp/build",
    ])
    def test_no_opinion(self, command):
        assert _bash(command) == "no-opinion"


