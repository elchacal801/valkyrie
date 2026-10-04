"""
Tests for the Claude Code hooks in .claude/hooks/.

pre_tool_use.py is defense in depth (the real boundaries are read-only mounts,
permission deny rules and the Bash sandbox), so these tests pin down both what
it must catch and what it must leave alone, because false positives on
read-only forensic commands make the agent unusable.

post_tool_use.py must log every call without ever interpreting tool input as
code, and its hash chain must detect edits and deletions.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HOOKS = Path(__file__).parent.parent / ".claude" / "hooks"
PRE = HOOKS / "pre_tool_use.py"
POST = HOOKS / "post_tool_use.py"


def _pre(tool_name, tool_input, cwd="/cases/C1", env=None):
    payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input, "cwd": cwd})
    proc = subprocess.run([sys.executable, str(PRE)], input=payload, capture_output=True,
                          text=True, timeout=30, env={**os.environ, **(env or {})})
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


def _post(payload, case_dir):
    proc = subprocess.run([sys.executable, str(POST)], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=30,
                          env={**os.environ, "VALKYRIE_CASE_DIR": str(case_dir)})
    assert proc.returncode == 0, proc.stderr
    return case_dir / "logs" / "claude-tool-calls.jsonl"


class TestPostToolUseAudit:

    def test_logs_response_hash_from_tool_response(self, tmp_path):
        log = _post({"tool_name": "Bash", "tool_input": {"command": "ls"},
                     "tool_response": {"stdout": "a\nb", "stderr": ""}, "tool_use_id": "t1"}, tmp_path)
        entry = json.loads(log.read_text().splitlines()[0])
        assert entry["tool_name"] == "Bash"
        assert entry["tool_use_id"] == "t1"
        # Must not be the SHA-256 of an empty string (the old hook's bug).
        assert entry["response_sha256"] != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_quotes_and_backslashes_are_data_not_code(self, tmp_path):
        marker = tmp_path / "pwned"
        evil = f"x'); import os; os.system('touch {marker}'); ('"
        log = _post({"tool_name": "Bash", "tool_input": {"command": evil, "path": "C:\\Windows\\Temp\\a b.exe"},
                     "tool_response": "ok"}, tmp_path)
        entry = json.loads(log.read_text().splitlines()[0])
        assert entry["tool_input"]["command"] == evil
        assert entry["tool_input"]["path"] == "C:\\Windows\\Temp\\a b.exe"
        assert not marker.exists()

    def test_large_inputs_are_digested(self, tmp_path):
        log = _post({"tool_name": "Write", "tool_input": {"file_path": "/x", "content": "A" * 10000},
                     "tool_response": "ok"}, tmp_path)
        entry = json.loads(log.read_text().splitlines()[0])
        assert entry["tool_input"]["content"]["_omitted_chars"] == 10000

    def test_hash_chain_detects_tampering(self, tmp_path):
        for i in range(3):
            log = _post({"tool_name": "Read", "tool_input": {"file_path": f"/f{i}"}, "tool_response": i}, tmp_path)
        verify = subprocess.run([sys.executable, str(POST), "--verify", str(log)], capture_output=True, text=True)
        assert verify.returncode == 0 and "3 entries" in verify.stdout

        lines = log.read_text().splitlines()
        tampered = json.loads(lines[1])
        tampered["tool_input"]["file_path"] = "/edited"
        lines[1] = json.dumps(tampered)
        log.write_text("\n".join(lines) + "\n")
        verify = subprocess.run([sys.executable, str(POST), "--verify", str(log)], capture_output=True, text=True)
        assert verify.returncode == 1 and "line 2" in verify.stdout

    def test_never_fails_on_garbage_input(self, tmp_path):
        proc = subprocess.run([sys.executable, str(POST)], input="not json", capture_output=True, text=True,
                              env={**os.environ, "VALKYRIE_CASE_DIR": str(tmp_path)})
        assert proc.returncode == 0
