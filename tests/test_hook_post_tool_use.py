"""
Tests for .claude/hooks/post_tool_use.py (hash-chained log of Claude Code tool calls).

It must log every call without ever interpreting tool input as code, and its
hash chain must detect edits and mid-file deletions.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

HOOKS = Path(__file__).parent.parent / ".claude" / "hooks"
POST = HOOKS / "post_tool_use.py"


def _post(payload, case_dir):
    proc = subprocess.run([sys.executable, str(POST)], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=30,
                          env={**{k: v for k, v in os.environ.items() if not k.startswith("VALKYRIE_")},
                               "VALKYRIE_CASE_DIR": str(case_dir)})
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
