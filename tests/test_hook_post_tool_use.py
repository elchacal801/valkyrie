"""
Tests for .claude/hooks/post_tool_use.py (hash-chained log of Claude Code tool calls).

It must log every PostToolUse / PostToolUseFailure / PermissionDenied event without
ever interpreting tool input as code, keep logging whatever text the input holds, and
surface (not swallow) a failure to write. Its hash chain must detect edits and mid-file
deletions or insertions. Truncation of the tail and wholesale regeneration are detected
only against a head recorded with --head; that documented limitation is pinned below.
--verify and --head may run while hooks append, so they must never read a half-written entry.

Fixtures: hook payloads are synthetic but follow the input schemas documented at
https://code.claude.com/docs/en/hooks (PostToolUse, PostToolUseFailure and
PermissionDenied input sections, checked 2026-10-04). "Raw UTF-8" logs are synthetic logs
whose lines were written with ensure_ascii=False (same canonical hashing); the hook must
verify such logs and keep appending to them.
"""

import fcntl
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

HOOKS = Path(__file__).parent.parent / ".claude" / "hooks"
POST = HOOKS / "post_tool_use.py"
LOG_NAME = "claude-tool-calls.jsonl"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NON_ASCII_NAMES = ["Müller", "Иван Петров", "東京事業所", "José Peña", "Łódź", "Ærøskøbing"]


def _hook_module():
    spec = importlib.util.spec_from_file_location("valkyrie_post_tool_use", POST)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _env(case_dir):
    return {**{k: v for k, v in os.environ.items() if not k.startswith("VALKYRIE_")},
            "VALKYRIE_CASE_DIR": str(case_dir)}


def _run(stdin_text, case_dir):
    return subprocess.run([sys.executable, str(POST)], input=stdin_text, capture_output=True, text=True,
                          timeout=30, env=_env(case_dir))


def _post(payload, case_dir):
    proc = _run(json.dumps(payload), case_dir)
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    return case_dir / "logs" / LOG_NAME


def _cli(*args):
    return subprocess.run([sys.executable, str(POST), *map(str, args)], capture_output=True, text=True, timeout=60)


def _verify(log, *extra):
    return _cli("--verify", log, *extra)


def _head(log):
    proc = _cli("--head", log)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    count, head = proc.stdout.split()
    return int(count), head


def _entries(log):
    return [json.loads(line) for line in log.read_bytes().split(b"\n") if line.strip()]


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _tool_use(tool_name, tool_input, tool_response, n=1):
    """PostToolUse input, per the documented schema."""
    return {"session_id": "abc123", "transcript_path": "/home/u/.claude/projects/p/s.jsonl", "cwd": "/home/u/work",
            "permission_mode": "default", "hook_event_name": "PostToolUse", "tool_name": tool_name,
            "tool_input": tool_input, "tool_response": tool_response, "tool_use_id": f"toolu_{n:04d}",
            "duration_ms": 12}


def _tool_failure(tool_input, error, is_interrupt=False):
    """PostToolUseFailure input, per the documented schema (error replaces tool_response)."""
    return {"session_id": "abc123", "transcript_path": "/home/u/.claude/projects/p/s.jsonl", "cwd": "/home/u/work",
            "permission_mode": "default", "hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
            "tool_input": tool_input, "tool_use_id": "toolu_fail", "error": error, "is_interrupt": is_interrupt,
            "duration_ms": 4187}


def _raw_utf8_append(log, entry):
    """Append a chained entry as a raw UTF-8 line (ensure_ascii=False)."""
    hook = _hook_module()
    log.parent.mkdir(parents=True, exist_ok=True)
    existing = _entries(log) if log.exists() else []
    entry["prev_hash"] = existing[-1]["entry_hash"] if existing else hook.GENESIS
    entry["entry_hash"] = hook.sha256(entry["prev_hash"] + hook.canonical(
        {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}))
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


class TestPostToolUseAudit:

    def test_logs_exact_hash_of_tool_response(self, tmp_path):
        response = {"stdout": "a\nb", "stderr": "", "interrupted": False, "isImage": False}
        log = _post(_tool_use("Bash", {"command": "ls"}, response), tmp_path)
        entry = _entries(log)[0]
        assert entry["tool_name"] == "Bash"
        assert entry["tool_use_id"] == "toolu_0001"
        assert entry["hook_event_name"] == "PostToolUse"
        assert entry["response_field"] == "tool_response"
        # The exact digest of tool_response: hashing a missing field (such as 'tool_output') would
        # give sha256("null"), and hashing nothing would give sha256("").
        expected = _canonical(response)
        assert entry["response_sha256"] == hashlib.sha256(expected.encode()).hexdigest()
        assert entry["response_length"] == len(expected)
        assert entry["response_sha256"] not in (EMPTY_SHA256, hashlib.sha256(b"null").hexdigest())

    def test_different_responses_give_different_hashes(self, tmp_path):
        log = _post(_tool_use("Bash", {"command": "ls"}, {"stdout": "a\nb", "stderr": ""}), tmp_path)
        _post(_tool_use("Bash", {"command": "ls"}, "totally different"), tmp_path)
        first, second = _entries(log)
        assert first["response_sha256"] != second["response_sha256"]

    def test_quotes_and_backslashes_are_data_not_code(self, tmp_path):
        marker = tmp_path / "pwned"
        evil = f"x'); import os; os.system('touch {marker}'); ('"
        log = _post(_tool_use("Bash", {"command": evil, "path": "C:\\Windows\\Temp\\a b.exe"}, "ok"), tmp_path)
        entry = _entries(log)[0]
        assert entry["tool_input"]["command"] == evil
        assert entry["tool_input"]["path"] == "C:\\Windows\\Temp\\a b.exe"
        assert not marker.exists()

    def test_large_inputs_are_digested(self, tmp_path):
        log = _post(_tool_use("Write", {"file_path": "/x", "content": "A" * 10000}, "ok"), tmp_path)
        entry = _entries(log)[0]
        assert entry["tool_input"]["content"]["_omitted_chars"] == 10000

    def test_log_is_pure_ascii_and_round_trips_non_ascii_input(self, tmp_path):
        pattern = " ".join(NON_ASCII_NAMES)
        log = _post(_tool_use("Grep", {"pattern": pattern}, "x"), tmp_path)
        assert log.read_bytes().isascii()
        assert _entries(log)[0]["tool_input"]["pattern"] == pattern


class TestFailureEvents:
    """Failed calls fire PostToolUseFailure (no tool_response) and are logged too."""

    def test_post_tool_use_failure_is_logged_with_event_name_and_error_hash(self, tmp_path):
        error = "Exit code 1\nhi"
        log = _post(_tool_failure({"command": "echo hi; exit 1"}, error), tmp_path)
        entry = _entries(log)[0]
        assert entry["hook_event_name"] == "PostToolUseFailure"
        assert entry["tool_input"] == {"command": "echo hi; exit 1"}
        assert entry["response_field"] == "error"
        assert entry["response_sha256"] == hashlib.sha256(_canonical(error).encode()).hexdigest()
        assert entry["error_first_line"] == "Exit code 1"
        assert entry["is_interrupt"] is False

    def test_failure_and_success_events_share_one_verifiable_chain(self, tmp_path):
        log = _post(_tool_use("Bash", {"command": "ls"}, {"stdout": ""}), tmp_path)
        _post(_tool_failure({"command": "false"}, "Exit code 1", is_interrupt=True), tmp_path)
        _post(_tool_use("Read", {"file_path": "/x"}, "x", n=3), tmp_path)
        assert [e["hook_event_name"] for e in _entries(log)] == ["PostToolUse", "PostToolUseFailure", "PostToolUse"]
        assert _entries(log)[1]["is_interrupt"] is True
        verify = _verify(log)
        assert verify.returncode == 0 and "OK: 3 entries" in verify.stdout

    def test_permission_denied_is_logged_with_reason(self, tmp_path):
        payload = {"session_id": "abc123", "transcript_path": "/t.jsonl", "cwd": "/w", "permission_mode": "auto",
                   "hook_event_name": "PermissionDenied", "tool_name": "Bash",
                   "tool_input": {"command": "rm -rf /tmp/build"}, "tool_use_id": "toolu_d",
                   "reason": "[Irreversible Local Destruction]"}
        entry = _entries(_post(payload, tmp_path))[0]
        assert entry["hook_event_name"] == "PermissionDenied"
        assert entry["reason"] == "[Irreversible Local Destruction]"
        assert entry["response_field"] is None  # the tool never ran


class TestWriteFailuresSurface:

    def test_unparseable_input_is_reported_not_swallowed(self, tmp_path):
        proc = _run("not json", tmp_path)
        # Exit 2 on PostToolUse/PostToolUseFailure shows stderr to Claude without blocking anything.
        assert proc.returncode == 2
        assert "NOT recorded" in proc.stderr and "Traceback" not in proc.stderr
        assert "NOT recorded" in json.loads(proc.stdout)["systemMessage"]

    def test_unwritable_log_is_reported(self, tmp_path):
        (tmp_path / "logs").write_text("a file where the logs directory should be")
        proc = _run(json.dumps(_tool_use("Bash", {"command": "ls"}, "ok")), tmp_path)
        assert proc.returncode == 2
        assert "NOT recorded" in proc.stderr
        assert "systemMessage" in json.loads(proc.stdout)

    def test_symlinked_log_is_refused_not_written_through(self, tmp_path):
        target = tmp_path / "evidence" / "disk.E01"
        target.parent.mkdir()
        target.write_bytes(b"original")
        (tmp_path / "logs").mkdir()
        (tmp_path / "logs" / LOG_NAME).symlink_to(target)
        proc = _run(json.dumps(_tool_use("Bash", {"command": "ls"}, "ok")), tmp_path)
        assert proc.returncode == 2
        assert "NOT recorded" in proc.stderr and "NOT recorded" in json.loads(proc.stdout)["systemMessage"]
        assert target.read_bytes() == b"original"


    def test_hard_linked_log_is_refused_not_written_through(self, tmp_path):
        """O_NOFOLLOW stops only symlinks: a hard link from the log path to an evidence file is refused,
        and nothing is appended to the evidence file."""
        evidence = tmp_path / "evidence" / "disk.raw"
        evidence.parent.mkdir()
        evidence.write_bytes(b"EVIDENCE")
        (tmp_path / "logs").mkdir()
        os.link(evidence, tmp_path / "logs" / LOG_NAME)
        proc = _run(json.dumps(_tool_use("Bash", {"command": "ls"}, "ok")), tmp_path)
        assert proc.returncode == 2
        assert "NOT recorded" in proc.stderr and "single link" in json.loads(proc.stdout)["systemMessage"]
        assert evidence.read_bytes() == b"EVIDENCE"

    @pytest.mark.parametrize("evidence_env", [False, True])
    def test_logs_directory_symlinked_into_evidence_is_refused(self, tmp_path, evidence_env):
        """A logs/ directory that is a symlink into evidence is refused: no log is created inside evidence."""
        case = tmp_path / "C"
        evidence = tmp_path / "elsewhere" if evidence_env else case / "evidence"
        evidence.mkdir(parents=True)
        case.mkdir(exist_ok=True)
        (case / "logs").symlink_to(evidence)
        env = _env(case)
        if evidence_env:
            env["VALKYRIE_EVIDENCE_PATH"] = str(evidence)
        proc = subprocess.run([sys.executable, str(POST)], input=json.dumps(_tool_use("Bash", {"command": "ls"}, "ok")),
                              capture_output=True, text=True, timeout=30, env=env)
        assert proc.returncode == 2
        assert "inside evidence" in json.loads(proc.stdout)["systemMessage"]
        assert list(evidence.iterdir()) == []

    def test_logs_directory_symlinked_into_a_second_evidence_path_is_refused(self, tmp_path):
        """VALKYRIE_EVIDENCE_PATH may hold several paths separated by os.pathsep;
        each is protected, not just a path equal to the whole value."""
        case = tmp_path / "C"
        disk, mem = tmp_path / "mnt" / "disk", tmp_path / "mnt" / "mem"
        for d in (case, disk, mem):
            d.mkdir(parents=True)
        (case / "logs").symlink_to(mem)
        env = _env(case)
        env["VALKYRIE_EVIDENCE_PATH"] = f"{disk}{os.pathsep}{mem}"
        proc = subprocess.run([sys.executable, str(POST)], input=json.dumps(_tool_use("Bash", {"command": "ls"}, "ok")),
                              capture_output=True, text=True, timeout=30, env=env)
        assert proc.returncode == 2
        assert "inside evidence" in json.loads(proc.stdout)["systemMessage"]
        assert list(mem.iterdir()) == []


class TestLogReading:
    """The writer finds the last entry whatever the log holds."""

    def test_raw_utf8_log_over_64k_keeps_logging(self, tmp_path):
        log = tmp_path / "logs" / LOG_NAME
        for i in range(2000):
            words = [NON_ASCII_NAMES[(i + k) % len(NON_ASCII_NAMES)] for k in range(20 + i % 7)]
            _raw_utf8_append(log, {"timestamp": "2026-10-04T00:00:00+00:00", "tool_name": "Grep",
                                 "tool_input": {"pattern": " ".join(words)}, "response_sha256": EMPTY_SHA256})
            data = log.read_bytes()
            # Stop once size - 64 KiB falls inside a multi-byte character: a reader that seeks there
            # in text mode fails with UnicodeDecodeError on every later call.
            if len(data) > 70000 and data[len(data) - 65536] & 0xC0 == 0x80:
                break
        else:
            pytest.fail("could not build the fixture")
        before = len(_entries(log))
        _post(_tool_use("Grep", {"pattern": "Иван"}, "x"), tmp_path)
        _post(_tool_use("Bash", {"command": "rm -rf /cases/C1/evidence/x"}, "x", n=2), tmp_path)
        _post(_tool_use("Grep", {"pattern": "東京"}, "x", n=3), tmp_path)
        verify = _verify(log)
        assert verify.returncode == 0, verify.stdout
        assert f"OK: {before + 3} entries" in verify.stdout

    def test_non_ascii_entries_over_64k_then_more_appends(self, tmp_path):
        hook = _hook_module()
        log = tmp_path / "logs" / LOG_NAME
        i = 0
        while not log.exists() or log.stat().st_size < 3 * 65536:
            words = [NON_ASCII_NAMES[(i + k) % len(NON_ASCII_NAMES)] for k in range(20 + i % 7)]
            hook.append_entry(str(log), hook.build_entry(_tool_use("Grep", {"pattern": " ".join(words)}, i, n=i)))
            i += 1
        for n in range(3):
            edit = {"file_path": "/r.md", "old_string": "—", "new_string": f"→ {n}"}
            _post(_tool_use("Edit", edit, "ok"), tmp_path)
        assert log.read_bytes().isascii()
        verify = _verify(log)
        assert verify.returncode == 0 and f"OK: {i + 3} entries" in verify.stdout

    @pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\u0085"])
    def test_line_separators_in_input_keep_chain_verifiable(self, tmp_path, sep):
        log = _post(_tool_use("Grep", {"pattern": "a"}, "x"), tmp_path)
        _post(_tool_use("Grep", {"pattern": f"Invoice{sep}Overdue"}, "x", n=2), tmp_path)
        _post(_tool_use("Bash", {"command": f"echo a{sep}b"}, "x", n=3), tmp_path)
        _post(_tool_use("Bash", {"command": "ls"}, "x", n=4), tmp_path)
        verify = _verify(log)
        assert verify.returncode == 0 and "OK: 4 entries" in verify.stdout, verify.stdout
        assert sep.encode() not in log.read_bytes()
        assert _entries(log)[1]["tool_input"]["pattern"] == f"Invoice{sep}Overdue"

    @pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\u0085"])
    def test_raw_line_separator_in_log_then_append(self, tmp_path, sep):
        log = tmp_path / "logs" / LOG_NAME
        _raw_utf8_append(log, {"tool_name": "Grep", "tool_input": {"pattern": f"Invoice{sep}Overdue"}})
        assert sep.encode() in log.read_bytes()  # stored raw, not escaped
        _post(_tool_use("Bash", {"command": "ls"}, "x"), tmp_path)
        verify = _verify(log)
        assert verify.returncode == 0 and "OK: 2 entries" in verify.stdout, verify.stdout

    def test_entry_larger_than_read_chunk(self, tmp_path):
        hook = _hook_module()
        # Every string stays under the 4096-character digest limit, so the line itself is huge.
        edits = [{"old_string": f"{i}" + "a" * 4000, "new_string": "b" * 4000} for i in range(30)]
        log = _post(_tool_use("Read", {"file_path": "/r.md"}, "x"), tmp_path)
        _post(_tool_use("MultiEdit", {"file_path": "/r.md", "edits": edits}, "ok", n=2), tmp_path)
        _post(_tool_use("Read", {"file_path": "/r.md"}, "x", n=3), tmp_path)
        _post(_tool_use("Read", {"file_path": "/r.md"}, "x", n=4), tmp_path)
        assert max(len(line) for line in log.read_bytes().split(b"\n")) > 3 * hook.TAIL_CHUNK
        verify = _verify(log)
        assert verify.returncode == 0 and "OK: 4 entries" in verify.stdout, verify.stdout

    def test_last_line_found_across_any_chunk_boundary(self, tmp_path):
        hook = _hook_module()
        path = tmp_path / "f"
        cases = {
            b"": b"",
            b"\n \n\n": b"",
            b"only line": b"only line",
            b"first\nlast line": b"last line",
            b"first\n" + b"x" * 50 + b"\n  \n" + b"LAST " * 9 + b"\n\n \n": (b"LAST " * 9).strip(),
        }
        for content, expected in cases.items():
            path.write_bytes(content)
            for chunk in range(1, len(content) + 2):
                with open(path, "rb") as handle:
                    assert hook.last_line(handle, chunk) == expected, (content, chunk)


def _large_edit(n):
    """MultiEdit input of about 300 KB: each string stays under the 4096-character digest limit."""
    return {"file_path": f"/r{n}.md", "edits": [{"old_string": f"{n}.{i}" + "a" * 4000, "new_string": "b" * 4000}
                                                for i in range(36)]}


def _next_line(hook, log, payload):
    """The exact bytes the hook would append to ``log`` for ``payload`` (written to a copy)."""
    copy = log.parent / "copy.jsonl"
    copy.write_bytes(log.read_bytes())
    hook.append_entry(str(copy), hook.build_entry(payload))
    return copy.read_bytes()[log.stat().st_size:]


class TestConcurrency:

    def test_verify_waits_for_a_large_append_in_progress(self, tmp_path):
        """--verify / --head once read without the writers' lock: while hooks appended large entries,
        they could read half of one and report 'not valid JSON' on an intact log."""
        hook = _hook_module()
        log = _post(_tool_use("Read", {"file_path": "/a"}, "x"), tmp_path)
        _post(_tool_use("Read", {"file_path": "/b"}, "x", n=2), tmp_path)
        line = _next_line(hook, log, _tool_use("MultiEdit", _large_edit(3), "ok", n=3))
        assert len(line) > 250_000
        result = []
        with open(log, "ab") as writer:  # a hook frozen mid-append, holding the lock as append_entry does
            fcntl.flock(writer, fcntl.LOCK_EX)
            writer.write(line[:len(line) // 2])
            writer.flush()
            reader = threading.Thread(target=lambda: result.append(hook.verify_chain(str(log))), daemon=True)
            reader.start()
            reader.join(1.0)
            assert reader.is_alive(), f"verify read the log during an append: {result}"
            writer.write(line[len(line) // 2:])
            writer.flush()
            fcntl.flock(writer, fcntl.LOCK_UN)
        reader.join(30)
        ok, count, msg, head = result[0]
        assert (ok, count, msg) == (True, 3, "chain intact")
        assert head == _entries(log)[-1]["entry_hash"]

    def test_verify_does_not_hold_up_writers_and_ignores_later_appends(self, tmp_path, monkeypatch):
        """install.sh gives the hook 10 s: a long check must not keep it waiting for the lock, and
        must stop at the size it saw, never reading an entry appended (or half-appended) meanwhile."""
        hook = _hook_module()
        for n in range(3):  # lines larger than the reader's buffer, so it is still mid-file below
            log = _post(_tool_use("MultiEdit", _large_edit(n), "ok", n=n), tmp_path)
        real_canonical, hooks_run, writers = hook.canonical, [], []

        def canonical_then_append(value):
            if not hooks_run:  # while the first entry is being checked
                hooks_run.append(subprocess.run(
                    [sys.executable, str(POST)], input=json.dumps(_tool_use("Bash", {"command": "ls"}, "x", n=9)),
                    capture_output=True, text=True, timeout=10, env=_env(tmp_path)))
                writer = open(log, "ab")
                writers.append(writer)
                fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)  # another hook is mid-append as the check ends
                writer.write(b'{"timestamp": "2026-10')
                writer.flush()
            return real_canonical(value)

        monkeypatch.setattr(hook, "canonical", canonical_then_append)
        try:
            ok, count, msg, _ = hook.verify_chain(str(log))
        finally:
            for writer in writers:
                writer.close()
        assert hooks_run[0].returncode == 0, hooks_run[0].stderr
        assert (ok, count, msg) == (True, 3, "chain intact")
        assert json.loads(log.read_bytes().split(b"\n")[3])["tool_input"] == {"command": "ls"}  # written meanwhile

    def test_verify_gives_up_on_a_lock_held_too_long(self, tmp_path, monkeypatch, capsys):
        """--verify waits for the shared lock for a limited time: a stray LOCK_EX holder cannot make it
        hang silently."""
        hook = _hook_module()
        log = _post(_tool_use("Read", {"file_path": "/a"}, "x"), tmp_path)
        monkeypatch.setattr(hook, "VERIFY_LOCK_SECONDS", 0.3)
        with open(log, "ab") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            outcome = []

            def check():
                try:
                    outcome.append(hook.verify_chain(str(log)))
                except TimeoutError as exc:
                    outcome.append(exc)

            checker = threading.Thread(target=check, daemon=True)
            checker.start()
            checker.join(10)
            assert not checker.is_alive(), "verify_chain waited for the lock without a limit"
            assert isinstance(outcome[0], TimeoutError) and "locked by another process" in str(outcome[0])
            capsys.readouterr()
            assert hook.cli(["--verify", str(log)]) == 1
        out = capsys.readouterr().out
        assert out.startswith("FAILED: ") and "locked by another process" in out
        assert hook.verify_chain(str(log))[:2] == (True, 1)  # released: verifies normally

    def test_concurrent_hook_processes_keep_chain_intact(self, tmp_path):
        """Parallel tool calls fire hooks at once; flock serializes read-hash-append."""
        n = 30
        procs = [subprocess.Popen([sys.executable, str(POST)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=_env(tmp_path)) for _ in range(n)]
        for i, proc in enumerate(procs):  # all started first, so they reach the lock together
            proc.stdin.write(json.dumps(_tool_use("Read", {"file_path": f"/f{i}"}, i, n=i)).encode())
            proc.stdin.close()
        for proc in procs:
            assert proc.wait(timeout=120) == 0, proc.stderr.read()
            proc.stdout.close()
            proc.stderr.close()
        log = tmp_path / "logs" / LOG_NAME
        verify = _verify(log)
        assert verify.returncode == 0, verify.stdout
        assert f"OK: {n} entries" in verify.stdout
        assert sorted(e["tool_input"]["file_path"] for e in _entries(log)) == sorted(f"/f{i}" for i in range(n))


class TestChainVerification:

    def _three(self, tmp_path):
        for i in range(3):
            log = _post(_tool_use("Read", {"file_path": f"/f{i}"}, i, n=i), tmp_path)
        return log

    def test_verify_prints_count_and_head(self, tmp_path):
        log = self._three(tmp_path)
        verify = _verify(log)
        assert verify.returncode == 0
        assert verify.stdout.strip() == f"OK: 3 entries, chain intact, head {_entries(log)[-1]['entry_hash']}"

    def test_edit_is_detected(self, tmp_path):
        log = self._three(tmp_path)
        lines = log.read_text().splitlines()
        tampered = json.loads(lines[1])
        tampered["tool_input"]["file_path"] = "/edited"
        lines[1] = json.dumps(tampered)
        log.write_text("\n".join(lines) + "\n")
        verify = _verify(log)
        assert verify.returncode == 1
        assert verify.stdout.startswith("FAILED: line 2: entry_hash mismatch")

    def test_middle_line_deletion_is_detected(self, tmp_path):
        log = self._three(tmp_path)
        lines = log.read_bytes().split(b"\n")
        del lines[1]
        log.write_bytes(b"\n".join(lines))
        verify = _verify(log)
        assert verify.returncode == 1 and verify.stderr == ""
        assert verify.stdout.startswith("FAILED: line 2: prev_hash does not match previous entry")

    @pytest.mark.parametrize("bad, why", [
        (b"garbage", "not valid JSON"),
        (b'{"timestamp": "2026-10', "not valid JSON"),
        (b"[]", "not a JSON object"),
        (b'{"x": "\xff\xfe"}', "not valid UTF-8"),
    ])
    def test_malformed_line_gives_clean_failure(self, tmp_path, bad, why):
        log = self._three(tmp_path)
        lines = log.read_bytes().split(b"\n")
        lines[1] = bad
        log.write_bytes(b"\n".join(lines))
        verify = _verify(log)
        assert verify.returncode == 1
        assert verify.stderr == ""  # no traceback
        assert verify.stdout.startswith(f"FAILED: line 2: {why}"), verify.stdout

    @pytest.mark.parametrize("bad, why", [
        (b'{"timestamp": "2026-10', "Unterminated string starting at: column 15"),
        (b'{"x": "a\tb"}', "Invalid control character at: column 9"),
    ])
    def test_json_error_message_names_the_column_once(self, tmp_path, bad, why):
        log = self._three(tmp_path)
        lines = log.read_bytes().split(b"\n")
        lines[1] = bad
        log.write_bytes(b"\n".join(lines))
        verify = _verify(log)
        assert verify.stdout == f"FAILED: line 2: not valid JSON ({why}) (1 entries verified before it)\n"

    def test_torn_last_line_does_not_swallow_the_next_entry(self, tmp_path):
        log = self._three(tmp_path)
        torn = b'{"timestamp": "2026-10'
        with open(log, "ab") as handle:
            handle.write(torn)  # an interrupted write: no trailing newline
        _post(_tool_use("Bash", {"command": "ls"}, "x", n=9), tmp_path)
        lines = [line for line in log.read_bytes().split(b"\n") if line.strip()]
        assert lines[3] == torn
        new = json.loads(lines[4])  # the new entry is on its own line, chained onto the torn bytes
        assert new["tool_input"] == {"command": "ls"}
        assert new["prev_hash"] == hashlib.sha256(torn).hexdigest()
        verify = _verify(log)
        assert verify.returncode == 1 and verify.stdout.startswith("FAILED: line 4: not valid JSON")

    def test_non_object_last_line_does_not_stop_logging(self, tmp_path):
        log = self._three(tmp_path)
        with open(log, "ab") as handle:
            handle.write(b"[]\n")
        _post(_tool_use("Bash", {"command": "ls"}, "x", n=9), tmp_path)
        assert _entries(log)[-1]["tool_input"] == {"command": "ls"}

    def test_missing_log_gives_clean_failure(self, tmp_path):
        verify = _verify(tmp_path / "nope.jsonl")
        assert verify.returncode == 1 and verify.stderr == ""
        assert verify.stdout.startswith("FAILED: cannot read")

    @pytest.mark.parametrize("args", [("--verify", ""), ("--head", ""),
                                      ("--verify", "", "--expect-head", "0", "0" * 64)])
    def test_empty_log_argument_gives_clean_failure(self, args):
        proc = _cli(*args)  # an empty LOG once crashed --verify and confused the --expect-head check
        assert (proc.returncode, proc.stderr) == (1, "")
        assert proc.stdout == "FAILED: cannot read '': No such file or directory\n"

    def test_expect_head_without_verify_is_a_usage_error(self, tmp_path):
        proc = _cli("--head", tmp_path / "log.jsonl", "--expect-head", "0", "0" * 64)
        assert proc.returncode == 2 and "--expect-head requires --verify" in proc.stderr


class TestRecordedHead:
    """The chain alone cannot see tail truncation or regeneration; a recorded head can."""

    def _log(self, tmp_path, n):
        for i in range(n):
            log = _post(_tool_use("Read", {"file_path": f"/f{i}"}, i, n=i), tmp_path)
        return log

    def test_head_changes_when_an_entry_is_appended(self, tmp_path):
        log = self._log(tmp_path, 2)
        count, head = _head(log)
        assert (count, head) == (2, _entries(log)[-1]["entry_hash"])
        _post(_tool_use("Bash", {"command": "ls"}, "x"), tmp_path)
        assert _head(log)[0] == 3
        assert _head(log)[1] != head

    def test_tail_truncation_passes_plain_verify_but_not_recorded_head(self, tmp_path):
        log = self._log(tmp_path, 3)
        count, head = _head(log)
        log.write_bytes(b"\n".join(log.read_bytes().split(b"\n")[:2]) + b"\n")
        # Documented limitation: the chain alone cannot see entries removed from the end.
        assert _verify(log).returncode == 0
        verify = _verify(log, "--expect-head", count, head)
        assert verify.returncode == 1
        assert "log has 2 entries but the recorded head is at entry 3" in verify.stdout
        # Truncating and then carrying on appending is caught the same way.
        _post(_tool_use("Bash", {"command": "ls"}, "x"), tmp_path)
        verify = _verify(log, "--expect-head", count, head)
        assert verify.returncode == 1 and "entries 1..3 were changed or regenerated" in verify.stdout

    def test_regenerated_log_detected_only_against_recorded_head(self, tmp_path):
        hook = _hook_module()
        log = self._log(tmp_path, 3)
        count, head = _head(log)
        entries = _entries(log)
        entries[1]["tool_input"] = {"file_path": "/innocent"}
        log.unlink()
        for entry in entries:  # rebuilt with the hook's own code: a consistent chain
            hook.append_entry(str(log), {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")})
        assert _verify(log).returncode == 0
        verify = _verify(log, "--expect-head", count, head)
        assert verify.returncode == 1 and "line 3: entry 3 has entry_hash" in verify.stdout

    def test_recorded_head_still_matches_after_later_appends(self, tmp_path):
        log = self._log(tmp_path, 2)
        count, head = _head(log)
        _post(_tool_use("Bash", {"command": "ls"}, "x"), tmp_path)
        verify = _verify(log, "--expect-head", count, head)
        assert verify.returncode == 0
        assert "OK: 3 entries" in verify.stdout and "matches recorded head at entry 2" in verify.stdout

    def test_head_refuses_a_broken_chain(self, tmp_path):
        log = self._log(tmp_path, 3)
        lines = log.read_bytes().split(b"\n")
        del lines[1]
        log.write_bytes(b"\n".join(lines))
        proc = _cli("--head", log)
        assert proc.returncode == 1 and proc.stdout.startswith("FAILED: line 2")
