"""
Regression tests for defects found in the October 2026 audit
(docs/audit/2026-10-project-audit.md, section 2). Each test pins one bug that
produced a silent false negative or broke the evidence/audit guarantees.
"""

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "mcp-server"))

import denylist  # noqa: E402


@pytest.fixture
def evidence_dir(tmp_path):
    ev = tmp_path / "case" / "evidence"
    ev.mkdir(parents=True)
    denylist.register_evidence_path(str(ev))
    yield ev
    denylist.BLOCKED_WRITE_PATHS.discard(str(ev))


def _fake_result(stdout="", stdout_bytes=None, stderr="", exit_code=0):
    data = stdout_bytes if stdout_bytes is not None else stdout.encode()
    return {"execution_id": "EXEC-test-0001", "stdout": stdout, "stdout_bytes": data, "stderr": stderr,
            "exit_code": exit_code, "sha256": hashlib.sha256(data).hexdigest(),
            "duration_seconds": 0.0, "truncated": False}


class TestEvidenceWriteGuard:

    def test_extract_file_rejects_output_name_traversal(self, monkeypatch, tmp_path, evidence_dir):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        monkeypatch.setattr(disk, "safe_subprocess", lambda *a, **k: _fake_result(stdout_bytes=b"PAYLOAD"))
        result = disk.extract_file(str(img), 5, str(tmp_path / "case" / "analysis"), "../evidence/disk.E01")
        assert result["status"] == "error"
        assert not (evidence_dir / "disk.E01").exists()

    @pytest.mark.parametrize("name", ["", ".", "..", "a/b", "..\\x"])
    def test_extract_file_rejects_non_plain_names(self, monkeypatch, tmp_path, name):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        monkeypatch.setattr(disk, "safe_subprocess", lambda *a, **k: _fake_result(stdout_bytes=b"x"))
        assert disk.extract_file(str(img), 5, str(tmp_path / "out"), name)["status"] == "error"

    def test_sibling_directory_is_not_evidence(self, tmp_path, evidence_dir):
        sibling = evidence_dir.parent / "evidence2" / "out.bin"
        assert denylist.check_write_path(str(sibling)) is None
        assert denylist.check_write_path(str(evidence_dir / "x")) is not None
        assert denylist.check_write_path(str(evidence_dir)) is not None

    def test_symlink_into_evidence_is_blocked(self, tmp_path, evidence_dir):
        link = tmp_path / "innocent"
        link.symlink_to(evidence_dir, target_is_directory=True)
        assert denylist.check_write_path(str(link / "file")) is not None

    def test_timeline_outputs_refuse_evidence_dir(self, tmp_path, evidence_dir):
        from tools import timeline
        src = tmp_path / "Security.evtx"
        src.write_bytes(b"\0")
        assert timeline.generate_timeline(str(src), str(evidence_dir))["status"] == "error"
        assert timeline.extract_mft(str(src), str(evidence_dir / "mft"))["status"] == "error"


class TestSilentFalseNegatives:

    def test_list_files_honors_path(self, monkeypatch, tmp_path):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        listing = ("d/d 64-144-1:\tWindows\n"
                   "d/d 65-144-1:\tWindows/Temp\n"
                   "r/r 66-128-3:\tWindows/Temp/evil.exe\n"
                   "r/r 67-128-3:\tWindows/Temp/sub/deeper.dll\n"
                   "r/r 68-128-3:\tUsers/bob/notes.txt\n")
        seen = {}

        def fake(binary, args, **kwargs):
            seen["args"] = args
            return _fake_result(stdout=listing)

        monkeypatch.setattr(disk, "safe_subprocess", fake)
        result = disk.list_files(str(img), path="/Windows/Temp")
        names = [f["name"] for f in result["data"]["files"]]
        assert "-r" in seen["args"]
        assert names == ["Windows/Temp/evil.exe"]  # direct children only
        deep = disk.list_files(str(img), path="/Windows/Temp", recursive=True)
        assert [f["name"] for f in deep["data"]["files"]] == ["Windows/Temp/evil.exe", "Windows/Temp/sub/deeper.dll"]

    def test_fls_virtual_and_orphan_entries_parsed(self):
        from tools.disk import _parse_fls_output
        rows = _parse_fls_output("V/V 1234:\t$OrphanFiles\nr/r * 37-128-1(realloc):\tgone.txt\n")
        assert [r["name"] for r in rows] == ["$OrphanFiles", "gone.txt"]
        assert rows[1]["type"] == "deleted"

    def test_yara_error_is_not_zero_matches(self, monkeypatch, tmp_path):
        from tools import scanner
        target = tmp_path / "t.bin"
        target.write_bytes(b"\0")
        rules = tmp_path / "r.yar"
        rules.write_text("rule x {")
        monkeypatch.setattr(scanner, "safe_subprocess", lambda *a, **k: _fake_result(
            stderr="error: rule \"x\" in r.yar(1): syntax error", exit_code=1))
        result = scanner.scan_yara(str(target), str(rules))
        assert result["status"] == "error"
        assert "syntax error" in result["error"]

    def test_check_persistence_without_parser_fails_loudly(self, monkeypatch, tmp_path):
        from tools import registry
        hive = tmp_path / "SOFTWARE"
        hive.write_bytes(b"regf")
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        result = registry.check_persistence(str(hive), "software")
        assert result["status"] == "error"
        assert "cannot be concluded" in result["error"]

    def test_check_persistence_partial_failure_marks_unknown(self, monkeypatch, tmp_path):
        from tools import registry
        hive = tmp_path / "NTUSER.DAT"
        hive.write_bytes(b"regf")
        calls = {"n": 0}

        def fake_get(hive_path, key_path, case_dir=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"status": "error", "error": "boom", "data": None, "execution_id": "EXEC-1"}
            return {"status": "success", "data": {"entries": []}, "execution_id": f"EXEC-{calls['n']}"}

        monkeypatch.setattr(registry, "get_registry_key", fake_get)
        result = registry.check_persistence(str(hive), "ntuser")
        assert result["status"] == "success"
        assert result["data"]["keys_failed"] == 1
        assert result["data"]["persistence_locations"][0]["found"] is None
        assert result["execution_id"] == "EXEC-1"

    def test_csv_filters_apply_before_truncation(self, tmp_path):
        from tools.timeline import _stream_csv
        csv_path = tmp_path / "mft.csv"
        lines = ["EntryNumber,ParentPath,FileName,Created0x10"]
        lines += [f"{i},\\Windows\\System32,f{i}.dll,2020-01-01 00:00:00" for i in range(5000)]
        lines.append("9999,\\Users\\bob\\AppData\\Local\\Temp,evil.exe,2026-03-10 12:00:00")
        csv_path.write_text("\n".join(lines) + "\n")
        out = _stream_csv(str(csv_path), path_filter="evil.exe")
        assert [r["FileName"] for r in out["rows"]] == ["evil.exe"]
        assert out["total_rows"] == 5001 and out["matching_rows"] == 1
        dated = _stream_csv(str(csv_path), start_date="2026-03-01", end_date="2026-03-31")
        assert dated["matching_rows"] == 1

    def test_date_filter_matching_nothing_returns_nothing(self):
        from tools.timeline import _filter_by_date
        rows = [{"Created0x10": "2020-01-01 00:00:00"}, {"Created0x10": "2020-02-01 00:00:00"}]
        assert _filter_by_date(rows, "2099-01-01", after=True) == []

    def test_psort_date_range_is_a_filter_not_a_slice(self, monkeypatch, tmp_path):
        from tools import timeline
        src = tmp_path / "Security.evtx"
        src.write_bytes(b"\0")
        out = tmp_path / "tl"
        calls = []

        def fake(binary, args, **kwargs):
            calls.append((binary, args))
            if "-w" in args:
                Path(args[args.index("-w") + 1]).write_text("date,time,desc\n")
            return _fake_result()

        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        timeline.generate_timeline(str(src), str(out), start_date="2026-03-01", end_date="2026-03-31")
        l2t_args, psort_args = calls[0][1], calls[1][1]
        assert "--unattended" in l2t_args
        assert "--slice" not in psort_args
        assert psort_args[-1] == "date >= '2026-03-01 00:00:00' and date <= '2026-03-31 23:59:59'"

    def test_bad_date_format_rejected(self, tmp_path):
        from tools import timeline
        src = tmp_path / "x.evtx"
        src.write_bytes(b"\0")
        result = timeline.generate_timeline(str(src), str(tmp_path / "o"), start_date="03/01/2026")
        assert result["status"] == "error"

    def test_strings_categories_cover_all_strings(self, monkeypatch, tmp_path):
        from tools import scanner
        f = tmp_path / "dump.bin"
        f.write_bytes(b"\0")
        many = "\n".join(f"junkstring{i}" for i in range(2000)) + "\nhttps://203.0.113.42/beacon\n"
        monkeypatch.setattr(scanner, "_try_floss", lambda *a, **k: None)
        monkeypatch.setattr(scanner, "safe_subprocess", lambda *a, **k: _fake_result(stdout=many))
        result = scanner.extract_strings(str(f), encoding="ascii")
        assert result["data"]["truncated"] is True
        assert "https://203.0.113.42/beacon" in result["data"]["categories"]["urls"]


class TestAuditTrail:

    def test_raw_output_persisted_and_hash_verifiable(self, tmp_path):
        if shutil.which("cat") is None:
            pytest.skip("cat not available")
        from parsers.common import safe_subprocess
        case = tmp_path / "case"
        blob = tmp_path / "blob.bin"
        blob.write_bytes(bytes(range(256)))  # not valid UTF-8
        res = safe_subprocess("cat", [str(blob)], case_dir=str(case), tool_name="probe")
        raw = case / "logs" / "raw" / f"{res['execution_id']}.out"
        entry = json.loads((case / "logs" / "tool-execution.jsonl").read_text().splitlines()[-1])
        assert raw.read_bytes() == bytes(range(256))
        assert entry["output_sha256"] == hashlib.sha256(raw.read_bytes()).hexdigest() == res["sha256"]

    def test_subprocess_stdin_is_not_inherited(self, tmp_path):
        if shutil.which("cat") is None:
            pytest.skip("cat not available")
        from parsers.common import safe_subprocess
        # `cat` with no args reads stdin; with DEVNULL it returns immediately and empty.
        res = safe_subprocess("cat", [], timeout=10)
        assert res["exit_code"] == 0 and res["stdout"] == ""
