"""
Tests for mcp-server/tools/timeline.py (log2timeline/psort and MFT parsing).
"""

import hashlib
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


class TestTimeline:

    def test_timeline_outputs_refuse_evidence_dir(self, tmp_path, evidence_dir):
        from tools import timeline
        src = tmp_path / "Security.evtx"
        src.write_bytes(b"\0")
        assert timeline.generate_timeline(str(src), str(evidence_dir))["status"] == "error"
        assert timeline.extract_mft(str(src), str(evidence_dir / "mft"))["status"] == "error"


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


class TestDateFilterFix:
    """timeline._filter_by_date: operator-precedence + empty-value handling."""

    def test_filter_after_keeps_on_or_after(self):
        from tools.timeline import _filter_by_date
        rows = [{"modified": "2026-03-15"}, {"modified": "2026-03-05"}]
        result = _filter_by_date(rows, "2026-03-10", after=True)
        assert result == [{"modified": "2026-03-15"}]

    def test_filter_before_keeps_on_or_before(self):
        from tools.timeline import _filter_by_date
        rows = [{"modified": "2026-03-15"}, {"modified": "2026-03-05"}]
        result = _filter_by_date(rows, "2026-03-10", after=False)
        assert result == [{"modified": "2026-03-05"}]

    def test_filter_before_excludes_blank_dates(self):
        """Regression: blank timestamps must NOT pass the 'before' branch.

        The original `val and date_str <= val if after else val <= date_str`
        bound as `(val and ...) if after else (val <= date_str)`, so on the
        before-branch an empty string evaluated ``"" <= date_str`` -> True and
        was wrongly included.
        """
        from tools.timeline import _filter_by_date
        rows = [{"modified": ""}, {"modified": "2026-03-05"}]
        result = _filter_by_date(rows, "2026-03-10", after=False)
        assert {"modified": ""} not in result
        assert result == [{"modified": "2026-03-05"}]


