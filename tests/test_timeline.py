"""
Tests for mcp-server/tools/timeline.py (log2timeline/psort and MFT parsing).

Fixture provenance:
- L2TCSV_HEADER: plaso/output/l2t_csv.py _FIELD_NAMES (plaso main ac6460d).
- MFTECMD_HEADER: schema-accurate, derived from the CsvHelper class map in
  MFTECmd/Program.cs (EricZimmerman/MFTECmd master): Index() order, Timestomped
  renamed "SI<FN", FnAttributeId/OtherAttributeId ignored. Values use MFTECmd's
  default --dt format (yyyy-MM-dd HH:mm:ss.fffffff). MFTECmd writes the CSV with
  .NET Encoding.UTF8, i.e. with a UTF-8 BOM.
- AMFT3_HEADER: real, the header line analyzeMFT 3.1.1 (rowingdude/analyzeMFT
  main d82bc98) wrote when run on a test $MFT from its own generator. Row values
  are schema-accurate: windows_time.py formats times as
  isoformat(timespec='milliseconds') with 'Z'.
- AMFT2_HEADER: real, copied from analyzeMFT 2.0.4 analyzemft/mft.py (PyPI
  sdist); the FN columns repeat once per filename attribute. Times are
  isoformat(' ') (mftutils.py).
- The fake log2timeline/psort/MFTECmd stand-ins model only the behaviour these
  tests rely on, taken from the upstream sources: log2timeline opens (creates)
  the storage file before extracting and appends to an existing one; psort
  prints only "Processing completed." to stdout and writes the rows to -w;
  MFTECmd exits 0 after "Unknown file type!" or "There was an error loading
  the file!" without writing a CSV (MFTECmd/Program.cs).
- analyzeMFT runs (AMFT_*): real output of analyzeMFT 3.0.6.6 (the PyPI wheel
  SIFT's salt state installs) and 3.1.1 (pip's current release) over a
  2500-record $MFT made by 3.1.1's --generate-test-mft, as
  `analyzemft -f MFT.mft -o mft_output.csv` plus --verbose for 3.1.1, the way
  extract_mft runs them. Failures were injected in-process: an EIO from every
  read() of the $MFT after the 700th (both versions exited 0 having written 696
  CSV rows), or, for AMFT_IO_ERROR['3.1.1'], an OSError raised by
  MftAnalyzer.read_chunk itself on its second call, the path any exception
  escaping 3.1.1's read loop takes (exited 0, 1000 rows); a failed read() is
  caught inside read_chunk instead, see AMFT31_READ_ERROR. Edited only to
  shorten paths, give 3.1.1's lines one timestamp and drop its per-record
  "Attribute validation failed"/"Large attribute detected" lines (the
  generator's records trip its own validator). `--version` output and 3.0.6.6's
  rejection of --verbose are real too. "Version is: v2.0.19" is schema-accurate
  (analyzeMFT 2.0.19 mftsession.py, -v/--version).
- MFTECMD_LOAD_ERROR: schema-accurate, the Log.Error message text in
  MFTECmd/Program.cs (default console template "{Message:lj}{NewLine}
  {Exception}"; the exception text is omitted).
- MFT_RECORD: the first 8 bytes of an MFT FILE record header ('FILE', update
  sequence offset 0x30, count 3), zero-padded to 1024 bytes.
"""

import csv
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "mcp-server"))

import denylist  # noqa: E402
from parsers.common import ToolExecutionError  # noqa: E402


@pytest.fixture(autouse=True)
def _no_real_mftecmd(monkeypatch, tmp_path):
    """Never pick up an MFTECmd installed on the test machine."""
    from tools import timeline
    monkeypatch.delenv("VALKYRIE_MFTECMD", raising=False)
    monkeypatch.setattr(timeline, "SIFT_MFTECMD_DLL", str(tmp_path / "no-sift" / "MFTECmd.dll"))


@pytest.fixture
def evidence_dir(tmp_path):
    ev = tmp_path / "case" / "evidence"
    ev.mkdir(parents=True)
    denylist.register_evidence_path(str(ev))
    yield ev
    denylist.BLOCKED_WRITE_PATHS.discard(str(ev))


def _fake_result(stdout="", stdout_bytes=None, stderr="", exit_code=0, execution_id="EXEC-test-0001"):
    data = stdout_bytes if stdout_bytes is not None else stdout.encode()
    return {"execution_id": execution_id, "stdout": stdout, "stdout_bytes": data, "stderr": stderr,
            "exit_code": exit_code, "sha256": hashlib.sha256(data).hexdigest(),
            "duration_seconds": 0.0, "truncated": False}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _audit(case_dir: Path) -> list[dict]:
    log = case_dir / "logs" / "tool-execution.jsonl"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


L2TCSV_HEADER = ("date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,"
                 "version,filename,inode,notes,format,extra")

MFTECMD_HEADER = [
    "EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber",
    "ParentPath", "FileName", "Extension", "FileSize", "ReferenceCount", "ReparseTarget",
    "IsDirectory", "HasAds", "IsAds", "SI<FN", "uSecZeros", "Copied", "SiFlags", "NameType",
    "Created0x10", "Created0x30", "LastModified0x10", "LastModified0x30",
    "LastRecordChange0x10", "LastRecordChange0x30", "LastAccess0x10", "LastAccess0x30",
    "UpdateSequenceNumber", "LogfileSequenceNumber", "SecurityId", "ObjectIdFileDroid",
    "LoggedUtilStream", "ZoneIdContents", "SourceFile",
]

AMFT3_HEADER = (
    "Record Number,Record Status,Record Type,File Type,Sequence Number,Parent Record Number,"
    "Parent Record Sequence Number,Filename,Filepath,SI Creation Time,SI Modification Time,"
    "SI Access Time,SI Entry Time,FN Creation Time,FN Modification Time,FN Access Time,"
    "FN Entry Time,Object ID,Birth Volume ID,Birth Object ID,Birth Domain ID,"
    "Has Standard Information,Has Attribute List,Has File Name,Has Volume Name,"
    "Has Volume Information,Has Data,Has Index Root,Has Index Allocation,Has Bitmap,"
    "Has Reparse Point,Has EA Information,Has EA,Has Logged Utility Stream,"
    "Attribute List Details,Security Descriptor,Volume Name,Volume Information,Data Attribute,"
    "Index Root,Index Allocation,Bitmap,Reparse Point,EA Information,EA,Logged Utility Stream,"
    "MD5,SHA256,SHA512,CRC32"
).split(",")

AMFT2_HEADER = [
    'Record Number', 'Good', 'Active', 'Record type', 'Sequence Number', 'Parent File Rec. #',
    'Parent File Rec. Seq. #', 'Filename #1', 'Std Info Creation date', 'Std Info Modification date',
    'Std Info Access date', 'Std Info Entry date', 'FN Info Creation date',
    'FN Info Modification date', 'FN Info Access date', 'FN Info Entry date',
    'Object ID', 'Birth Volume ID', 'Birth Object ID', 'Birth Domain ID',
    'Filename #2', 'FN Info Creation date', 'FN Info Modify date',
    'FN Info Access date', 'FN Info Entry date', 'Filename #3', 'FN Info Creation date',
    'FN Info Modify date', 'FN Info Access date', 'FN Info Entry date', 'Filename #4',
    'FN Info Creation date', 'FN Info Modify date', 'FN Info Access date',
    'FN Info Entry date', 'Standard Information', 'Attribute List', 'Filename',
    'Object ID', 'Volume Name', 'Volume Info', 'Data', 'Index Root',
    'Index Allocation', 'Bitmap', 'Reparse Point', 'EA Information', 'EA',
    'Property Set', 'Logged Utility Stream', 'Log/Notes', 'STF FN Shift', 'uSec Zero',
]


MFT_RECORD = b"FILE0\x00\x03\x00" + b"\0" * 1016

MFTECMD_LOAD_ERROR = ("MFTECmd version 1.3.0.0\n\nCommand line: -f ...\n\n"
                      "There was an error loading the file! Error: Unable to read beyond the end of the stream.\n")

def _amft31_log(*messages: str) -> str:
    """analyzeMFT 3.1.x stderr ('%(asctime)s - %(name)s - %(levelname)s - %(message)s')."""
    return "".join(f"2026-10-04 18:54:44 - {m}\n" for m in messages)


_A = "analyzeMFT.analyzer - WARNING - "
_AMFT31_START = ("analyzeMFT.validators - INFO - MFT file validation successful: MFT.mft (2,560,000 bytes)",
                 "analyzeMFT.validators - INFO - Output path validation successful: mft_output.csv",
                 "root - INFO - All input validation checks passed successfully",
                 _A + "Starting MFT analysis...", _A + "Processing MFT file: MFT.mft",
                 _A + "Using chunk size: 1000 records",
                 _A + "MFT file size: 2,560,000 bytes, estimated 2,500 records")
_AMFT31_DONE = "analyzeMFT.cli - WARNING - Analysis complete. Results written to mft_output.csv"


def _amft31_stats(records: int, active: int, dirs: int, files: int, chunks: int) -> tuple[str, ...]:
    return (_A + "Analysis complete.", _A + "\nMFT Analysis Statistics:",
            _A + f"Total records processed: {records}", _A + f"Active records: {active}",
            _A + f"Directories: {dirs}", _A + f"Files: {files}",
            _A + f"Bytes processed: {records * 1024:,}", _A + f"Chunks processed: {chunks}", _AMFT31_DONE)


def _amft31_processed(records: int, chunks: int) -> tuple[str, ...]:
    return (_A + f"MFT processing complete. Total records processed: {records}",
            _A + f"Total chunks processed: {chunks}", _A + f"Total bytes processed: {records * 1024:,}",
            _A + "Writing output in csv format to mft_output.csv")


AMFT_VERSION = {"3.0.6.6": "analyzemft 3.0.6.6\n", "3.1.1": "analyzemft 3.1.1\n"}
AMFT306_NO_VERBOSE = ("Usage: analyzemft -f <mft_file> -o <output_file> [options]\n\n"
                      "analyzemft: error: no such option: --verbose\n")

AMFT_CLEAN = {
    "3.0.6.6": {"stdout": ("MFT processing complete. Total records processed: 2500\n"
                           "Writing output in csv format to mft_output.csv\n\nMFT Analysis Statistics:\n"
                           "Total records processed: 2500\nActive records: 2249\nDirectories: 450\nFiles: 2050\n"
                           "Analysis complete. Results written to mft_output.csv\n")},
    "3.1.1": {"stderr": _amft31_log(*_AMFT31_START, *_amft31_processed(2500, 3),
                                    *_amft31_stats(2500, 2249, 450, 2050, 3))},
}

AMFT_IO_ERROR = {
    "3.0.6.6": {"stdout": ("Error reading MFT file: [Errno 5] Input/output error\n"
                           "MFT processing complete. Total records processed: 700\n"
                           "Writing output in csv format to mft_output.csv\n\nMFT Analysis Statistics:\n"
                           "Total records processed: 700\nActive records: 632\nDirectories: 135\nFiles: 565\n"
                           "Analysis complete. Results written to mft_output.csv\n")},
    "3.1.1": {"stderr": _amft31_log(
        *_AMFT31_START,
        "analyzeMFT.analyzer - ERROR - Error reading MFT file: [Errno 5] Input/output error",
        "analyzeMFT.analyzer - ERROR - An unexpected error occurred: [Errno 5] Input/output error",
        *_amft31_stats(1000, 901, 185, 815, 1))},
}

# 3.1.1, EIO from every read() after the 700th, keyed by whether --verbose was given.
AMFT31_READ_ERROR = {
    False: _amft31_log(_AMFT31_DONE),
    True: _amft31_log(*_AMFT31_START,
                      *[_A + "Error reading record: [Errno 5] Input/output error"] * 2,
                      *_amft31_processed(700, 1), *_amft31_stats(700, 632, 135, 565, 1)),
}


def _write_csv(path: Path, header: list[str], rows: list[dict], *, bom: bool = False) -> None:
    """Rows are dicts keyed by header name; for repeated names, by (name, occurrence)."""
    seen: dict[str, int] = {}
    keys = []
    for name in header:
        seen[name] = seen.get(name, 0) + 1
        keys.append(name if seen[name] == 1 else (name, seen[name]))
    with open(path, "w", encoding="utf-8-sig" if bom else "utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for row in rows:
            w.writerow([row.get(k, "") for k in keys])


def _mftecmd_row(name: str, created: str) -> dict:
    return {"EntryNumber": "1000", "SequenceNumber": "2", "InUse": "True", "ParentPath": ".\\Users\\bob",
            "FileName": name, "Extension": os.path.splitext(name)[1], "FileSize": "4096",
            "Created0x10": created, "LastModified0x10": created, "LastRecordChange0x10": created,
            "LastAccess0x10": created}


def _amft3_row(name: str, si_created: str) -> dict:
    return {"Record Number": "1000", "Record Status": "Valid", "Record Type": "In Use",
            "File Type": "File", "Filename": name, "Filepath": f"\\Users\\bob\\{name}",
            "SI Creation Time": si_created, "SI Modification Time": si_created,
            "SI Access Time": si_created, "SI Entry Time": si_created,
            "FN Creation Time": "Not defined", "FN Modification Time": "Not defined",
            "FN Access Time": "Not defined", "FN Entry Time": "Not defined"}


# --- Fakes -------------------------------------------------------------------

class FakePlaso:
    """safe_subprocess stand-in for log2timeline/psort (see module docstring)."""

    def __init__(self, l2t="ok"):
        self.l2t = l2t
        self.calls: list[tuple[str, list[str]]] = []

    def _id(self):
        return f"EXEC-fake-{len(self.calls):04d}"

    def l2t_runs(self):
        return [a for b, a in self.calls if "--storage-file" in a]

    def psort_runs(self):
        return [a for b, a in self.calls if "-w" in a]

    def __call__(self, binary, args, **kwargs):
        self.calls.append((binary, list(args)))
        if args == ["--version"]:
            return _fake_result(stdout="plaso - log2timeline version 20240308\n", execution_id=self._id())
        if "--storage-file" in args:
            store = Path(args[args.index("--storage-file") + 1])
            with open(store, "a") as f:  # created before extraction; appended to if present
                f.write(os.path.basename(args[-1]) + "\n")
            if self.l2t == "fail":
                return _fake_result(exit_code=1, stderr="OSError: [Errno 28] No space left on device",
                                    execution_id=self._id())
            if self.l2t == "timeout":
                raise ToolExecutionError(binary, "Execution timed out after 2 seconds")
            return _fake_result(stdout="Processing completed.\n", execution_id=self._id())
        if "-w" in args:
            csv_path = Path(args[args.index("-w") + 1])
            store = Path(args[args.index("-w") + 2])
            event_filter = args[-1] if args[-1].startswith("date") else ""
            lines = [L2TCSV_HEADER]
            for i, src in enumerate(store.read_text().splitlines()):
                lines.append(f"03/10/2026,12:00:0{i % 10},UTC,MACB,EVT,WinEVTX,Content Modification Time,-,"
                             f"HOST,evt {src},evt {src} {event_filter},2,{src},-,-,winevtx,-")
            csv_path.write_text("\n".join(lines) + "\n")
            return _fake_result(stdout="Processing completed.\n", execution_id=self._id())
        raise AssertionError(f"unexpected call {binary} {args}")


def _install_fake_bin(bindir: Path, name: str, body: str) -> None:
    """An executable ``name`` that runs ``body`` under this interpreter. A '#!'
    line cannot quote a path with spaces, so a /bin/sh stub execs it instead."""
    script = bindir / f"{name}.body.py"  # not executable, so never found on PATH
    script.write_text(f"import sys, os, time\n{body}\n")
    path = bindir / name
    path.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(script))} "$@"\n')
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_fake_bin_runs_from_paths_with_spaces(tmp_path, monkeypatch):
    python = tmp_path / "py env" / "python3"
    python.parent.mkdir()
    python.symlink_to(sys.executable)
    monkeypatch.setattr(sys, "executable", str(python))
    bindir = tmp_path / "fake bin"
    bindir.mkdir()
    _install_fake_bin(bindir, "tool", "print(sys.argv[1:])")
    out = subprocess.run([str(bindir / "tool"), "a b"], capture_output=True, text=True, check=True)
    assert out.stdout == "['a b']\n"


# --- generate_timeline -------------------------------------------------------

class TestTimeline:

    def test_timeline_outputs_refuse_evidence_dir(self, tmp_path, evidence_dir):
        from tools import timeline
        src = tmp_path / "MFT"
        src.write_bytes(MFT_RECORD)
        for result in (timeline.generate_timeline(str(src), str(evidence_dir)),
                       timeline.extract_mft(str(src), str(evidence_dir / "mft"))):
            assert result["status"] == "error" and "Blocked" in result["error"]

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
        fake = FakePlaso()
        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        result = timeline.generate_timeline(str(src), str(tmp_path / "tl"),
                                            start_date="2026-03-01", end_date="2026-03-31")
        assert result["status"] == "success", result.get("error")
        (l2t_args,), (psort_args,) = fake.l2t_runs(), fake.psort_runs()
        assert "--unattended" in l2t_args
        assert "--slice" not in psort_args
        # Whole days with an exclusive next-day upper bound: '<= 23:59:59' would be
        # compared at microsecond precision and drop the last second.
        assert psort_args[-1] == ("date >= DATETIME('2026-03-01T00:00:00') and "
                                  "date < DATETIME('2026-04-01T00:00:00')")

    def test_relative_paths_reach_plaso_absolute(self, monkeypatch, tmp_path):
        """A relative path starting with '-' would be read as an option (and one
        starting with '@' as a response file by MFTECmd, see TestMftParsing)."""
        from tools import timeline
        monkeypatch.chdir(tmp_path)
        Path("@Security.evtx").write_bytes(b"ElfFile\x00")
        fake = FakePlaso()
        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        result = timeline.generate_timeline("@Security.evtx", "-tl")
        assert result["status"] == "success", result.get("error")
        src, out = os.path.join(os.getcwd(), "@Security.evtx"), os.path.join(os.getcwd(), "-tl")
        (l2t_args,), (psort_args,) = fake.l2t_runs(), fake.psort_runs()
        assert l2t_args[-3:] == ["--storage-file", os.path.join(out, "timeline.plaso"), src]
        assert psort_args[-3:] == ["-w", os.path.join(out, "timeline.csv"), os.path.join(out, "timeline.plaso")]

    @pytest.mark.parametrize("start,end,expected", [
        (None, "2024-12-31", "date < DATETIME('2025-01-01T00:00:00')"),
        (None, "2024-02-28", "date < DATETIME('2024-02-29T00:00:00')"),
        (None, "2023-02-28", "date < DATETIME('2023-03-01T00:00:00')"),
        ("2024-01-01", None, "date >= DATETIME('2024-01-01T00:00:00')"),
        (None, "9999-12-31", None),
        (None, None, None),
    ])
    def test_psort_filter_bounds(self, start, end, expected):
        from tools.timeline import _psort_date_filter
        assert _psort_date_filter(start, end) == expected

    def test_psort_filter_keeps_the_last_second_of_the_end_day_in_plaso(self, caplog):
        """Evaluate the emitted filter with plaso's own EventObjectFilter (runs
        where plaso is installed, e.g. on SIFT)."""
        event_filter = pytest.importorskip("plaso.filters.event_filter")
        events = pytest.importorskip("plaso.containers.events")
        time_elements = pytest.importorskip("dfdatetime.time_elements")
        from tools.timeline import _psort_date_filter

        def event(text):
            t = time_elements.TimeElementsInMicroseconds()
            t.CopyFromDateTimeString(text)
            e = events.EventObject()
            e.timestamp = t.GetPlasoTimestamp()
            return e

        flt = event_filter.EventObjectFilter()
        flt.CompileFilter(_psort_date_filter("2024-01-01", "2024-01-31"))
        assert not flt.Match(event("2023-12-31 23:59:59.999999"), None, None, None)
        assert flt.Match(event("2024-01-01 00:00:00"), None, None, None)
        assert flt.Match(event("2024-01-31 23:59:59.500000"), None, None, None)
        assert flt.Match(event("2024-01-31 23:59:59.999999"), None, None, None)
        assert not flt.Match(event("2024-02-01 00:00:00"), None, None, None)
        assert "deprecated" not in caplog.text

    @pytest.mark.parametrize("start,end", [("03/01/2026", None), ("2026-02-30", None),
                                           ("2026-03-31", "2026-03-01")])
    def test_bad_dates_rejected(self, tmp_path, start, end):
        from tools import timeline
        src = tmp_path / "MFT"
        src.write_bytes(MFT_RECORD)
        for result in (timeline.generate_timeline(str(src), str(tmp_path / "o"), start_date=start, end_date=end),
                       timeline.extract_mft(str(src), str(tmp_path / "m"), start_date=start, end_date=end)):
            assert result["status"] == "error" and "date" in result["error"].lower()


class TestPlasoStoreReuse:
    """A partial store or one built from another source must never be reused."""

    @pytest.fixture
    def env(self, tmp_path, monkeypatch):
        from tools import timeline
        fake = FakePlaso()
        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        src_a = tmp_path / "hostA.E01"
        src_a.write_bytes(b"EVF\x09\x0d\x0a\xff\x00 host A")
        src_b = tmp_path / "hostB.evtx"
        src_b.write_bytes(b"ElfFile\x00 host B")
        out = tmp_path / "tl"
        return timeline, fake, src_a, src_b, out

    def _sources(self, result):
        return [e["filename"] for e in result["data"]["entries"]]

    def test_failed_log2timeline_leaves_no_store_and_a_retry_reextracts(self, env):
        timeline, fake, src_a, _, out = env
        fake.l2t = "fail"
        first = timeline.generate_timeline(str(src_a), str(out))
        assert first["status"] == "error" and "exit 1" in first["error"]
        assert not (out / "timeline.plaso").exists()
        assert not (out / "timeline.plaso.meta.json").exists()

        fake.l2t = "ok"
        retry = timeline.generate_timeline(str(src_a), str(out))
        assert retry["status"] == "success", retry.get("error")
        assert len(fake.l2t_runs()) == 2  # re-extracted, not served from the partial store
        assert retry["data"]["reused_storage"] is False
        assert self._sources(retry) == ["hostA.E01"]

    def test_log2timeline_timeout_leaves_no_store(self, env):
        timeline, fake, src_a, _, out = env
        fake.l2t = "timeout"
        first = timeline.generate_timeline(str(src_a), str(out))
        assert first["status"] == "error"
        assert "timed out" in first["error"] and "partial storage file was removed" in first["error"]
        assert not (out / "timeline.plaso").exists()
        assert not fake.psort_runs()

        fake.l2t = "ok"
        retry = timeline.generate_timeline(str(src_a), str(out))
        assert retry["status"] == "success" and len(fake.l2t_runs()) == 2
        assert self._sources(retry) == ["hostA.E01"]

    def test_completed_store_is_reused_only_for_the_same_source(self, env):
        timeline, fake, src_a, src_b, out = env
        first = timeline.generate_timeline(str(src_a), str(out))
        assert first["status"] == "success", first.get("error")
        l2t_id = first["data"]["log2timeline_execution_id"]
        meta = json.loads((out / "timeline.plaso.meta.json").read_text())
        assert meta["completed"] is True
        assert meta["source"]["realpath"] == os.path.realpath(src_a)
        assert meta["log2timeline"]["execution_id"] == l2t_id
        assert meta["plaso"]["version"] == "20240308"
        assert meta["storage"]["sha256"] == _sha((out / "timeline.plaso").read_bytes())

        again = timeline.generate_timeline(str(src_a), str(out), filter_path="hostA")
        assert again["status"] == "success"
        assert len(fake.l2t_runs()) == 1
        assert again["data"]["reused_storage"] is True
        assert again["data"]["log2timeline_execution_id"] == l2t_id

        store_before = (out / "timeline.plaso").read_bytes()
        other = timeline.generate_timeline(str(src_b), str(out))
        assert other["status"] == "error"
        assert os.path.realpath(src_a) in other["error"] and "separate output_dir" in other["error"]
        assert len(fake.l2t_runs()) == 1 and len(fake.psort_runs()) == 2
        assert (out / "timeline.plaso").read_bytes() == store_before  # refused, not deleted

    def test_store_without_provenance_record_is_refused(self, env):
        timeline, fake, src_a, _, out = env
        out.mkdir()
        (out / "timeline.plaso").write_text("someone else's store\n")
        result = timeline.generate_timeline(str(src_a), str(out))
        assert result["status"] == "error" and "provenance" in result["error"]
        assert fake.calls == []
        assert (out / "timeline.plaso").read_text() == "someone else's store\n"

    def test_store_of_an_interrupted_run_is_rebuilt(self, env):
        """A server killed mid-run never reaches its cleanup; the in-progress
        record written before log2timeline started marks the store as partial."""
        timeline, fake, src_a, _, out = env
        out.mkdir()
        (out / "timeline.plaso").write_text("hostA.E01\n")
        (out / "timeline.plaso.meta.json").write_text(json.dumps({
            "schema": 1, "completed": False, "started_at": "2026-10-01T00:00:00+00:00",
            "source": timeline._source_fingerprint(str(src_a))}))
        result = timeline.generate_timeline(str(src_a), str(out))
        assert result["status"] == "success", result.get("error")
        assert len(fake.l2t_runs()) == 1
        assert result["data"]["discarded_partial_storage"]["started_at"] == "2026-10-01T00:00:00+00:00"
        assert self._sources(result) == ["hostA.E01"]  # fresh store, nothing appended to the old one

    def test_changed_source_is_refused(self, env):
        timeline, fake, src_a, _, out = env
        assert timeline.generate_timeline(str(src_a), str(out))["status"] == "success"
        with open(src_a, "ab") as f:
            f.write(b"more")
        result = timeline.generate_timeline(str(src_a), str(out))
        assert result["status"] == "error" and "source changed" in result["error"]
        assert len(fake.l2t_runs()) == 1

    def test_changed_file_in_directory_source_is_refused(self, env):
        timeline, fake, _, _, out = env
        src = out.parent / "triage"
        (src / "logs").mkdir(parents=True)
        (src / "logs" / "Security.evtx").write_bytes(b"ElfFile\x00")
        assert timeline.generate_timeline(str(src), str(out))["status"] == "success"
        assert timeline.generate_timeline(str(src), str(out))["data"]["reused_storage"] is True
        (src / "logs" / "Security.evtx").write_bytes(b"ElfFile\x00 tampered")
        result = timeline.generate_timeline(str(src), str(out))
        assert result["status"] == "error" and "source changed" in result["error"]

    def test_modified_store_is_refused(self, env):
        timeline, fake, src_a, _, out = env
        assert timeline.generate_timeline(str(src_a), str(out))["status"] == "success"
        with open(out / "timeline.plaso", "a") as f:
            f.write("hostB.evtx\n")
        result = timeline.generate_timeline(str(src_a), str(out))
        assert result["status"] == "error" and "modified after" in result["error"]

    def test_real_timeout_removes_partial_store(self, tmp_path, monkeypatch):
        """End to end through the real safe_subprocess: the child is killed at the
        timeout after it has created the store."""
        from tools import timeline
        bindir = tmp_path / "bin"
        bindir.mkdir()
        started = tmp_path / "store-created"
        _install_fake_bin(bindir, "log2timeline.py", (
            "if sys.argv[1:] == ['--version']:\n"
            "    print('plaso - log2timeline version 20240308'); sys.exit(0)\n"
            "store = sys.argv[sys.argv.index('--storage-file') + 1]\n"
            "open(store, 'a').write('partial\\n')\n"
            f"open({str(started)!r}, 'w').close()\n"
            "time.sleep(30)\n"))
        _install_fake_bin(bindir, "psort.py", "raise SystemExit('psort must not run')")
        monkeypatch.setenv("PATH", str(bindir))
        monkeypatch.setattr(timeline, "PLASO_TIMEOUT", 2)
        src = tmp_path / "hostA.E01"
        src.write_bytes(b"EVF")
        out = tmp_path / "tl"
        result = timeline.generate_timeline(str(src), str(out), case_dir=str(tmp_path / "case"))
        assert result["status"] == "error" and "timed out" in result["error"]
        assert started.exists()  # the store had been created before the kill
        assert not (out / "timeline.plaso").exists()
        assert not (out / "timeline.plaso.meta.json").exists()


class TestOutputHashes:
    """The audit hash must cover the CSV the returned rows came from."""

    def test_timeline_hash_is_the_csv_and_is_audited(self, tmp_path, monkeypatch):
        from tools import timeline
        fake = FakePlaso()
        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        src = tmp_path / "Security.evtx"
        src.write_bytes(b"ElfFile\x00")
        out, case = tmp_path / "tl", tmp_path / "case"

        first = timeline.generate_timeline(str(src), str(out), case_dir=str(case))
        csv1 = (out / "timeline.csv").read_bytes()
        second = timeline.generate_timeline(str(src), str(out), start_date="2026-03-01", case_dir=str(case))
        csv2 = (out / "timeline.csv").read_bytes()
        assert csv1 != csv2

        for result, data in ((first, csv1), (second, csv2)):
            assert result["status"] == "success", result.get("error")
            assert result["output_sha256"] == result["data"]["csv_sha256"] == _sha(data)
            (record,) = result["data"]["output_files"]
            assert record["execution_id"] == result["execution_id"]
            entry = next(e for e in _audit(case) if e["execution_id"] == result["execution_id"])
            assert entry["tool_name"] == "generate_timeline:csv"
            assert entry["output_sha256"] == _sha(data)
            assert f"produced_by={result['data']['psort_execution_id']}" in entry["command"]
            assert f"storage_built_by={result['data']['log2timeline_execution_id']}" in entry["command"]
            # The first CSV was overwritten in output_dir; its audited copy survives.
            assert Path(record["retained_copy"]).read_bytes() == data

        store_entries = [e for e in _audit(case) if e["tool_name"] == "generate_timeline:storage"]
        assert [e["output_sha256"] for e in store_entries] == [_sha((out / "timeline.plaso").read_bytes())]

    def test_mft_hash_is_the_csv_and_is_audited(self, tmp_path, monkeypatch):
        from tools import timeline
        mft = tmp_path / "MFT"
        mft.write_bytes(b"FILE0" + b"\0" * 1019)
        out, case = tmp_path / "mft", tmp_path / "case"

        def fake(binary, args, **kwargs):
            _write_csv(out / "mft_output.csv", MFTECMD_HEADER,
                       [_mftecmd_row("evil.exe", "2026-03-10 12:00:00.1234567")], bom=True)
            return _fake_result(stdout="MFTECmd version 1.3.0.0\n\nCSV output will be saved to ...\n",
                                execution_id="EXEC-fake-mft")

        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        result = timeline.extract_mft(str(mft), str(out), case_dir=str(case))
        assert result["status"] == "success", result.get("error")
        data = (out / "mft_output.csv").read_bytes()
        assert result["output_sha256"] == result["data"]["csv_sha256"] == _sha(data)
        (entry,) = [e for e in _audit(case) if e["execution_id"] == result["execution_id"]]
        assert entry["tool_name"] == "extract_mft:csv" and entry["output_sha256"] == _sha(data)
        assert "produced_by=EXEC-fake-mft" in entry["command"]
        assert result["data"]["parser_execution_id"] == "EXEC-fake-mft"
        # MFTECmd writes a UTF-8 BOM; it must not end up in the first column name.
        assert result["data"]["columns"][0] == "EntryNumber"


class TestPlantedSymlinks:
    """Output files are created, never written through a symlink, and no output
    path may resolve into evidence: MCP tool writes bypass the Bash hook."""

    @pytest.mark.parametrize("name,dangling", [
        ("timeline.plaso.meta.json.tmp", False),  # sidecar tmp -> evidence file
        ("timeline.plaso.meta.json", False),
        ("timeline.plaso", True),  # log2timeline would create the store inside evidence
        ("timeline.csv", False),
    ])
    def test_timeline_output_symlinked_into_evidence_is_refused(
            self, evidence_dir, monkeypatch, name, dangling):
        from tools import timeline
        fake = FakePlaso()
        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        src = evidence_dir / "Security.evtx"
        src.write_bytes(b"ORIGINAL EVIDENCE BYTES")
        out = evidence_dir.parent / "analysis" / "tl"
        out.mkdir(parents=True)
        (out / name).symlink_to(evidence_dir / "new.plaso" if dangling else src)

        result = timeline.generate_timeline(str(src), str(out))
        assert result["status"] == "error" and "Blocked" in result["error"]
        assert fake.calls == []
        assert src.read_bytes() == b"ORIGINAL EVIDENCE BYTES"
        assert [p.name for p in evidence_dir.iterdir()] == ["Security.evtx"]

    def test_stale_sidecar_tmp_symlink_is_replaced_not_followed(self, tmp_path, monkeypatch):
        from tools import timeline
        monkeypatch.setattr(timeline, "safe_subprocess", FakePlaso())
        src = tmp_path / "Security.evtx"
        src.write_bytes(b"ElfFile\x00")
        victim = tmp_path / "victim.txt"
        victim.write_text("not ours")
        out = tmp_path / "tl"
        out.mkdir()
        (out / "timeline.plaso.meta.json.tmp").symlink_to(victim)

        result = timeline.generate_timeline(str(src), str(out))
        assert result["status"] == "success", result.get("error")
        assert victim.read_text() == "not ours"
        assert not os.path.lexists(out / "timeline.plaso.meta.json.tmp")
        assert json.loads((out / "timeline.plaso.meta.json").read_text())["completed"] is True

    def test_retained_copy_is_never_written_through_a_symlink(self, tmp_path, monkeypatch):
        from tools import timeline
        monkeypatch.setattr(timeline._common, "_next_execution_id", lambda: "EXEC-planted-0001")
        raw = tmp_path / "case" / "logs" / "raw"
        raw.mkdir(parents=True)
        victim = tmp_path / "victim.txt"
        victim.write_text("not ours")
        (raw / "EXEC-planted-0001.out").symlink_to(victim)
        csv_file = tmp_path / "timeline.csv"
        csv_file.write_bytes(b"a,b\n")

        record = timeline._record_output_file(str(csv_file), _sha(b"a,b\n"), 4, case_dir=str(tmp_path / "case"),
                                              tool_name="generate_timeline:csv", provenance=[])
        assert victim.read_text() == "not ours"
        assert record["retained_copy"] is None and "no copy kept" in record["note"]

    def test_mft_csv_symlinked_into_evidence_is_refused(self, evidence_dir, monkeypatch):
        from tools import timeline
        mft = evidence_dir / "MFT"
        mft.write_bytes(MFT_RECORD)
        out = evidence_dir.parent / "analysis" / "mft"
        out.mkdir(parents=True)
        (out / "mft_output.csv").symlink_to(evidence_dir / "parsed.csv")
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", lambda binary, args, **kw: calls.append(binary))

        result = timeline.extract_mft(str(mft), str(out))
        assert result["status"] == "error" and "Blocked" in result["error"]
        assert calls == [] and [p.name for p in evidence_dir.iterdir()] == ["MFT"]


# --- extract_mft -------------------------------------------------------------

class TestMftParsing:
    """Never return a previous run's CSV, or a file that is not an $MFT parsed into
    garbage; the analyzeMFT fallback must work for a real $MFT."""

    @pytest.fixture
    def mft(self, tmp_path):
        path = tmp_path / "MFT"
        path.write_bytes(MFT_RECORD * 4)
        return path

    def _which(self, monkeypatch, available):
        from tools import timeline
        monkeypatch.setattr(timeline.shutil, "which",
                            lambda name: f"/usr/local/bin/{name}" if name in available else None)

    def _parsers(self, calls, mftecmd_stdout=MFTECMD_LOAD_ERROR, amft_output=None, amft_version="3.1.1"):
        """MFTECmd logs an error and exits 0 without a CSV; analyzeMFT 3.x writes a CSV
        and prints ``amft_output`` (default: its clean run), or a function of its argv
        returning that. 3.0.x rejects --verbose."""
        def fake(binary, args, **kwargs):
            calls.append((binary, list(args)))
            if binary in ("MFTECmd", "dotnet"):  # dotnet: MFTECmd.dll run directly
                return _fake_result(stdout=mftecmd_stdout, execution_id="EXEC-fake-mftecmd")
            if args == ["--version"]:
                return _fake_result(stdout=AMFT_VERSION[amft_version], execution_id="EXEC-fake-amft-version")
            if amft_version.startswith("3.0") and "--verbose" in args:
                return _fake_result(stderr=AMFT306_NO_VERBOSE, exit_code=2, execution_id="EXEC-fake-amft")
            out_csv = Path(args[args.index("-o") + 1])
            _write_csv(out_csv, AMFT3_HEADER, [_amft3_row("evil.exe", "2026-03-10T12:00:00.000Z")])
            output = amft_output(args) if callable(amft_output) else amft_output or AMFT_CLEAN[amft_version]
            return _fake_result(**output, execution_id="EXEC-fake-amft")
        return fake

    @pytest.mark.parametrize("content,shown", [
        (b"EVF\x09\x0d\x0a\xff\x00" + b"\0" * 1016, "0x45564609"),  # E01 (EWF) image
        (b"", "nothing (empty file)"),
    ], ids=["e01", "empty"])
    def test_input_that_is_not_an_mft_is_refused_before_any_parser_runs(
            self, tmp_path, monkeypatch, content, shown):
        """analyzeMFT 3.x parses any file into 'Invalid' records and exits 0."""
        from tools import timeline
        image = tmp_path / "hostB_disk.E01"
        image.write_bytes(content)
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(image), str(tmp_path / "m"))
        assert result["status"] == "error"
        assert "Not an extracted $MFT" in result["error"] and shown in result["error"]
        assert "extract_file" in result["error"]
        assert calls == [] and not (tmp_path / "m").exists()

    def test_mftecmd_unknown_file_type_is_not_handed_to_analyzemft(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        calls = []
        unknown = ("MFTECmd version 1.3.0.0\n\nUnknown file type! Send MFT to "
                   "saericzimmerman@gmail.com for assistance. Exiting\n")
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls, mftecmd_stdout=unknown))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert result["status"] == "error"
        assert "Unknown file type" in result["error"] and "fallback skipped" in result["error"]
        assert [b for b, _ in calls] == ["MFTECmd"]

    def test_stale_csv_is_never_returned(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        out = tmp_path / "mft"
        out.mkdir()
        _write_csv(out / "mft_output.csv", MFTECMD_HEADER,
                   [_mftecmd_row("hostA_only.exe", "2026-01-01 00:00:00.0000000")])
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, set())  # no analyzeMFT installed

        result = timeline.extract_mft(str(mft), str(out))
        assert result["status"] == "error"
        assert "error loading the file" in result["error"] and "wrote no CSV" in result["error"]
        assert "analyzemft" in result["error"]
        assert not (out / "mft_output.csv").exists()

    def test_mftecmd_without_csv_falls_back_to_analyzemft(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        out = tmp_path / "mft"
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, {"analyzemft", "analyzeMFT.py"})

        result = timeline.extract_mft(str(mft), str(out))
        assert result["status"] == "success", result.get("error")
        assert [b for b, _ in calls] == ["MFTECmd", "analyzemft", "analyzemft"]  # 3.x entry point preferred
        assert calls[1][1] == ["--version"] and "--verbose" in calls[2][1]
        assert result["data"]["parser"] == "analyzemft"
        assert "error loading the file" in result["data"]["fallback_reason"]
        assert [e["Filename"] for e in result["data"]["entries"]] == ["evil.exe"]

    @pytest.mark.parametrize("version", sorted(AMFT_IO_ERROR))
    def test_analyzemft_reported_failure_is_not_success(self, tmp_path, mft, monkeypatch, version):
        """analyzeMFT 3.x swallows a read error and exits 0 with a partial CSV."""
        from tools import timeline
        out = tmp_path / "m"
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess",
                            self._parsers(calls, amft_output=AMFT_IO_ERROR[version], amft_version=version))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(mft), str(out))
        assert result["status"] == "error"
        assert "exited 0 but reported" in result["error"] and "may be partial" in result["error"]
        assert "Input/output error" in result["error"]
        assert not (out / "mft_output.csv").exists()

    def test_analyzemft31_failed_read_is_not_success(self, tmp_path, mft, monkeypatch):
        """3.1.x catches a failed read() of the $MFT, stops reading and exits 0 with
        the rows read so far. Its only report, 'Error reading record', is a WARNING
        shown only with --verbose (AMFT31_READ_ERROR)."""
        from tools import timeline
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(
            calls, amft_output=lambda args: {"stderr": AMFT31_READ_ERROR["--verbose" in args]}))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert result["status"] == "error"
        assert "reported 'Error reading record'" in result["error"] and "may be partial" in result["error"]

    @pytest.mark.parametrize("version_run,verbose", [
        (_fake_result(stdout=AMFT_VERSION["3.1.1"]), True),
        (_fake_result(stdout=AMFT_VERSION["3.0.6.6"]), False),  # 3.0.x: 'no such option: --verbose'
        (_fake_result(stdout="Version is: v2.0.19\n"), False),
        (_fake_result(exit_code=2), True),  # --version failed: version unknown
    ], ids=["3.1.1", "3.0.6.6", "2.0.19", "unknown"])
    def test_verbose_is_passed_unless_analyzemft_is_older_than_31(self, monkeypatch, version_run, verbose):
        from tools import timeline
        monkeypatch.setattr(timeline, "safe_subprocess", lambda binary, args, **kwargs: version_run)
        args = timeline._analyzemft_args("analyzemft", "/c/MFT", "/c/m/mft_output.csv", None)
        assert args == ["-f", "/c/MFT", "-o", "/c/m/mft_output.csv"] + (["--verbose"] if verbose else [])

    def test_analyzemft30_clean_run_succeeds(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls, amft_version="3.0.6.6"))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert result["status"] == "success", result.get("error")
        assert calls[-1][1][-1] != "--verbose"

    def test_relative_paths_reach_the_parsers_absolute(self, tmp_path, monkeypatch):
        """MFTECmd's System.CommandLine expands an argument starting with '@' as a
        response file: given '-f @r' and a file 'r' holding '<$MFT> --json <dir>', a
        real MFTECmd 2026.5.0 parsed that $MFT and wrote JSON into <dir>, a registered
        evidence directory. An argument starting with '-' would be read as an option."""
        from tools import timeline
        monkeypatch.chdir(tmp_path)
        Path("@MFT").write_bytes(MFT_RECORD * 4)
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft("@MFT", "-out")
        assert result["status"] == "success", result.get("error")
        mft, out = os.path.join(os.getcwd(), "@MFT"), os.path.join(os.getcwd(), "-out")
        (_, mftecmd), _, (_, amft) = calls
        # Each value attached to its option, as for RECmd (see test_registry): no argument
        # of MFTECmd starts with '@' or is a bare value an option parser could misread.
        assert mftecmd == [f"-f={mft}", f"--csv={out}", "--csvf=mft_output.csv"]
        assert amft == ["-f", mft, "-o", os.path.join(out, "mft_output.csv"), "--verbose"]

    @pytest.mark.parametrize("body, refused", [
        ('#!/bin/bash\ndotnet /opt/zimmermantools/MFTECmd.dll ${*}\n', True),  # SIFT's wrapper (zimmerman.sls)
        ('#!/bin/sh\nexec dotnet /opt/MFTECmd.dll $@\n', True),
        ('#!/bin/sh\nexec dotnet /opt/MFTECmd.dll "$@"\n', False),               # quoted: arguments kept whole
    ])
    @pytest.mark.parametrize("out_name", ["my case --json x", "out[1]", "out*"])
    def test_wrapper_that_resplits_arguments_gets_no_whitespace_or_glob(
            self, tmp_path, mft, monkeypatch, body, refused, out_name):
        """An unquoted ${*} would split '--csv=/c/my case --json /evidence' into
        separate arguments, adding an MFTECmd option, and expand glob characters."""
        from tools import timeline
        wrapper = tmp_path / "MFTECmd"
        wrapper.write_text(body)
        wrapper.chmod(0o755)
        monkeypatch.setenv("VALKYRIE_MFTECMD", str(wrapper))
        calls = []

        def fake(binary, args, **kwargs):
            calls.append((binary, list(args)))
            out = Path(args[[a.split("=", 1)[0] for a in args].index("--csv")].split("=", 1)[1])
            _write_csv(out / "mft_output.csv", MFTECMD_HEADER, [_mftecmd_row("evil.exe", "2026-03-10 12:00:00")])
            return _fake_result(stdout="MFTECmd version 1.3.0.0\n", execution_id="EXEC-fake-mftecmd")

        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        monkeypatch.setattr(timeline, "_analyzemft_binary", lambda: None)
        result = timeline.extract_mft(str(mft), str(tmp_path / out_name))

        if refused:
            assert calls == []
            assert result["status"] == "error"
            assert "splits its arguments at spaces again" in result["error"]
            assert "VALKYRIE_MFTECMD" in result["error"]
            plain = timeline.extract_mft(str(mft), str(tmp_path / "out"))  # nothing to split: still run
            assert plain["status"] == "success", plain.get("error")
            assert calls[0][0] == str(wrapper)
        else:
            assert result["status"] == "success", result.get("error")
            assert calls[0][1][1] == f"--csv={tmp_path / out_name}"

    def test_valkyrie_mftecmd_dll_is_run_with_dotnet(self, tmp_path, mft, monkeypatch):
        """End to end through the real safe_subprocess: paths with spaces reach
        MFTECmd.dll whole, one argument each."""
        from tools import timeline
        bindir = tmp_path / "bin"
        bindir.mkdir()
        argv_log = tmp_path / "dotnet-argv.json"
        header = ",".join(MFTECMD_HEADER)
        _install_fake_bin(bindir, "dotnet", (
            "import json\n"
            f"json.dump(sys.argv[1:], open({str(argv_log)!r}, 'w'))\n"
            "opts = dict(a.split('=', 1) for a in sys.argv[2:])\n"
            "with open(os.path.join(opts['--csv'], opts['--csvf']), 'w', encoding='utf-8-sig') as f:\n"
            f"    f.write({header!r} + '\\n' + '1000,2,True' + ',' * {len(MFTECMD_HEADER) - 3} + '\\n')\n"
            "print('MFTECmd version 1.3.0.0')\n"))
        monkeypatch.setenv("PATH", str(bindir))
        dll = tmp_path / "zimmerman tools" / "MFTECmd.dll"
        dll.parent.mkdir()
        dll.write_bytes(b"MZ")
        monkeypatch.setenv("VALKYRIE_MFTECMD", str(dll))
        out = tmp_path / "My Case" / "analysis" / "mft"
        case = tmp_path / "My Case"

        result = timeline.extract_mft(str(mft), str(out), case_dir=str(case))

        assert result["status"] == "success", result.get("error")
        assert result["data"]["parser"] == "MFTECmd" and result["data"]["total_entries"] == 1
        assert json.loads(argv_log.read_text()) == [
            str(dll), f"-f={mft}", f"--csv={out}", "--csvf=mft_output.csv"]
        entry = next(e for e in _audit(case) if e["tool_name"] == "extract_mft")
        assert entry["command"] == ["dotnet", str(dll), f"-f={mft}", f"--csv={out}", "--csvf=mft_output.csv"]

    def test_sift_dll_is_preferred_over_the_path_wrapper(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        dll = tmp_path / "MFTECmd.dll"
        dll.write_bytes(b"MZ")
        monkeypatch.setattr(timeline, "SIFT_MFTECMD_DLL", str(dll))
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, {"MFTECmd", "analyzemft"})
        timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert calls[0][0] == "dotnet" and calls[0][1][0] == str(dll)
        assert calls[0][1][1] == f"-f={mft}"

    def test_missing_valkyrie_mftecmd_dll_is_reported(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        monkeypatch.setenv("VALKYRIE_MFTECMD", str(tmp_path / "nope" / "MFTECmd.dll"))
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert result["status"] == "success" and result["data"]["parser"] == "analyzemft"
        assert "VALKYRIE_MFTECMD points to" in result["data"]["fallback_reason"]
        assert "does not exist" in result["data"]["fallback_reason"]
        assert [b for b, _ in calls] == ["analyzemft", "analyzemft"]

    def test_analyzemft2_script_name_is_used_when_alone(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        calls = []
        monkeypatch.setattr(timeline, "safe_subprocess", self._parsers(calls))
        self._which(monkeypatch, {"analyzeMFT.py"})
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert result["status"] == "success" and calls[-1][0] == "analyzeMFT.py"

    def test_missing_mftecmd_falls_back_to_analyzemft(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        calls = []
        parsers = self._parsers(calls)

        def fake(binary, args, **kwargs):
            if binary == "MFTECmd":
                raise ToolExecutionError(binary, "Binary not found: 'MFTECmd'. Is it installed on this SIFT Workstation?")
            return parsers(binary, args, **kwargs)

        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        self._which(monkeypatch, {"analyzemft"})
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"))
        assert result["status"] == "success", result.get("error")
        assert result["data"]["parser"] == "analyzemft"
        assert "Binary not found" in result["data"]["fallback_reason"]

    def test_mftecmd_nonzero_exit_with_partial_csv_is_a_failure(self, tmp_path, mft, monkeypatch):
        from tools import timeline
        out = tmp_path / "m"

        def fake(binary, args, **kwargs):
            _write_csv(out / "mft_output.csv", MFTECMD_HEADER, [])
            return _fake_result(exit_code=255, stdout="Unable to open file", execution_id="EXEC-x")

        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        self._which(monkeypatch, set())
        result = timeline.extract_mft(str(mft), str(out))
        assert result["status"] == "error" and "exit 255" in result["error"]
        assert "Unable to open file" in result["error"]
        assert not (out / "mft_output.csv").exists()

    def test_real_subprocess_missing_mftecmd_reaches_analyzemft(self, tmp_path, mft, monkeypatch):
        """End to end through the real safe_subprocess and shutil.which."""
        from tools import timeline
        bindir = tmp_path / "bin"
        bindir.mkdir()
        header = ",".join(AMFT3_HEADER)
        row = ["1000", "Valid", "In Use", "File", "2", "5", "5", "evil.exe", "\\Users\\bob\\evil.exe",
               "2026-03-10T12:00:00.000Z"] + [""] * (len(AMFT3_HEADER) - 10)
        _install_fake_bin(bindir, "analyzemft", (
            "if sys.argv[1:] == ['--version']:\n"
            "    print('analyzemft 3.1.1'); sys.exit(0)\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            f"open(out, 'w').write({header!r} + '\\n' + {','.join(row)!r} + '\\n')\n"))
        monkeypatch.setenv("PATH", str(bindir))  # no MFTECmd on PATH
        case = tmp_path / "case"
        result = timeline.extract_mft(str(mft), str(tmp_path / "m"), start_date="2026-03-01", case_dir=str(case))
        assert result["status"] == "success", result.get("error")
        assert result["data"]["matching_entries"] == 1
        assert [e["tool_name"] for e in _audit(case)][-3:] == [
            "extract_mft:analyzeMFT-version", "extract_mft:analyzeMFT", "extract_mft:csv"]


class TestMftDateColumns:
    """analyzeMFT's timestamp columns are date columns, and a date filter that
    cannot be evaluated is an error, not zero rows."""

    def test_analyzemft3_columns_are_filtered(self, tmp_path):
        from tools.timeline import _stream_csv
        path = tmp_path / "amft3.csv"
        _write_csv(path, AMFT3_HEADER, [_amft3_row(f"f{d}.exe", f"2024-{d}T10:00:00.000Z")
                                        for d in ("02-15", "03-05", "03-20", "04-02")])
        assert _stream_csv(str(path), start_date="2024-03-01")["matching_rows"] == 3
        march = _stream_csv(str(path), start_date="2024-03-01", end_date="2024-03-31")
        assert [r["Filename"] for r in march["rows"]] == ["f03-05.exe", "f03-20.exe"]

    def test_analyzemft2_repeated_fn_columns_are_all_checked(self, tmp_path):
        """FN #1's creation date is the only in-range time; FN #2-#4 are empty.
        Read into a plain dict, the last empty 'FN Info Creation date' would win."""
        from tools.timeline import _stream_csv
        path = tmp_path / "amft2.csv"
        _write_csv(path, AMFT2_HEADER, [{
            "Record Number": "1000", "Good": "Good", "Active": "Active", "Record type": "File",
            "Filename #1": "evil.exe",
            "Std Info Creation date": "2019-05-01 08:00:00", "Std Info Modification date": "2019-05-01 08:00:00",
            "Std Info Access date": "2019-05-01 08:00:00", "Std Info Entry date": "2019-05-01 08:00:00",
            "FN Info Creation date": "2024-03-10 10:00:00.123456",
        }])
        out = _stream_csv(str(path), start_date="2024-03-01", end_date="2024-03-31")
        assert out["matching_rows"] == 1
        assert "FN Info Creation date (4)" in out["columns"]
        assert out["rows"][0]["FN Info Creation date"] == "2024-03-10 10:00:00.123456"

    def test_date_filter_without_timestamp_column_is_an_error(self, tmp_path, monkeypatch):
        from tools import timeline
        path = tmp_path / "odd.csv"
        path.write_text("Record,Name,When\n1,evil.exe,2024-03-10\n")
        with pytest.raises(timeline.CSVFilterError):
            timeline._stream_csv(str(path), start_date="2024-03-01")
        assert timeline._stream_csv(str(path))["matching_rows"] == 1  # no date filter: fine

        mft = tmp_path / "MFT"
        mft.write_bytes(b"FILE0")
        out = tmp_path / "m"

        def fake(binary, args, **kwargs):
            (out / "mft_output.csv").write_text(path.read_text())
            return _fake_result()

        monkeypatch.setattr(timeline, "safe_subprocess", fake)
        result = timeline.extract_mft(str(mft), str(out), start_date="2024-03-01")
        assert result["status"] == "error" and "known timestamp column" in result["error"]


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
        """Blank timestamps must NOT pass the 'before' branch.

        Written as `val and date_str <= val if after else val <= date_str`, the
        condition binds as `(val and ...) if after else (val <= date_str)`, so on
        the before-branch an empty string gives ``"" <= date_str`` -> True and is
        wrongly included.
        """
        from tools.timeline import _filter_by_date
        rows = [{"modified": ""}, {"modified": "2026-03-05"}]
        result = _filter_by_date(rows, "2026-03-10", after=False)
        assert {"modified": ""} not in result
        assert result == [{"modified": "2026-03-05"}]
