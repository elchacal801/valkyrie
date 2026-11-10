"""
Regression tests for the MCP server's tool wrappers and audit trail. Each test
pins one behavior whose failure would produce a silent false negative or break
the evidence or audit guarantees.

Fixture provenance:
- fls listings are schema-accurate: the "-r -p -l" line layout of The Sleuth
  Kit's tsk_fs_name_print / tsk_fs_name_print_long (tsk/fs/fs_name.cpp): type,
  "* " for an unallocated name, inode-type-id, "(realloc)" when the name is
  unallocated but its metadata entry is allocated, then tab-separated full path,
  mtime, atime, ctime, crtime, size, gid, uid. Paths, inodes and times are
  illustrative.
- Volatility output is schema-accurate: JsonLinesRenderer in Volatility 3
  2.28.2 (volatility3/cli/text_renderer.py) writes a newline, then one
  json.dumps(row, sort_keys=True) per top-level row, children nested under
  "__children". Column names are those of windows.handles; values illustrative.
- Volatility failure output (VOL_*) is schema-accurate, built from the Volatility
  3 2.28.2 source (the same text is in 2.26.2): stdout is what
  CommandLine.process_unsatisfied_exceptions prints, and stderr holds the banner
  (written to stderr for structured renderers), console log lines in the format
  "%(levelname)-8s %(name)-12s: %(message)s" (volatility3/cli/__init__.py), the
  "Automagic exception occurred" warning of construct_plugin
  (framework/plugins/__init__.py) carrying OfflineException's text
  (framework/exceptions.py), the ERROR line windows.netstat logs when it has no
  tcpip.pdb symbol table (framework/plugins/windows/netstat.py), the INFO line
  timeliner logs for a sub-plugin that raised (framework/plugins/timeliner.py,
  printed with -v), and the parser.exit / argparse messages of cli/__init__.py
  and cli/volargparse.py. The PDB GUID is illustrative and the argparse usage
  line and plugin list are shortened. VOL_INFO_LINE is copied from a real
  Volatility 3 2.28.2 timeliner run with -v and --offline on a synthetic image.
- FLOSS output is schema-accurate: the banner, headings and ASCII boxes are
  copied from a real FLOSS 3.1.1 run on setuptools' cli-32.exe with stdout
  redirected to a file (heading text padded by two spaces between rules of
  U+2500, floss/render/default.py render_heading); the strings are synthetic.
- The fake icat/fls/vol binaries model only what these tests rely on: icat
  writes the file's bytes to stdout and exits non-zero on error; fls prints its
  listing; vol prints JSON Lines; slowtool prints a little and then hangs.
"""

import functools
import hashlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

MCP_DIR = str(Path(__file__).parent.parent / "mcp-server")
sys.path.insert(0, MCP_DIR)

import denylist  # noqa: E402


@pytest.fixture
def evidence_dir(tmp_path):
    ev = tmp_path / "case" / "evidence"
    ev.mkdir(parents=True)
    denylist.register_evidence_path(str(ev))
    yield ev
    denylist.BLOCKED_WRITE_PATHS.discard(str(ev))


@pytest.fixture
def bindir(tmp_path, monkeypatch):
    """A directory of fake tools, searched before the real PATH."""
    d = tmp_path / "bin"
    d.mkdir()
    monkeypatch.setenv("PATH", str(d) + os.pathsep + os.environ.get("PATH", ""))
    return d


def _install_fake_bin(bindir: Path, name: str, body: str) -> None:
    """A /bin/sh wrapper that execs this interpreter on a script holding ``body``.
    (A "#!<sys.executable>" line breaks when that path contains a space.)"""
    script = bindir.parent / "fake-bin-src" / f"{name}.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(f"import sys, os, time\n{body}\n")
    path = bindir / name
    path.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(script))} "$@"\n')
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _fake_result(stdout="", stdout_bytes=None, stderr="", exit_code=0, truncated=False):
    data = stdout_bytes if stdout_bytes is not None else stdout.encode()
    return {"execution_id": "EXEC-test-0001", "stdout": stdout, "stdout_bytes": data, "stderr": stderr,
            "exit_code": exit_code, "sha256": hashlib.sha256(data).hexdigest(),
            "duration_seconds": 0.0, "truncated": truncated}


def _must_not_run(*args, **kwargs):
    raise AssertionError("the tool must not be executed")


def _audit_entries(case: Path) -> list[dict]:
    return [json.loads(line) for line in (case / "logs" / "tool-execution.jsonl").read_text().splitlines()]


def _tree(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


class TestEvidenceWriteGuard:

    def test_extract_file_rejects_output_name_traversal(self, monkeypatch, tmp_path, evidence_dir):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        monkeypatch.setattr(disk, "safe_subprocess", _must_not_run)
        result = disk.extract_file(str(img), 5, str(tmp_path / "case" / "analysis"), "../evidence/disk.E01")
        assert result["status"] == "error"
        assert "Invalid output_name" in result["error"]
        assert not (evidence_dir / "disk.E01").exists()

    @pytest.mark.parametrize("name", ["", ".", "..", "a/b", "..\\x", "/abs/x.bin"])
    def test_extract_file_rejects_non_plain_names(self, monkeypatch, tmp_path, name):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        out = tmp_path / "out"
        (out / "a").mkdir(parents=True)  # so "a/b" would be writable without the name check
        monkeypatch.setattr(disk, "safe_subprocess", _must_not_run)
        before = _tree(tmp_path)
        result = disk.extract_file(str(img), 5, str(out), name)
        assert result["status"] == "error"
        assert "Invalid output_name" in result["error"]
        assert _tree(tmp_path) == before  # nothing written anywhere
        assert not (out / "a" / "b").exists()

    def test_sibling_directory_is_not_evidence(self, tmp_path, evidence_dir):
        sibling = evidence_dir.parent / "evidence2" / "out.bin"
        assert denylist.check_write_path(str(sibling)) is None
        assert denylist.check_write_path(str(evidence_dir / "x")) is not None
        assert denylist.check_write_path(str(evidence_dir)) is not None

    def test_symlink_into_evidence_is_blocked(self, tmp_path, evidence_dir):
        link = tmp_path / "innocent"
        link.symlink_to(evidence_dir, target_is_directory=True)
        assert denylist.check_write_path(str(link / "file")) is not None

    def test_streamed_output_refuses_evidence_path(self, tmp_path, evidence_dir):
        from parsers.common import ToolExecutionError, safe_subprocess
        with pytest.raises(ToolExecutionError, match="evidence"):
            safe_subprocess("cat", ["/dev/null"], stdout_path=str(evidence_dir / "x.bin"))
        assert list(evidence_dir.iterdir()) == []


# --- extract_file streams to disk ---------------------------------------------

FAKE_ICAT = (
    "mode = os.environ.get('FAKE_ICAT_MODE', 'ok')\n"
    "out = sys.stdout.buffer\n"
    "chunk = bytes(range(256)) * 4096\n"   # 1 MiB
    "if mode == 'big':\n"
    "    for _ in range(50):\n"
    "        out.write(chunk)\n"
    "    out.write(chunk[:4321])\n"
    "    sys.exit(0)\n"
    "out.write(b'PARTIAL-' * 1000); out.flush()\n"
    "if mode == 'fail':\n"
    "    sys.stderr.write('icat: Error reading MFT entry\\n'); sys.exit(1)\n"
    "if mode == 'hang':\n"
    "    time.sleep(30)\n"
)


class TestExtractFileStreaming:

    def test_file_larger_than_capture_cap_is_extracted_and_hash_matches_audit(
            self, tmp_path, bindir, monkeypatch):
        from tools import disk
        from parsers.common import MAX_RAW_OUTPUT_BYTES
        _install_fake_bin(bindir, "icat", FAKE_ICAT)
        monkeypatch.setenv("FAKE_ICAT_MODE", "big")
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        case = tmp_path / "case"
        out = case / "analysis"
        chunk = bytes(range(256)) * 4096
        expected = hashlib.sha256(chunk * 50 + chunk[:4321]).hexdigest()

        result = disk.extract_file(str(img), 0, str(out), "MFT", case_dir=str(case))

        assert result["status"] == "success", result.get("error")
        written = out / "MFT"
        size = written.stat().st_size
        assert size == 50 * len(chunk) + 4321 > MAX_RAW_OUTPUT_BYTES
        file_hash = hashlib.sha256(written.read_bytes()).hexdigest()
        entry = _audit_entries(case)[-1]
        assert file_hash == expected == result["data"]["sha256"] == result["output_sha256"] \
            == entry["output_sha256"]
        assert result["data"]["size_bytes"] == entry["output_length"] == size
        assert entry["execution_id"] == result["execution_id"]
        assert entry["output_path"] == os.path.realpath(written)
        assert entry["truncated"] is False
        assert [p.name for p in out.iterdir()] == ["MFT"]  # no temporary file left behind

    @pytest.mark.parametrize("mode", ["fail", "hang"])
    def test_failed_or_timed_out_icat_leaves_no_partial_artifact(self, tmp_path, bindir, monkeypatch, mode):
        from tools import disk
        from parsers import common
        from parsers.common import ToolExecutionError
        _install_fake_bin(bindir, "icat", FAKE_ICAT)
        monkeypatch.setenv("FAKE_ICAT_MODE", mode)
        monkeypatch.setattr(disk, "safe_subprocess", functools.partial(common.safe_subprocess, timeout=2))
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        out = tmp_path / "out"
        if mode == "fail":
            result = disk.extract_file(str(img), 77, str(out), "x.bin")
            assert result["status"] == "error"
            assert "no file was written" in result["error"] and "Error reading MFT entry" in result["error"]
        else:
            with pytest.raises(ToolExecutionError, match="timed out"):
                disk.extract_file(str(img), 77, str(out), "x.bin")
        assert list(out.iterdir()) == []

    def test_existing_artifact_is_never_overwritten(self, tmp_path, monkeypatch):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        out = tmp_path / "out"
        out.mkdir()
        (out / "x.bin").write_bytes(b"cited earlier")
        monkeypatch.setattr(disk, "safe_subprocess", _must_not_run)
        result = disk.extract_file(str(img), 5, str(out), "x.bin")
        assert result["status"] == "error" and "already exists" in result["error"]
        assert (out / "x.bin").read_bytes() == b"cited earlier"

    def test_streamed_publish_does_not_replace_a_file_created_meanwhile(self, tmp_path):
        from parsers.common import ToolExecutionError, _publish_without_overwrite
        tmp = tmp_path / ".partial"
        tmp.write_bytes(b"new")
        final = tmp_path / "x.bin"
        final.write_bytes(b"old")
        with pytest.raises(ToolExecutionError, match="already exists"):
            _publish_without_overwrite(str(tmp), str(final), "icat")
        assert final.read_bytes() == b"old"


# --- list_files path semantics, byte cap, realloc -----------------------------

_T = "2024-01-15 10:30:00 (UTC)"


def _fls_line(prefix: str, name: str, size: int = 0) -> str:
    return f"{prefix}\t{name}\t{_T}\t{_T}\t{_T}\t{_T}\t{size}\t0\t0"


FLS_LISTING = "\n".join([
    _fls_line("d/d 64-144-1:", "Windows"),
    _fls_line("d/d 65-144-1:", "Windows/Temp"),
    _fls_line("r/r 66-128-3:", "Windows/Temp/evil.exe", 73802),
    _fls_line("r/r 66-128-5:", "Windows/Temp/evil.exe:Zone.Identifier", 26),
    _fls_line("d/d 69-144-1:", "Windows/Temp/sub"),
    _fls_line("r/r 67-128-3:", "Windows/Temp/sub/deeper.dll", 4096),
    _fls_line("r/r * 37-128-1(realloc):", "Windows/Temp/gone.txt", 12),
    _fls_line("r/r * 38-128-1:", "Windows/Temp/del.txt", 9),
    _fls_line("d/d 70-144-1:", "Windows/System32"),
    _fls_line("d/d 71-144-1:", "Windows/System32/config"),
    _fls_line("r/r 72-128-1:", "Windows/System32/config/SAM", 65536),
    _fls_line("r/r 68-128-3:", "Users/bob/notes.txt", 10),
]) + "\n"


class TestListFiles:

    def _list(self, monkeypatch, tmp_path, path, recursive=False, listing=FLS_LISTING, truncated=False):
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        seen = {}

        def fake(binary, args, **kwargs):
            seen["args"] = args
            return _fake_result(stdout=listing, truncated=truncated)

        monkeypatch.setattr(disk, "safe_subprocess", fake)
        result = disk.list_files(str(img), path=path, recursive=recursive)
        return result, seen

    @staticmethod
    def _names(result):
        return [f["name"] for f in result["data"]["files"]]

    def test_list_files_honors_path(self, monkeypatch, tmp_path):
        result, seen = self._list(monkeypatch, tmp_path, "/Windows/Temp")
        assert "-r" in seen["args"]
        assert self._names(result) == [  # the directory itself, then direct children only
            "Windows/Temp", "Windows/Temp/evil.exe", "Windows/Temp/evil.exe:Zone.Identifier",
            "Windows/Temp/sub", "Windows/Temp/gone.txt", "Windows/Temp/del.txt"]
        assert result["data"]["path_found"] is True and "warning" not in result["data"]
        deep, _ = self._list(monkeypatch, tmp_path, "/Windows/Temp", recursive=True)
        assert "Windows/Temp/sub/deeper.dll" in self._names(deep)

    @pytest.mark.parametrize("path", [
        "\\Windows\\System32\\config", "C:\\Windows\\System32\\config", "C:/Windows/System32/config",
        "c:\\windows\\system32\\CONFIG\\", "Windows//System32/config/", "/WINDOWS/System32/config"])
    def test_windows_style_and_drive_letter_paths(self, monkeypatch, tmp_path, path):
        result, _ = self._list(monkeypatch, tmp_path, path)
        assert result["status"] == "success"
        assert self._names(result) == ["Windows/System32/config", "Windows/System32/config/SAM"]
        assert result["data"]["normalized_path"].lower() == "windows/system32/config"

    @pytest.mark.parametrize("path", [
        "Windows/Temp/evil.exe", "/Windows/Temp/evil.exe", "C:\\Windows\\Temp\\evil.exe"])
    def test_file_path_returns_the_file(self, monkeypatch, tmp_path, path):
        result, _ = self._list(monkeypatch, tmp_path, path)
        assert self._names(result) == ["Windows/Temp/evil.exe", "Windows/Temp/evil.exe:Zone.Identifier"]
        assert result["data"]["path_found"] is True
        assert result["data"]["files"][0]["inode"] == 66

    def test_nonexistent_path_is_reported_not_found(self, monkeypatch, tmp_path):
        result, _ = self._list(monkeypatch, tmp_path, "C:\\Windows\\Temp\\missing.exe")
        assert result["status"] == "success"
        assert result["data"]["files"] == []
        assert result["data"]["path_found"] is False
        assert "missing.exe" in result["data"]["warning"]

    def test_truncated_fls_output_is_an_error_not_an_empty_listing(self, monkeypatch, tmp_path):
        cut = FLS_LISTING[:FLS_LISTING.index("Windows/System32")]  # the walk never reached it
        result, _ = self._list(monkeypatch, tmp_path, "Windows/System32/config", listing=cut, truncated=True)
        assert result["status"] == "error"
        assert "cap" in result["error"] and "not evidence that they are absent" in result["error"]
        assert result["execution_id"] == "EXEC-test-0001"

    def test_truncated_root_listing_is_flagged(self, monkeypatch, tmp_path):
        result, _ = self._list(monkeypatch, tmp_path, "/", recursive=True, truncated=True)
        assert result["status"] == "success"
        assert result["data"]["truncated"] is True and "lower bound" in result["data"]["warning"]

    def test_byte_cap_end_to_end_through_safe_subprocess(self, tmp_path, bindir, monkeypatch):
        """The real safe_subprocess cut (cap lowered) reaches list_files."""
        from tools import disk
        from parsers import common
        filler = "".join(_fls_line(f"r/r {1000 + i}-128-3:", f"Users/bob/cache/f{i:05d}.tmp") + "\n"
                         for i in range(3000))
        listing_file = tmp_path / "listing.txt"
        listing_file.write_text(filler + FLS_LISTING)
        _install_fake_bin(bindir, "fls", f"sys.stdout.write(open({str(listing_file)!r}).read())")
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        monkeypatch.setattr(common, "MAX_RAW_OUTPUT_BYTES", len(filler) // 2)
        cut = disk.list_files(str(img), path="Windows/System32/config")
        assert cut["status"] == "error" and "cap" in cut["error"]
        monkeypatch.setattr(common, "MAX_RAW_OUTPUT_BYTES", 50 * 1024 * 1024)
        full = disk.list_files(str(img), path="Windows/System32/config")
        assert [f["name"] for f in full["data"]["files"]][-1] == "Windows/System32/config/SAM"

    def test_fls_virtual_orphan_and_realloc_entries_parsed(self):
        from tools.disk import _parse_fls_output
        rows = _parse_fls_output("V/V 1234:\t$OrphanFiles\nr/r * 37-128-1(realloc):\tgone.txt\n"
                                 "r/r * 38-128-1:\tdel.txt\n")
        assert [r["name"] for r in rows] == ["$OrphanFiles", "gone.txt", "del.txt"]
        assert rows[1]["type"] == "deleted" and rows[1]["realloc"] is True
        assert "current owner" in rows[1]["note"]
        assert rows[2]["type"] == "deleted" and "realloc" not in rows[2] and "note" not in rows[2]
        assert "realloc" not in rows[0]


class TestSilentFalseNegatives:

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

    def test_strings_categories_cover_all_strings(self, monkeypatch, tmp_path):
        from tools import scanner
        f = tmp_path / "dump.bin"
        f.write_bytes(b"\0")
        many = "\n".join(f"junkstring{i}" for i in range(2000)) + "\nhttps://203.0.113.42/beacon\n"
        monkeypatch.setattr(scanner, "_try_floss", lambda *a, **k: (None, "not installed"))
        monkeypatch.setattr(scanner, "safe_subprocess", lambda *a, **k: _fake_result(stdout=many))
        result = scanner.extract_strings(str(f), encoding="ascii")
        assert result["data"]["truncated"] is True
        assert "https://203.0.113.42/beacon" in result["data"]["categories"]["urls"]

    def test_floss_failure_and_failed_unicode_pass_are_reported(self, monkeypatch, tmp_path):
        """The strings fallback says why FLOSS gave nothing, and a failed UTF-16LE
        pass is a warning, not a silently ASCII-only result."""
        from tools import scanner
        from parsers.common import ToolExecutionError
        f = tmp_path / "dump.bin"
        f.write_bytes(b"\0")

        def fake(binary, args, **kwargs):
            if binary == "floss":
                return _fake_result(stderr="ERROR: unsupported file format", exit_code=1)
            if "-e" in args:
                raise ToolExecutionError("strings", "Execution timed out after 120 seconds")
            return _fake_result(stdout="http://198.51.100.3/a\n")

        monkeypatch.setattr(scanner, "safe_subprocess", fake)
        data = scanner.extract_strings(str(f))["data"]
        assert data["parser"] == "strings" and data["categories"]["urls"] == ["http://198.51.100.3/a"]
        assert "FLOSS exited 1" in data["floss_fallback_reason"]
        assert "unsupported file format" in data["floss_fallback_reason"]
        assert "UTF-16LE" in data["warning"] and "timed out" in data["warning"]


# --- extract_strings categories and the FLOSS path ----------------------------

def _floss_heading(text: str) -> str:
    rule = " " + "─" * (len(text) + 2) + " "
    return f"{rule}\n  {text}  \n{rule}\n"


def _floss_box(text: str) -> str:
    edge = "+" + "-" * (len(text) + 2) + "+"
    return f"{edge}\n| {text} |\n{edge}\n"


def _floss_stdout(static: list[str], decoded: list[str]) -> str:
    return (
        "\n\nFLARE FLOSS RESULTS (version 3.1.1)\n\n"
        "+------------------------+---------------------------+\n"
        "| file path              | /cases/C1/analysis/x.dmp  |\n"
        "| identified language    | unknown                   |\n"
        "| extracted strings      |                           |\n"
        f"|  static strings        | {len(static):<25} |\n"
        "|  stack strings         | 0                         |\n"
        "|  tight strings         | 0                         |\n"
        f"|  decoded strings       | {len(decoded):<25} |\n"
        "+------------------------+---------------------------+\n\n\n"
        + _floss_heading(f"FLOSS STATIC STRINGS ({len(static)})") + "\n"
        + _floss_box(f"FLOSS STATIC STRINGS: ASCII ({len(static)})") + "\n"
        + "\n".join(static) + "\n\n\n"
        + _floss_box("FLOSS STATIC STRINGS: UTF-16LE (0)") + "\n\n\n"
        + _floss_heading("FLOSS STACK STRINGS (0)") + "\n\n\n"
        + _floss_heading("FLOSS TIGHT STRINGS (0)") + "\n\n\n"
        + _floss_heading(f"FLOSS DECODED STRINGS ({len(decoded)})") + "\n"
        + "\n".join(decoded) + "\n\n\n"
    )


class TestStringCategories:

    def test_floss_decoded_iocs_survive_the_category_cap(self, monkeypatch, tmp_path):
        from tools import scanner
        f = tmp_path / "proc.dmp"
        f.write_bytes(b"\0")
        static = ([f"junkstring{i}" for i in range(2000)]
                  + [f"http://schemas.microsoft.com/SMI/2005/x{i}" for i in range(60)]
                  + [f'<assemblyIdentity version="6.0.{i}.0" name="Microsoft.Windows.Common-Controls"/>'
                     for i in range(60)]
                  + ["http://crl.microsoft.com/pki/crl/products/root.crl"] * 30)
        decoded = ["http://203.0.113.77/gate.php", "connect 203.0.113.77:443", "SeDebugPrivilege"]
        stdout = _floss_stdout(static, decoded)

        def fake(binary, args, **kwargs):
            assert binary == "floss", "the strings fallback must not run"
            return _fake_result(stdout=stdout)

        monkeypatch.setattr(scanner, "safe_subprocess", fake)
        data = scanner.extract_strings(str(f))["data"]
        assert data["parser"] == "floss" and data["truncated"] is True
        assert "http://203.0.113.77/gate.php" in data["categories"]["urls"]
        assert data["categories"]["urls"][0] == "http://203.0.113.77/gate.php"  # recovered first
        assert data["categories"]["ip_addresses"] == ["203.0.113.77"]  # no 6.0.N.0 versions
        assert data["category_totals"]["urls"] == 62  # distinct: 1 C2 + 60 schemas + 1 CRL
        assert len(data["categories"]["urls"]) == 50
        assert data["categories_truncated"] is True
        assert data["recovered_strings"] == decoded and data["total_recovered_strings"] == 3

    def test_categories_are_deduplicated(self):
        from tools.scanner import _categorize_strings
        cat = _categorize_strings(["see http://ocsp.example/x"] * 55 + ["http://evil.example/x"])
        assert cat["categories"]["urls"] == ["http://ocsp.example/x", "http://evil.example/x"]
        assert cat["category_totals"]["urls"] == 2 and cat["categories_truncated"] is False

    @pytest.mark.parametrize("s", [
        '<assemblyIdentity version="6.0.0.1" type="win32"/>', "AssemblyVersion 1.0.5.0",
        "FileVersion: 10.0.19041.1", "v1.2.3.4", "OID 1.3.6.1.4.1.311", "netmask 255.255.255.0",
        "10.0.0.0/8", "999.1.1.1"])
    def test_version_numbers_and_non_hosts_are_not_ips(self, s):
        from tools.scanner import _categorize_strings
        assert "ip_addresses" not in _categorize_strings([s])["categories"]

    @pytest.mark.parametrize("s,ip", [
        ("nc -v 203.0.113.5 4444", "203.0.113.5"), ("curl -v 198.51.100.7", "198.51.100.7"),
        ("socat -v 192.0.2.4", "192.0.2.4"), ("v 192.168.1.10", "192.168.1.10"),
        ("conversion 203.0.113.9", "203.0.113.9"), ("SUBVERSION 198.51.100.8", "198.51.100.8"),
        ("server 198.51.100.11", "198.51.100.11"),
        ("data conversion" + " " * 17 + "203.0.113.12", "203.0.113.12"),  # the 24-char window starts at "version"
        ("nc -v1.2.3.4", "1.2.3.4")])
    def test_v_flags_and_words_containing_version_keep_ips(self, s, ip):
        """Only a whole version word, or a 'v' glued to the digits, marks a version number."""
        from tools.scanner import _categorize_strings
        assert _categorize_strings([s])["categories"].get("ip_addresses") == [ip]

    @pytest.mark.parametrize("s", [
        "ProductVersion 6.1.7601.1", "FILE_VERSION=1.2.3.4", "ver. 5.1.2.3", "Version: 4.0.30319.1",
        "V1.2.3.4"])
    def test_more_version_markers(self, s):
        from tools.scanner import _categorize_strings
        assert "ip_addresses" not in _categorize_strings([s])["categories"]

    def test_every_ip_in_a_string_is_found(self):
        from tools.scanner import _categorize_strings
        cat = _categorize_strings(['version="1.0.0.1" fallback 198.51.100.10 primary 203.0.113.42.'])
        assert cat["categories"]["ip_addresses"] == ["198.51.100.10", "203.0.113.42"]

    def test_split_handles_real_floss_heading_layout(self):
        from tools.scanner import _split_floss_sections
        stdout = _floss_stdout(["static1", "|  stack strings         | 2   |"], ["decoded1"])
        static, recovered = _split_floss_sections(stdout.splitlines())
        assert "static1" in static and "|  stack strings         | 2   |" in static
        assert [ln for ln in recovered if ln.strip(" ─")] == ["decoded1"]
        # newer layout view: lowercase section titles between rules
        _, recovered = _split_floss_sections(["static", "─" * 20, "    decoded strings    ", "─" * 20, "x"])
        assert recovered[-1] == "x"

    def test_heading_text_as_a_static_string_is_not_a_heading(self, monkeypatch, tmp_path):
        """A binary can contain the string 'Decoded Strings': without the rule
        lines FLOSS draws around its headings it stays a static string."""
        from tools import scanner
        f = tmp_path / "x.exe"
        f.write_bytes(b"\0")
        static = ["Decoded Strings", "http://cdn.example.com/a", "GetProcAddress", "stack strings",
                  "FLOSS DECODED STRINGS (3)", "| tight strings |", "http://cdn.example.com/b"]
        decoded = ["http://203.0.113.77/gate.php"]
        monkeypatch.setattr(scanner, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_floss_stdout(static, decoded)))
        data = scanner.extract_strings(str(f))["data"]
        assert data["recovered_strings"] == decoded
        assert data["categories"]["urls"] == [
            "http://203.0.113.77/gate.php", "http://cdn.example.com/a", "http://cdn.example.com/b"]


# --- Volatility ---------------------------------------------------------------

def _vol_jsonl(rows: list[dict]) -> str:
    return "\n" + "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)


def _handle_row(i: int) -> dict:
    return {"GrantedAccess": "0x1f0003", "HandleValue": 4 * i, "Name": f"\\BaseNamedObjects\\obj{i}",
            "Offset": 0xE000_0000 + i, "PID": 4, "Process": "System", "Type": "Event", "__children": []}


VOL_BANNER = "Volatility 3 Framework 2.28.2\n"
# The kernel's PDB was identified, but its symbol table is not installed and
# --offline stopped the download.
VOL_OFFLINE_WARNING = (
    "WARNING  volatility3.framework.plugins: Automagic exception occurred: "
    "volatility3.framework.exceptions.OfflineException: Volatility 3 is offline: unable to access "
    "http://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/0F1E2D3C4B5A69788796A5B4C3D2E1F01/"
    "ntkrnlmp.pdb\n")
VOL_SYMBOLS_UNSATISFIED_STDOUT = (
    "\nUnsatisfied requirement plugins.PsList.kernel.symbol_table_name: \n"
    "\nA symbol table requirement was not fulfilled.  Please verify that:\n"
    "\tThe associated translation layer requirement was fulfilled\n"
    "\tYou have the correct symbol file for the requirement\n"
    "\tThe symbol file is under the correct directory or zip file\n"
    "\tThe symbol file is named appropriately or contains the correct banner\n\n")
VOL_SYMBOLS_UNSATISFIED_STDERR = (
    VOL_BANNER + VOL_OFFLINE_WARNING
    + "Unable to validate the plugin requirements: ['plugins.PsList.kernel.symbol_table_name']\n")
# A file Volatility cannot build a Windows memory layer from.
VOL_LAYER_UNSATISFIED_STDOUT = (
    "\nUnsatisfied requirement plugins.PsList.kernel.layer_name: \n"
    "Unsatisfied requirement plugins.PsList.kernel.symbol_table_name: \n"
    "\nA translation layer requirement was not fulfilled.  Please verify that:\n"
    "\tA file was provided to create this layer (by -f, --single-location or by config)\n"
    "\tThe file exists and is readable\n"
    "\tThe file is a valid memory image and was acquired cleanly\n"
    "\nA symbol table requirement was not fulfilled.  Please verify that:\n"
    "\tThe associated translation layer requirement was fulfilled\n"
    "\tYou have the correct symbol file for the requirement\n"
    "\tThe symbol file is under the correct directory or zip file\n"
    "\tThe symbol file is named appropriately or contains the correct banner\n\n")
VOL_LAYER_UNSATISFIED_STDERR = (
    VOL_BANNER + "Unable to validate the plugin requirements: "
    "['plugins.PsList.kernel.layer_name', 'plugins.PsList.kernel.symbol_table_name']\n")
# windows.netstat could not obtain the symbol table of tcpip.sys (with --offline,
# a tcpip.pdb that is not installed): it logs this, yields nothing, and the run
# (or the timeliner run it is part of) exits 0.
VOL_NETSTAT_NO_TCPIP = ("ERROR    volatility3.plugins.windows.netstat: Unable to locate symbols for the "
                        "memory image's tcpip module\n")
# A sub-plugin that raised while timeliner ran it: logged at INFO, run exits 0.
VOL_TIMELINER_SUBPLUGIN_RAISED = ("INFO     volatility3.plugins.timeliner: Exception occurred running plugin: "
                                  "NetStat: 'NoneType' object has no attribute 'DllBase'\n")
VOL_INFO_LINE = "INFO     volatility3.framework.automagic: Running automagic: KernelPDBScanner\n"
VOL_USAGE = "usage: vol [-h] [-c CONFIG] [--parallelism [{processes,threads,off}]] ... PLUGIN ...\n"
# Plugin name the installed Volatility does not have (argparse, exit 2): the
# message lists every plugin it has.
VOL_UNKNOWN_PLUGIN_STDERR = (
    VOL_USAGE + "vol: error: argument PLUGIN: invalid choice windows.malware.malfind.Malfind (choose from "
    + ", ".join(f"windows.plugin{i}.Plugin{i}" for i in range(200)) + ")\n")
VOL_UNRECOGNIZED_STDERR = VOL_USAGE + "vol: error: unrecognized arguments: --offline\n"

# The deprecated aliases among Volatility 3 2.28.2's Windows plugins: each is a
# deprecation.PluginRenameClass with a removal_date (volatility3/framework/plugins/
# windows/*.py), replaced by a windows.malware.* or windows.registry.* plugin.
VOL3_DEPRECATED_WINDOWS_ALIASES = {
    "windows.amcache.Amcache", "windows.cachedump.Cachedump",
    "windows.direct_system_calls.DirectSystemCalls", "windows.drivermodule.DriverModule",
    "windows.hashdump.Hashdump", "windows.hollowprocesses.HollowProcesses",
    "windows.indirect_system_calls.IndirectSystemCalls", "windows.ldrmodules.LdrModules",
    "windows.lsadump.Lsadump", "windows.malfind.Malfind", "windows.processghosting.ProcessGhosting",
    "windows.psxview.PsXView", "windows.scheduled_tasks.ScheduledTasks",
    "windows.skeleton_key_check.Skeleton_Key_Check", "windows.suspicious_threads.SuspiciousThreads",
    "windows.svcdiff.SvcDiff", "windows.unhooked_system_calls.unhooked_system_calls",
}


class TestVolatility:

    def _fake_vol(self, bindir, tmp_path, stdout_file):
        args_file = tmp_path / "vol-args.json"
        _install_fake_bin(bindir, "vol", (
            "import json\n"
            "argv = sys.argv[1:]\n"
            "odir = argv[argv.index('-o') + 1]\n"
            f"json.dump({{'argv': argv, 'odir_listing': os.listdir(odir)}}, open({str(args_file)!r}, 'w'))\n"
            f"sys.stdout.write(open({str(stdout_file)!r}).read())\n"))
        return args_file

    def test_jsonl_output_cut_at_the_cap_keeps_parsed_rows(self, tmp_path, bindir, monkeypatch):
        from tools import memory
        from parsers import common
        rows = [_handle_row(i) for i in range(400)]
        out = tmp_path / "vol.out"
        out.write_text(_vol_jsonl(rows))
        args_file = self._fake_vol(bindir, tmp_path, out)
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0")
        cap = len(_vol_jsonl(rows[:250])) + 40  # cut inside row 251
        monkeypatch.setattr(common, "MAX_RAW_OUTPUT_BYTES", cap)

        result = memory.analyze_memory(str(dump), "handles")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["total_results"] == 250
        assert data["truncated"] is True and data["raw_output_truncated"] is True
        assert any("lower bound" in w for w in data["warnings"])
        recorded = json.loads(args_file.read_text())
        assert recorded["argv"][:3] == ["-q", "-r", "jsonl"]
        scratch = recorded["argv"][recorded["argv"].index("-o") + 1]
        assert recorded["odir_listing"] == [] and not os.path.exists(scratch)  # fresh, then removed

    def test_unparseable_line_without_truncation_is_an_error(self, tmp_path, monkeypatch):
        from tools import memory
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0")
        bad = _vol_jsonl([_handle_row(1)]) + "{not json\n" + _vol_jsonl([_handle_row(2)])
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(stdout=bad))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "handles")
        assert result["status"] == "error" and "JSON Lines" in result["error"]

    @pytest.mark.parametrize("plugin,args", [
        ("timeliner", ["--create-bodyfile"]), ("timeliner", ["--create"]),
        ("timeliner", ["--record-config"]), ("timeliner", ["--rec"]),
        # Volatility pre-parses global options anywhere on the command line:
        ("banners", ["--log=/cases/C1/evidence/mem.raw"]), ("banners", ["-l", "/cases/C1/evidence/mem.raw"]),
        ("banners", ["--lo=x"]), ("pslist", ["--plugin-dirs", "/tmp/x"]), ("pslist", ["-p", "/tmp/x"]),
        ("pslist", ["--cache-path", "/tmp/x"]), ("pslist", ["--save-config", "c.json"]),
        ("pslist", ["--write-config"]), ("pslist", ["-o", "/tmp"]),
        ("dlllist", ["--name", "--log=/tmp/x"]),  # a "value" that is really an option
        ("dlllist", ["--na", "x"]),  # abbreviations are not accepted
        ("netscan", ["--pid", "4"])])  # an option of another plugin
    def test_write_and_global_options_refused(self, tmp_path, monkeypatch, plugin, args):
        from tools import memory
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0")
        monkeypatch.setattr(memory, "safe_subprocess", _must_not_run)
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), plugin, extra_args=args)
        assert result["status"] == "error"
        assert "not allowed" in result["error"]

    def test_allowlisted_plugin_options_pass(self, tmp_path, monkeypatch):
        from tools import memory
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0")
        seen = {}

        def fake(binary, args, **kwargs):
            seen["args"] = args
            return _fake_result(stdout=_vol_jsonl([]))

        monkeypatch.setattr(memory, "safe_subprocess", fake)
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "dlllist", pid=1044,
                                       extra_args=["--name", "evil.*", "--ignore-case", "--base=0x400000"])
        assert result["status"] == "success"
        assert seen["args"][-6:] == ["--pid", "1044", "--name", "evil.*", "--ignore-case", "--base=0x400000"]

    def test_empty_timeliner_result_carries_a_symbols_warning(self, tmp_path, monkeypatch):
        from tools import memory
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0")
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(stdout=_vol_jsonl([])))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        data = memory.analyze_memory(str(dump), "timeliner")["data"]
        assert data["total_results"] == 0 and any("symbols" in w for w in data["warnings"])

    def test_real_volatility_timeliner_writes_nothing_to_cwd(self, tmp_path, monkeypatch):
        """End to end with the installed Volatility 3, if any (skipped otherwise)."""
        from tools import memory
        venv_bin = os.path.dirname(sys.executable)
        if os.path.exists(os.path.join(venv_bin, "vol")):
            monkeypatch.setenv("PATH", venv_bin + os.pathsep + os.environ.get("PATH", ""))
        try:
            memory._vol_binary()
        except Exception:
            pytest.skip("Volatility 3 not installed")
        cwd = tmp_path / "cwd"
        cwd.mkdir()
        monkeypatch.chdir(cwd)
        dump = tmp_path / "zero.raw"
        dump.write_bytes(b"\0" * (1024 * 1024))
        refused = memory.analyze_memory(str(dump), "timeliner", extra_args=["--create-bodyfile"])
        assert refused["status"] == "error"
        result = memory.analyze_memory(str(dump), "timeliner")
        assert result["status"] == "success", result.get("error")
        assert result["data"]["total_results"] == 0 and result["data"]["warnings"]
        assert list(cwd.iterdir()) == []


class TestVolatilityOffline:
    """Volatility never reaches the network (it would download symbol tables from
    Microsoft's symbol server), and every way a run fails is an explicit error."""

    @pytest.fixture
    def dump(self, tmp_path):
        path = tmp_path / "mem.raw"
        path.write_bytes(b"\0" * 4096)
        return path

    def _record_argv(self, bindir, tmp_path):
        argv_file = tmp_path / "vol-argv.json"
        _install_fake_bin(bindir, "vol", (
            "import json\n"
            f"json.dump(sys.argv[1:], open({str(argv_file)!r}, 'w'))\n"
            "sys.stdout.write('\\n')\n"))
        return argv_file

    @pytest.mark.parametrize("tool", ["analyze_memory", "dump_process_memory"])
    def test_offline_is_passed_before_the_plugin_name(self, tmp_path, bindir, dump, tool):
        """--offline is a global option: argparse accepts it only before the plugin
        name (volatility3/cli/__init__.py adds it to the top-level parser)."""
        from tools import memory
        argv_file = self._record_argv(bindir, tmp_path)
        case = tmp_path / "case"
        if tool == "analyze_memory":
            result = memory.analyze_memory(str(dump), "malfind", case_dir=str(case))
            plugin = "windows.malware.malfind.Malfind"
        else:
            result = memory.dump_process_memory(str(dump), 4, str(tmp_path / "out"), case_dir=str(case))
            plugin = "windows.memmap.Memmap"
        assert result["status"] == "success", result.get("error")
        argv = json.loads(argv_file.read_text())
        assert argv.count("--offline") == 1 and argv.index("--offline") < argv.index(plugin)
        assert "-u" not in argv and not any(a.startswith("--remote-isf-url") for a in argv)
        assert "--offline" in _audit_entries(case)[-1]["command"]  # the audit log shows it ran offline

    @pytest.mark.parametrize("args", [["-u", "http://example.invalid/isf"], ["--remote-isf-url=x"],
                                      ["--symbol-dirs", "/tmp/x"], ["-s", "/tmp/x"], ["--clear-cache"]])
    def test_options_that_reach_the_network_or_change_symbols_are_refused(self, dump, monkeypatch, args):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", _must_not_run)
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "pslist", extra_args=args)
        assert result["status"] == "error" and "not allowed" in result["error"]

    def test_missing_symbols_is_an_explicit_error(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=VOL_SYMBOLS_UNSATISFIED_STDOUT, stderr=VOL_SYMBOLS_UNSATISFIED_STDERR, exit_code=1))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "pslist")
        assert result["status"] == "error" and result["data"] is None
        assert result["error_kind"] == "symbols_unavailable"
        assert "no symbol table" in result["error"] and "--offline" in result["error"]
        assert "windows.zip" in result["error"]
        assert result["execution_id"] == "EXEC-test-0001"

    def test_missing_symbols_without_the_offline_warning_is_still_explicit(self, dump, monkeypatch):
        """No PDB download was attempted (e.g. a symbol table that is never
        downloaded), but Volatility still reports the unsatisfied symbol table."""
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=VOL_SYMBOLS_UNSATISFIED_STDOUT, exit_code=1,
            stderr=VOL_BANNER + "Unable to validate the plugin requirements: "
                                "['plugins.PsList.kernel.symbol_table_name']\n"))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        assert memory.analyze_memory(str(dump), "pslist")["error_kind"] == "symbols_unavailable"

    def test_unreadable_image_is_not_reported_as_missing_symbols(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=VOL_LAYER_UNSATISFIED_STDOUT, stderr=VOL_LAYER_UNSATISFIED_STDERR, exit_code=1))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "pslist")
        assert result["status"] == "error" and result["error_kind"] == "memory_layer_unavailable"
        assert "could not build a memory layer" in result["error"]

    def test_timeliner_that_skipped_everything_for_missing_symbols_is_an_error(self, dump, monkeypatch):
        """timeliner exits 0 with no rows when every sub-plugin lacked symbols."""
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_vol_jsonl([]), stderr=VOL_BANNER + VOL_OFFLINE_WARNING * 3))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "timeliner")
        assert result["status"] == "error" and result["error_kind"] == "symbols_unavailable"
        assert "not an empty timeline" in result["error"]

    def test_timeliner_with_some_rows_flags_the_skipped_plugins(self, dump, monkeypatch):
        from tools import memory
        row = {"Plugin": "Banners", "Description": "x", "Created Date": None, "__children": []}
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_vol_jsonl([row]), stderr=VOL_BANNER + VOL_OFFLINE_WARNING))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        data = memory.analyze_memory(str(dump), "timeliner")["data"]
        assert data["total_results"] == 1
        assert any("incomplete" in w and "symbol table" in w for w in data["warnings"])

    def test_timeliner_runs_verbose_and_other_plugins_do_not(self, tmp_path, bindir, dump):
        """timeliner logs a failed sub-plugin at INFO only, so it runs with -v (a
        global option, before the plugin name)."""
        from tools import memory
        argv_file = self._record_argv(bindir, tmp_path)
        assert memory.analyze_memory(str(dump), "timeliner")["status"] == "success"
        argv = json.loads(argv_file.read_text())
        assert argv.count("-v") == 1 and argv.index("-v") < argv.index("timeliner.Timeliner")
        assert memory.analyze_memory(str(dump), "pslist")["status"] == "success"
        assert "-v" not in json.loads(argv_file.read_text())

    def test_timeliner_missing_netstat_events_is_flagged(self, tmp_path, bindir, dump):
        """netstat cannot load tcpip.pdb offline: it logs an ERROR, yields nothing
        and timeliner exits 0. The network events are missing, and the response
        says so (end to end through safe_subprocess and the audit log)."""
        from tools import memory
        row = {"Plugin": "PsList", "Description": "Process: 4 System",
               "Created Date": "2024-01-01T00:00:00+00:00", "__children": []}
        _install_fake_bin(bindir, "vol", (
            f"sys.stdout.write({_vol_jsonl([row])!r})\n"
            f"sys.stderr.write({VOL_BANNER + VOL_INFO_LINE + VOL_NETSTAT_NO_TCPIP!r})\n"))
        case = tmp_path / "case"
        result = memory.analyze_memory(str(dump), "timeliner", case_dir=str(case))
        assert result["status"] == "success"
        data = result["data"]
        assert data["total_results"] == 1
        warning = " ".join(data["warnings"])
        assert "timeliner is incomplete" in warning and "windows.netstat" in warning
        assert "tcpip" in warning and "netscan" in warning
        assert data["volatility_messages"] == [{
            "level": "ERROR", "logger": "volatility3.plugins.windows.netstat", "count": 1,
            "message": "Unable to locate symbols for the memory image's tcpip module"}]
        assert _audit_entries(case)[-1]["execution_id"] == result["execution_id"]

    def test_timeliner_sub_plugin_that_raised_is_flagged(self, dump, monkeypatch):
        from tools import memory
        row = {"Plugin": "PsList", "Description": "x", "Created Date": None, "__children": []}
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_vol_jsonl([row]), stderr=VOL_BANNER + VOL_INFO_LINE + VOL_TIMELINER_SUBPLUGIN_RAISED))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        data = memory.analyze_memory(str(dump), "timeliner")["data"]
        assert data["total_results"] == 1
        assert any("timeliner is incomplete" in w and "NetStat: 'NoneType' object" in w
                   for w in data["warnings"])
        assert "volatility_messages" not in data  # INFO lines are not quoted

    def test_timeliner_with_offline_refusal_and_netstat_error_reports_both(self, dump, monkeypatch):
        from tools import memory
        row = {"Plugin": "Banners", "Description": "x", "Created Date": None, "__children": []}
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_vol_jsonl([row]), stderr=VOL_BANNER + VOL_OFFLINE_WARNING + VOL_NETSTAT_NO_TCPIP))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        data = memory.analyze_memory(str(dump), "timeliner")["data"]
        assert any("skipped the sub-plugins" in w for w in data["warnings"])
        assert any("windows.netstat" in w for w in data["warnings"])
        assert sum("windows.zip" in w for w in data["warnings"]) == 1  # the install advice once
        assert {m["level"] for m in data["volatility_messages"]} == {"WARNING", "ERROR"}

    def test_errors_logged_by_a_successful_plugin_are_warnings(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_vol_jsonl([_handle_row(1)]),
            stderr=VOL_BANNER + VOL_NETSTAT_NO_TCPIP + VOL_NETSTAT_NO_TCPIP))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        data = memory.analyze_memory(str(dump), "handles")["data"]
        assert any("may be incomplete" in w for w in data["warnings"])
        assert data["volatility_messages"][0]["count"] == 2

    def test_volatility_messages_are_capped(self, dump, monkeypatch):
        from tools import memory
        stderr = "".join(f"ERROR    volatility3.plugins.windows.x: problem {i} " + "y" * 1000 + "\n"
                         for i in range(100))
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=_vol_jsonl([_handle_row(1)]), stderr=stderr))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        messages = memory.analyze_memory(str(dump), "handles")["data"]["volatility_messages"]
        assert len(messages) == memory._MAX_VOL_MESSAGES
        assert all(len(m["message"]) <= memory._MAX_VOL_MESSAGE_CHARS for m in messages)

    def test_info_lines_are_left_out_of_failure_messages(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stderr=VOL_BANNER + VOL_INFO_LINE * 50 + "Volatility experienced a layer-related issue: x\n"
                   + VOL_INFO_LINE * 50, exit_code=1))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "timeliner")
        assert result["error_kind"] == "volatility_failed" and "layer-related issue" in result["error"]
        assert "Running automagic" not in result["error"]

    def test_dump_that_logged_errors_says_so(self, tmp_path, dump, monkeypatch):
        from tools import memory
        out = tmp_path / "out"

        def fake(binary, args, **kwargs):
            (out / "pid.4.0x1000.dmp").write_bytes(b"x")
            return _fake_result(stderr=VOL_BANNER + "ERROR    volatility3.plugins.windows.memmap: "
                                                    "Unable to write pid.4.0x2000.dmp\n")

        monkeypatch.setattr(memory, "safe_subprocess", fake)
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        data = memory.dump_process_memory(str(dump), 4, str(out))["data"]
        assert data["total_files"] == 1 and "may be incomplete" in data["warning"]
        assert data["volatility_messages"][0]["logger"] == "volatility3.plugins.windows.memmap"

    def test_symbols_help_names_the_versions_that_search_the_cache_folder(self):
        """Volatility 3 searches <cache>/symbols only from 2.28.0 (constants.
        SYMBOL_BASEPATHS); 2.26.2 and 2.27.0 search the installation only."""
        from tools import memory
        assert "volatility3/symbols" in memory.SYMBOLS_HELP
        assert "2.28.0 and later also search" in memory.SYMBOLS_HELP
        assert "2.26.2 and 2.27.0 do not" in memory.SYMBOLS_HELP

    def test_unknown_plugin_is_explicit_and_names_the_plugin(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stderr=VOL_UNKNOWN_PLUGIN_STDERR, exit_code=2))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "malfind")
        assert result["status"] == "error" and result["error_kind"] == "unknown_plugin"
        assert "no plugin named 'windows.malware.malfind.Malfind'" in result["error"]
        assert "2.26.2" in result["error"]
        assert "windows.plugin199" not in result["error"]  # the full plugin list is not quoted

    def test_rejected_arguments_are_explicit(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stderr=VOL_UNRECOGNIZED_STDERR, exit_code=2))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "pslist")
        assert result["error_kind"] == "rejected_arguments" and "--offline" in result["error"]

    def test_other_failures_show_stderr_and_stdout(self, dump, monkeypatch):
        from tools import memory
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout="partial", stderr="Volatility experienced a layer-related issue: x", exit_code=1))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.analyze_memory(str(dump), "pslist")
        assert result["error_kind"] == "volatility_failed"
        assert "layer-related issue" in result["error"] and "stdout: partial" in result["error"]

    def test_evidence_text_in_rows_cannot_imitate_volatility_messages(self, dump, monkeypatch):
        """Rows come from the evidence; Volatility's own messages start a line."""
        from tools import memory
        planted = {"PID": 4, "Args": "A symbol table requirement was not fulfilled "
                                    "Volatility 3 is offline: unable to access x", "__children": []}
        stdout = _vol_jsonl([planted])
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=stdout, stderr=VOL_BANNER + "Volatility experienced a layer-related issue: x\n", exit_code=1))
        assert memory.analyze_memory(str(dump), "cmdline")["error_kind"] == "volatility_failed"
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stdout=stdout, stderr=VOL_BANNER))
        data = memory.analyze_memory(str(dump), "timeliner")["data"]
        assert data["total_results"] == 1 and "warnings" not in data

    def test_dump_reports_every_failed_attempt(self, tmp_path, dump, monkeypatch):
        from tools import memory
        stderrs = iter(["memmap: Volatility experienced a layer-related issue", "pslist: no such process"])
        monkeypatch.setattr(memory, "safe_subprocess", lambda *a, **k: _fake_result(
            stderr=next(stderrs), exit_code=1))
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.dump_process_memory(str(dump), 4, str(tmp_path / "out"))
        assert result["status"] == "error" and result["error_kind"] == "volatility_failed"
        assert "windows.memmap.Memmap" in result["error"] and "layer-related issue" in result["error"]
        assert "windows.pslist.PsList" in result["error"] and "no such process" in result["error"]

    def test_dump_without_symbols_is_explicit_and_not_retried(self, tmp_path, dump, monkeypatch):
        from tools import memory
        calls = []

        def fake(binary, args, **kwargs):
            calls.append(args)
            return _fake_result(stdout=VOL_SYMBOLS_UNSATISFIED_STDOUT, stderr=VOL_SYMBOLS_UNSATISFIED_STDERR,
                                exit_code=1)

        monkeypatch.setattr(memory, "safe_subprocess", fake)
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        result = memory.dump_process_memory(str(dump), 4, str(tmp_path / "out"))
        assert result["status"] == "error" and result["error_kind"] == "symbols_unavailable"
        assert len(calls) == 1  # pslist --dump would fail the same way

    def test_plugin_names_are_current_volatility3_names(self):
        """No allowlisted name is a deprecated alias of Volatility 3 2.28.2, and the
        malware plugins use their windows.malware.* paths."""
        from tools import memory
        used = set(memory.ALLOWED_PLUGINS.values()) | set(memory.DUMP_PLUGINS)
        assert used.isdisjoint(VOL3_DEPRECATED_WINDOWS_ALIASES)
        assert memory.ALLOWED_PLUGINS["malfind"] == "windows.malware.malfind.Malfind"
        assert memory.ALLOWED_PLUGINS["ldrmodules"] == "windows.malware.ldrmodules.LdrModules"


# --- Audit trail --------------------------------------------------------------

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
        entry = _audit_entries(case)[-1]
        assert raw.read_bytes() == bytes(range(256))
        assert entry["output_sha256"] == hashlib.sha256(raw.read_bytes()).hexdigest() == res["sha256"]

    def test_in_process_output_persisted_and_hash_verifiable(self, tmp_path):
        from parsers.common import record_in_process_execution
        case = tmp_path / "case"
        text = '{"findings": ["Ünïcödé sign-in from 203.0.113.9"]}'
        exec_id, sha = record_in_process_execution(
            case_dir=str(case), tool_name="probe", command=["probe"], output_text=text)
        raw = (case / "logs" / "raw" / f"{exec_id}.out").read_bytes()
        entry = _audit_entries(case)[-1]
        assert raw == text.encode("utf-8")
        assert hashlib.sha256(raw).hexdigest() == sha == entry["output_sha256"]
        assert entry["output_length"] == len(raw)  # bytes, not characters

    def test_subprocess_stdin_is_devnull(self, tmp_path, monkeypatch):
        """Call contract for both the captured and the streamed path: the child
        never inherits the server's stdin (the MCP JSON-RPC pipe)."""
        if shutil.which("cat") is None:
            pytest.skip("cat not available")
        from parsers import common
        f = tmp_path / "x.txt"
        f.write_text("hello")
        calls = []
        real_run = subprocess.run

        def recorder(*args, **kwargs):
            calls.append(kwargs)
            return real_run(*args, **kwargs)

        monkeypatch.setattr(common.subprocess, "run", recorder)
        common.safe_subprocess("cat", [str(f)])
        common.safe_subprocess("cat", [str(f)], stdout_path=str(tmp_path / "copy.txt"))
        assert len(calls) == 2
        assert all(kw.get("stdin") is subprocess.DEVNULL for kw in calls)

    def test_subprocess_does_not_read_an_inherited_open_pipe(self):
        """Behavioral check that does not depend on pytest's capture mode: a
        child interpreter whose stdin is an open pipe (like the MCP server's)
        runs `cat` with no arguments through safe_subprocess."""
        if shutil.which("cat") is None:
            pytest.skip("cat not available")
        code = (f"import sys; sys.path.insert(0, {MCP_DIR!r})\n"
                "from parsers.common import safe_subprocess\n"
                "r = safe_subprocess('cat', [], timeout=5)\n"
                "print('EMPTY' if r['stdout'] == '' and r['exit_code'] == 0 else 'GOT')\n")
        proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out = proc.stdout.read()  # stdin is never written to or closed meanwhile
            proc.wait(timeout=30)
        finally:
            proc.stdin.close()
            proc.stderr.close()
            proc.stdout.close()
        assert out.strip() == b"EMPTY"  # without DEVNULL, cat blocks and safe_subprocess times out


# --- Hash-chained audit log, failed runs audited -----------------------------

AUDIT_VERIFY = Path(MCP_DIR) / "audit_verify.py"
ENTRY_FIELDS = {"execution_id", "timestamp", "tool_name", "command", "exit_code", "output_sha256",
                "output_length", "duration_seconds", "truncated"}


def _audit_lines(case: Path) -> list[bytes]:
    return (case / "logs" / "tool-execution.jsonl").read_bytes().splitlines(keepends=True)


def _verify_cli(log: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(AUDIT_VERIFY), str(log), *args],
                          capture_output=True, text=True, timeout=60)


class TestAuditChain:

    def _three_entries(self, tmp_path) -> Path:
        from parsers.common import record_in_process_execution, safe_subprocess
        case = tmp_path / "case"
        f = tmp_path / "x.txt"
        f.write_text("hello")
        safe_subprocess("cat", [str(f)], case_dir=str(case), tool_name="probe")
        record_in_process_execution(case_dir=str(case), tool_name="probe", command=["probe", "Ünï\u2028cödé"],
                                    output_text="sign-in from 203.0.113.9")
        safe_subprocess("cat", [str(f)], case_dir=str(case), tool_name="probe",
                        stdout_path=str(tmp_path / "copy.txt"))
        return case

    def test_entries_are_chained_ascii_and_keep_their_fields(self, tmp_path):
        from parsers.common import GENESIS_HASH, verify_audit_log
        case = self._three_entries(tmp_path)
        raw = (case / "logs" / "tool-execution.jsonl").read_bytes()
        assert all(b < 0x80 for b in raw)  # ensure_ascii: no raw U+2028 or other non-ASCII
        entries = _audit_entries(case)
        assert len(entries) == 3 and all(ENTRY_FIELDS <= e.keys() for e in entries)
        assert entries[1]["command"] == ["probe", "Ünï\u2028cödé"]
        assert entries[0]["prev_hash"] == GENESIS_HASH
        assert [e["prev_hash"] for e in entries[1:]] == [e["entry_hash"] for e in entries[:-1]]
        assert verify_audit_log(str(case / "logs" / "tool-execution.jsonl")) == (
            True, 3, "chain intact", entries[-1]["entry_hash"])

    def test_hard_link_at_an_audit_path_is_refused(self, tmp_path):
        """O_NOFOLLOW stops only symlinks: a hard link from the audit log to an evidence file is
        refused, so the server never appends entries to that file."""
        from parsers.common import ToolExecutionError, record_in_process_execution
        case = tmp_path / "case"
        (case / "logs").mkdir(parents=True)
        evidence = tmp_path / "evidence.bin"
        evidence.write_bytes(b"EVIDENCE")
        os.link(evidence, case / "logs" / "tool-execution.jsonl")
        with pytest.raises(ToolExecutionError, match="single link"):
            record_in_process_execution(case_dir=str(case), tool_name="probe", command=["probe"],
                                        output_text="x")
        assert evidence.read_bytes() == b"EVIDENCE"

    def test_edited_entry_is_detected(self, tmp_path):
        case = self._three_entries(tmp_path)
        log = case / "logs" / "tool-execution.jsonl"
        lines = _audit_lines(case)
        entry = json.loads(lines[1])
        entry["output_sha256"] = "0" * 64
        lines[1] = json.dumps(entry).encode() + b"\n"
        log.write_bytes(b"".join(lines))
        proc = _verify_cli(log)
        assert proc.returncode == 1 and "line 2" in proc.stdout and "modified" in proc.stdout

    def test_deleted_middle_entry_is_detected(self, tmp_path):
        case = self._three_entries(tmp_path)
        log = case / "logs" / "tool-execution.jsonl"
        lines = _audit_lines(case)
        log.write_bytes(lines[0] + lines[2])
        proc = _verify_cli(log)
        assert proc.returncode == 1 and "line 2" in proc.stdout and "prev_hash" in proc.stdout

    def test_entries_cut_from_the_end_need_a_recorded_head(self, tmp_path):
        case = self._three_entries(tmp_path)
        log = case / "logs" / "tool-execution.jsonl"
        head = _verify_cli(log, "--head")
        assert head.returncode == 0
        count, head_hash = head.stdout.split()
        assert count == "3"
        assert _verify_cli(log, "--expect-head", count, head_hash).returncode == 0
        log.write_bytes(b"".join(_audit_lines(case)[:2]))
        assert _verify_cli(log).returncode == 0  # the chain alone cannot see this
        proc = _verify_cli(log, "--expect-head", count, head_hash)
        assert proc.returncode == 1 and "removed from the end" in proc.stdout

    def test_entry_longer_than_the_tail_read_chunk_is_chained(self, tmp_path):
        """The previous entry is found by searching back for its start, however long it is."""
        from parsers.common import record_in_process_execution, verify_audit_log
        case = tmp_path / "case"
        record_in_process_execution(case_dir=str(case), tool_name="probe", command=["a" * 300_000],
                                    output_text="x")
        record_in_process_execution(case_dir=str(case), tool_name="probe", command=["b"], output_text="y")
        ok, count, message, _ = verify_audit_log(str(case / "logs" / "tool-execution.jsonl"))
        assert (ok, count) == (True, 2), message

    def test_concurrent_writers_keep_one_chain(self, tmp_path):
        """Several server processes appending to one case log: every entry is whole,
        and none chains onto an entry another writer also chained onto."""
        case = tmp_path / "case"
        code = (f"import sys; sys.path.insert(0, {MCP_DIR!r})\n"
                "from parsers.common import record_in_process_execution\n"
                "for i in range(40):\n"
                f"    record_in_process_execution(case_dir={str(case)!r}, tool_name='w', "
                "command=['w', 'x' * 5000], output_text=str(i))\n")
        procs = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(6)]
        assert [p.wait(timeout=120) for p in procs] == [0] * 6
        proc = _verify_cli(case / "logs" / "tool-execution.jsonl")
        assert proc.returncode == 0 and proc.stdout.startswith("OK: 240 entries"), proc.stdout

    def test_symlinked_audit_log_is_refused(self, tmp_path):
        from parsers.common import ToolExecutionError, safe_subprocess
        case = tmp_path / "case"
        (case / "logs").mkdir(parents=True)
        target = tmp_path / "elsewhere.txt"
        target.write_bytes(b"not a log")
        (case / "logs" / "tool-execution.jsonl").symlink_to(target)
        with pytest.raises(ToolExecutionError, match="audit log"):
            safe_subprocess("cat", ["/dev/null"], case_dir=str(case), tool_name="probe")
        assert target.read_bytes() == b"not a log"

    def test_case_dir_inside_evidence_writes_nothing_there(self, tmp_path, evidence_dir):
        from parsers.common import ToolExecutionError, safe_subprocess
        with pytest.raises(ToolExecutionError, match="evidence"):
            safe_subprocess("cat", ["/dev/null"], case_dir=str(evidence_dir / "case"), tool_name="probe")
        assert list(evidence_dir.iterdir()) == []


class TestFailedRunsAreAudited:

    def test_missing_binary_is_logged(self, tmp_path):
        from parsers.common import ToolExecutionError, safe_subprocess, verify_audit_log
        case = tmp_path / "case"
        with pytest.raises(ToolExecutionError, match="Binary not found") as err:
            safe_subprocess("valkyrie-no-such-tool", ["-x"], case_dir=str(case), tool_name="probe")
        entry = _audit_entries(case)[-1]
        assert entry["execution_id"] == err.value.execution_id
        assert entry["exit_code"] is None and entry["output_sha256"] is None
        assert "Binary not found" in entry["error"] and entry["command"] == ["valkyrie-no-such-tool", "-x"]
        assert ENTRY_FIELDS <= entry.keys()
        assert verify_audit_log(str(case / "logs" / "tool-execution.jsonl"))[0]

    @pytest.mark.parametrize("streamed", [False, True])
    def test_timeout_is_logged(self, tmp_path, bindir, streamed):
        from parsers.common import ToolExecutionError, safe_subprocess
        _install_fake_bin(bindir, "slowtool", "sys.stdout.write('partial'); sys.stdout.flush(); time.sleep(30)")
        case = tmp_path / "case"
        out = tmp_path / "out"
        out.mkdir()
        kwargs = {"stdout_path": str(out / "x.bin")} if streamed else {}
        with pytest.raises(ToolExecutionError, match="timed out") as err:
            safe_subprocess("slowtool", [], timeout=2, case_dir=str(case), tool_name="probe", **kwargs)
        entry = _audit_entries(case)[-1]
        assert entry["execution_id"] == err.value.execution_id
        assert entry["exit_code"] is None and "timed out" in entry["error"]
        assert entry["output_sha256"] is None and entry["duration_seconds"] >= 2
        if streamed:
            assert entry["output_path"] is None and list(out.iterdir()) == []

    def test_no_execution_id_without_a_case_dir(self):
        """Without a case directory nothing is logged, so the error must not cite an id."""
        from parsers.common import ToolExecutionError, safe_subprocess
        with pytest.raises(ToolExecutionError, match="Binary not found") as err:
            safe_subprocess("valkyrie-no-such-tool", [], case_dir=None, tool_name="probe")
        assert err.value.execution_id is None

    @pytest.mark.parametrize("tool", ["analyze_memory", "dump_process_memory"])
    def test_missing_volatility_is_logged(self, tmp_path, monkeypatch, tool):
        """With no Volatility on PATH, the failed run still goes through safe_subprocess and is
        written to the audit log."""
        from parsers.common import ToolExecutionError
        from tools import memory
        case = tmp_path / "case"
        monkeypatch.setattr(memory.shutil, "which", lambda name: None)
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0" * 4096)
        with pytest.raises(ToolExecutionError, match="Binary not found") as err:
            if tool == "analyze_memory":
                memory.analyze_memory(str(dump), "pslist", case_dir=str(case))
            else:
                memory.dump_process_memory(str(dump), 4, str(tmp_path / "out"), case_dir=str(case))
        entry = _audit_entries(case)[-1]
        assert entry["execution_id"] == err.value.execution_id
        assert entry["exit_code"] is None and entry["command"][0] == memory.VOL_BINARIES[0]

    def test_server_error_cites_the_failed_run(self, tmp_path, bindir, monkeypatch, server_case):
        import asyncio
        import server
        case = server_case
        monkeypatch.setenv("PATH", str(bindir))  # no mmls
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\0")
        result = json.loads(asyncio.run(server.handle_tool_call("get_partition_layout",
                                                                {"image_path": str(img)})))
        assert result["status"] == "error" and "Binary not found" in result["error"]
        assert result["execution_id"] == _audit_entries(case)[-1]["execution_id"]
