"""
VALKYRIE — Parser Test Suite

Tests the MCP server parsers against sample tool outputs. The samples in
tests/sample_outputs/ are hand-written to imitate each tool's output; they
are not captures from a real run. These tests run WITHOUT forensic tools installed:
they feed the samples through the parsers and check the structured result.

Run: python -m pytest tests/test_parsers.py -v
"""

import json
import os
import shlex
import sys
from pathlib import Path

# Add mcp-server to path for imports
MCP_DIR = str(Path(__file__).parent.parent / "mcp-server")
sys.path.insert(0, MCP_DIR)

import pytest

SAMPLE_DIR = Path(__file__).parent / "sample_outputs"


def _read_sample(name: str) -> str:
    return (SAMPLE_DIR / name).read_text(encoding="utf-8")


# ============================================================================
# parsers/common.py tests
# ============================================================================

class TestCommonParsers:

    def test_compute_sha256_string(self):
        from parsers.common import compute_sha256
        result = compute_sha256("test")
        assert len(result) == 64
        assert result == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

    def test_compute_sha256_bytes(self):
        from parsers.common import compute_sha256
        result = compute_sha256(b"test")
        assert len(result) == 64

    def test_parse_csv_output_basic(self):
        from parsers.common import parse_csv_output
        csv_data = "Name,Size,Type\nfile1.exe,1024,executable\nfile2.dll,2048,library\n"
        result = parse_csv_output(csv_data)
        assert result["total_rows"] == 2
        assert result["columns"] == ["Name", "Size", "Type"]
        assert len(result["rows"]) == 2
        assert result["rows"][0]["Name"] == "file1.exe"
        assert result["rows"][1]["Size"] == "2048"
        assert result["truncated"] is False

    def test_parse_csv_output_truncation(self):
        from parsers.common import parse_csv_output
        rows = "Col1,Col2\n" + "\n".join(f"val{i},data{i}" for i in range(1000))
        result = parse_csv_output(rows, max_rows=100)
        assert result["total_rows"] == 1000
        assert len(result["rows"]) == 100
        assert result["truncated"] is True

    def test_parse_csv_output_empty(self):
        from parsers.common import parse_csv_output
        result = parse_csv_output("")
        assert result["total_rows"] == 0
        assert result["rows"] == []

    def test_parse_csv_output_tsv(self):
        from parsers.common import parse_csv_output
        tsv = "PID\tName\n1234\texplorer.exe\n"
        result = parse_csv_output(tsv, delimiter="\t")
        assert result["rows"][0]["PID"] == "1234"
        assert result["rows"][0]["Name"] == "explorer.exe"

    def test_parse_line_output(self):
        from parsers.common import parse_line_output
        lines = "line1\nline2\nline3\n\nline4\n"
        result = parse_line_output(lines)
        assert result["total_lines"] == 4  # empty line excluded
        assert len(result["lines"]) == 4

    def test_parse_line_output_truncation(self):
        from parsers.common import parse_line_output
        lines = "\n".join(f"line{i}" for i in range(1000))
        result = parse_line_output(lines, max_rows=50)
        assert result["total_lines"] == 1000
        assert len(result["lines"]) == 50
        assert result["truncated"] is True

    def test_truncate_rows(self):
        from parsers.common import truncate_rows
        rows = [{"id": i} for i in range(1000)]
        result = truncate_rows(rows, max_rows=100)
        assert result["total_rows"] == 1000
        assert len(result["rows"]) == 100
        assert result["truncated"] is True
        assert "summary" in result

    def test_build_tool_response_success(self):
        from parsers.common import build_tool_response
        resp = build_tool_response(
            tool_name="test_tool",
            data={"key": "value"},
            evidence_file="disk.E01",
            output_sha256="abc123",
        )
        assert resp["status"] == "success"
        assert resp["tool"] == "test_tool"
        assert resp["data"]["key"] == "value"
        assert resp["evidence_file"] == "disk.E01"
        assert "timestamp" in resp

    def test_build_tool_response_error(self):
        from parsers.common import build_tool_response
        resp = build_tool_response(
            tool_name="test_tool",
            data=None,
            error="Something went wrong",
        )
        assert resp["status"] == "error"
        assert resp["error"] == "Something went wrong"
        assert resp["data"] is None


# ============================================================================
# denylist.py tests
# ============================================================================

class TestDenylist:

    def test_blocked_binaries(self):
        import denylist
        for cmd in ["rm", "dd", "shred", "wget", "curl", "ssh", "bash", "python"]:
            result = denylist.check_binary(cmd)
            assert result is not None, f"{cmd} should be blocked"

    def test_allowed_binaries(self):
        import denylist
        for cmd in ["mmls", "fls", "icat", "vol", "yara", "strings", "grep", "cat"]:
            result = denylist.check_binary(cmd)
            assert result is None, f"{cmd} should be allowed"

    def test_path_stripping(self):
        import denylist
        assert denylist.check_binary("/usr/bin/rm") is not None
        assert denylist.check_binary("/usr/local/bin/mmls") is None
        assert denylist.check_binary("C:\\Windows\\system32\\cmd.exe") is not None

    def test_case_insensitive(self):
        import denylist
        assert denylist.check_binary("RM") is not None
        assert denylist.check_binary("Wget") is not None

    def test_sed_inplace_blocked(self):
        import denylist
        assert denylist.check_arguments("sed", ["-i", "s/a/b/"]) is not None
        assert denylist.check_arguments("sed", ["-e", "s/a/b/"]) is None

    def test_find_exec_blocked(self):
        import denylist
        assert denylist.check_arguments("find", ["/tmp", "-name", "*.txt", "-exec", "rm"]) is not None
        assert denylist.check_arguments("find", ["/tmp", "-name", "*.txt", "-delete"]) is not None
        assert denylist.check_arguments("find", ["/tmp", "-name", "*.txt"]) is None

    def test_tar_extract_blocked(self):
        import denylist
        assert denylist.check_arguments("tar", ["-x", "-f", "archive.tar"]) is not None
        assert denylist.check_arguments("tar", ["-tf", "archive.tar"]) is None  # listing is fine

    def test_awk_system_blocked(self):
        import denylist
        assert denylist.check_arguments("awk", ["{ system(\"rm -rf /\") }"]) is not None
        assert denylist.check_arguments("awk", ["{ print $1 }"]) is None

    def test_write_path_protection(self):
        import denylist
        denylist.register_evidence_path("/cases/CASE-001/evidence")
        assert denylist.check_write_path("/cases/CASE-001/evidence/disk.E01") is not None
        assert denylist.check_write_path("/cases/CASE-001/analysis/output.json") is None
        # Cleanup
        denylist.BLOCKED_WRITE_PATHS.discard("/cases/CASE-001/evidence")


# ============================================================================
# Disk parser tests (mmls, fls)
# ============================================================================

class TestDiskParsers:

    def test_parse_mmls_output(self):
        from tools.disk import _parse_mmls_output
        raw = _read_sample("mmls_output.txt")
        partitions = _parse_mmls_output(raw)

        assert len(partitions) >= 4
        # Check the NTFS partition
        ntfs_parts = [p for p in partitions if "NTFS" in p.get("description", "")]
        assert len(ntfs_parts) == 2
        assert ntfs_parts[0]["start_sector"] == 2048
        assert ntfs_parts[0]["length_sectors"] == 1024000

        # Check unallocated space
        unalloc = [p for p in partitions if "Unallocated" in p.get("description", "")]
        assert len(unalloc) >= 1

    def test_parse_fls_output(self):
        from tools.disk import _parse_fls_output
        raw = _read_sample("fls_output.txt")
        files = _parse_fls_output(raw)

        assert len(files) >= 6

        # Check file types parsed correctly
        file_types = {f["name"]: f["type"] for f in files}
        # Regular files
        assert any("svchost.exe" in f["name"] for f in files)
        # Directories
        dirs = [f for f in files if f["type"] == "directory"]
        assert len(dirs) >= 1
        # Deleted files (marked with *)
        deleted = [f for f in files if f["type"] == "deleted"]
        assert len(deleted) >= 1

        # Check inodes parsed
        for f in files:
            assert "inode" in f
            assert isinstance(f["inode"], int)


# ============================================================================
# Memory analysis (Volatility 3 JSON renderer)
# ============================================================================

# Rows as Volatility 3 renders them: objects keyed by column name, with nested
# rows under "__children" (volatility3/cli/text_renderer.py, JsonRenderer).
# `-r jsonl` (JsonLinesRenderer, used by analyze_memory) writes a newline, then
# one json.dumps(row, sort_keys=True) per top-level row. Values are illustrative.
VOL_PSTREE_JSON = [
    {"PID": 4, "PPID": 0, "ImageFileName": "System", "__children": [
        {"PID": 268, "PPID": 4, "ImageFileName": "smss.exe", "__children": [
            {"PID": 1044, "PPID": 268, "ImageFileName": "evil.exe", "__children": []},
        ]},
    ]},
    {"PID": 2148, "PPID": 2100, "ImageFileName": "explorer.exe", "__children": []},
]
VOL_MALFIND_JSON = [
    {"PID": 4832, "Process": "svchost.exe", "Start VPN": 4194304, "End VPN": 4198399,
     "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1,
     "PrivateMemory": 1, "File output": "Disabled", "Notes": None,
     "Hexdump": "4d 5a 90 00 03 00 00 00", "Disasm": "dec ebp", "__children": []},
    {"PID": 3456, "Process": "chrome.exe", "Start VPN": 1, "End VPN": 2, "Tag": "VadS",
     "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "48 89 5c 24 08", "__children": []},
]


class TestMemoryAnalysis:

    def test_flatten_keeps_every_tree_level(self):
        from tools.memory import flatten_vol_json
        rows = flatten_vol_json(VOL_PSTREE_JSON)
        assert [r["ImageFileName"] for r in rows] == ["System", "smss.exe", "evil.exe", "explorer.exe"]
        assert [r["__depth"] for r in rows] == [0, 1, 2, 0]
        assert all("__children" not in r for r in rows)

    def _run(self, monkeypatch, tmp_path, plugin, payload, exit_code=0, stderr=""):
        from tools import memory
        dump = tmp_path / "mem.raw"
        dump.write_bytes(b"\0")
        seen = {}

        def fake(binary, args, **kwargs):
            seen["args"] = args
            jsonl = "\n" + "".join(json.dumps(row, sort_keys=True) + "\n" for row in payload)
            return {"execution_id": "EXEC-t-0001", "stdout": jsonl, "stderr": stderr,
                    "exit_code": exit_code, "sha256": "0" * 64, "duration_seconds": 0.1, "truncated": False}

        monkeypatch.setattr(memory, "safe_subprocess", fake)
        monkeypatch.setattr(memory, "_vol_binary", lambda: "vol")
        return memory.analyze_memory(str(dump), plugin), seen

    def test_uses_jsonl_renderer_and_current_plugin_paths(self, monkeypatch, tmp_path):
        result, seen = self._run(monkeypatch, tmp_path, "malfind", VOL_MALFIND_JSON)
        assert seen["args"][:3] == ["-q", "-r", "jsonl"]
        # -o (before the plugin) points at a scratch directory, removed once empty
        scratch = seen["args"][seen["args"].index("-o") + 1]
        assert seen["args"].index("-o") < seen["args"].index("windows.malware.malfind.Malfind")
        assert os.path.basename(scratch).startswith("valkyrie-vol-") and not os.path.exists(scratch)
        assert result["status"] == "success"
        by_pid = {r["PID"]: r for r in result["data"]["results"]}
        assert by_pid[4832]["has_mz_header"] is True and by_pid[4832]["has_rwx"] is True
        assert by_pid[3456]["has_mz_header"] is False

    def test_pstree_children_not_dropped(self, monkeypatch, tmp_path):
        result, _ = self._run(monkeypatch, tmp_path, "pstree", VOL_PSTREE_JSON)
        assert result["data"]["total_results"] == 4

    def test_volatility_failure_is_an_error_not_empty(self, monkeypatch, tmp_path):
        result, _ = self._run(monkeypatch, tmp_path, "pslist", [], exit_code=1,
                              stderr="Unable to validate the plugin requirements")
        assert result["status"] == "error"
        assert "plugin requirements" in result["error"]

    def test_plugin_allowlist(self):
        from tools.memory import ALLOWED_PLUGINS
        expected = {
            "pslist", "psscan", "pstree", "cmdline", "envars",
            "malfind", "ldrmodules", "ssdt", "vadinfo",
            "handles", "dlllist", "netscan", "svcscan",
            "filescan", "hivelist", "timeliner", "banners",
        }
        assert set(ALLOWED_PLUGINS.keys()) == expected
        for dangerous in ["shellcode", "procdump", "memdump", "linux.bash"]:
            assert dangerous not in ALLOWED_PLUGINS

    @pytest.mark.parametrize("arg", ["--dump", "--dum", "--du", "--dump=yes", "--dump-dir=/tmp", "-D", "-o",
                                     "--create-bodyfile", "--create-b", "--create", "--record-config", "--rec"])
    def test_write_arguments_blocked_including_abbreviations(self, arg):
        from tools.memory import _blocked_arg
        assert _blocked_arg(arg)

    @pytest.mark.parametrize("arg", ["--pid", "--physical", "--include-corrupt"])
    def test_ordinary_arguments_allowed(self, arg):
        from tools.memory import _blocked_arg
        assert not _blocked_arg(arg)

    def test_plugin_option_allowlist_covers_every_plugin(self):
        from tools.memory import ALLOWED_PLUGINS, PLUGIN_OPTIONS, _disallowed_arg
        assert set(PLUGIN_OPTIONS) == set(ALLOWED_PLUGINS)
        assert not _disallowed_arg("vadinfo", "--address=0x7ff6a0000000")
        assert not _disallowed_arg("vadinfo", "0x7ff6a0000000")  # a value, not an option
        assert _disallowed_arg("vadinfo", "--maxsize")  # only meaningful with --dump
        assert _disallowed_arg("pslist", "--log")

    def test_missing_volatility_raises_clear_error(self, monkeypatch):
        from tools import memory
        from parsers.common import ToolExecutionError
        monkeypatch.setattr(memory.shutil, "which", lambda name: None)
        with pytest.raises(ToolExecutionError, match="Volatility 3 not found"):
            memory._vol_binary()

    def test_vol_py_never_chosen(self):
        from tools.memory import VOL_BINARIES
        assert "vol.py" not in VOL_BINARIES  # vol.py is Volatility 2 on FOR508-style VMs


# ============================================================================
# Scanner parser tests (YARA, strings)
# ============================================================================

class TestScannerParsers:

    def test_parse_yara_output(self):
        from tools.scanner import _parse_yara_output
        raw = _read_sample("yara_output.txt")
        matches = _parse_yara_output(raw)

        assert len(matches) == 2

        # Check CobaltStrike match
        cs_match = [m for m in matches if m["rule"] == "CobaltStrike_Beacon_Encoded"]
        assert len(cs_match) == 1
        assert len(cs_match[0]["strings"]) == 4
        assert cs_match[0]["strings"][0]["identifier"] == "$s1"
        assert "svchost.exe" in cs_match[0]["file"]

        # Check PowerShell match
        ps_match = [m for m in matches if m["rule"] == "Suspicious_PowerShell_Download"]
        assert len(ps_match) == 1
        assert len(ps_match[0]["strings"]) == 3

    def test_categorize_strings(self):
        from tools.scanner import _categorize_strings
        raw = _read_sample("strings_output.txt")
        strings = [s.strip() for s in raw.splitlines() if s.strip()]
        result = _categorize_strings(strings)
        categories = result["categories"]
        assert result["categories_truncated"] is False
        assert result["category_totals"] == {k: len(v) for k, v in categories.items()}

        # URLs detected
        assert "urls" in categories
        assert any("203.0.113.42" in u for u in categories["urls"])

        # IPs detected
        assert "ip_addresses" in categories
        assert "203.0.113.42" in categories["ip_addresses"]
        assert "198.51.100.10" in categories["ip_addresses"]
        # 127.x should be filtered
        assert "127.0.0.1" not in categories.get("ip_addresses", [])

        # File paths detected
        assert "file_paths" in categories
        assert any("svchost.exe" in p for p in categories["file_paths"])

        # Commands detected
        assert "commands" in categories
        assert any("whoami" in c for c in categories["commands"])
        assert any("powershell" in c.lower() for c in categories["commands"])

        # Registry keys detected
        assert "registry_keys" in categories
        assert any("CurrentVersion\\Run" in k for k in categories["registry_keys"])

        # Base64 candidates detected
        assert "base64_candidates" in categories
        assert len(categories["base64_candidates"]) >= 1

        # Email detected
        assert "email_addresses" in categories
        assert "admin@contoso.com" in categories["email_addresses"]


# ============================================================================
# Registry parser tests
# ============================================================================

class TestRegistryParsers:

    def test_persistence_keys_defined(self):
        from tools.registry import PERSISTENCE_KEYS
        # All hive types have entries
        assert "ntuser" in PERSISTENCE_KEYS
        assert "software" in PERSISTENCE_KEYS
        assert "system" in PERSISTENCE_KEYS
        assert "sam" in PERSISTENCE_KEYS

        # Each entry has required fields
        for hive_type, keys in PERSISTENCE_KEYS.items():
            for key_info in keys:
                assert "key" in key_info, f"Missing 'key' in {hive_type}"
                assert "description" in key_info, f"Missing 'description' in {hive_type}"
                assert "mitre" in key_info, f"Missing 'mitre' in {hive_type}"

    def test_persistence_key_count(self):
        from tools.registry import PERSISTENCE_KEYS
        total = sum(len(keys) for keys in PERSISTENCE_KEYS.values())
        assert total >= 20, f"Expected 20+ persistence locations, got {total}"

    def test_mitre_mappings_valid(self):
        from tools.registry import PERSISTENCE_KEYS
        for hive_type, keys in PERSISTENCE_KEYS.items():
            for key_info in keys:
                mitre = key_info["mitre"]
                if mitre:  # Some entries like TimeZoneInformation have empty mitre
                    assert mitre.startswith("T"), f"Invalid MITRE ID: {mitre}"


# ============================================================================
# Integration: response envelope format
# ============================================================================

class TestResponseEnvelope:

    def test_envelope_has_required_fields(self):
        from parsers.common import build_tool_response
        resp = build_tool_response(
            tool_name="analyze_memory",
            data={"plugin": "pslist", "results": []},
            evidence_file="/cases/CASE-001/evidence/memory.raw",
            output_sha256="abc123def456",
            duration_seconds=2.5,
        )
        # Required fields for audit trail
        assert "tool" in resp
        assert "timestamp" in resp
        assert "evidence_file" in resp
        assert "output_sha256" in resp
        assert "duration_seconds" in resp
        assert "status" in resp
        assert "data" in resp

    def test_envelope_json_serializable(self):
        from parsers.common import build_tool_response
        resp = build_tool_response(
            tool_name="test",
            data={"nested": {"key": [1, 2, 3]}},
        )
        # Must be JSON-serializable (MCP sends JSON over stdio)
        serialized = json.dumps(resp, default=str)
        deserialized = json.loads(serialized)
        assert deserialized["data"]["nested"]["key"] == [1, 2, 3]


class TestDumpProcessMemory:
    """Tests for the dump_process_memory safety checks."""

    def test_dump_rejects_evidence_directory(self):
        """dump_process_memory refuses to write to evidence-protected path."""
        from tools.memory import dump_process_memory
        import denylist
        denylist.register_evidence_path("/cases/TEST-SAFETY/evidence")
        try:
            result = dump_process_memory(
                dump_path="/cases/TEST-SAFETY/evidence/mem.raw",
                pid=4832,
                output_dir="/cases/TEST-SAFETY/evidence",
            )
            assert result["status"] == "error"
            assert "protected" in result["error"].lower() or "blocked" in result["error"].lower()
        finally:
            denylist.BLOCKED_WRITE_PATHS.discard("/cases/TEST-SAFETY/evidence")

    def test_dump_rejects_missing_dump(self):
        """dump_process_memory returns error for missing dump file."""
        from tools.memory import dump_process_memory
        result = dump_process_memory(
            dump_path="/nonexistent/memory.raw",
            pid=4832,
            output_dir="/tmp/test-dump",
        )
        assert result["status"] == "error"
        assert "not found" in result["error"].lower()


class TestSafeSubprocessEnv:
    """Test that safe_subprocess passes environment variables correctly."""

    def test_env_parameter_accepted(self):
        """safe_subprocess accepts the env parameter without error."""
        import inspect
        from parsers.common import safe_subprocess
        sig = inspect.signature(safe_subprocess)
        assert "env" in sig.parameters


# ============================================================================
# Byte fidelity of captured and extracted output
# ============================================================================


class TestBinaryExtractionIntegrity:
    """common.safe_subprocess capture_bytes + disk.extract_file byte fidelity."""

    def test_safe_subprocess_capture_bytes_roundtrip(self, tmp_path):
        """Raw bytes survive intact and the audit hash matches them exactly."""
        import hashlib
        import shutil
        if shutil.which("cat") is None:
            pytest.skip("cat not available")
        from parsers.common import safe_subprocess
        payload = bytes(range(256))  # every byte value — not valid UTF-8
        f = tmp_path / "blob.bin"
        f.write_bytes(payload)
        res = safe_subprocess("cat", [str(f)], capture_bytes=True)
        assert res["exit_code"] == 0
        assert res["stdout_bytes"] == payload
        assert res["sha256"] == hashlib.sha256(payload).hexdigest()

    def test_extract_file_writes_exact_bytes(self, tmp_path, monkeypatch):
        """extract_file streams the exact icat bytes (every byte value, not
        lossy-decoded text) to disk; the reported hash is over the written file."""
        import hashlib
        import stat
        from tools import disk
        bindir = tmp_path / "bin"
        bindir.mkdir()
        script = tmp_path / "icat.py"  # stand-in for TSK icat: file content to stdout
        script.write_text("import sys\nsys.stdout.buffer.write(bytes(range(256)) * 3)\n")
        icat = bindir / "icat"  # sh wrapper: a "#!<sys.executable>" line breaks on a path with a space
        icat.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(script))} "$@"\n')
        icat.chmod(icat.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00")
        outdir = tmp_path / "out"
        payload = bytes(range(256)) * 3

        result = disk.extract_file(str(img), 1234, str(outdir), "out.bin")

        assert result["status"] == "success", result.get("error")
        assert (outdir / "out.bin").read_bytes() == payload
        assert result["data"]["sha256"] == result["output_sha256"] == hashlib.sha256(payload).hexdigest()
        assert result["data"]["size_bytes"] == len(payload)

    def test_extract_file_failure_leaves_no_artifact(self, monkeypatch, tmp_path):
        """A failed icat is an error and no (partial) file is reported."""
        from tools import disk
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00")
        outdir = tmp_path / "out"

        def fake_subprocess(binary, args, **kwargs):
            assert kwargs.get("stdout_path") == str(outdir / "out.bin")
            return {
                "execution_id": "EXEC-test-0002",
                "stdout": "", "stderr": "icat: Invalid API argument", "exit_code": 1,
                "sha256": "0" * 64, "duration_seconds": 0.0, "truncated": False,
                "output_path": None, "output_size": 7,
            }

        monkeypatch.setattr(disk, "safe_subprocess", fake_subprocess)
        result = disk.extract_file(str(img), 1234, str(outdir), "out.bin")
        assert result["status"] == "error"
        assert "no file was written" in result["error"] and "Invalid API argument" in result["error"]
        assert not (outdir / "out.bin").exists()


# ============================================================================
# Execution-trace traceability: finding -> exact tool execution
# ============================================================================

class TestExecutionTraceability:

    def test_build_tool_response_surfaces_execution_id(self):
        from parsers.common import build_tool_response
        r = build_tool_response(tool_name="t", data={}, execution_id="EXEC-abc-0001")
        assert r["execution_id"] == "EXEC-abc-0001"

    def test_execution_ids_are_unique_and_logged(self, tmp_path):
        """Each subprocess gets a unique ID, recorded on both the response and
        the matching tool-execution.jsonl line."""
        import json
        import shutil
        if shutil.which("cat") is None:
            pytest.skip("cat not available")
        from parsers.common import safe_subprocess
        case = tmp_path / "case"
        case.mkdir()
        f = tmp_path / "x.txt"
        f.write_text("hello")
        r1 = safe_subprocess("cat", [str(f)], case_dir=str(case), tool_name="probe")
        r2 = safe_subprocess("cat", [str(f)], case_dir=str(case), tool_name="probe")
        assert r1["execution_id"] != r2["execution_id"]
        assert r1["execution_id"].startswith("EXEC-")

        lines = (case / "logs" / "tool-execution.jsonl").read_text().strip().splitlines()
        assert len(lines) == 2
        entry0 = json.loads(lines[0])
        assert entry0["execution_id"] == r1["execution_id"]
        # audit line remains independently traceable
        for field in ("timestamp", "tool_name", "command", "output_sha256"):
            assert field in entry0
